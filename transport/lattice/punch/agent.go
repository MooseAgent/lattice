package punch

import (
	cryptorand "crypto/rand"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"
)

type SocketID uint32

const MainSocket SocketID = 0

type Output interface {
	SendUDP(socket SocketID, dst netip.AddrPort, b []byte, ttl int)
	Signal(peer uint32, m Signal)
	OpenSockets(n int) []SocketID
	CloseSocket(id SocketID)
	PathChanged(peer uint32, path Path)
}

type Path struct {
	Valid   bool
	Trusted bool
	Socket  SocketID
	Addr    netip.AddrPort
	RTT     time.Duration
}

type SignalKind uint8

const (
	SignalCallMeMaybe SignalKind = iota + 1
)

type Signal struct {
	Kind       SignalKind
	Attempt    int
	Reply      bool
	Candidates []Candidate
	Profile    Profile
}

type Stage uint8

const (
	StageNone Stage = iota
	StageBasic
	StagePredicted
	StageBirthday
)

func (s Stage) String() string {
	switch s {
	case StageBasic:
		return "basic"
	case StagePredicted:
		return "predicted"
	case StageBirthday:
		return "birthday"
	default:
		return "none"
	}
}

type sendKey struct {
	socket SocketID
	addr   netip.AddrPort
}

type sentPing struct {
	peer   uint32
	socket SocketID
	to     netip.AddrPort
	at     time.Time
	stage  Stage
}

type queued struct {
	peer      uint32
	socket    SocketID
	to        netip.AddrPort
	ttl       int
	stage     Stage
	notBefore time.Time
}

type birthdayRun struct {
	hard      bool
	sockets   []SocketID
	space     int
	low       uint16
	probes    int
	tried     map[uint16]struct{}
	next      time.Time
	refreshAt time.Time
	remote    []netip.AddrPort
	outsideIP netip.Addr
}

type peer struct {
	id            uint32
	remote        []Candidate
	remoteProfile Profile

	attempt      int
	punching     bool
	attemptStart time.Time
	attemptEnd   time.Time
	escalated    bool
	retryAt      time.Time
	signalled    bool

	lastPing  map[sendKey]time.Time
	primed    map[netip.AddrPort]struct{}
	nextBurst time.Time
	burstEnd  time.Time

	best         pathQuality
	bestStage    Stage
	trustUntil   time.Time
	reportedPath Path

	lastActivity  time.Time
	lastFullPing  time.Time
	nextHeartbeat time.Time
	relayRTT      time.Duration

	birthday     *birthdayRun
	lastBirthday time.Time
}

type Agent struct {
	config Config
	keys   Keys
	out    Output
	rng    *rand.Rand

	localPort    uint16
	local        []Candidate
	observations []Observation
	profile      Profile

	peers    map[uint32]*peer
	sent     map[TxID]sentPing
	queue    []queued
	lastSend time.Time
}

func NewAgent(config Config, keys Keys, out Output, localPort uint16) *Agent {
	r := config.Rand
	if r == nil {
		r = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	}
	if config.Random == nil {
		config.Random = cryptorand.Reader
	}
	return &Agent{
		config:    config,
		keys:      keys,
		out:       out,
		rng:       r,
		localPort: localPort,
		peers:     make(map[uint32]*peer),
		sent:      make(map[TxID]sentPing),
	}
}

func (a *Agent) Profile() Profile { return a.profile }

func (a *Agent) SetLocalCandidates(candidates []Candidate) {
	a.local = slices.Clone(candidates)
}

func (a *Agent) AddObservation(o Observation) {
	a.observations = append(a.observations, o)
	if len(a.observations) > 16 {
		a.observations = slices.Delete(a.observations, 0, len(a.observations)-16)
	}
	lifetime := a.profile.Lifetime
	filtering := a.profile.Filtering
	a.profile = Classify(a.localPort, a.observations, a.config.Classify)
	a.profile.Lifetime = lifetime
	a.profile.Filtering = filtering
}

func (a *Agent) SetFiltering(f FilterClass) { a.profile.Filtering = f }

func (a *Agent) SetLifetime(d time.Duration) { a.profile.Lifetime = d }

func (a *Agent) SetRelayRTT(peerID uint32, rtt time.Duration) {
	a.peer(peerID).relayRTT = rtt
}

func (a *Agent) Candidates() []Candidate {
	out := slices.Clone(a.local)
	seen := make(map[netip.AddrPort]struct{})
	for _, o := range a.observations {
		if _, ok := seen[o.Mapped]; !ok {
			seen[o.Mapped] = struct{}{}
			out = append(out, Candidate{Addr: o.Mapped, Kind: KindReflexive})
		}
	}
	if a.profile.Mapping == MappingDependent && a.profile.OutsideIP.IsValid() && a.localPort != 0 {
		out = append(out, Candidate{Addr: netip.AddrPortFrom(a.profile.OutsideIP, a.localPort), Kind: KindLocalPort})
	}
	return sortCandidates(out)
}

func (a *Agent) peer(id uint32) *peer {
	p, ok := a.peers[id]
	if !ok {
		p = &peer{
			id:       id,
			lastPing: make(map[sendKey]time.Time),
			primed:   make(map[netip.AddrPort]struct{}),
		}
		a.peers[id] = p
	}
	return p
}

func (a *Agent) Connect(peerID uint32, now time.Time) {
	p := a.peer(peerID)
	a.NoteActivity(peerID, now)
	if p.best.valid() || p.punching {
		return
	}
	if !p.retryAt.IsZero() && now.Before(p.retryAt) {
		return
	}
	if p.attempt >= a.config.MaxAttempts {
		p.attempt = 0
	}
	a.startAttempt(p, p.attempt+1, now)
	a.sendCallMeMaybe(p, false)
}

func (a *Agent) NoteActivity(peerID uint32, now time.Time) {
	p := a.peer(peerID)
	p.lastActivity = now
	if p.best.valid() && p.nextHeartbeat.IsZero() {
		p.nextHeartbeat = now
	}
}

func (a *Agent) Path(peerID uint32, now time.Time) (Path, Stage) {
	p, ok := a.peers[peerID]
	if !ok || !p.best.valid() {
		return Path{}, StageNone
	}
	return Path{
		Valid:   true,
		Trusted: now.Before(p.trustUntil),
		Socket:  p.best.socket,
		Addr:    p.best.addr,
		RTT:     p.best.rtt,
	}, p.bestStage
}

func (a *Agent) startAttempt(p *peer, attempt int, now time.Time) {
	p.attempt = attempt
	p.punching = true
	p.retryAt = time.Time{}
	p.attemptStart = now
	p.attemptEnd = now.Add(a.config.AttemptTimeout)
	p.escalated = false
	p.signalled = false
	clear(p.lastPing)
	delay := time.Duration(0)
	// odd attempt: lower ID sends first, higher waits RTT/2 so bursts cross; even swaps
	lowerFirst := attempt%2 == 1
	if (a.keys.LocalID() < p.id) != lowerFirst {
		delay = p.relayRTT / 2
	}
	p.nextBurst = now.Add(delay)
	p.burstEnd = p.nextBurst.Add(a.config.BurstDuration)
	p.lastFullPing = now
}

func (a *Agent) sendCallMeMaybe(p *peer, reply bool) {
	p.signalled = true
	a.out.Signal(p.id, Signal{
		Kind:       SignalCallMeMaybe,
		Attempt:    p.attempt,
		Reply:      reply,
		Candidates: a.Candidates(),
		Profile:    a.profile,
	})
}

func (a *Agent) HandleSignal(peerID uint32, m Signal, now time.Time) {
	if m.Kind != SignalCallMeMaybe {
		return
	}
	p := a.peer(peerID)
	p.remoteProfile = m.Profile
	a.mergeRemote(p, m.Candidates)
	if m.Attempt > p.attempt || !p.punching {
		a.startAttempt(p, max(m.Attempt, p.attempt+1), now)
	}
	if !m.Reply && !p.signalled {
		a.sendCallMeMaybe(p, true)
	}
	// peer already sent to us, so its NAT is open: ping everything now
	clear(p.lastPing)
	a.pingCandidates(p, now, true)
}

func (a *Agent) mergeRemote(p *peer, candidates []Candidate) {
	keep := p.remote[:0]
	for _, c := range p.remote {
		if c.Kind == KindLearned || c.Kind == KindPredicted {
			keep = append(keep, c)
		}
	}
	p.remote = sortCandidates(append(keep, candidates...))
	if len(p.remote) > a.config.MaxCandidates {
		p.remote = p.remote[:a.config.MaxCandidates]
	}
}

func (a *Agent) HandlePacket(socket SocketID, src netip.AddrPort, b []byte, now time.Time) bool {
	if !MaybeProbe(b) {
		return false
	}
	sender, m, err := Decode(a.keys, b)
	if err != nil {
		return true
	}
	switch m.Type {
	case MsgPing:
		a.handlePing(sender, socket, src, m, now)
	case MsgPong:
		a.handlePong(sender, socket, src, m, now)
	}
	return true
}

func (a *Agent) handlePing(sender uint32, socket SocketID, src netip.AddrPort, m Message, now time.Time) {
	p := a.peer(sender)
	// on endpoint-dependent NAT, src is a mapping no observer could report
	known := false
	for _, c := range p.remote {
		if c.Addr == src {
			known = true
			break
		}
	}
	if !known && len(p.remote) < a.config.MaxCandidates {
		p.remote = append(p.remote, Candidate{Addr: src, Kind: KindLearned})
	}
	a.sendNow(sender, socket, src, Message{Type: MsgPong, TxID: m.TxID, Observed: src}, 0)
	// triggered check, RFC 8445 7.3.1.4
	if !(p.best.socket == socket && p.best.addr == src && now.Before(p.trustUntil)) {
		stage := StageBasic
		if socket != MainSocket {
			stage = StageBirthday
		}
		a.enqueue(queued{peer: sender, socket: socket, to: src, stage: stage, notBefore: now}, true)
	}
}

func (a *Agent) handlePong(sender uint32, socket SocketID, src netip.AddrPort, m Message, now time.Time) {
	sp, ok := a.sent[m.TxID]
	if !ok || sp.peer != sender || sp.socket != socket {
		return
	}
	delete(a.sent, m.TxID)
	p := a.peer(sender)
	if socket == MainSocket && m.Observed.IsValid() {
		a.AddObservation(Observation{Observer: src, Mapped: m.Observed, At: now})
	}
	q := pathQuality{socket: socket, addr: sp.to, rtt: now.Sub(sp.at)}
	switch {
	case q.socket == p.best.socket && q.addr == p.best.addr:
		p.best.rtt = q.rtt
	case betterPath(q, p.best) || now.After(p.trustUntil):
		old := p.best
		p.best = q
		p.bestStage = sp.stage
		a.finishBirthday(p, socket)
		if old.valid() && old.socket != MainSocket && old.socket != socket {
			a.out.CloseSocket(old.socket)
		}
	default:
		return
	}
	p.trustUntil = now.Add(a.config.TrustDuration)
	p.punching = false
	p.retryAt = time.Time{}
	p.attempt = 0
	if p.nextHeartbeat.IsZero() || p.nextHeartbeat.Before(now) {
		p.nextHeartbeat = now.Add(a.config.Heartbeat)
	}
	a.report(p, now)
}

func (a *Agent) report(p *peer, now time.Time) {
	path, _ := a.Path(p.id, now)
	if path != p.reportedPath {
		p.reportedPath = path
		a.out.PathChanged(p.id, path)
	}
}

func (a *Agent) pingCandidates(p *peer, now time.Time, force bool) {
	for _, c := range p.remote {
		key := sendKey{MainSocket, c.Addr}
		if last, ok := p.lastPing[key]; ok && !force && now.Sub(last) < a.config.PaceInterval {
			continue
		}
		p.lastPing[key] = now
		stage := StageBasic
		if c.Kind == KindPredicted {
			stage = StagePredicted
		}
		ttl := 0
		if _, primed := p.primed[c.Addr]; !primed && a.config.PrimeTTL > 0 && c.Kind != KindLocal {
			p.primed[c.Addr] = struct{}{}
			ttl = a.config.PrimeTTL
		}
		a.enqueue(queued{peer: p.id, socket: MainSocket, to: c.Addr, ttl: ttl, stage: stage, notBefore: now}, false)
	}
}

func (a *Agent) enqueue(q queued, front bool) {
	for _, existing := range a.queue {
		if existing.peer == q.peer && existing.socket == q.socket && existing.to == q.to && existing.ttl == q.ttl {
			return
		}
	}
	if front {
		a.queue = slices.Insert(a.queue, 0, q)
	} else {
		a.queue = append(a.queue, q)
	}
}

func (a *Agent) probeSize() int {
	if a.config.MaxProbeSize <= MinProbeLen {
		return 0
	}
	return MinProbeLen + a.rng.IntN(a.config.MaxProbeSize-MinProbeLen+1)
}

func (a *Agent) sendNow(peerID uint32, socket SocketID, to netip.AddrPort, m Message, ttl int) {
	b, err := Encode(a.keys, peerID, m, a.probeSize(), a.config.Random)
	if err != nil {
		return
	}
	a.out.SendUDP(socket, to, b, ttl)
}

func (a *Agent) sendPing(q queued, now time.Time) {
	var tx TxID
	if _, err := a.config.Random.Read(tx[:]); err != nil {
		return
	}
	a.sent[tx] = sentPing{peer: q.peer, socket: q.socket, to: q.to, at: now, stage: q.stage}
	a.sendNow(q.peer, q.socket, q.to, Message{Type: MsgPing, TxID: tx}, q.ttl)
}

func (a *Agent) Tick(now time.Time) {
	for tx, sp := range a.sent {
		if now.Sub(sp.at) >= a.config.PingTimeout {
			delete(a.sent, tx)
		}
	}
	for _, id := range a.peerIDs() {
		a.tickPeer(a.peers[id], now)
	}
	a.flush(now)
}

func (a *Agent) peerIDs() []uint32 {
	ids := make([]uint32, 0, len(a.peers))
	for id := range a.peers {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (a *Agent) flush(now time.Time) {
	for len(a.queue) > 0 {
		if !a.lastSend.IsZero() && now.Sub(a.lastSend) < a.config.GlobalSpacing {
			return
		}
		i := slices.IndexFunc(a.queue, func(q queued) bool { return !q.notBefore.After(now) })
		if i < 0 {
			return
		}
		q := a.queue[i]
		a.queue = slices.Delete(a.queue, i, i+1)
		a.sendPing(q, now)
		a.lastSend = now
	}
}

func (a *Agent) tickPeer(p *peer, now time.Time) {
	active := now.Sub(p.lastActivity) < a.config.Idle

	if p.best.valid() {
		if !now.Before(p.trustUntil) {
			a.report(p, now)
		}
		if !p.nextHeartbeat.IsZero() && !now.Before(p.nextHeartbeat) {
			if active {
				a.enqueue(queued{peer: p.id, socket: p.best.socket, to: p.best.addr, stage: p.bestStage, notBefore: now}, false)
				p.nextHeartbeat = now.Add(KeepaliveInterval(a.profile.Lifetime, a.config.Heartbeat))
			} else {
				p.nextHeartbeat = time.Time{} // idle: let mapping expire
			}
		}
		if active && p.best.rtt > a.config.GoodEnough && now.Sub(p.lastFullPing) >= a.config.Upgrade {
			p.lastFullPing = now
			a.pingCandidates(p, now, false)
		}
		return
	}

	if !p.punching {
		if !p.retryAt.IsZero() && !now.Before(p.retryAt) {
			p.retryAt = time.Time{}
			if active && p.attempt < a.config.MaxAttempts {
				a.startAttempt(p, p.attempt+1, now)
				a.sendCallMeMaybe(p, false)
			}
		}
		return
	}
	if !now.Before(p.attemptEnd) {
		a.endAttempt(p, now)
		return
	}

	if !now.Before(p.nextBurst) {
		inBurst := now.Before(p.burstEnd)
		a.pingCandidates(p, now, inBurst)
		if inBurst {
			p.nextBurst = now.Add(a.config.BurstInterval)
		} else {
			p.nextBurst = now.Add(a.config.PaceInterval)
		}
	}
	if !p.escalated && now.Sub(p.attemptStart) >= a.config.EscalateAfter {
		p.escalated = true
		a.escalate(p, now)
	}
	if p.birthday != nil {
		a.tickBirthday(p, now)
	}
}

func (a *Agent) endAttempt(p *peer, now time.Time) {
	p.punching = false
	a.finishBirthday(p, MainSocket)
	if p.attempt < a.config.MaxAttempts {
		p.retryAt = now.Add(a.config.RetryAfter)
	}
}

func (a *Agent) escalate(p *peer, now time.Time) {
	remote := p.remoteProfile
	if remote.Allocation == AllocSequential {
		var added []Candidate
		for _, port := range PredictPorts(remote, now, p.relayRTT/2, a.config.PredictLimit) {
			added = append(added, Candidate{Addr: netip.AddrPortFrom(remote.OutsideIP, port), Kind: KindPredicted})
		}
		p.remote = append(p.remote, added...)
		p.nextBurst = now
		p.burstEnd = now.Add(a.config.BurstDuration)
	}
	if !a.config.BirthdayEnabled || p.birthday != nil {
		return
	}
	if !p.lastBirthday.IsZero() && now.Sub(p.lastBirthday) < a.config.BirthdayCooldown {
		return
	}
	// both sides apply same rules to same profiles, so roles agree without signalling
	local := a.profile
	switch {
	case randomMapping(local) && remote.Easy() && remote.RestrictiveFilter():
		a.startBirthdayHard(p, now)
	case randomMapping(remote) && local.Easy() && local.RestrictiveFilter():
		a.startBirthdayEasy(p, now)
	}
}

func randomMapping(p Profile) bool {
	return p.Mapping == MappingDependent && (p.Allocation == AllocRandom || p.Allocation == AllocRandomInBlock)
}

// hard side: each extra socket makes a fresh NAT mapping toward easy side.
func (a *Agent) startBirthdayHard(p *peer, now time.Time) {
	low, space := a.profile.SearchSpace()
	k, _ := planBirthday(space, a.config)
	var remote []netip.AddrPort
	for _, c := range p.remote {
		if c.Kind == KindReflexive || c.Kind == KindPortMapped || c.Kind == KindStatic {
			remote = append(remote, c.Addr)
		}
	}
	if k == 0 || len(remote) == 0 {
		return
	}
	sockets := a.out.OpenSockets(k)
	if len(sockets) == 0 {
		return
	}
	p.lastBirthday = now
	p.birthday = &birthdayRun{hard: true, sockets: sockets, space: space, low: low, remote: remote, refreshAt: now}
	_, m := planBirthday(space, a.config)
	a.extendAttempt(p, now.Add(max(p.relayRTT, 100*time.Millisecond)+time.Duration(m)*a.config.BirthdayInterval))
	a.tickBirthday(p, now)
}

// easy side: probe random ports of hard side's space, one relay RTT later.
func (a *Agent) startBirthdayEasy(p *peer, now time.Time) {
	low, space := p.remoteProfile.SearchSpace()
	_, m := planBirthday(space, a.config)
	if m == 0 || !p.remoteProfile.OutsideIP.IsValid() {
		return
	}
	p.lastBirthday = now
	p.birthday = &birthdayRun{
		space:     space,
		low:       low,
		probes:    m,
		tried:     make(map[uint16]struct{}, m),
		next:      now.Add(max(p.relayRTT, 100*time.Millisecond)),
		outsideIP: p.remoteProfile.OutsideIP,
	}
	a.extendAttempt(p, p.birthday.next.Add(time.Duration(m)*a.config.BirthdayInterval))
}

func (a *Agent) extendAttempt(p *peer, sprayEnd time.Time) {
	p.attemptEnd = maxTime(p.attemptEnd, sprayEnd.Add(a.config.PingTimeout))
}

func (a *Agent) tickBirthday(p *peer, now time.Time) {
	b := p.birthday
	if b.hard {
		if now.Before(b.refreshAt) {
			return
		}
		for _, s := range b.sockets {
			for _, r := range b.remote {
				a.enqueue(queued{peer: p.id, socket: s, to: r, stage: StageBirthday, notBefore: now}, false)
			}
		}
		b.refreshAt = now.Add(a.config.PaceInterval)
		return
	}
	for b.probes > 0 && !now.Before(b.next) {
		port := a.untriedPort(b)
		b.probes--
		b.next = b.next.Add(a.config.BirthdayInterval)
		a.enqueue(queued{
			peer: p.id, socket: MainSocket, to: netip.AddrPortFrom(b.outsideIP, port),
			stage: StageBirthday, notBefore: now,
		}, false)
	}
}

func (a *Agent) untriedPort(b *birthdayRun) uint16 {
	for {
		port := uint16(int(b.low) + a.rng.IntN(b.space))
		if _, ok := b.tried[port]; !ok || len(b.tried) >= b.space {
			b.tried[port] = struct{}{}
			return port
		}
	}
}

func (a *Agent) finishBirthday(p *peer, keep SocketID) {
	b := p.birthday
	if b == nil {
		return
	}
	p.birthday = nil
	for _, s := range b.sockets {
		if s != keep {
			a.out.CloseSocket(s)
		}
	}
	a.queue = slices.DeleteFunc(a.queue, func(q queued) bool {
		return q.peer == p.id && q.stage == StageBirthday && q.socket != keep
	})
}

func (a *Agent) NextDeadline() time.Time {
	var next time.Time
	consider := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	for _, q := range a.queue {
		t := q.notBefore
		if !a.lastSend.IsZero() {
			t = maxTime(t, a.lastSend.Add(a.config.GlobalSpacing))
		}
		consider(t)
	}
	for _, sp := range a.sent {
		consider(sp.at.Add(a.config.PingTimeout))
	}
	for _, id := range a.peerIDs() {
		p := a.peers[id]
		if p.best.valid() {
			if p.reportedPath.Trusted {
				consider(p.trustUntil)
			}
			consider(p.nextHeartbeat)
			continue
		}
		if p.punching {
			consider(p.attemptEnd)
			consider(p.nextBurst)
			if !p.escalated {
				consider(p.attemptStart.Add(a.config.EscalateAfter))
			}
		}
		consider(p.retryAt)
		if b := p.birthday; b != nil {
			if b.hard {
				consider(b.refreshAt)
			} else if b.probes > 0 {
				consider(b.next)
			}
		}
	}
	return next
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
