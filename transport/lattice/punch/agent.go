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
	Socket SocketID
	Addr   netip.AddrPort
	RTT    time.Duration
}

func (p Path) Valid() bool { return p.Addr.IsValid() }

// Signal starts or answers an attempt; endpoints travel separately through SetRemote.
type Signal struct {
	Attempt int
	Reply   bool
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

type peerState interface{ isPeerState() }

type idle struct {
	retryAt time.Time
}

type punching struct {
	start, end          time.Time
	nextBurst, burstEnd time.Time
	escalated           bool
	spray               spray
}

type direct struct {
	path          pathQuality
	stage         Stage
	trustUntil    time.Time
	nextHeartbeat time.Time
	lastUpgrade   time.Time
	// doubted: any other path that answers wins
	doubted bool
}

func (*idle) isPeerState()     {}
func (*punching) isPeerState() {}
func (*direct) isPeerState()   {}

type spray interface{ isSpray() }

// hard side: each extra socket makes a fresh NAT mapping toward easy side.
type hardSpray struct {
	sockets   []SocketID
	targets   []netip.AddrPort
	refreshAt time.Time
}

// easy side: probe hard side's ports in shuffled order, one relay RTT later.
type easySpray struct {
	ip    netip.Addr
	ports []uint16
	next  time.Time
}

func (*hardSpray) isSpray() {}
func (*easySpray) isSpray() {}

const maxSprayTargets = 4

type peer struct {
	id       uint32
	remote   []Candidate
	profile  Profile
	relayRTT time.Duration

	attempt      int
	lastActivity time.Time
	lastForced   time.Time
	lastBirthday time.Time
	lastPing     map[sendKey]time.Time
	primed       map[netip.AddrPort]struct{}

	state    peerState
	reported Path
}

type Agent struct {
	config  Config
	localID uint32
	out     Output
	rng     *rand.Rand

	localPort    uint16
	local        []Candidate
	observations []Observation
	profile      Profile

	peers    map[uint32]*peer
	sent     map[TxID]sentPing
	answered map[TxID]time.Time
	queue    probeQueue
	lastSend time.Time
}

func NewAgent(config Config, localID uint32, out Output, localPort uint16) (*Agent, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	r := config.Rand
	if r == nil {
		r = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	}
	if config.Random == nil {
		config.Random = cryptorand.Reader
	}
	return &Agent{
		config:    config,
		localID:   localID,
		out:       out,
		rng:       r,
		localPort: localPort,
		peers:     make(map[uint32]*peer),
		sent:      make(map[TxID]sentPing),
		answered:  make(map[TxID]time.Time),
		queue:     newProbeQueue(config.MaxQueue),
	}, nil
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
	a.reclassify()
}

// ClearObservations forgets the outside address, e.g. after a network change.
func (a *Agent) ClearObservations() {
	a.observations = nil
	a.reclassify()
}

// unconfirmed outside addresses expire, so peers never act on a stale one for long.
func (a *Agent) expireObservations(now time.Time) {
	fresh := slices.DeleteFunc(a.observations, func(o Observation) bool {
		return now.Sub(o.At) >= a.config.ObservationTTL
	})
	if len(fresh) != len(a.observations) {
		a.observations = fresh
		a.reclassify()
	}
}

func (a *Agent) reclassify() {
	profile := Classify(a.localPort, a.observations, a.config.Classify)
	profile.Filtering = a.profile.Filtering
	profile.Lifetime = a.profile.Lifetime
	a.profile = profile
}

func (a *Agent) SetFiltering(f FilterClass) { a.profile.Filtering = f }

func (a *Agent) SetLifetime(d time.Duration) { a.profile.Lifetime = d }

func (a *Agent) SetRelayRTT(peerID uint32, rtt time.Duration) {
	if p, ok := a.peers[peerID]; ok {
		p.relayRTT = rtt
	}
}

func (a *Agent) Candidates() []Candidate {
	out := slices.Clone(a.local)
	for _, o := range a.observations {
		out = append(out, Candidate{Addr: o.Mapped, Kind: KindReflexive})
	}
	if _, dependent := a.profile.Mapping.(Dependent); dependent && a.localPort != 0 {
		out = append(out, Candidate{Addr: netip.AddrPortFrom(a.profile.OutsideIP, a.localPort), Kind: KindLocalPort})
	}
	return sortCandidates(out)
}

// SetRemote admits a peer and replaces what it reported about its endpoints.
// Probes and calls for peers never set are ignored.
func (a *Agent) SetRemote(id uint32, candidates []Candidate, profile Profile) {
	if id == a.localID {
		return
	}
	p, ok := a.peers[id]
	if !ok {
		p = &peer{
			id:       id,
			lastPing: make(map[sendKey]time.Time),
			primed:   make(map[netip.AddrPort]struct{}),
			state:    &idle{},
		}
		a.peers[id] = p
	}
	p.profile = profile
	if p.profile.Validate() != nil {
		p.profile = Profile{}
	}
	a.mergeRemote(p, candidates)
}

func (a *Agent) RemovePeer(peerID uint32) {
	p, ok := a.peers[peerID]
	if !ok {
		return
	}
	switch s := p.state.(type) {
	case *punching:
		a.stopSpray(p, s, MainSocket)
	case *direct:
		if s.path.socket != MainSocket {
			a.out.CloseSocket(s.path.socket)
		}
	}
	a.queue.removePeer(peerID)
	for tx, sp := range a.sent {
		if sp.peer == peerID {
			delete(a.sent, tx)
		}
	}
	delete(a.peers, peerID)
}

func (a *Agent) Close() {
	for _, id := range a.peerIDs() {
		a.RemovePeer(id)
	}
}

func (a *Agent) Connect(peerID uint32, now time.Time) {
	p, ok := a.peers[peerID]
	if !ok {
		return
	}
	a.NoteActivity(peerID, now)
	s, ok := p.state.(*idle)
	if !ok || now.Before(s.retryAt) {
		return
	}
	if p.attempt >= a.config.MaxAttempts {
		p.attempt = 0
	}
	a.startAttempt(p, p.attempt+1, now)
	a.sendCallMeMaybe(p, false)
}

func (a *Agent) NoteActivity(peerID uint32, now time.Time) {
	p, ok := a.peers[peerID]
	if !ok {
		return
	}
	p.lastActivity = now
	if s, ok := p.state.(*direct); ok && s.nextHeartbeat.IsZero() {
		s.nextHeartbeat = now
	}
}

// Heard records authenticated traffic from the peer on its current path,
// which proves the path as well as a pong does.
func (a *Agent) Heard(peerID uint32, socket SocketID, addr netip.AddrPort, now time.Time) {
	p, ok := a.peers[peerID]
	if !ok {
		return
	}
	if s, ok := p.state.(*direct); ok && s.path.socket == socket && s.path.addr == addr {
		s.trustUntil = now.Add(a.config.TrustDuration)
	}
}

// Adopt takes a path that an authenticated tunnel already runs on, for example
// after the peer moved and dialed us from its new address.
func (a *Agent) Adopt(peerID uint32, socket SocketID, addr netip.AddrPort, rtt time.Duration, now time.Time) {
	p, ok := a.peers[peerID]
	if !ok {
		return
	}
	q := pathQuality{socket: socket, addr: addr, rtt: rtt}
	switch s := p.state.(type) {
	case *direct:
		if s.path.socket != socket || s.path.addr != addr {
			if s.path.socket != MainSocket && s.path.socket != socket {
				a.out.CloseSocket(s.path.socket)
			}
			s.path, s.stage = q, StageBasic
		}
		s.trustUntil = now.Add(a.config.TrustDuration)
	case *punching:
		a.stopSpray(p, s, socket)
		a.becomeDirect(p, q, StageBasic, now)
	case *idle:
		a.becomeDirect(p, q, StageBasic, now)
	}
	a.report(p)
}

// Distrust follows a hint that the path may be dead: trust runs out soon
// unless the path answers, and any candidate that answers first takes over.
func (a *Agent) Distrust(peerID uint32, now time.Time) {
	p, ok := a.peers[peerID]
	if !ok {
		return
	}
	s, ok := p.state.(*direct)
	if !ok {
		return
	}
	s.doubted = true
	if until := now.Add(max(a.config.DistrustMin, 4*s.path.rtt)); until.Before(s.trustUntil) {
		s.trustUntil = until
	}
	a.queue.push(queued{peer: p.id, socket: s.path.socket, to: s.path.addr, stage: s.stage}, true)
	a.pingCandidates(p, now, false)
}

func (a *Agent) Path(peerID uint32) (Path, Stage) {
	p, ok := a.peers[peerID]
	if !ok {
		return Path{}, StageNone
	}
	s, ok := p.state.(*direct)
	if !ok {
		return Path{}, StageNone
	}
	return Path{Socket: s.path.socket, Addr: s.path.addr, RTT: s.path.rtt}, s.stage
}

func (a *Agent) startAttempt(p *peer, attempt int, now time.Time) {
	if s, ok := p.state.(*punching); ok {
		a.stopSpray(p, s, MainSocket)
	}
	p.attempt = attempt
	clear(p.lastPing)
	delay := time.Duration(0)
	// odd attempt: lower ID sends first, higher waits RTT/2 so bursts cross; even swaps
	lowerFirst := attempt%2 == 1
	if (a.localID < p.id) != lowerFirst {
		delay = p.relayRTT / 2
	}
	next := now.Add(delay)
	p.state = &punching{
		start:     now,
		end:       now.Add(a.config.AttemptTimeout),
		nextBurst: next,
		burstEnd:  next.Add(a.config.BurstDuration),
	}
}

func (a *Agent) sendCallMeMaybe(p *peer, reply bool) {
	a.out.Signal(p.id, Signal{Attempt: p.attempt, Reply: reply})
}

func (a *Agent) HandleSignal(peerID uint32, m Signal, now time.Time) {
	p, ok := a.peers[peerID]
	if !ok {
		return
	}
	switch p.state.(type) {
	case *direct:
	case *punching:
		if m.Attempt > p.attempt {
			a.startAttempt(p, m.Attempt, now)
		}
	default:
		a.startAttempt(p, max(m.Attempt, p.attempt+1), now)
	}
	if !m.Reply {
		a.sendCallMeMaybe(p, true)
	}
	// peer already sent to us, so its NAT is open: ping everything now
	if now.Sub(p.lastForced) >= a.config.BurstInterval {
		p.lastForced = now
		clear(p.lastPing)
		a.pingCandidates(p, now, true)
	}
}

func (a *Agent) mergeRemote(p *peer, candidates []Candidate) {
	keep := slices.DeleteFunc(p.remote, func(c Candidate) bool {
		return c.Kind != KindLearned && c.Kind != KindPredicted
	})
	p.remote = sortCandidates(append(keep, slices.Clone(candidates)...))
	if len(p.remote) > a.config.MaxCandidates {
		p.remote = p.remote[:a.config.MaxCandidates]
	}
}

func (a *Agent) HandlePacket(socket SocketID, src netip.AddrPort, b []byte, now time.Time) bool {
	if !MaybeProbe(b) {
		return false
	}
	sender, m, err := Decode(b)
	if err != nil {
		return true
	}
	p, ok := a.peers[sender]
	if !ok {
		return true
	}
	switch m.Type {
	case MsgPing:
		a.handlePing(p, socket, src, m, len(b), now)
	case MsgPong:
		a.handlePong(p, socket, src, m, now)
	}
	return true
}

func (a *Agent) handlePing(p *peer, socket SocketID, src netip.AddrPort, m Message, size int, now time.Time) {
	if _, dup := a.answered[m.TxID]; dup || len(a.answered) >= a.config.MaxQueue {
		return
	}
	a.answered[m.TxID] = now
	// on endpoint-dependent NAT, src is a mapping no observer could report
	known := slices.ContainsFunc(p.remote, func(c Candidate) bool { return c.Addr == src })
	if !known && len(p.remote) < a.config.MaxCandidates {
		p.remote = append(p.remote, Candidate{Addr: src, Kind: KindLearned})
	}
	a.sendNow(socket, src, Message{Type: MsgPong, TxID: m.TxID, Observed: src}, size, 0)
	// triggered check, RFC 8445 7.3.1.4
	if s, ok := p.state.(*direct); ok && s.path.socket == socket && s.path.addr == src {
		return
	}
	stage := StageBasic
	if s, ok := p.state.(*punching); ok && s.spray != nil || socket != MainSocket {
		stage = StageBirthday
	}
	a.queue.push(queued{peer: p.id, socket: socket, to: src, stage: stage}, true)
}

func (a *Agent) handlePong(p *peer, socket SocketID, src netip.AddrPort, m Message, now time.Time) {
	sp, ok := a.sent[m.TxID]
	if !ok || sp.peer != p.id || sp.socket != socket || sp.to != src {
		return
	}
	delete(a.sent, m.TxID)
	if socket == MainSocket && m.Observed.IsValid() && publicAddr(src.Addr()) {
		a.AddObservation(Observation{Observer: src, Mapped: m.Observed, At: now})
	}
	q := pathQuality{socket: socket, addr: sp.to, rtt: now.Sub(sp.at)}
	switch s := p.state.(type) {
	case *direct:
		switch {
		case q.socket == s.path.socket && q.addr == s.path.addr:
			s.path.rtt = q.rtt
		case s.doubted || betterPath(q, s.path):
			if s.path.socket != MainSocket && s.path.socket != socket {
				a.out.CloseSocket(s.path.socket)
			}
			s.path, s.stage = q, sp.stage
		default:
			return
		}
		s.trustUntil, s.doubted = now.Add(a.config.TrustDuration), false
	case *punching:
		a.stopSpray(p, s, socket)
		a.becomeDirect(p, q, sp.stage, now)
	case *idle:
		a.becomeDirect(p, q, sp.stage, now)
	}
	a.report(p)
}

func (a *Agent) becomeDirect(p *peer, q pathQuality, stage Stage, now time.Time) {
	a.queue.removePeer(p.id)
	p.attempt = 0
	p.state = &direct{
		path:          q,
		stage:         stage,
		trustUntil:    now.Add(a.config.TrustDuration),
		nextHeartbeat: now.Add(a.config.Heartbeat),
		lastUpgrade:   now,
	}
}

func (a *Agent) report(p *peer) {
	path, _ := a.Path(p.id)
	if path != p.reported {
		p.reported = path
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
		a.queue.push(queued{peer: p.id, socket: MainSocket, to: c.Addr, ttl: ttl, stage: stage}, false)
	}
}

func (a *Agent) probeSize() int {
	if a.config.MaxProbeSize <= MinProbeLen {
		return MinProbeLen
	}
	return MinProbeLen + a.rng.IntN(a.config.MaxProbeSize-MinProbeLen+1)
}

func (a *Agent) sendNow(socket SocketID, to netip.AddrPort, m Message, size, ttl int) {
	a.out.SendUDP(socket, to, Encode(a.localID, m, size), ttl)
}

func (a *Agent) sendPing(q queued, now time.Time) {
	var tx TxID
	if _, err := a.config.Random.Read(tx[:]); err != nil {
		return
	}
	a.sent[tx] = sentPing{peer: q.peer, socket: q.socket, to: q.to, at: now, stage: q.stage}
	a.sendNow(q.socket, q.to, Message{Type: MsgPing, TxID: tx}, a.probeSize(), q.ttl)
}

func (a *Agent) Tick(now time.Time) {
	a.expireObservations(now)
	for tx, at := range a.answered {
		if now.Sub(at) >= a.config.PingTimeout {
			delete(a.answered, tx)
		}
	}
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
	if !a.lastSend.IsZero() && now.Sub(a.lastSend) < a.config.GlobalSpacing {
		return
	}
	if q, ok := a.queue.pop(); ok {
		a.sendPing(q, now)
		a.lastSend = now
	}
}

func (a *Agent) tickPeer(p *peer, now time.Time) {
	active := now.Sub(p.lastActivity) < a.config.Idle
	switch s := p.state.(type) {
	case *direct:
		a.tickDirect(p, s, active, now)
	case *punching:
		a.tickPunching(p, s, now)
	case *idle:
		if !s.retryAt.IsZero() && !now.Before(s.retryAt) {
			s.retryAt = time.Time{}
			if active && p.attempt < a.config.MaxAttempts {
				a.startAttempt(p, p.attempt+1, now)
				a.sendCallMeMaybe(p, false)
			}
		}
	}
}

func (a *Agent) tickDirect(p *peer, s *direct, active bool, now time.Time) {
	if !now.Before(s.trustUntil) {
		if s.path.socket != MainSocket {
			a.out.CloseSocket(s.path.socket)
		}
		p.state = &idle{retryAt: now}
		a.report(p)
		a.tickPeer(p, now)
		return
	}
	if !s.nextHeartbeat.IsZero() && !now.Before(s.nextHeartbeat) {
		if active {
			a.queue.push(queued{peer: p.id, socket: s.path.socket, to: s.path.addr, stage: s.stage}, false)
			s.nextHeartbeat = now.Add(KeepaliveInterval(a.profile.Lifetime, a.config.Heartbeat))
		} else {
			s.nextHeartbeat = time.Time{} // idle: let mapping expire
		}
	}
	if active && s.path.rtt > a.config.GoodEnough && now.Sub(s.lastUpgrade) >= a.config.Upgrade {
		s.lastUpgrade = now
		a.pingCandidates(p, now, false)
	}
}

func (a *Agent) tickPunching(p *peer, s *punching, now time.Time) {
	if !now.Before(s.end) {
		a.stopSpray(p, s, MainSocket)
		retry := a.config.RetryAfter
		if p.attempt >= a.config.MaxAttempts {
			retry = a.config.Upgrade
		}
		p.state = &idle{retryAt: now.Add(retry)}
		return
	}
	if !now.Before(s.nextBurst) {
		inBurst := now.Before(s.burstEnd)
		a.pingCandidates(p, now, inBurst)
		if inBurst {
			s.nextBurst = now.Add(a.config.BurstInterval)
		} else {
			s.nextBurst = now.Add(a.config.PaceInterval)
		}
	}
	if !s.escalated && now.Sub(s.start) >= a.config.EscalateAfter {
		s.escalated = true
		a.escalate(p, s, now)
	}
	switch sp := s.spray.(type) {
	case *hardSpray:
		if !now.Before(sp.refreshAt) {
			for _, socket := range sp.sockets {
				for _, target := range sp.targets {
					a.queue.push(queued{peer: p.id, socket: socket, to: target, stage: StageBirthday}, false)
				}
			}
			sp.refreshAt = now.Add(a.config.PaceInterval)
		}
	case *easySpray:
		for len(sp.ports) > 0 && !now.Before(sp.next) {
			a.queue.push(queued{peer: p.id, socket: MainSocket, to: netip.AddrPortFrom(sp.ip, sp.ports[0]), stage: StageBirthday}, false)
			sp.ports = sp.ports[1:]
			sp.next = sp.next.Add(a.config.BirthdayInterval)
		}
	}
}

func (a *Agent) escalate(p *peer, s *punching, now time.Time) {
	if seq, ok := p.profile.sequentialPorts(); ok {
		for _, port := range PredictPorts(seq, now, p.relayRTT/2, a.config.PredictLimit) {
			if len(p.remote) >= a.config.MaxCandidates {
				break
			}
			p.remote = append(p.remote, Candidate{Addr: netip.AddrPortFrom(p.profile.OutsideIP, port), Kind: KindPredicted})
		}
		s.nextBurst = now
		s.burstEnd = now.Add(a.config.BurstDuration)
	}
	if !a.config.BirthdayEnabled || a.sprays() >= a.config.BirthdayRuns {
		return
	}
	if !p.lastBirthday.IsZero() && now.Sub(p.lastBirthday) < a.config.BirthdayCooldown {
		return
	}
	// both sides apply same rules to same profiles, so roles agree without signalling
	remote := p.profile
	if ports, ok := a.profile.randomPorts(); ok && remote.Easy() && remote.RestrictiveFilter() {
		a.startHardSpray(p, s, ports, now)
	} else if ports, ok := remote.randomPorts(); ok && a.profile.Easy() && a.profile.RestrictiveFilter() {
		a.startEasySpray(p, s, ports, now)
	}
}

func (a *Agent) sprays() int {
	n := 0
	for _, p := range a.peers {
		if s, ok := p.state.(*punching); ok && s.spray != nil {
			n++
		}
	}
	return n
}

func (a *Agent) startHardSpray(p *peer, s *punching, ports Random, now time.Time) {
	var targets []netip.AddrPort
	for _, c := range p.remote {
		if c.Addr.Addr().Unmap() == p.profile.OutsideIP && len(targets) < maxSprayTargets {
			targets = append(targets, c.Addr)
		}
	}
	k, m := planBirthday(ports.Size, a.config)
	if k == 0 || len(targets) == 0 {
		return
	}
	sockets := a.out.OpenSockets(k)
	if len(sockets) == 0 {
		return
	}
	p.lastBirthday = now
	s.spray = &hardSpray{sockets: sockets, targets: targets, refreshAt: now}
	a.extendAttempt(s, now.Add(max(p.relayRTT, 100*time.Millisecond)+time.Duration(m)*a.config.BirthdayInterval))
}

func (a *Agent) startEasySpray(p *peer, s *punching, ports Random, now time.Time) {
	_, m := planBirthday(ports.Size, a.config)
	if m == 0 {
		return
	}
	p.lastBirthday = now
	sp := &easySpray{
		ip:    p.profile.OutsideIP,
		ports: a.shuffledPorts(ports, m),
		next:  now.Add(max(p.relayRTT, 100*time.Millisecond)),
	}
	s.spray = sp
	a.extendAttempt(s, sp.next.Add(time.Duration(m)*a.config.BirthdayInterval))
}

// partial Fisher-Yates: first m of a uniform permutation of the range.
func (a *Agent) shuffledPorts(r Random, m int) []uint16 {
	ports := make([]uint16, r.Size)
	for i := range ports {
		ports[i] = uint16(int(r.Low) + i)
	}
	m = min(m, len(ports))
	for i := range m {
		j := i + a.rng.IntN(len(ports)-i)
		ports[i], ports[j] = ports[j], ports[i]
	}
	return ports[:m]
}

func (a *Agent) extendAttempt(s *punching, sprayEnd time.Time) {
	s.end = maxTime(s.end, sprayEnd.Add(a.config.PingTimeout))
}

func (a *Agent) stopSpray(p *peer, s *punching, keep SocketID) {
	if hard, ok := s.spray.(*hardSpray); ok {
		for _, socket := range hard.sockets {
			if socket != keep {
				a.out.CloseSocket(socket)
			}
		}
	}
	s.spray = nil
	a.queue.removeFunc(func(q queued) bool { return q.peer == p.id && q.stage == StageBirthday })
}

func (a *Agent) NextDeadline() time.Time {
	var next time.Time
	consider := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	for _, o := range a.observations {
		consider(o.At.Add(a.config.ObservationTTL))
	}
	if a.queue.len() > 0 {
		consider(a.lastSend.Add(a.config.GlobalSpacing))
	}
	for _, sp := range a.sent {
		consider(sp.at.Add(a.config.PingTimeout))
	}
	for _, p := range a.peers {
		switch s := p.state.(type) {
		case *direct:
			consider(s.trustUntil)
			consider(s.nextHeartbeat)
		case *punching:
			consider(s.end)
			consider(s.nextBurst)
			if !s.escalated {
				consider(s.start.Add(a.config.EscalateAfter))
			}
			switch sp := s.spray.(type) {
			case *hardSpray:
				consider(sp.refreshAt)
			case *easySpray:
				if len(sp.ports) > 0 {
					consider(sp.next)
				}
			}
		case *idle:
			consider(s.retryAt)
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
