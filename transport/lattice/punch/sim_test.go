package punch

import (
	"container/heap"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

const (
	coreHops   = 5
	defaultTTL = 64
)

type simAlloc uint8

const (
	allocPreserve simAlloc = iota
	allocSequential
	allocRandom
)

type natConfig struct {
	outside    netip.Addr
	dependent  bool
	allocation simAlloc
	filter     FilterClass
	timeout    time.Duration
	rate       float64
	blockLow   int
	blockSize  int
	blocklist  bool
}

type natMapping struct {
	internal netip.AddrPort
	port     uint16
	allowed  map[netip.AddrPort]time.Time
	lastUsed time.Time
}

type simNAT struct {
	natConfig
	rng       *rand.Rand
	byKey     map[string]*natMapping
	byPort    map[uint16]*natMapping
	nextSeq   float64
	lastAlloc time.Time
	blocked   map[netip.Addr]time.Time
}

func newNAT(c natConfig, seed uint64) *simNAT {
	if c.timeout == 0 {
		c.timeout = 2 * time.Minute
	}
	if c.blockSize == 0 {
		c.blockLow, c.blockSize = dynamicPortLow, dynamicPortHigh-dynamicPortLow+1
	}
	return &simNAT{
		natConfig: c,
		rng:       rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)),
		byKey:     make(map[string]*natMapping),
		byPort:    make(map[uint16]*natMapping),
		nextSeq:   20000,
		blocked:   make(map[netip.Addr]time.Time),
	}
}

func (n *simNAT) key(internal, remote netip.AddrPort) string {
	if n.dependent {
		return internal.String() + ">" + remote.String()
	}
	return internal.String()
}

func (n *simNAT) expire(m *natMapping, now time.Time) bool {
	if now.Sub(m.lastUsed) > n.timeout {
		delete(n.byPort, m.port)
		for k, v := range n.byKey {
			if v == m {
				delete(n.byKey, k)
			}
		}
		return true
	}
	return false
}

func (n *simNAT) allocate(internal netip.AddrPort, now time.Time) uint16 {
	free := func(p int) bool {
		_, used := n.byPort[uint16(p)]
		return p >= dynamicPortLow && p <= dynamicPortHigh && !used
	}
	switch n.allocation {
	case allocPreserve:
		if free(int(internal.Port())) {
			return internal.Port()
		}
		fallthrough
	case allocSequential:
		if !n.lastAlloc.IsZero() {
			n.nextSeq += n.rate * now.Sub(n.lastAlloc).Seconds()
		}
		n.lastAlloc = now
		p := int(n.nextSeq) + 1
		for !free(p) {
			p++
		}
		n.nextSeq = float64(p)
		return uint16(p)
	default:
		for {
			p := n.blockLow + n.rng.IntN(n.blockSize)
			if free(p) {
				return uint16(p)
			}
		}
	}
}

func (n *simNAT) outbound(internal, remote netip.AddrPort, now time.Time) netip.AddrPort {
	k := n.key(internal, remote)
	m, ok := n.byKey[k]
	if ok && n.expire(m, now) {
		ok = false
	}
	if !ok {
		m = &natMapping{internal: internal, port: n.allocate(internal, now), allowed: make(map[netip.AddrPort]time.Time)}
		n.byKey[k] = m
		n.byPort[m.port] = m
	}
	m.lastUsed = now
	m.allowed[remote] = now
	return netip.AddrPortFrom(n.outside, m.port)
}

func (n *simNAT) inbound(remote, dst netip.AddrPort, now time.Time) (netip.AddrPort, bool) {
	if until, ok := n.blocked[remote.Addr()]; ok && now.Before(until) {
		return netip.AddrPort{}, false
	}
	m, ok := n.byPort[dst.Port()]
	if !ok || n.expire(m, now) {
		return netip.AddrPort{}, false
	}
	allowed := false
	switch n.filter {
	case FilterIndependent:
		allowed = true
	case FilterAddressDependent:
		for r := range m.allowed {
			if r.Addr() == remote.Addr() {
				allowed = true
			}
		}
	default:
		_, allowed = m.allowed[remote]
	}
	if !allowed {
		if n.blocklist {
			n.blocked[remote.Addr()] = now.Add(30 * time.Second)
		}
		return netip.AddrPort{}, false
	}
	return m.internal, true
}

type event struct {
	at  time.Time
	seq int
	fn  func()
}

type eventHeap []event

func (h eventHeap) Len() int { return len(h) }
func (h eventHeap) Less(i, j int) bool {
	if h[i].at.Equal(h[j].at) {
		return h[i].seq < h[j].seq
	}
	return h[i].at.Before(h[j].at)
}
func (h eventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *eventHeap) Push(x any)   { *h = append(*h, x.(event)) }
func (h *eventHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}

type simNode struct {
	sim        *sim
	id         uint32
	ip         netip.Addr
	nat        *simNAT
	agent      *Agent
	sockets    map[SocketID]uint16
	nextSocket SocketID
	nextPort   uint16
	paths      []Path
	packets    int
	extra      int
}

type sim struct {
	t          *testing.T
	now        time.Time
	seq        int
	events     eventHeap
	nodes      []*simNode
	byIP       map[netip.Addr]*simNode
	byOutside  map[netip.Addr]*simNode
	oneWay     time.Duration
	relayDelay time.Duration
	seed       uint64
}

func newSim(t *testing.T, seed uint64) *sim {
	return &sim{
		t:          t,
		now:        time.Unix(1_700_000_000, 0),
		byIP:       make(map[netip.Addr]*simNode),
		byOutside:  make(map[netip.Addr]*simNode),
		oneWay:     20 * time.Millisecond,
		relayDelay: 40 * time.Millisecond,
		seed:       seed,
	}
}

func (s *sim) at(d time.Duration, fn func()) {
	s.seq++
	heap.Push(&s.events, event{at: s.now.Add(d), seq: s.seq, fn: fn})
}

func (s *sim) addNode(id uint32, ip string, nat *natConfig, config Config) *simNode {
	n := &simNode{sim: s, id: id, ip: netip.MustParseAddr(ip), sockets: map[SocketID]uint16{MainSocket: 41641}, nextSocket: 1, nextPort: 50000}
	if nat != nil {
		n.nat = newNAT(*nat, s.seed+uint64(id))
		s.byOutside[nat.outside] = n
	}
	s.byIP[n.ip] = n
	config.Rand = rand.New(rand.NewPCG(s.seed, uint64(id)))
	agent, err := NewAgent(config, id, n, 41641)
	if err != nil {
		s.t.Fatal(err)
	}
	n.agent = agent
	for _, other := range s.nodes {
		agent.SetRemote(other.id, nil, Profile{})
		other.agent.SetRemote(id, nil, Profile{})
	}
	s.nodes = append(s.nodes, n)
	return n
}

func (s *sim) observe(n *simNode, observers ...string) {
	for _, o := range observers {
		dst := netip.MustParseAddrPort(o)
		mapped := netip.AddrPortFrom(n.ip, n.sockets[MainSocket])
		if n.nat != nil {
			mapped = n.nat.outbound(mapped, dst, s.now)
		}
		n.agent.AddObservation(Observation{Observer: dst, Mapped: mapped, At: s.now})
		s.now = s.now.Add(10 * time.Millisecond)
	}
}

func (n *simNode) SendUDP(socket SocketID, dst netip.AddrPort, b []byte, ttl int) {
	s := n.sim
	port, ok := n.sockets[socket]
	if !ok {
		return
	}
	n.packets++
	if ttl == 0 {
		ttl = defaultTTL
	}
	src := netip.AddrPortFrom(n.ip, port)
	hops := 0
	if n.nat != nil {
		src = n.nat.outbound(src, dst, s.now)
		hops = 1
	}
	remaining := ttl - hops - coreHops
	payload := append([]byte(nil), b...)
	s.at(s.oneWay, func() { s.deliver(src, dst, payload, remaining) })
}

func (s *sim) deliver(src, dst netip.AddrPort, b []byte, ttl int) {
	if n, ok := s.byOutside[dst.Addr()]; ok {
		if ttl < 1 {
			return
		}
		internal, ok := n.nat.inbound(src, dst, s.now)
		if !ok {
			return
		}
		n.receive(internal.Port(), src, b)
		return
	}
	if n, ok := s.byIP[dst.Addr()]; ok && n.nat == nil && ttl >= 0 {
		n.receive(dst.Port(), src, b)
	}
}

func (n *simNode) receive(port uint16, src netip.AddrPort, b []byte) {
	for id, p := range n.sockets {
		if p == port {
			n.agent.HandlePacket(id, src, b, n.sim.now)
			return
		}
	}
}

// the hub's endpoint cache is modeled as a fresh report riding along each signal.
func (n *simNode) Signal(peer uint32, m Signal) {
	s := n.sim
	from := n.id
	candidates, profile := n.agent.Candidates(), n.agent.Profile()
	s.at(s.relayDelay, func() {
		for _, other := range s.nodes {
			if other.id == peer {
				other.agent.SetRemote(from, candidates, profile)
				other.agent.HandleSignal(from, m, s.now)
			}
		}
	})
}

func (n *simNode) OpenSockets(count int) []SocketID {
	var ids []SocketID
	for range count {
		id := n.nextSocket
		n.nextSocket++
		n.sockets[id] = n.nextPort
		n.nextPort++
		ids = append(ids, id)
	}
	n.extra += count
	return ids
}

func (n *simNode) CloseSocket(id SocketID) { delete(n.sockets, id) }

func (n *simNode) PathChanged(peer uint32, path Path) { n.paths = append(n.paths, path) }

func (s *sim) run(d time.Duration) {
	end := s.now.Add(d)
	for steps := 0; ; steps++ {
		if steps > 2_000_000 {
			s.t.Fatal("simulation did not settle")
		}
		var next time.Time
		if len(s.events) > 0 {
			next = s.events[0].at
		}
		for _, n := range s.nodes {
			if dl := n.agent.NextDeadline(); !dl.IsZero() && (next.IsZero() || dl.Before(next)) {
				next = dl
			}
		}
		if next.IsZero() || next.After(end) {
			s.now = end
			return
		}
		if next.After(s.now) {
			s.now = next
		}
		for len(s.events) > 0 && !s.events[0].at.After(s.now) {
			e := heap.Pop(&s.events).(event)
			e.fn()
		}
		for _, n := range s.nodes {
			if dl := n.agent.NextDeadline(); !dl.IsZero() && !dl.After(s.now) {
				n.agent.Tick(s.now)
			}
		}
	}
}

var observers = []string{"192.0.2.1:3478", "192.0.2.2:3478", "192.0.2.3:3478", "192.0.2.4:3478", "192.0.2.5:3478"}

type scenario struct {
	name      string
	a, b      *natConfig
	config    func(*Config)
	filterA   FilterClass
	filterB   FilterClass
	wantStage Stage
	within    time.Duration
}

func runScenario(t *testing.T, sc scenario, seed uint64) (*simNode, *simNode, Stage) {
	s := newSim(t, seed)
	config := DefaultConfig()
	if sc.config != nil {
		sc.config(&config)
	}
	ipA, ipB := "10.0.1.2", "10.0.2.2"
	if sc.a == nil {
		ipA = "198.51.100.10"
	}
	if sc.b == nil {
		ipB = "198.51.100.20"
	}
	a := s.addNode(1, ipA, sc.a, config)
	b := s.addNode(2, ipB, sc.b, config)
	s.observe(a, observers...)
	s.observe(b, observers...)
	a.agent.SetFiltering(sc.filterA)
	b.agent.SetFiltering(sc.filterB)
	a.agent.SetRelayRTT(2, 2*s.relayDelay)
	b.agent.SetRelayRTT(1, 2*s.relayDelay)
	a.agent.Connect(2, s.now)
	b.agent.NoteActivity(1, s.now)
	s.run(sc.within)
	pathA, stageA := a.agent.Path(2)
	pathB, _ := b.agent.Path(1)
	if pathA.Valid() != pathB.Valid() {
		t.Errorf("one-sided path: A %+v B %+v", pathA, pathB)
	}
	return a, b, stageA
}

func cone(ip string, filter FilterClass) *natConfig {
	return &natConfig{outside: netip.MustParseAddr(ip), allocation: allocPreserve, filter: filter}
}

func symmetric(ip string, alloc simAlloc) *natConfig {
	return &natConfig{
		outside: netip.MustParseAddr(ip), dependent: true, allocation: alloc,
		filter: FilterAddressPortDependent, rate: 20,
	}
}

func TestScenarios(t *testing.T) {
	block := symmetric("203.0.113.2", allocRandom)
	block.blockLow, block.blockSize = 20480, 1024
	scenarios := []scenario{
		{name: "both public", wantStage: StageBasic, within: 3 * time.Second},
		{
			name: "full cone both", a: cone("203.0.113.1", FilterIndependent), b: cone("203.0.113.2", FilterIndependent),
			wantStage: StageBasic, within: 3 * time.Second,
		},
		{
			name: "port restricted both", a: cone("203.0.113.1", FilterAddressPortDependent), b: cone("203.0.113.2", FilterAddressPortDependent),
			wantStage: StageBasic, within: 3 * time.Second,
		},
		{
			name: "full cone vs random symmetric: learned from ping",
			a:    cone("203.0.113.1", FilterIndependent), b: symmetric("203.0.113.2", allocRandom),
			filterA: FilterIndependent, wantStage: StageBasic, within: 3 * time.Second,
		},
		{
			name: "port restricted vs sequential symmetric: prediction",
			a:    cone("203.0.113.1", FilterAddressPortDependent), b: symmetric("203.0.113.2", allocSequential),
			wantStage: StagePredicted, within: 8 * time.Second,
		},
		{
			name: "port restricted vs random symmetric in a 1024 block: birthday",
			a:    cone("203.0.113.1", FilterAddressPortDependent), b: block,
			wantStage: StageBirthday, within: 20 * time.Second,
		},
		{
			name: "port restricted vs random symmetric, full range: birthday",
			a:    cone("203.0.113.1", FilterAddressPortDependent), b: symmetric("203.0.113.2", allocRandom),
			wantStage: StageBirthday, within: 40 * time.Second,
		},
		{
			name: "random symmetric both: relay only",
			a:    symmetric("203.0.113.1", allocRandom), b: symmetric("203.0.113.2", allocRandom),
			wantStage: StageNone, within: 30 * time.Second,
		},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			successes := 0
			const runs = 5
			for seed := uint64(1); seed <= runs; seed++ {
				a, b, stage := runScenario(t, sc, seed)
				if sc.wantStage == StageNone {
					if stage != StageNone {
						t.Fatalf("seed %d: unexpected direct path via %v", seed, stage)
					}
					if a.extra+b.extra != 0 {
						t.Fatalf("seed %d: birthday ran for two hard NATs", seed)
					}
					if a.packets+b.packets > 2000 {
						t.Fatalf("seed %d: %d probes for a pair that cannot connect", seed, a.packets+b.packets)
					}
					continue
				}
				if stage == sc.wantStage {
					successes++
				} else {
					t.Logf("seed %d: stage %v, want %v (A sent %d, B sent %d)", seed, stage, sc.wantStage, a.packets, b.packets)
				}
			}
			if sc.wantStage != StageNone && successes < runs {
				t.Fatalf("%d of %d runs reached %v", successes, runs, sc.wantStage)
			}
		})
	}
}

func TestPrimingAvoidsBlocklist(t *testing.T) {
	restricted := func(ip string) *natConfig {
		c := cone(ip, FilterAddressPortDependent)
		c.blocklist = true
		return c
	}
	sc := scenario{
		a: restricted("203.0.113.1"), b: restricted("203.0.113.2"),
		within: 5 * time.Second,
	}
	_, _, stage := runScenario(t, sc, 1)
	if stage != StageNone {
		t.Fatalf("without priming: stage %v; the scenario should hit the blocklist", stage)
	}
	sc.config = func(c *Config) { c.PrimeTTL = 2 }
	_, _, stage = runScenario(t, sc, 1)
	if stage != StageBasic {
		t.Fatalf("with priming: stage %v, want basic", stage)
	}
}

func TestIgnoresQUIC(t *testing.T) {
	agent, err := NewAgent(DefaultConfig(), 1, nopOutput{}, 41641)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddrPort("198.51.100.1:443")
	short := make([]byte, 1200)
	short[0] = 0x40
	long := make([]byte, 1200)
	long[0] = 0xC0
	for _, b := range [][]byte{short, long, {0x40}} {
		if agent.HandlePacket(MainSocket, src, b, time.Now()) {
			t.Fatalf("consumed a QUIC packet starting %#x", b[0])
		}
	}
	if agent.HandlePacket(MainSocket, src, make([]byte, 100), time.Now()) {
		t.Fatal("consumed a packet without the probe magic")
	}
}

type nopOutput struct{}

func (nopOutput) SendUDP(SocketID, netip.AddrPort, []byte, int) {}
func (nopOutput) Signal(uint32, Signal)                         {}
func (nopOutput) OpenSockets(int) []SocketID                    { return nil }
func (nopOutput) CloseSocket(SocketID)                          {}
func (nopOutput) PathChanged(uint32, Path)                      {}

func TestPathMaintenance(t *testing.T) {
	sc := scenario{a: cone("203.0.113.1", FilterAddressPortDependent), b: cone("203.0.113.2", FilterAddressPortDependent), within: 3 * time.Second}
	s := newSim(t, 7)
	config := DefaultConfig()
	a := s.addNode(1, "10.0.1.2", sc.a, config)
	b := s.addNode(2, "10.0.2.2", sc.b, config)
	s.observe(a, observers...)
	s.observe(b, observers...)
	a.agent.Connect(2, s.now)
	b.agent.NoteActivity(1, s.now)
	s.run(3 * time.Second)
	if p, _ := a.agent.Path(2); !p.Valid() {
		t.Fatalf("no path: %+v", p)
	}
	for i := range 10 {
		a.agent.NoteActivity(2, s.now)
		b.agent.NoteActivity(1, s.now)
		s.run(2 * time.Second)
		if p, _ := a.agent.Path(2); !p.Valid() {
			t.Fatalf("path lost while active at step %d", i)
		}
	}
	s.run(time.Minute)
	if p, _ := a.agent.Path(2); p.Valid() {
		t.Fatalf("path kept after idle: %+v", p)
	}
	if last := a.paths[len(a.paths)-1]; last.Valid() {
		t.Fatalf("loss not reported: %+v", last)
	}
	a.agent.Connect(2, s.now)
	b.agent.NoteActivity(1, s.now)
	s.run(3 * time.Second)
	if p, _ := a.agent.Path(2); !p.Valid() {
		t.Fatal("no path after resuming")
	}
}

func TestRebindClearsRemoteProfile(t *testing.T) {
	block := symmetric("203.0.113.2", allocRandom)
	block.blockLow, block.blockSize = 20480, 1024
	s := newSim(t, 3)
	config := DefaultConfig()
	a := s.addNode(1, "10.0.1.2", cone("203.0.113.1", FilterAddressPortDependent), config)
	b := s.addNode(2, "10.0.2.2", block, config)
	s.observe(a, observers...)
	s.observe(b, observers...)
	b.agent.ClearObservations()
	a.agent.SetRelayRTT(2, 2*s.relayDelay)
	b.agent.SetRelayRTT(1, 2*s.relayDelay)
	a.agent.Connect(2, s.now)
	b.agent.NoteActivity(1, s.now)
	s.run(20 * time.Second)
	if p := a.agent.peers[2].profile; p != (Profile{}) {
		t.Fatalf("remote profile after rebind: %+v", p)
	}
	if a.packets > 300 || len(b.sockets) > 1 {
		t.Fatalf("sprayed after rebind: easy side %d probes, hard side %d sockets", a.packets, len(b.sockets))
	}
	if _, stage := a.agent.Path(2); stage == StagePredicted || stage == StageBirthday {
		t.Fatalf("stage %v", stage)
	}
}

func TestObservationsExpire(t *testing.T) {
	agent := newProbeAgent(t, nopOutput{}, 2)
	now := time.Unix(1000, 0)
	agent.AddObservation(Observation{Observer: netip.MustParseAddrPort("192.0.2.1:3478"), Mapped: netip.MustParseAddrPort("203.0.113.1:41641"), At: now})
	agent.AddObservation(Observation{Observer: netip.MustParseAddrPort("192.0.2.2:3478"), Mapped: netip.MustParseAddrPort("203.0.113.1:41641"), At: now})
	if !agent.Profile().Easy() {
		t.Fatal("not classified")
	}
	if next := agent.NextDeadline(); next.After(now.Add(DefaultConfig().ObservationTTL)) {
		t.Fatalf("no wakeup for expiry: %v", next)
	}
	agent.Tick(now.Add(DefaultConfig().ObservationTTL))
	if agent.Profile().OutsideIP.IsValid() {
		t.Fatal("outside IP kept without confirmation")
	}
}

func TestPrivateObserverIgnored(t *testing.T) {
	agent := newProbeAgent(t, nopOutput{}, 2)
	now := time.Unix(1_700_000_000, 0)
	agent.AddObservation(Observation{Observer: netip.MustParseAddrPort("192.0.2.1:3478"), Mapped: netip.MustParseAddrPort("203.0.113.1:41641"), At: now})
	agent.AddObservation(Observation{Observer: netip.MustParseAddrPort("192.0.2.2:3478"), Mapped: netip.MustParseAddrPort("203.0.113.1:41641"), At: now})
	tx := TxID{1}
	agent.sent[tx] = sentPing{peer: 2, socket: MainSocket, to: netip.MustParseAddrPort("192.168.1.20:41641"), at: now}
	pong := Encode(2, Message{Type: MsgPong, TxID: tx, Observed: netip.MustParseAddrPort("192.168.1.10:41641")}, 0)
	agent.HandlePacket(MainSocket, netip.MustParseAddrPort("192.168.1.20:41641"), pong, now)
	if !agent.Profile().Easy() {
		t.Fatalf("LAN pong changed profile: %+v", agent.Profile())
	}
	if p, _ := agent.Path(2); !p.Valid() {
		t.Fatal("LAN pong did not make a path")
	}
}

func TestBirthdayBudget(t *testing.T) {
	block := symmetric("203.0.113.2", allocRandom)
	block.blockLow, block.blockSize = 20480, 1024
	sc := scenario{a: cone("203.0.113.1", FilterAddressPortDependent), b: block, within: 20 * time.Second}
	a, b, stage := runScenario(t, sc, 3)
	if stage != StageBirthday {
		t.Fatalf("stage %v", stage)
	}
	k, m := planBirthday(1024, DefaultConfig())
	if b.extra != k {
		t.Fatalf("hard side opened %d sockets, plan %d", b.extra, k)
	}
	if a.packets > m+300 {
		t.Fatalf("easy side sent %d probes, budget %d plus basic probing", a.packets, m)
	}
	if len(b.sockets) != 2 {
		t.Fatalf("hard side kept %d sockets, want main plus the winner", len(b.sockets))
	}
	fmt.Printf("birthday in a 1024 block: k=%d sockets, m=%d probes budget, easy side sent %d probes\n", k, m, a.packets)
}
