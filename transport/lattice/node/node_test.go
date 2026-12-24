package node

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/lattice/hub"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/session"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing-tailscale/stun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

type captureHandler struct {
	access  sync.Mutex
	packets chan []byte
	self    wire.Node
}

func newCapture() *captureHandler { return &captureHandler{packets: make(chan []byte, 64)} }

func (h *captureHandler) Headroom() int { return 0 }

func (h *captureHandler) DeliverPackets(packets []*buf.Buffer) {
	for _, p := range packets {
		h.packets <- append([]byte(nil), p.Bytes()...)
	}
	buf.ReleaseMulti(packets)
}

func (h *captureHandler) SelfUpdated(self wire.Node) {
	h.access.Lock()
	h.self = self
	h.access.Unlock()
}

func (h *captureHandler) expect(t testing.TB, payload string) {
	t.Helper()
	select {
	case p := <-h.packets:
		if got := string(p[28:]); got != payload {
			t.Fatalf("got %q, want %q", got, payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no packet %q", payload)
	}
}

// has drains what arrived so far and reports whether payload was among it.
func (h *captureHandler) has(payload string) bool {
	found := false
	for {
		select {
		case p := <-h.packets:
			found = found || string(p[28:]) == payload
		default:
			return found
		}
	}
}

func (h *captureHandler) skipUntil(t testing.TB, payload string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case p := <-h.packets:
			if string(p[28:]) == payload {
				return
			}
		case <-timeout:
			t.Fatalf("no packet %q", payload)
		}
	}
}

func (h *captureHandler) expectNone(t testing.TB) {
	t.Helper()
	select {
	case p := <-h.packets:
		t.Fatalf("unexpected packet %q", p[28:])
	case <-time.After(300 * time.Millisecond):
	}
}

func udpPacket(src, dst netip.AddrPort, payload string) []byte {
	p := make([]byte, 28+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8] = 64
	p[9] = protoUDP
	copy(p[12:16], src.Addr().AsSlice())
	copy(p[16:20], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(p[20:], src.Port())
	binary.BigEndian.PutUint16(p[22:], dst.Port())
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(payload)))
	copy(p[28:], payload)
	return p
}

type mesh struct {
	t      testing.TB
	master wire.Key
	hub    *hub.Hub
	ids    map[string]wire.ID
}

// natShift moves the mapped port every STUN server reports, as a new NAT would.
var natShift atomic.Int32

func startSTUN(t testing.TB) netip.AddrPort {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			if tx, err := stun.ParseBindingRequest(buffer[:n]); err == nil {
				seen := addr.(*net.UDPAddr).AddrPort()
				mapped := netip.AddrPortFrom(seen.Addr(), seen.Port()+uint16(natShift.Load()))
				conn.WriteTo(stun.Response(tx, mapped), addr)
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func newMesh(t testing.TB, clients map[string]hub.Client, acl []hub.Rule) *mesh {
	return newMeshWith(t, clients, acl, 0)
}

func newMeshWith(t testing.TB, clients map[string]hub.Client, acl []hub.Rule, netmapDelay time.Duration) *mesh {
	m := &mesh{t: t, ids: make(map[string]wire.ID)}
	m.master[3] = 42
	config := hub.Config{Master: m.master, Clients: make(map[wire.ID]hub.Client), ACL: acl}
	for name, c := range clients {
		id := wire.NewID()
		m.ids[name] = id
		c.Name = name
		config.Clients[id] = c
	}
	config.STUN = []string{startSTUN(t).String(), startSTUN(t).String()}
	config.NetmapDelay = netmapDelay
	var err error
	if m.hub, err = hub.New(config, logger.NOP()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.hub.Close)
	return m
}

func (m *mesh) join(name string, direct bool, exit string, address ...netip.Prefix) (*Node, *captureHandler) {
	return m.joinWith(name, direct, exit, address, nil)
}

func (m *mesh) joinWith(name string, direct bool, exit string, address []netip.Prefix, adjust func(*Options)) (*Node, *captureHandler) {
	h := newCapture()
	id := m.ids[name]
	options := Options{
		Context:  context.Background(),
		Logger:   testLogger(),
		ID:       id,
		Key:      wire.ClientKey(m.master, id),
		ExitNode: exit,
		Address:  address,
		Handler:  h,
		DialHub: func(ctx context.Context) (net.Conn, error) {
			server, client := net.Pipe()
			go m.hub.Serve(ctx, server)
			return client, nil
		},
	}
	if direct {
		options.ListenPacket = func(ctx context.Context, port uint16) (net.PacketConn, error) {
			return net.ListenPacket("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
		}
		options.LocalAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} }
	}
	if adjust != nil {
		adjust(&options)
	}
	n, err := New(options)
	if err != nil {
		m.t.Fatal(err)
	}
	if err = n.Start(); err != nil {
		m.t.Fatal(err)
	}
	m.t.Cleanup(func() { n.Close() })
	return n, h
}

func host(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func waitFor(t testing.TB, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for ", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRelayThenDirect(t *testing.T) {
	m := newMesh(t, map[string]hub.Client{
		"laptop": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"server": {Address: host("100.100.0.2/32"), Tags: []string{"machine"}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"machine"}}})
	server, serverRx := m.join("server", true, "")
	waitFor(t, "server in mesh", server.Ready)
	laptop, laptopRx := m.join("laptop", true, "")

	laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "early")))
	serverRx.expect(t, "early")

	server.WritePackets(packets(udpPacket(ap("100.100.0.2:53"), ap("100.100.0.1:5000"), "reply")))
	laptopRx.expect(t, "reply")

	server.WritePackets(packets(udpPacket(ap("100.100.0.2:22"), ap("100.100.0.1:5001"), "unsolicited")))
	laptopRx.expectNone(t)

	waitFor(t, "direct tunnel", func() bool {
		laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "keepalive")))
		p := laptop.peerByID(m.ids["server"])
		return p != nil && p.direct.Load() != nil
	})
	laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "direct")))
	serverRx.skipUntil(t, "direct")
	if p := server.peerByID(m.ids["laptop"]); p.direct.Load() == nil {
		t.Fatal("server side has no direct tunnel")
	}
}

func directPair(t *testing.T) (m *mesh, laptop, server *Node, serverRx *captureHandler) {
	m = newMesh(t, map[string]hub.Client{
		"laptop": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"server": {Address: host("100.100.0.2/32"), Tags: []string{"machine"}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"machine"}}})
	server, serverRx = m.join("server", true, "")
	waitFor(t, "server in mesh", server.Ready)
	laptop, _ = m.join("laptop", true, "")
	waitFor(t, "direct tunnel on both sides", func() bool {
		laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "keepalive")))
		p, q := laptop.peerByID(m.ids["server"]), server.peerByID(m.ids["laptop"])
		return p != nil && q != nil && p.direct.Load() != nil && q.direct.Load() != nil
	})
	return m, laptop, server, serverRx
}

// the mover's packets go on under the keys it has, from its new socket; the
// peer follows them there before any new handshake. One follows anyway.
func TestSessionOutlivesRebind(t *testing.T) {
	m, laptop, server, serverRx := directPair(t)
	before := server.peerByID(m.ids["laptop"]).direct.Load()
	was := before.via.Load().addr

	laptop.Rebind()
	started := time.Now()
	laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "after rebind")))
	serverRx.skipUntil(t, "after rebind")
	// only a packet under the old keys moves the old tunnel
	waitFor(t, "server to follow the laptop's packets to its new socket", func() bool {
		return before.via.Load().addr != was
	})
	waitFor(t, "a new handshake to replace the tunnel", func() bool {
		after := server.peerByID(m.ids["laptop"]).direct.Load()
		return after != nil && after != before
	})
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("redial took %v", elapsed)
	}
}

func TestDirectKeysComeFromAHybridKeyExchange(t *testing.T) {
	m, laptop, _, _ := directPair(t)
	state := laptop.peerByID(m.ids["server"]).direct.Load().conn.ConnectionState().TLS
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("TLS %x with key exchange %v", state.Version, state.CurveID)
	}
}

func freePort(t *testing.T) uint16 {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

// a node with a fixed port reopens its socket and redials from the address
// its old connection had. The peer cannot see that the old one is gone, and
// made it itself: only the age of that connection tells this from a crossed
// dial.
func TestRedialFromTheSameAddressReplacesAnOldTunnel(t *testing.T) {
	m := newMesh(t, map[string]hub.Client{
		"laptop": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"server": {Address: host("100.100.0.2/32"), Tags: []string{"machine"}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"machine"}}})
	nodes := make(map[wire.ID]*Node)
	for _, name := range []string{"server", "laptop"} {
		port := freePort(t)
		nodes[m.ids[name]], _ = m.joinWith(name, true, "", nil, func(o *Options) { o.ListenPort = port })
		waitFor(t, name+" in mesh", nodes[m.ids[name]].Ready)
	}
	laptop, server := nodes[m.ids["laptop"]], nodes[m.ids["server"]]
	waitFor(t, "direct tunnel on both sides", func() bool {
		laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "keepalive")))
		p, q := laptop.peerByID(m.ids["server"]), server.peerByID(m.ids["laptop"])
		return p != nil && q != nil && p.direct.Load() != nil && q.direct.Load() != nil
	})
	old := server.peerByID(m.ids["laptop"]).direct.Load()
	stays := nodes[old.dialer]
	moves := laptop
	if stays == laptop {
		moves = server
	}
	p := stays.peerByID(moves.id)
	p.access.Lock()
	kept := p.direct.Load()
	kept.born = kept.born.Add(-dialTimeout)
	p.access.Unlock()

	moves.Rebind()
	started := time.Now()
	waitFor(t, "the redial to replace the old tunnel", func() bool {
		now := p.direct.Load()
		return now != nil && now != kept && now.dialer == moves.id
	})
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("redial took %v", elapsed)
	}
}

// traffic one way only: the receiver's answers keep the sender from doubting
// the path, and from paying for a copy by relay.
func TestOneWayTrafficKeepsThePathTrusted(t *testing.T) {
	m, laptop, _, serverRx := directPair(t)
	p := laptop.peerByID(m.ids["server"])
	for range 40 {
		laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "one way")))
		time.Sleep(10 * time.Millisecond)
		if p.suspect.Load() {
			t.Fatal("path became suspect although the peer was receiving")
		}
	}
	serverRx.skipUntil(t, "one way")
}

// a packet that is not the newest says nothing about where the peer is: a
// late or replayed one must not pull the tunnel to another address.
func TestOnlyTheNewestPacketMovesTheTunnel(t *testing.T) {
	m, laptop, server, _ := directPair(t)
	p, q := laptop.peerByID(m.ids["server"]), server.peerByID(m.ids["laptop"])
	out, in := p.direct.Load(), q.direct.Load()
	was := in.via.Load()
	late := make([]byte, session.Header, 256)
	late = append(late, udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "late")...)
	late = late[:len(late)+session.Tag]
	out.session.Seal(late)
	out.send(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "newer")), time.Now())
	elsewhere, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer elsewhere.Close()
	if _, err = elsewhere.WriteTo(late, was.socket.conn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if now := in.via.Load(); now.addr != was.addr {
		t.Fatalf("tunnel moved to %v on a late packet", now.addr)
	}
}

// with the hub gone, a move still repairs the tunnel and the peer still
// learns the mover's new endpoints, over the tunnel itself.
func TestRebindWithoutHub(t *testing.T) {
	m := newMesh(t, map[string]hub.Client{
		"laptop": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"server": {Address: host("100.100.0.2/32"), Tags: []string{"machine"}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"machine"}}})
	var hubDown atomic.Bool
	cut := func(o *Options) {
		dial := o.DialHub
		o.DialHub = func(ctx context.Context) (net.Conn, error) {
			if hubDown.Load() {
				return nil, net.ErrClosed
			}
			return dial(ctx)
		}
	}
	server, serverRx := m.joinWith("server", true, "", nil, cut)
	waitFor(t, "server in mesh", server.Ready)
	laptop, _ := m.joinWith("laptop", true, "", nil, cut)
	waitFor(t, "direct tunnel on both sides", func() bool {
		laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "keepalive")))
		p, q := laptop.peerByID(m.ids["server"]), server.peerByID(m.ids["laptop"])
		return p != nil && q != nil && p.direct.Load() != nil && q.direct.Load() != nil
	})

	hubDown.Store(true)
	server.hub.reset()
	laptop.Rebind()
	waitFor(t, "packets to flow again", func() bool {
		laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "after rebind")))
		return serverRx.has("after rebind")
	})
	waitFor(t, "server to learn the laptop's new epoch", func() bool {
		laptop.punch.access.Lock()
		epoch := laptop.punch.epoch
		laptop.punch.access.Unlock()
		server.punch.access.Lock()
		defer server.punch.access.Unlock()
		return server.punch.remotes[m.ids["laptop"].Short()].Epoch == epoch
	})
}

// same interface, same local address, but STUN reports a new mapping: the
// node moved behind another NAT and must start over with fresh sockets.
func TestNewMappingRebinds(t *testing.T) {
	m := newMesh(t, map[string]hub.Client{
		"laptop": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"server": {Address: host("100.100.0.2/32"), Tags: []string{"machine"}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"machine"}}})
	server, _ := m.join("server", true, "")
	waitFor(t, "server in mesh", server.Ready)
	laptop, _ := m.join("laptop", true, "")
	epoch := func() uint64 {
		laptop.punch.access.Lock()
		defer laptop.punch.access.Unlock()
		return laptop.punch.epoch
	}
	waitFor(t, "direct tunnel", func() bool {
		laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "keepalive")))
		p := laptop.peerByID(m.ids["server"])
		return p != nil && p.direct.Load() != nil
	})
	before := epoch()
	laptop.punch.refreshNow()
	time.Sleep(300 * time.Millisecond)
	if epoch() != before {
		t.Fatal("rebound although the mapping did not change")
	}
	natShift.Store(7)
	t.Cleanup(func() { natShift.Store(0) })
	laptop.punch.refreshNow()
	waitFor(t, "laptop to rebind", func() bool { return epoch() > before })
}

func TestOversizedPacketGoesByRelay(t *testing.T) {
	m := newMesh(t, map[string]hub.Client{
		"laptop": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"server": {Address: host("100.100.0.2/32"), Tags: []string{"machine"}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"machine"}}})
	server, serverRx := m.join("server", true, "")
	waitFor(t, "server in mesh", server.Ready)
	laptop, _ := m.join("laptop", true, "")
	waitFor(t, "direct tunnel", func() bool {
		laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), "keepalive")))
		p := laptop.peerByID(m.ids["server"])
		return p != nil && p.direct.Load() != nil
	})
	big := strings.Repeat("x", 3000)
	laptop.WritePackets(packets(udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), big)))
	serverRx.skipUntil(t, big)
	if laptop.peerByID(m.ids["server"]).direct.Load() == nil {
		t.Fatal("oversized packet closed the tunnel")
	}
}

func TestExitNodeAndSpoofing(t *testing.T) {
	m := newMesh(t, map[string]hub.Client{
		"phone": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"exit":  {Address: host("100.100.0.2/32"), Tags: []string{"exit"}, Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
		"other": {Address: host("100.100.0.3/32"), Tags: []string{"exit"}, Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"exit"}}})
	exit, exitRx := m.join("exit", false, "")
	m.join("other", false, "")
	waitFor(t, "exit in mesh", exit.Ready)
	phone, phoneRx := m.join("phone", false, "exit")

	phone.WritePackets(packets(udpPacket(ap("100.100.0.1:6000"), ap("1.1.1.1:53"), "query")))
	exitRx.expect(t, "query")
	exit.WritePackets(packets(udpPacket(ap("1.1.1.1:53"), ap("100.100.0.1:6000"), "answer")))
	phoneRx.expect(t, "answer")

	forger := phone.peerByID(m.ids["other"])
	now, batch := time.Now(), new(intake)
	phone.receive(forger, buf.As(udpPacket(ap("1.1.1.1:53"), ap("100.100.0.1:6000"), "forged")), now, batch)
	phone.receive(forger, buf.As(udpPacket(ap("100.100.0.3:53"), ap("100.100.0.1:6000"), "unsolicited")), now, batch)
	phone.deliver(batch, now)
	phoneRx.expectNone(t)

	// one batch: what the exit's packet was allowed says nothing for the forger's
	now = time.Now()
	phone.receive(phone.peerByID(m.ids["exit"]), buf.As(udpPacket(ap("1.1.1.1:53"), ap("100.100.0.1:6000"), "answer again")), now, batch)
	phone.receive(forger, buf.As(udpPacket(ap("1.1.1.1:53"), ap("100.100.0.1:6000"), "forged in the batch")), now, batch)
	phone.deliver(batch, now)
	phoneRx.expect(t, "answer again")
	phoneRx.expectNone(t)
}

func testLogger() logger.ContextLogger {
	if testing.Verbose() {
		return log.StdLogger()
	}
	return logger.NOP()
}

func TestSTUNObservations(t *testing.T) {
	m := newMesh(t, map[string]hub.Client{"solo": {Address: host("100.100.0.1/32")}}, nil)
	solo, _ := m.join("solo", true, "")
	pu := solo.punch
	waitFor(t, "STUN observation", func() bool {
		pu.access.Lock()
		defer pu.access.Unlock()
		return pu.agent.Profile().Easy()
	})
	pu.access.Lock()
	observed := len(pu.agent.Candidates())
	server := netip.MustParseAddrPort("192.0.2.1:3478")
	known, other := [12]byte{1}, [12]byte{2}
	pu.stunPending[known] = stunRequest{server: server, sent: time.Now()}
	pu.access.Unlock()

	mapped := netip.MustParseAddrPort("203.0.113.77:4000")
	pu.stunReply(punch.MainSocket, server, stun.Response(other, mapped))
	pu.stunReply(punch.MainSocket, netip.MustParseAddrPort("192.0.2.2:3478"), stun.Response(known, mapped))
	pu.stunReply(punch.MainSocket, server, stun.Request(known))
	pu.access.Lock()
	if got := len(pu.agent.Candidates()); got != observed {
		pu.access.Unlock()
		t.Fatalf("forged STUN replies changed candidates: %d -> %d", observed, got)
	}
	pu.access.Unlock()
	pu.stunReply(punch.MainSocket, server, stun.Response(known, mapped))
	pu.access.Lock()
	defer pu.access.Unlock()
	if !slices.ContainsFunc(pu.agent.Candidates(), func(c punch.Candidate) bool { return c.Addr == mapped }) {
		t.Fatal("matching STUN reply ignored")
	}
}

func TestExitBeforeNetmap(t *testing.T) {
	m := newMeshWith(t, map[string]hub.Client{
		"phone": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"exit":  {Address: host("100.100.0.2/32"), Tags: []string{"exit"}, Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"exit"}}}, 2*time.Second)
	exit, exitRx := m.join("exit", false, "")
	waitFor(t, "exit in mesh", exit.Ready)
	go func() {
		for packet := range exitRx.packets {
			flow, _ := parseFlow(packet)
			exit.WritePackets(packets(udpPacket(flow.dst, flow.src, "answer")))
		}
	}()

	start := time.Now()
	phone, phoneRx := m.join("phone", false, m.ids["exit"].String(), host("100.100.0.1/32")...)
	phone.WritePackets(packets(udpPacket(ap("100.100.0.1:6000"), ap("1.1.1.1:53"), "query")))
	phoneRx.expect(t, "answer")
	if elapsed := time.Since(start); elapsed > time.Second || phone.Ready() {
		t.Fatalf("reply after %v, netmap seen: %v", elapsed, phone.Ready())
	}
	waitFor(t, "netmap", phone.Ready)
	if p := phone.peerByID(m.ids["exit"]); p == nil || phone.exitPeer != p || p.info.Load().PublicKey == nil {
		t.Fatal("placeholder exit not replaced by the netmap entry")
	}
}

func TestExitPlaceholderDroppedWhenNotAllowed(t *testing.T) {
	m := newMesh(t, map[string]hub.Client{
		"phone": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"exit":  {Address: host("100.100.0.2/32"), Tags: []string{"exit"}},
	}, nil)
	phone, _ := m.join("phone", false, m.ids["exit"].String(), host("100.100.0.1/32")...)
	waitFor(t, "netmap", phone.Ready)
	if phone.peerByID(m.ids["exit"]) != nil || phone.Routes(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("placeholder kept for an exit the ACL does not allow")
	}
}

// slowReader passes the first read (the netmap) and holds back the rest.
type slowReader struct {
	net.Conn
	reads int
	delay time.Duration
}

func (c *slowReader) Read(b []byte) (int, error) {
	if c.reads++; c.reads == 2 {
		time.Sleep(c.delay)
	}
	return c.Conn.Read(b)
}

type recordingConn struct {
	net.PacketConn
	access sync.Mutex
	probes []netip.AddrPort
}

func (c *recordingConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if _, m, err := punch.Decode(b); err == nil && m.Type == punch.MsgPing {
		c.access.Lock()
		c.probes = append(c.probes, addr.(*net.UDPAddr).AddrPort())
		c.access.Unlock()
	}
	return c.PacketConn.WriteTo(b, addr)
}

func TestPingFromCachedEndpoints(t *testing.T) {
	m := newMesh(t, map[string]hub.Client{
		"phone": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"exit":  {Address: host("100.100.0.2/32"), Tags: []string{"exit"}, Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"exit"}}})
	// both sides hold back hub frames after the netmap, so neither sees the other's signals
	// or endpoint updates in time; only the exit endpoints cached in the phone's netmap remain.
	slowHub := func(o *Options) {
		dial := o.DialHub
		o.DialHub = func(ctx context.Context) (net.Conn, error) {
			conn, err := dial(ctx)
			return &slowReader{Conn: conn, delay: 2 * time.Second}, err
		}
	}
	exit, _ := m.joinWith("exit", true, "", nil, slowHub)
	waitFor(t, "exit endpoints", func() bool {
		exit.punch.access.Lock()
		defer exit.punch.access.Unlock()
		return exit.punch.reported.Profile.Easy()
	})
	exitAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), exit.punch.mainPort)

	var main *recordingConn
	phone, _ := m.joinWith("phone", true, m.ids["exit"].String(), host("100.100.0.1/32"), func(o *Options) {
		slowHub(o)
		listen := o.ListenPacket
		o.ListenPacket = func(ctx context.Context, port uint16) (net.PacketConn, error) {
			conn, err := listen(ctx, port)
			if err != nil || main != nil {
				return conn, err
			}
			main = &recordingConn{PacketConn: conn}
			return main, nil
		}
	})
	waitFor(t, "netmap", phone.Ready)
	sent := time.Now()
	phone.WritePackets(packets(udpPacket(ap("100.100.0.1:6000"), ap("1.1.1.1:53"), "query")))
	waitFor(t, "probe to the exit's cached candidate", func() bool {
		main.access.Lock()
		defer main.access.Unlock()
		return slices.Contains(main.probes, exitAddr)
	})
	if elapsed := time.Since(sent); elapsed >= time.Second {
		t.Fatalf("first probe after %v; the CallMeMaybe reply is held back for 2 s", elapsed)
	}
}

// packets wraps IP packets the way the stack hands them over.
func packets(raw ...[]byte) []*buf.Buffer {
	return common.Map(raw, func(packet []byte) *buf.Buffer { return buf.As(slices.Clone(packet)) })
}
