package node

import (
	"maps"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/session"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	tunnelIdle = time.Minute
	// UDP payload every direct path carries: the handshake proves it. needs a
	// path MTU of 1348 (IPv4) or 1368 (IPv6).
	directPacket = 1320
	maxDirectIP  = directPacket - session.Overhead

	// a side that only receives answers this often, as an ACK would, so the
	// sender knows the path lives
	heardDelay = 25 * time.Millisecond
	// our sockets were replaced: the session carries on this long without a
	// connection, time for the redial to bring a new one
	strandedFor = dialTimeout
	// a replaced tunnel still takes what was on its way
	lingerFor = 3 * time.Second
)

// the default mesh MTU goes direct
var _ [maxDirectIP - 1280]struct{}

// tunnel: a session on a direct path, and the QUIC connection that agreed
// it. The connection carries control only: keepalive, endpoint reports, the
// next handshake. Data needs the session and an address, nothing else, so it
// follows a peer that moves at once, and survives our own move until the
// redial is done.
type tunnel struct {
	peer    *peer
	conn    *quic.Conn
	session *session.Session
	dialer  wire.ID
	born    time.Time
	via     atomic.Pointer[via]
	sent    stamp
	// when a tunnel without a connection ends, in Unix nanoseconds
	stranded atomic.Int64
	discard  sync.Once
}

func (n *Node) newTunnel(p *peer, conn *quic.Conn, dialer wire.ID, s *socket, addr netip.AddrPort) (*tunnel, error) {
	state := conn.ConnectionState().TLS
	keys, err := session.New(state.ExportKeyingMaterial, dialer == n.id)
	if err != nil {
		return nil, err
	}
	t := &tunnel{peer: p, conn: conn, session: keys, dialer: dialer, born: time.Now()}
	t.via.Store(newVia(s, addr))
	if !n.tunnels.add(t) {
		return nil, E.New("session index already in use")
	}
	return t, nil
}

func (t *tunnel) alive() bool {
	return t.conn.Context().Err() == nil && t.stranded.Load() == 0
}

func (t *tunnel) on(path punch.Path) bool {
	v := t.via.Load()
	return v.socket.id == path.Socket && v.addr == path.Addr
}

// A peer dials when it has no tunnel, so its new connection replaces the old
// one, whatever that still looks like here. The exception is two dials that
// crossed: one from each end, between the same addresses, made within the
// time a dial may take. Then the lower ID's wins, so both ends agree.
func (t *tunnel) replaces(old *tunnel) bool {
	crossed := old != nil && old.alive() && t.dialer != old.dialer &&
		addrPortOf(t.conn.RemoteAddr()) == addrPortOf(old.conn.RemoteAddr()) &&
		t.born.Sub(old.born) < dialTimeout
	return !crossed || t.dialer.Compare(old.dialer) < 0
}

// sealable gives a packet the room a session needs around it. The stack
// leaves that room; others may not.
func sealable(packet *buf.Buffer) *buf.Buffer {
	if packet.Start() >= session.Header && packet.FreeLen() >= session.Tag {
		return packet
	}
	roomy := buf.NewSize(session.Header + packet.Len() + session.Tag)
	roomy.Resize(session.Header, 0)
	roomy.Write(packet.Bytes())
	packet.Release()
	return roomy
}

// send takes over IP packets, none over maxDirectIP, seals each where it
// lies and writes them to the path together.
func (t *tunnel) send(packets []*buf.Buffer, now time.Time) bool {
	for i, packet := range packets {
		packet = sealable(packet)
		packets[i] = packet
		packet.ExtendHeader(session.Header)
		packet.Extend(session.Tag)
		if t.session.Seal(packet.Bytes()) != nil {
			buf.ReleaseMulti(packets)
			return false
		}
	}
	v := t.via.Load()
	t.sent.set(now)
	return v.socket.write(packets, v) == nil
}

// hail sends an empty packet: it says only that we are here.
func (t *tunnel) hail(now time.Time) {
	t.send([]*buf.Buffer{buf.As(nil)}, now)
}

func (t *tunnel) strand(until time.Time) { t.stranded.CompareAndSwap(0, until.UnixNano()) }

func (t *tunnel) expired(now time.Time) bool {
	until := t.stranded.Load()
	return until != 0 && now.UnixNano() > until
}

// patience: how long the path may stay silent after we sent.
func (t *tunnel) patience() time.Duration {
	if stats := t.conn.ConnectionStats(); stats.SmoothedRTT > 0 {
		return stats.SmoothedRTT + 4*stats.MeanDeviation + suspectSlack
	}
	return suspectBlind
}

func quicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:       tunnelIdle,
		KeepAlivePeriod:      tunnelIdle / 3,
		HandshakeIdleTimeout: dialTimeout / 2,
		InitialPacketSize:    directPacket,
		// control needs no larger packets
		DisablePathMTUDiscovery: true,
	}
}

// tunnelTable finds the tunnel a data packet belongs to.
type tunnelTable struct {
	access  sync.Mutex
	byIndex atomic.Pointer[map[uint32]*tunnel]
}

func newTunnelTable() *tunnelTable {
	tt := new(tunnelTable)
	tt.byIndex.Store(&map[uint32]*tunnel{})
	return tt
}

func (tt *tunnelTable) get(index uint32) *tunnel { return (*tt.byIndex.Load())[index] }

func (tt *tunnelTable) add(t *tunnel) bool {
	tt.access.Lock()
	defer tt.access.Unlock()
	index := t.session.Index()
	if tt.get(index) != nil {
		return false
	}
	m := maps.Clone(*tt.byIndex.Load())
	m[index] = t
	tt.byIndex.Store(&m)
	return true
}

func (tt *tunnelTable) remove(t *tunnel) {
	tt.access.Lock()
	defer tt.access.Unlock()
	index := t.session.Index()
	if tt.get(index) != t {
		return
	}
	m := maps.Clone(*tt.byIndex.Load())
	delete(m, index)
	tt.byIndex.Store(&m)
}

// discard ends a tunnel: its keys open nothing from now on.
func (n *Node) discard(t *tunnel) {
	t.discard.Do(func() {
		n.tunnels.remove(t)
		t.conn.CloseWithError(0, "")
	})
}

// linger ends a replaced tunnel once the packets sent on it have arrived.
func (n *Node) linger(t *tunnel) {
	time.AfterFunc(lingerFor, func() { n.discard(t) })
}

// open takes over a data packet off a direct socket, on that socket's
// reader, and decrypts it where it lies.
func (n *Node) open(s *socket, src netip.AddrPort, index uint32, datagram *buf.Buffer, now time.Time) {
	t := n.tunnels.get(index)
	if t == nil {
		datagram.Release()
		return
	}
	packet, newest, err := t.session.Open(datagram.Bytes())
	if err != nil {
		datagram.Release()
		return
	}
	datagram.Advance(session.Header)
	datagram.Truncate(len(packet))
	p := t.peer
	if p.direct.Load() == t {
		if v := t.via.Load(); newest && (v.socket != s || v.addr != src) {
			t.via.Store(newVia(s, src))
			n.logger.Debug(p.name(), " now sends from ", src, "; the direct path follows")
			n.punch.adopt(p, t)
		}
		p.owed.settle()
		if p.suspect.Load() {
			p.suspect.Store(false)
		}
		p.heard(t, now)
	}
	if datagram.IsEmpty() {
		datagram.Release()
		return
	}
	p.touch(now)
	if t.sent.due(now, heardDelay) {
		t.hail(now)
	}
	n.receive(p, datagram, now, &s.judged)
}
