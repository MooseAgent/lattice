package node

import (
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/session"
	"github.com/sagernet/sing-box/transport/lattice/wire"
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

// via: where a tunnel sends, and expects to hear from.
type via struct {
	socket *socket
	addr   netip.AddrPort
	udp    *net.UDPAddr
}

func newVia(s *socket, addr netip.AddrPort) *via {
	return &via{socket: s, addr: addr, udp: net.UDPAddrFromAddrPort(addr)}
}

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
	t := &tunnel{peer: p, conn: conn, session: keys, dialer: dialer}
	t.via.Store(newVia(s, addr))
	if !n.tunnels.add(t) {
		return nil, E.New("session index in use")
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

// The peer redialed, or its connection comes from another address than the
// old one: the old connection is gone, whatever it still looks like here.
// Else two dials crossed, and the lower ID's wins so both ends agree.
func (t *tunnel) replaces(old *tunnel) bool {
	if old == nil || !old.alive() || t.dialer == old.dialer ||
		addrPortOf(t.conn.RemoteAddr()) != addrPortOf(old.conn.RemoteAddr()) {
		return true
	}
	return t.dialer.Compare(old.dialer) < 0
}

var datagrams = sync.Pool{New: func() any { return new([directPacket]byte) }}

// send seals one IP packet onto the path. An empty one only says we are here.
func (t *tunnel) send(packet []byte, now time.Time) bool {
	buffer := datagrams.Get().(*[directPacket]byte)
	defer datagrams.Put(buffer)
	datagram, err := t.session.Seal(buffer[:0], packet)
	if err != nil {
		return false
	}
	v := t.via.Load()
	t.sent.set(now)
	_, err = v.socket.conn.WriteTo(datagram, v.udp)
	return err == nil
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

// open takes a data packet off a direct socket, on that socket's reader.
func (n *Node) open(s *socket, src netip.AddrPort, index uint32, datagram []byte) {
	t := n.tunnels.get(index)
	if t == nil {
		return
	}
	buffer := n.buffer(len(datagram) - session.Overhead)
	packet, newest, err := t.session.Open(buffer.FreeBytes()[:0], datagram)
	if err != nil {
		buffer.Release()
		return
	}
	buffer.Extend(len(packet))
	now := time.Now()
	p := t.peer
	if p.direct.Load() == t {
		if v := t.via.Load(); newest && (v.socket != s || v.addr != src) {
			t.via.Store(newVia(s, src))
			n.logger.Debug(p.name(), " moved to ", src)
			n.punch.adopt(p, t)
		}
		p.owed.settle()
		if p.suspect.Load() {
			p.suspect.Store(false)
		}
		p.heard(t, now)
	}
	if buffer.IsEmpty() {
		buffer.Release()
		return
	}
	p.touch(now)
	if t.sent.due(now, heardDelay) {
		t.send(nil, now)
	}
	n.receive(p, buffer, now)
}
