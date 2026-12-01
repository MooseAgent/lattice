package node

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const (
	maxPending      = 128
	touchInterval   = time.Second
	dialTimeout     = 10 * time.Second
	redialBackoff   = 2 * time.Second
	tunnelIdle      = time.Minute
	relayPacketSize = 1452
	directPacket    = 1400
)

type pathKind uint8

const (
	relayPath pathKind = iota
	directPath
)

func (k pathKind) String() string {
	if k == relayPath {
		return "relay"
	}
	return "direct"
}

type tunnel struct {
	conn   *quic.Conn
	kind   pathKind
	dialer wire.ID
	socket punch.SocketID
	addr   netip.AddrPort
}

func (t *tunnel) alive() bool { return t.conn.Context().Err() == nil }

func (t *tunnel) close() { t.conn.CloseWithError(0, "") }

// replace prefers the connection the lower ID dialed, so simultaneous dials converge.
func (t *tunnel) replaces(old *tunnel) bool {
	if old == nil || !old.alive() || t.dialer == old.dialer {
		return true
	}
	return t.dialer.Compare(old.dialer) < 0
}

type peer struct {
	node      *Node
	id        wire.ID
	info      atomic.Pointer[wire.Peer]
	slots     [2]atomic.Pointer[tunnel]
	lastTouch atomic.Int64
	path      atomic.Pointer[punch.Path]

	access   sync.Mutex
	pending  [][]byte
	dialing  [2]bool
	lastFail [2]time.Time
	closed   bool
}

func newPeer(n *Node, info wire.Peer) *peer {
	p := &peer{node: n, id: info.ID}
	p.info.Store(&info)
	return p
}

func (p *peer) update(info wire.Peer) {
	old := p.info.Swap(&info)
	if !old.PublicKey.Equal(info.PublicKey) {
		p.closeTunnels()
	}
}

func (p *peer) touch(now time.Time) {
	last := p.lastTouch.Load()
	if now.UnixNano()-last < int64(touchInterval) || !p.lastTouch.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	if p.slots[directPath].Load() == nil {
		p.ensure(relayPath, nil)
	}
	if pu := p.node.punch; pu != nil {
		pu.connect(p, now)
	}
}

func (p *peer) send(packet []byte, now time.Time) {
	p.touch(now)
	for _, kind := range []pathKind{directPath, relayPath} {
		if t := p.slots[kind].Load(); t != nil {
			if p.sendOn(t, packet) {
				return
			}
		}
	}
	p.access.Lock()
	if !p.closed && len(p.pending) < maxPending {
		p.pending = append(p.pending, slices.Clone(packet))
	}
	p.access.Unlock()
	p.ensure(relayPath, nil)
}

func (p *peer) sendOn(t *tunnel, packet []byte) bool {
	err := t.conn.SendDatagram(packet)
	if err == nil {
		return true
	}
	if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); tooLarge {
		return true
	}
	p.drop(t)
	return false
}

func (p *peer) ensure(kind pathKind, path *punch.Path) {
	p.access.Lock()
	defer p.access.Unlock()
	current := p.slots[kind].Load()
	switch {
	case p.closed || p.dialing[kind] || time.Since(p.lastFail[kind]) < redialBackoff:
		return
	case current != nil && current.alive() && (kind == relayPath || current.socket == path.Socket && current.addr == path.Addr):
		return
	}
	p.dialing[kind] = true
	p.node.goroutine(func() { p.dial(kind, path) })
}

func (p *peer) dial(kind pathKind, path *punch.Path) {
	n := p.node
	ctx, cancel := context.WithTimeout(n.ctx, dialTimeout)
	defer cancel()
	tlsConfig := n.clientTLS(p.info.Load().PublicKey)
	var (
		conn *quic.Conn
		err  error
	)
	t := &tunnel{kind: kind, dialer: n.id}
	if kind == relayPath {
		conn, err = n.relayTransport.Dial(ctx, relayAddr(p.id), tlsConfig, quicConfig(true))
	} else {
		transport := n.punch.transport(path.Socket)
		if transport == nil {
			err = net.ErrClosed
		} else {
			t.socket, t.addr = path.Socket, path.Addr
			conn, err = transport.Dial(ctx, net.UDPAddrFromAddrPort(path.Addr), tlsConfig, quicConfig(false))
		}
	}
	p.access.Lock()
	p.dialing[kind] = false
	if err != nil {
		p.lastFail[kind] = time.Now()
	}
	p.access.Unlock()
	if err != nil {
		if n.ctx.Err() == nil {
			n.logger.Debug("dial ", describe(p.info.Load().Node), " via ", kind, ": ", err)
		}
		return
	}
	t.conn = conn
	p.install(t)
}

func (p *peer) install(t *tunnel) {
	slot := &p.slots[t.kind]
	p.access.Lock()
	old := slot.Load()
	if p.closed || !t.replaces(old) {
		p.access.Unlock()
		t.close()
		return
	}
	slot.Store(t)
	pending := p.pending
	p.pending = nil
	p.access.Unlock()
	if old != nil && old != t {
		old.close()
	}
	p.node.logger.Debug("tunnel to ", describe(p.info.Load().Node), " up via ", t.kind)
	p.node.goroutine(func() { p.receiveLoop(t) })
	for _, packet := range pending {
		p.sendOn(t, packet)
	}
}

func (p *peer) receiveLoop(t *tunnel) {
	n := p.node
	for {
		packet, err := t.conn.ReceiveDatagram(n.ctx)
		if err != nil {
			p.drop(t)
			return
		}
		now := time.Now()
		p.touch(now)
		n.receive(p, packet, now)
	}
}

func (p *peer) drop(t *tunnel) {
	if p.slots[t.kind].CompareAndSwap(t, nil) {
		p.node.logger.Debug("tunnel to ", describe(p.info.Load().Node), " via ", t.kind, " closed")
	}
	t.close()
}

// pathChanged runs under the puncher lock, so it only hands work off.
func (p *peer) pathChanged(path punch.Path) {
	if !path.Valid() {
		p.path.Store(nil)
		if t := p.slots[directPath].Load(); t != nil {
			p.node.goroutine(func() { p.drop(t) })
		}
		return
	}
	p.path.Store(&path)
	if p.node.id.Compare(p.id) < 0 {
		p.ensure(directPath, &path)
	}
}

func (p *peer) closeTunnels() {
	for i := range p.slots {
		if t := p.slots[i].Swap(nil); t != nil {
			t.close()
		}
	}
}

func (p *peer) close() {
	p.access.Lock()
	p.closed = true
	p.pending = nil
	p.access.Unlock()
	p.closeTunnels()
}

func quicConfig(relay bool) *quic.Config {
	c := &quic.Config{
		EnableDatagrams:      true,
		MaxIdleTimeout:       tunnelIdle,
		HandshakeIdleTimeout: dialTimeout / 2,
		InitialPacketSize:    directPacket,
	}
	if relay {
		c.InitialPacketSize = relayPacketSize
		c.DisablePathMTUDiscovery = true
	}
	return c
}

func (n *Node) clientTLS(expected ed25519.PublicKey) *tls.Config {
	return baseTLS(n.cert, func(key ed25519.PublicKey) error {
		if !key.Equal(expected) {
			return errors.New("lattice: peer key does not match netmap")
		}
		return nil
	})
}

func (n *Node) serverTLS(verify func(ed25519.PublicKey) error) *tls.Config {
	return baseTLS(n.cert, verify)
}

func (n *Node) verifyRelayClient(key ed25519.PublicKey) error {
	if n.peerByKey(key) == nil {
		return errors.New("lattice: unknown peer key")
	}
	return nil
}

func (n *Node) accept(listener *quic.Listener, kind pathKind, socket punch.SocketID) {
	n.goroutine(func() {
		for {
			conn, err := listener.Accept(n.ctx)
			if err != nil {
				return
			}
			n.goroutine(func() { n.adopt(conn, kind, socket) })
		}
	})
}

func (n *Node) adopt(conn *quic.Conn, kind pathKind, socket punch.SocketID) {
	certs := conn.ConnectionState().TLS.PeerCertificates
	var p *peer
	if len(certs) == 1 {
		if key, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
			p = n.peerByKey(key)
		}
	}
	if p == nil || kind == relayPath && conn.RemoteAddr() != net.Addr(relayAddr(p.id)) {
		conn.CloseWithError(0, "unknown peer")
		return
	}
	t := &tunnel{conn: conn, kind: kind, dialer: p.id, socket: socket}
	if addr, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
		t.addr = addr.AddrPort()
	}
	p.install(t)
}
