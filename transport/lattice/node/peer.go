package node

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const (
	touchInterval = time.Second
	dialTimeout   = 10 * time.Second
	redialBackoff = 2 * time.Second
	tunnelIdle    = time.Minute
	directPacket  = 1400
)

// tunnel is a QUIC connection on a hole-punched path; the relay path has none.
type tunnel struct {
	conn   *quic.Conn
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
	direct    atomic.Pointer[tunnel]
	lastTouch atomic.Int64

	access   sync.Mutex
	dialing  bool
	lastFail time.Time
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
		p.closeDirect()
	}
}

func (p *peer) touch(now time.Time) {
	last := p.lastTouch.Load()
	if now.UnixNano()-last < int64(touchInterval) || !p.lastTouch.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	if pu := p.node.punch; pu != nil {
		pu.connect(p, now)
	}
}

func (p *peer) send(packet []byte, now time.Time) {
	p.touch(now)
	if t := p.direct.Load(); t != nil && p.sendOn(t, packet) {
		return
	}
	p.node.hub.sendRelay(p.id, packet)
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

func (p *peer) ensureDirect(path punch.Path) {
	p.access.Lock()
	defer p.access.Unlock()
	current := p.direct.Load()
	switch {
	case p.closed || p.dialing || time.Since(p.lastFail) < redialBackoff:
		return
	case current != nil && current.alive() && current.socket == path.Socket && current.addr == path.Addr:
		return
	}
	p.dialing = true
	p.node.goroutine(func() { p.dial(path) })
}

func (p *peer) dial(path punch.Path) {
	n := p.node
	ctx, cancel := context.WithTimeout(n.ctx, dialTimeout)
	defer cancel()
	var (
		conn *quic.Conn
		err  = net.ErrClosed
	)
	if transport := n.punch.transport(path.Socket); transport != nil {
		conn, err = transport.Dial(ctx, net.UDPAddrFromAddrPort(path.Addr), n.clientTLS(p.info.Load().PublicKey), quicConfig())
	}
	p.access.Lock()
	p.dialing = false
	if err != nil {
		p.lastFail = time.Now()
	}
	p.access.Unlock()
	if err != nil {
		if n.ctx.Err() == nil {
			n.logger.Debug("dial ", describe(p.info.Load().Node), " direct: ", err)
		}
		return
	}
	p.install(&tunnel{conn: conn, dialer: n.id, socket: path.Socket, addr: path.Addr})
}

func (p *peer) install(t *tunnel) {
	p.access.Lock()
	old := p.direct.Load()
	if p.closed || !t.replaces(old) {
		p.access.Unlock()
		t.close()
		return
	}
	p.direct.Store(t)
	p.access.Unlock()
	if old != nil && old != t {
		old.close()
	}
	p.node.logger.Debug("direct tunnel to ", describe(p.info.Load().Node), " up via ", t.addr)
	p.node.goroutine(func() { p.receiveLoop(t) })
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
	if p.direct.CompareAndSwap(t, nil) {
		p.node.logger.Debug("direct tunnel to ", describe(p.info.Load().Node), " closed")
	}
	t.close()
}

// pathChanged runs under the puncher lock, so it only hands work off.
// The lower ID dials; the other side adopts the incoming connection.
func (p *peer) pathChanged(path punch.Path) {
	if !path.Valid() {
		if t := p.direct.Load(); t != nil {
			p.node.goroutine(func() { p.drop(t) })
		}
		return
	}
	if p.node.id.Compare(p.id) < 0 {
		p.ensureDirect(path)
	}
}

func (p *peer) closeDirect() {
	if t := p.direct.Swap(nil); t != nil {
		t.close()
	}
}

func (p *peer) close() {
	p.access.Lock()
	p.closed = true
	p.access.Unlock()
	p.closeDirect()
}

func quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:      true,
		MaxIdleTimeout:       tunnelIdle,
		HandshakeIdleTimeout: dialTimeout / 2,
		InitialPacketSize:    directPacket,
	}
}

func (n *Node) clientTLS(expected ed25519.PublicKey) *tls.Config {
	return baseTLS(n.cert, func(key ed25519.PublicKey) error {
		if !key.Equal(expected) {
			return errors.New("lattice: peer key does not match netmap")
		}
		return nil
	})
}

func (n *Node) serverTLS() *tls.Config {
	return baseTLS(n.cert, func(key ed25519.PublicKey) error {
		if n.peerByKey(key) == nil {
			return errors.New("lattice: unknown peer key")
		}
		return nil
	})
}

func (n *Node) accept(listener *quic.Listener, socket punch.SocketID) {
	n.goroutine(func() {
		for {
			conn, err := listener.Accept(n.ctx)
			if err != nil {
				return
			}
			n.goroutine(func() { n.adopt(conn, socket) })
		}
	})
}

func (n *Node) adopt(conn *quic.Conn, socket punch.SocketID) {
	certs := conn.ConnectionState().TLS.PeerCertificates
	var p *peer
	if len(certs) == 1 {
		if key, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
			p = n.peerByKey(key)
		}
	}
	if p == nil {
		conn.CloseWithError(0, "unknown peer")
		return
	}
	t := &tunnel{conn: conn, dialer: p.id, socket: socket}
	if addr, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
		t.addr = addr.AddrPort()
	}
	p.install(t)
}
