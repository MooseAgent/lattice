package node

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
)

const (
	dialTimeout   = 10 * time.Second
	redialBackoff = 2 * time.Second
	redialWindow  = 10 * time.Second
)

type attempt struct {
	path   punch.Path
	cancel context.CancelFunc
}

// speculative: peer's last address, before any punch confirms it.
func (p *peer) ensureDirect(path punch.Path, speculative bool) {
	p.access.Lock()
	defer p.access.Unlock()
	if p.closed {
		return
	}
	if t := p.direct.Load(); t != nil && t.alive() && t.on(path) {
		return
	}
	if a := p.dialing; a != nil {
		if a.path.Socket == path.Socket && a.path.Addr == path.Addr {
			return
		}
		a.cancel()
	} else if !speculative && time.Since(p.lastFail) < redialBackoff {
		return
	}
	ctx, cancel := context.WithTimeout(p.node.ctx, dialTimeout)
	a := &attempt{path: path, cancel: cancel}
	p.dialing = a
	p.node.goroutine(func() { p.dial(ctx, a, speculative) })
}

func (p *peer) dial(ctx context.Context, a *attempt, speculative bool) {
	n := p.node
	err := net.ErrClosed
	if s := n.punch.socket(a.path.Socket); s != nil {
		var conn *quic.Conn
		conn, err = s.transport.Dial(ctx, net.UDPAddrFromAddrPort(a.path.Addr), n.clientTLS(p), quicConfig())
		if err == nil {
			err = p.join(ctx, conn, s, a.path.Addr)
		}
	}
	a.cancel()
	p.access.Lock()
	if p.dialing == a {
		p.dialing = nil
		if err != nil && !speculative {
			p.lastFail = time.Now()
		}
	}
	p.access.Unlock()
	if err != nil && n.ctx.Err() == nil {
		n.logger.Debug("direct handshake with ", p.name(), " at ", a.path.Addr, " failed: ", err)
	}
}

// join: our handshake is done, the peer's may not be. Its first stream says
// that its end of the session is in place; only then is the tunnel used.
func (p *peer) join(ctx context.Context, conn *quic.Conn, s *socket, addr netip.AddrPort) error {
	n := p.node
	t, err := n.newTunnel(p, conn, n.id, s, addr)
	if err != nil {
		conn.CloseWithError(0, "")
		return err
	}
	stream, err := conn.AcceptUniStream(ctx)
	if err != nil {
		n.discard(t)
		return err
	}
	p.readReport(stream)
	p.install(t)
	return nil
}

func (p *peer) install(t *tunnel) {
	n := p.node
	p.access.Lock()
	old := p.direct.Load()
	// the netmap may have changed the peer's key while the handshake ran
	if p.closed || !peerKey(t.conn).Equal(p.info.Load().PublicKey) || !t.replaces(old) {
		p.access.Unlock()
		n.discard(t)
		return
	}
	p.direct.Store(t)
	addr := t.via.Load().addr
	p.lastAddr, p.lastUp = addr, time.Now()
	p.access.Unlock()
	p.owed.settle()
	p.suspect.Store(false)
	if old != nil {
		n.linger(old)
	}
	n.logger.Info("direct path to ", p.name(), " up at ", addr)
	n.punch.adopt(p, t)
	n.goroutine(func() { p.controlLoop(t) })
	if report := n.punch.lastReport(); t.dialer == n.id {
		p.tell(report)
	} else {
		// even with nothing to report: the dialer waits for this stream
		t.report(n, report)
	}
}

// redial: our sockets were replaced (under puncher lock). The session still
// holds, so packets go on from the new socket at once, and one tells the
// peer where we are now. A new handshake follows for a new connection.
func (p *peer) redial(main *socket) {
	p.access.Lock()
	if a := p.dialing; a != nil {
		a.cancel()
		p.dialing = nil
	}
	addr, recent := p.lastAddr, time.Since(p.lastUp) < redialWindow
	p.access.Unlock()
	if t := p.direct.Load(); t != nil {
		addr, recent = t.via.Load().addr, true
		t.via.Store(newVia(main, addr))
		p.suspect.Store(true)
		t.hail(time.Now())
	}
	if recent && addr.IsValid() {
		p.ensureDirect(punch.Path{Socket: punch.MainSocket, Addr: addr}, true)
	}
}

func (n *Node) clientTLS(p *peer) *tls.Config {
	expected := p.info.Load().PublicKey
	config := baseTLS(n.cert, func(key ed25519.PublicKey) error {
		if !key.Equal(expected) {
			return errors.New("peer key does not match the netmap")
		}
		return nil
	})
	return config
}

func (n *Node) accept(listener *quic.Listener, s *socket) {
	n.goroutine(func() {
		for {
			conn, err := listener.Accept(n.ctx)
			if err != nil {
				return
			}
			n.adopt(conn, s)
		}
	})
}

// peerKey: the key the handshake proved the other end holds.
func peerKey(conn *quic.Conn) ed25519.PublicKey {
	if certs := conn.ConnectionState().TLS.PeerCertificates; len(certs) == 1 {
		key, _ := certs[0].PublicKey.(ed25519.PublicKey)
		return key
	}
	return nil
}

// adopt: a peer completed a handshake with us, so both ends hold the session.
func (n *Node) adopt(conn *quic.Conn, s *socket) {
	p := n.peerByKey(peerKey(conn))
	if p == nil {
		conn.CloseWithError(0, "unknown peer")
		return
	}
	t, err := n.newTunnel(p, conn, p.id, s, addrPortOf(conn.RemoteAddr()))
	if err != nil {
		conn.CloseWithError(0, "")
		return
	}
	p.install(t)
}
