package node

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
)

const (
	dialTimeout   = 10 * time.Second
	redialBackoff = 2 * time.Second
	redialWindow  = 10 * time.Second

	primeTries = 3
	primeRetry = time.Second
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
	var (
		conn *quic.Conn
		err  = net.ErrClosed
	)
	if transport := n.punch.transport(a.path.Socket); transport != nil {
		conn, err = transport.DialEarly(ctx, net.UDPAddrFromAddrPort(a.path.Addr), n.clientTLS(p), quicConfig())
	}
	if err == nil {
		err = p.prove(ctx, &tunnel{conn: conn, dialer: n.id, socket: a.path.Socket, addr: a.path.Addr})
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
		n.logger.Debug("dial ", p.name(), " direct at ", a.path.Addr, ": ", err)
	}
}

// prove holds a tunnel as unproven until its handshake completes, then installs it.
func (p *peer) prove(ctx context.Context, t *tunnel) error {
	slot := &p.unproven[0]
	if t.dialer != p.node.id {
		slot = &p.unproven[1]
	}
	p.access.Lock()
	if p.closed {
		p.access.Unlock()
		t.close()
		return net.ErrClosed
	}
	t.conn.SetCongestionControl(passthrough{})
	old := slot.Swap(t)
	p.access.Unlock()
	if old != nil {
		old.close()
	}
	p.node.goroutine(func() { p.receiveLoop(t) })
	select {
	case <-t.conn.HandshakeComplete():
	case <-t.conn.Context().Done():
	case <-ctx.Done():
	}
	if err := errors.Join(context.Cause(t.conn.Context()), ctx.Err()); err != nil {
		p.drop(t)
		return err
	}
	p.install(t, slot)
	return nil
}

func (p *peer) install(t *tunnel, slot *atomic.Pointer[tunnel]) {
	p.access.Lock()
	old := p.direct.Load()
	if p.closed || !slot.CompareAndSwap(t, nil) || !t.replaces(old) {
		p.access.Unlock()
		p.drop(t)
		return
	}
	t.progress(t.conn.ConnectionStats())
	p.direct.Store(t)
	p.lastAddr, p.lastUp = t.addr, time.Now()
	p.access.Unlock()
	p.owed.settle()
	p.suspect.Store(false)
	if old != nil {
		old.close()
	}
	n := p.node
	n.logger.Debug("direct tunnel to ", p.name(), " up via ", t.addr)
	n.punch.adopt(p, t)
	n.goroutine(func() { p.controlLoop(t) })
	p.tell(n.punch.lastReport())
	if t.dialer != n.id {
		n.goroutine(func() { p.prime(t) })
	}
}

// prime: peer dialed, so we hold no session ticket. fetch one with a spare
// connection, to redial with 0-RTT after a move. peer may close it before the
// ticket is out, hence retries.
func (p *peer) prime(t *tunnel) {
	n := p.node
	config := n.clientTLS(p)
	have := func() bool {
		_, ok := config.ClientSessionCache.Get(config.ServerName)
		return ok
	}
	p.access.Lock()
	skip := have() || p.priming || p.closed
	p.priming = p.priming || !skip
	p.access.Unlock()
	if skip {
		return
	}
	defer func() {
		p.access.Lock()
		p.priming = false
		p.access.Unlock()
	}()
	for range primeTries {
		transport := n.punch.transport(t.socket)
		if transport == nil || p.direct.Load() != t {
			return
		}
		ctx, cancel := context.WithTimeout(n.ctx, dialTimeout)
		conn, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(t.addr), config, quicConfig())
		if err == nil {
			<-conn.Context().Done()
		}
		cancel()
		if have() {
			return
		}
		select {
		case <-time.After(primeRetry):
		case <-n.ctx.Done():
			return
		}
	}
}

// redial: our sockets were replaced (under puncher lock). if the peer still
// takes packets at its last address, a dial from the new socket needs no hub.
func (p *peer) redial() {
	p.access.Lock()
	addr, recent := p.lastAddr, time.Since(p.lastUp) < redialWindow
	p.access.Unlock()
	if t := p.direct.Load(); t != nil {
		recent = true
		p.node.goroutine(func() { p.drop(t) })
	}
	if recent && addr.IsValid() {
		p.ensureDirect(punch.Path{Socket: punch.MainSocket, Addr: addr}, true)
	}
}

func (n *Node) clientTLS(p *peer) *tls.Config {
	expected := p.info.Load().PublicKey
	config := baseTLS(n.cert, func(key ed25519.PublicKey) error {
		if !key.Equal(expected) {
			return errors.New("lattice: peer key does not match netmap")
		}
		return nil
	})
	p.access.Lock()
	config.ClientSessionCache = p.sessions
	p.access.Unlock()
	return config
}

func (n *Node) accept(listener *quic.EarlyListener, socket punch.SocketID) {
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

func (n *Node) identify(conn *quic.Conn) *peer {
	certs := conn.ConnectionState().TLS.PeerCertificates
	if len(certs) != 1 {
		return nil
	}
	key, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil
	}
	return n.peerByKey(key)
}

// resumed connection names its peer at once and may carry 0-RTT packets;
// a fresh one names it when the handshake completes.
func (n *Node) adopt(conn *quic.Conn, socket punch.SocketID) {
	ctx, cancel := context.WithTimeout(n.ctx, dialTimeout)
	defer cancel()
	p := n.identify(conn)
	if p == nil {
		select {
		case <-conn.HandshakeComplete():
			p = n.identify(conn)
		case <-conn.Context().Done():
		case <-ctx.Done():
		}
	}
	if p == nil {
		conn.CloseWithError(0, "unknown peer")
		return
	}
	p.prove(ctx, &tunnel{conn: conn, dialer: p.id, socket: socket, addr: addrPortOf(conn.RemoteAddr())})
}
