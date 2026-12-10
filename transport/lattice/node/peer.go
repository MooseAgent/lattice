package node

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"io"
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
	heardInterval = 500 * time.Millisecond
	dialTimeout   = 10 * time.Second
	redialBackoff = 2 * time.Second
	redialWindow  = 10 * time.Second
	tunnelIdle    = time.Minute
	directPacket  = 1400

	controlTimeout = 5 * time.Second

	primeTries = 3
	primeRetry = time.Second

	egressSettle = 1500 * time.Millisecond

	egressPoll = 25 * time.Millisecond

	watchInterval = 50 * time.Millisecond
	// ack delay plus one watch tick
	suspectSlack = 75 * time.Millisecond
	suspectBlind = 250 * time.Millisecond
)

// tunnel is a QUIC connection on a direct path; the relay path has none.
type tunnel struct {
	conn     *quic.Conn
	dialer   wire.ID
	socket   punch.SocketID
	addr     netip.AddrPort
	received atomic.Uint64
}

func (t *tunnel) alive() bool { return t.conn.Context().Err() == nil }

func (t *tunnel) close() { t.conn.CloseWithError(0, "") }

// replaces decides between two proven tunnels. A redial or a new address is
// newer news; otherwise the lower ID's dial wins, so simultaneous dials converge.
func (t *tunnel) replaces(old *tunnel) bool {
	if old == nil || !old.alive() || t.dialer == old.dialer || t.addr != old.addr {
		return true
	}
	return t.dialer.Compare(old.dialer) < 0
}

type attempt struct {
	socket punch.SocketID
	addr   netip.AddrPort
	cancel context.CancelFunc
}

type peer struct {
	node *Node
	id   wire.ID
	info atomic.Pointer[wire.Peer]

	direct atomic.Pointer[tunnel]
	// unproven tunnels, ours and the peer's: they receive and get copies of what
	// we send, but nothing relies on them until the handshake completes.
	unproven [2]atomic.Pointer[tunnel]
	// owed: when we first sent on direct without hearing back since
	owed      atomic.Int64
	suspect   atomic.Bool
	oversized atomic.Bool

	lastTouch atomic.Int64
	lastHeard atomic.Int64
	sessions  tls.ClientSessionCache

	access   sync.Mutex
	dialing  *attempt
	priming  bool
	lastFail time.Time
	lastAddr netip.AddrPort
	lastUp   time.Time
	closed   bool
}

func newPeer(n *Node, info wire.Peer) *peer {
	p := &peer{node: n, id: info.ID, sessions: tls.NewLRUClientSessionCache(1)}
	p.info.Store(&info)
	return p
}

func (p *peer) update(info wire.Peer) {
	old := p.info.Swap(&info)
	if !old.PublicKey.Equal(info.PublicKey) {
		p.access.Lock()
		p.sessions = tls.NewLRUClientSessionCache(1)
		p.access.Unlock()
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
	t := p.direct.Load()
	sent := t != nil && p.sendOn(t, packet)
	if sent {
		p.owed.CompareAndSwap(0, now.UnixNano())
	}
	for i := range p.unproven {
		if u := p.unproven[i].Load(); u != nil {
			p.sendOn(u, packet)
		}
	}
	if !sent || p.suspect.Load() {
		p.node.hub.sendRelay(p.id, packet)
	}
}

func (p *peer) sendOn(t *tunnel, packet []byte) bool {
	err := t.conn.SendDatagram(packet)
	if err == nil {
		return true
	}
	if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		// the relay has no such limit, so the packet still arrives
		if p.oversized.CompareAndSwap(false, true) {
			p.node.logger.Warn("packet of ", len(packet), " bytes to ", describe(p.info.Load().Node),
				" exceeds the direct path's ", tooLarge.MaxDatagramPayloadSize, "; such packets go by relay, consider a lower mtu")
		}
		return false
	}
	if !errors.Is(err, quic.Err0RTTRejected) {
		p.drop(t)
	}
	return false
}

// watch runs on the node's ticker. Silence after sending makes the path suspect:
// packets then also go by relay until the tunnel hears something again.
func (p *peer) watch(now time.Time) {
	t, owed := p.direct.Load(), p.owed.Load()
	if t == nil || owed == 0 && !p.suspect.Load() {
		return
	}
	stats := t.conn.ConnectionStats()
	if t.received.Swap(stats.PacketsReceived) != stats.PacketsReceived {
		p.owed.Store(0)
		p.suspect.Store(false)
		p.heard(t, now)
		return
	}
	budget := suspectBlind
	if stats.SmoothedRTT > 0 {
		budget = stats.SmoothedRTT + 4*stats.MeanDeviation + suspectSlack
	}
	if owed != 0 && now.Sub(time.Unix(0, owed)) > budget {
		p.suspect.Store(true)
	}
}

// doubt follows a hint that the path may be dead: hedge until the tunnel hears news.
func (p *peer) doubt() {
	if t := p.direct.Load(); t != nil {
		t.received.Store(t.conn.ConnectionStats().PacketsReceived)
		p.suspect.Store(true)
	}
}

func (p *peer) heard(t *tunnel, now time.Time) {
	last := p.lastHeard.Load()
	if now.UnixNano()-last < int64(heardInterval) || !p.lastHeard.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	p.node.punch.heard(p, t, now)
}

// ensureDirect dials the path unless a tunnel or a dial to it exists. A
// speculative dial tries the peer's last address before any punch confirms it.
func (p *peer) ensureDirect(path punch.Path, speculative bool) {
	p.access.Lock()
	defer p.access.Unlock()
	if p.closed {
		return
	}
	if t := p.direct.Load(); t != nil && t.alive() && t.socket == path.Socket && t.addr == path.Addr {
		return
	}
	if a := p.dialing; a != nil {
		if a.socket == path.Socket && a.addr == path.Addr {
			return
		}
		a.cancel()
	} else if !speculative && time.Since(p.lastFail) < redialBackoff {
		return
	}
	ctx, cancel := context.WithTimeout(p.node.ctx, dialTimeout)
	a := &attempt{socket: path.Socket, addr: path.Addr, cancel: cancel}
	p.dialing = a
	p.node.goroutine(func() { p.dial(ctx, a, speculative) })
}

func (p *peer) dial(ctx context.Context, a *attempt, speculative bool) {
	n := p.node
	var (
		conn *quic.Conn
		err  = net.ErrClosed
	)
	if transport := n.punch.transport(a.socket); transport != nil {
		conn, err = transport.DialEarly(ctx, net.UDPAddrFromAddrPort(a.addr), n.clientTLS(p), quicConfig())
	}
	if err == nil {
		err = p.prove(ctx, &tunnel{conn: conn, dialer: n.id, socket: a.socket, addr: a.addr})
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
		n.logger.Debug("dial ", describe(p.info.Load().Node), " direct at ", a.addr, ": ", err)
	}
}

// prove carries an unproven tunnel until its handshake completes, then installs it.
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
	if err := context.Cause(t.conn.Context()); err != nil {
		p.drop(t)
		return err
	}
	if err := ctx.Err(); err != nil {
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
	t.received.Store(t.conn.ConnectionStats().PacketsReceived)
	p.direct.Store(t)
	p.lastAddr, p.lastUp = t.addr, time.Now()
	p.access.Unlock()
	p.owed.Store(0)
	p.suspect.Store(false)
	if old != nil {
		old.close()
	}
	p.node.logger.Debug("direct tunnel to ", describe(p.info.Load().Node), " up via ", t.addr)
	p.node.punch.adopt(p, t)
	p.node.goroutine(func() { p.controlLoop(t) })
	p.tell(p.node.punch.lastReport())
	if t.dialer != p.node.id {
		p.node.goroutine(func() { p.prime(t) })
	}
}

// prime fetches a session ticket when the peer dialed the tunnel, so that we too
// can redial with 0-RTT after a move. The peer discards the extra connection,
// sometimes before its ticket is out, hence the retries.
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

// tell sends our endpoints inside the tunnel, so the peer stays current
// while the hub is away.
func (p *peer) tell(endpoints []byte) {
	t := p.direct.Load()
	if t == nil || len(endpoints) == 0 {
		return
	}
	p.node.goroutine(func() {
		ctx, cancel := context.WithTimeout(p.node.ctx, controlTimeout)
		defer cancel()
		stream, err := t.conn.OpenUniStreamSync(ctx)
		if err != nil {
			return
		}
		stream.SetWriteDeadline(time.Now().Add(controlTimeout))
		stream.Write(endpoints)
		stream.Close()
	})
}

func (p *peer) controlLoop(t *tunnel) {
	n := p.node
	for {
		stream, err := t.conn.AcceptUniStream(n.ctx)
		if err != nil {
			return
		}
		stream.SetReadDeadline(time.Now().Add(controlTimeout))
		body, err := io.ReadAll(io.LimitReader(stream, wire.MaxEndpointsSize+1))
		stream.CancelRead(0)
		if err == nil && len(body) <= wire.MaxEndpointsSize {
			n.punch.endpoints(p.id, body, true)
		}
	}
}

func (p *peer) receiveLoop(t *tunnel) {
	n := p.node
	for {
		packet, err := t.conn.ReceiveDatagram(n.ctx)
		if errors.Is(err, quic.Err0RTTRejected) {
			if _, err = t.conn.NextConnection(n.ctx); err == nil {
				continue
			}
		}
		if err != nil {
			p.drop(t)
			return
		}
		now := time.Now()
		p.touch(now)
		if p.direct.Load() == t {
			p.heard(t, now)
		}
		n.receive(p, packet, now)
	}
}

func (p *peer) drop(t *tunnel) {
	for i := range p.unproven {
		p.unproven[i].CompareAndSwap(t, nil)
	}
	if p.direct.CompareAndSwap(t, nil) {
		p.access.Lock()
		p.lastUp = time.Now()
		p.access.Unlock()
		p.suspect.Store(false)
		p.node.logger.Debug("direct tunnel to ", describe(p.info.Load().Node), " closed")
	}
	t.close()
}

// pathChanged runs under the puncher lock, so it only hands work off.
// The lower ID dials a punched path; the other side adopts the incoming connection.
func (p *peer) pathChanged(path punch.Path) {
	if !path.Valid() {
		if t := p.direct.Load(); t != nil {
			p.node.goroutine(func() { p.drop(t) })
		}
		return
	}
	if p.node.id.Compare(p.id) < 0 {
		p.ensureDirect(path, false)
	}
}

// redial runs under the puncher lock after our sockets were replaced. The old
// tunnel is gone with them; if the peer still accepts packets at its last
// address, a dial from the new socket restores the path with no help from the hub.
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

func (p *peer) closeDirect() {
	if t := p.direct.Swap(nil); t != nil {
		t.close()
	}
	for i := range p.unproven {
		if t := p.unproven[i].Swap(nil); t != nil {
			t.close()
		}
	}
}

func (p *peer) close() {
	p.access.Lock()
	p.closed = true
	if p.dialing != nil {
		p.dialing.cancel()
	}
	p.access.Unlock()
	p.closeDirect()
}

func quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:      true,
		Allow0RTT:            true,
		MaxIdleTimeout:       tunnelIdle,
		HandshakeIdleTimeout: dialTimeout / 2,
		InitialPacketSize:    directPacket,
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

// a resumed connection names its peer at once and may carry 0-RTT packets;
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
	t := &tunnel{conn: conn, dialer: p.id, socket: socket}
	if addr, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
		t.addr = addrPortOf(addr)
	}
	p.prove(ctx, t)
}
