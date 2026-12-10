package node

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/logger"
)

type Handler interface {
	// packets are only valid during the call
	DeliverPackets(packets [][]byte)
	SelfUpdated(self wire.Node)
}

type Options struct {
	Context  context.Context
	Logger   logger.ContextLogger
	ID       wire.ID
	Key      wire.Key
	Address  []netip.Prefix
	ExitNode string
	DialHub  func(ctx context.Context) (net.Conn, error)
	// nil disables direct paths; port 0 asks for an ephemeral port
	ListenPacket func(ctx context.Context, port uint16) (net.PacketConn, error)
	ListenPort   uint16
	LocalAddrs   func() []netip.Addr
	Lookup       func(ctx context.Context, host string) ([]netip.Addr, error)
	Handler      Handler
	Punch        *punch.Config
}

const (
	maxEarlyPackets = 256
	sweepInterval   = time.Minute
)

type Node struct {
	ctx    context.Context
	cancel context.CancelFunc
	logger logger.ContextLogger
	id     wire.ID
	key    wire.Key
	cert   tls.Certificate
	// one config for every listener: session tickets stay valid across socket rebuilds
	serverTLS  *tls.Config
	egress     atomic.Pointer[netip.Addr]
	lastRebind atomic.Int64
	settling   atomic.Bool
	handler    Handler
	exit       string
	flows      *flowTable
	hub        *hubLink
	byID       atomic.Pointer[map[wire.ID]*peer]

	self   atomic.Pointer[wire.Node]
	routes atomic.Pointer[routeTable]

	early      sync.Mutex
	earlyQueue [][]byte
	mapped     atomic.Bool
	// address and exit ID known from config: send before the netmap
	fastStart bool

	access   sync.Mutex
	netmap   wire.Netmap
	peers    map[wire.ID]*peer
	punch    *puncher
	closed   bool
	wg       sync.WaitGroup
	exitPeer *peer
}

func New(options Options) (*Node, error) {
	if options.ID.IsZero() || options.DialHub == nil || options.Handler == nil {
		return nil, errors.New("lattice: missing ID, hub dialer or handler")
	}
	cert, err := nodeCertificate(wire.NodeKey(options.Key))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(options.Context)
	n := &Node{
		ctx:     ctx,
		cancel:  cancel,
		logger:  options.Logger,
		id:      options.ID,
		key:     options.Key,
		cert:    cert,
		handler: options.Handler,
		exit:    options.ExitNode,
		flows:   newFlowTable(),
		peers:   make(map[wire.ID]*peer),
	}
	n.serverTLS = baseTLS(cert, func(key ed25519.PublicKey) error {
		if n.peerByKey(key) == nil {
			return errors.New("lattice: unknown peer key")
		}
		return nil
	})
	n.self.Store(&wire.Node{ID: options.ID, Address: options.Address})
	if exit, err := wire.ParseID(options.ExitNode); err == nil && exit != options.ID && len(options.Address) > 0 {
		n.fastStart = true
		n.exitPeer = newPeer(n, wire.Peer{
			Node: wire.Node{ID: exit, Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
			Dial: true,
		})
		n.peers[exit] = n.exitPeer
	}
	n.routes.Store(n.buildRoutes())
	byID := maps.Clone(n.peers)
	n.byID.Store(&byID)
	n.hub = newHubLink(n, n, options.DialHub)
	if options.ListenPacket != nil {
		if n.punch, err = newPuncher(n, options); err != nil {
			cancel()
			return nil, err
		}
	}
	return n, nil
}

func (n *Node) Start() error {
	if n.punch != nil {
		if err := n.punch.start(); err != nil {
			return err
		}
	}
	n.goroutine(func() { n.hub.run(n.ctx) })
	n.goroutine(n.sweepLoop)
	if n.punch != nil {
		n.goroutine(n.watchLoop)
	}
	return nil
}

func (n *Node) Close() error {
	n.access.Lock()
	n.closed = true
	peers := n.peers
	n.peers = make(map[wire.ID]*peer)
	n.access.Unlock()
	n.cancel()
	for _, p := range peers {
		p.close()
	}
	if n.punch != nil {
		n.punch.close()
	}
	n.wg.Wait()
	return nil
}

func (n *Node) goroutine(f func()) {
	n.wg.Go(f)
}

// routeSource asks the kernel which local address it would use toward addr. No packet is sent.
func routeSource(addr netip.AddrPort) netip.Addr {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

func (n *Node) noteEgress() {
	if remote := n.hub.remote.Load(); remote != nil {
		n.egress.Store(new(routeSource(*remote)))
	}
}

// NetworkChanged is a hint that routes or addresses may have changed. If our
// way out toward the hub did, everything bound to the old one is dead, and
// waiting for it to time out would cost seconds. A change comes in steps (an
// address goes, a route appears) and the caller may hold later hints back, so
// this keeps looking for a while.
func (n *Node) NetworkChanged() {
	if !n.settling.CompareAndSwap(false, true) {
		return
	}
	defer n.settling.Store(false)
	for deadline := time.Now().Add(egressSettle); time.Now().Before(deadline) && n.ctx.Err() == nil; time.Sleep(egressPoll) {
		remote, last := n.hub.remote.Load(), n.egress.Load()
		if remote == nil || last == nil || routeSource(*remote) == *last {
			continue
		}
		n.logger.Debug("local address toward the hub changed, rebinding")
		n.Rebind()
	}
}

// RebindUnlessRecent rebinds unless a rebind within the window already covered the change.
func (n *Node) RebindUnlessRecent(window time.Duration) {
	if time.Since(time.Unix(0, n.lastRebind.Load())) > window {
		n.Rebind()
	}
}

// Rebind reconnects the hub and re-learns local and reflexive addresses after a network change.
func (n *Node) Rebind() {
	n.lastRebind.Store(time.Now().UnixNano())
	n.noteEgress()
	n.hub.reset()
	if n.punch != nil {
		n.punch.rebind()
	}
}

func (n *Node) Self() wire.Node { return *n.self.Load() }

func (n *Node) Ready() bool { return n.mapped.Load() }

func (n *Node) Routes(addr netip.Addr) bool {
	return n.routes.Load().lookup(addr) != nil
}

func (n *Node) watchLoop() {
	ticker := time.NewTicker(watchInterval)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			for _, p := range *n.byID.Load() {
				p.watch(now)
			}
		case <-n.ctx.Done():
			return
		}
	}
}

func (n *Node) sweepLoop() {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			n.flows.sweep(now)
		case <-n.ctx.Done():
			return
		}
	}
}

func (n *Node) hubNetmap(m wire.Netmap) {
	n.access.Lock()
	if n.closed {
		n.access.Unlock()
		return
	}
	n.netmap = m
	var removed []*peer
	seen := make(map[wire.ID]bool, len(m.Peers))
	for _, info := range m.Peers {
		seen[info.ID] = true
		if p, ok := n.peers[info.ID]; ok {
			p.update(info)
		} else {
			n.peers[info.ID] = newPeer(n, info)
		}
	}
	for id, p := range n.peers {
		if !seen[id] {
			delete(n.peers, id)
			removed = append(removed, p)
		}
	}
	byID := maps.Clone(n.peers)
	n.byID.Store(&byID)
	n.exitPeer = n.resolveExit()
	n.routes.Store(n.buildRoutes())
	self := m.Self
	n.self.Store(&self)
	if n.punch != nil {
		n.punch.netmapUpdated(m, removed)
	}
	exit := n.exitPeer
	n.access.Unlock()

	for _, p := range removed {
		p.close()
	}
	n.handler.SelfUpdated(self)
	if exit != nil {
		exit.touch(time.Now())
	}
	if !n.mapped.Swap(true) {
		n.logger.Info("joined mesh as ", describe(self), " with ", len(m.Peers), " peers")
	}
	n.flushEarly()
}

func describe(node wire.Node) string {
	if node.Name != "" {
		return node.Name
	}
	return node.ID.String()
}

// exit_node is an ID, or a name that is only known once the netmap arrives.
func (n *Node) resolveExit() *peer {
	if n.exit == "" {
		return nil
	}
	id, err := wire.ParseID(n.exit)
	byID := err == nil
	for _, p := range n.peers {
		info := p.info.Load()
		if !info.Dial || byID && info.ID != id || !byID && info.Name != n.exit {
			continue
		}
		if !slices.ContainsFunc(info.Routes, func(r netip.Prefix) bool { return r.Bits() == 0 }) {
			n.logger.Warn("exit node ", n.exit, " advertises no default route")
		}
		if !byID && n.exitPeer != p {
			n.logger.Info("exit node ", n.exit, " is ", info.ID, "; use the ID in exit_node to skip the netmap wait")
		}
		return p
	}
	n.logger.Warn("exit node ", n.exit, " is not a peer this client may dial")
	return nil
}

func (n *Node) buildRoutes() *routeTable {
	var routes []route
	for _, p := range n.peers {
		info := p.info.Load()
		if !info.Dial {
			continue
		}
		for _, address := range info.Address {
			routes = append(routes, route{prefix: address, peer: p})
		}
		for _, prefix := range info.Routes {
			if prefix.Bits() > 0 || p == n.exitPeer {
				routes = append(routes, route{prefix: prefix, peer: p})
			}
		}
	}
	for _, p := range n.peers {
		if info := p.info.Load(); !info.Dial {
			for _, address := range info.Address {
				routes = append(routes, route{prefix: address, peer: p})
			}
		}
	}
	table := newRouteTable(routes)
	return &table
}

func (n *Node) hubRelay(from wire.ID, packet []byte) {
	if p := n.peerByID(from); p != nil {
		now := time.Now()
		p.touch(now)
		n.receive(p, packet, now)
	}
}

func (n *Node) hubEndpoints(from wire.ID, body []byte) {
	if n.punch != nil {
		n.punch.endpoints(from, body, false)
	}
}

func (n *Node) hubConnected() {
	if n.punch != nil {
		n.punch.report(true)
	}
}

func (n *Node) hubSignal(from wire.ID, payload []byte) {
	if n.punch != nil {
		n.punch.signal(from, payload)
	}
}

func (n *Node) peerByKey(key ed25519.PublicKey) *peer {
	n.access.Lock()
	defer n.access.Unlock()
	for _, p := range n.peers {
		if p.info.Load().PublicKey.Equal(key) {
			return p
		}
	}
	return nil
}

func (n *Node) peerByID(id wire.ID) *peer {
	return (*n.byID.Load())[id]
}

// WritePackets routes IP packets from the local stack to peers.
func (n *Node) WritePackets(packets [][]byte) {
	if !n.fastStart && !n.mapped.Load() && n.queueEarly(packets) {
		return
	}
	now := time.Now()
	routes := n.routes.Load()
	for _, packet := range packets {
		flow, ok := parseFlow(packet)
		if !ok {
			continue
		}
		p := routes.lookup(flow.dst.Addr())
		if p == nil {
			continue
		}
		if p.info.Load().Dial {
			n.flows.open(flow, p.id, now)
		} else if !n.flows.replyTo(flow, p.id, now) {
			continue
		}
		p.send(packet, now)
	}
}

// before the first netmap, packets wait so the tunnel looks up immediately.
func (n *Node) queueEarly(packets [][]byte) bool {
	n.early.Lock()
	defer n.early.Unlock()
	if n.mapped.Load() {
		return false
	}
	for _, packet := range packets {
		if len(n.earlyQueue) < maxEarlyPackets {
			n.earlyQueue = append(n.earlyQueue, slices.Clone(packet))
		}
	}
	return true
}

func (n *Node) flushEarly() {
	n.early.Lock()
	queue := n.earlyQueue
	n.earlyQueue = nil
	n.early.Unlock()
	if len(queue) > 0 {
		n.WritePackets(queue)
	}
}

func (n *Node) receive(p *peer, packet []byte, now time.Time) {
	flow, ok := parseFlow(packet)
	if !ok {
		return
	}
	info := p.info.Load()
	src := flow.src.Addr()
	if !containsAddr(info.Address, src) && n.routes.Load().lookup(src) != p {
		return
	}
	self := n.self.Load()
	if dst := flow.dst.Addr(); !containsAddr(self.Address, dst) && !containsAddr(self.Routes, dst) {
		return
	}
	if info.Accept {
		n.flows.open(flow, p.id, now)
	} else if !n.flows.replyTo(flow, p.id, now) {
		return
	}
	n.handler.DeliverPackets([][]byte{packet})
}
