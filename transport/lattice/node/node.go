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
	E "github.com/sagernet/sing/common/exceptions"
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
	Handler      Handler
	Punch        *punch.Config
}

const (
	maxEarlyPackets = 256
	sweepInterval   = time.Minute
)

type Node struct {
	ctx     context.Context
	cancel  context.CancelFunc
	logger  logger.ContextLogger
	id      wire.ID
	key     wire.Key
	cert    tls.Certificate
	handler Handler
	exit    string
	flows   *flowTable
	hub     *hubLink

	relay          *relayConn
	relayTransport *quic.Transport

	self   atomic.Pointer[wire.Node]
	routes atomic.Pointer[routeTable]

	early      sync.Mutex
	earlyQueue [][]byte
	mapped     atomic.Bool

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
	n.self.Store(&wire.Node{ID: options.ID, Address: options.Address})
	n.routes.Store(&routeTable{})
	n.hub = newHubLink(n, n, options.DialHub)
	n.relay = newRelayConn(options.ID, n.hub.sendRelay)
	n.relayTransport = &quic.Transport{Conn: n.relay}
	if options.ListenPacket != nil {
		config := punch.DefaultConfig()
		if options.Punch != nil {
			config = *options.Punch
		}
		n.punch, err = newPuncher(n, config, options.ListenPacket, options.ListenPort, options.LocalAddrs)
		if err != nil {
			cancel()
			return nil, err
		}
	}
	return n, nil
}

func (n *Node) Start() error {
	listener, err := n.relayTransport.Listen(n.serverTLS(n.verifyRelayClient), quicConfig(true))
	if err != nil {
		return E.Cause(err, "listen relay")
	}
	n.accept(listener, relayPath, 0)
	if n.punch != nil {
		if err = n.punch.start(); err != nil {
			return err
		}
	}
	n.goroutine(func() { n.hub.run(n.ctx) })
	n.goroutine(n.sweepLoop)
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
	n.relayTransport.Close()
	n.relay.Close()
	n.wg.Wait()
	return nil
}

func (n *Node) goroutine(f func()) {
	n.wg.Go(f)
}

// Rebind reconnects the hub and re-learns local and reflexive addresses after a network change.
func (n *Node) Rebind() {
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

func (n *Node) resolveExit() *peer {
	if n.exit == "" {
		return nil
	}
	for _, p := range n.peers {
		info := p.info.Load()
		if info.Dial && (info.Name == n.exit || info.ID.String() == n.exit) {
			if !slices.ContainsFunc(info.Routes, func(r netip.Prefix) bool { return r.Bits() == 0 }) {
				n.logger.Warn("exit node ", n.exit, " advertises no default route")
			}
			return p
		}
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

func (n *Node) hubRelay(from wire.ID, payload []byte) {
	n.relay.deliver(from, payload)
}

func (n *Node) hubSignal(from wire.ID, envelope wire.SignalEnvelope) {
	if n.punch != nil {
		n.punch.signal(from, envelope)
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
	n.access.Lock()
	defer n.access.Unlock()
	return n.peers[id]
}

// WritePackets routes IP packets from the local stack to peers.
func (n *Node) WritePackets(packets [][]byte) {
	if !n.mapped.Load() && n.queueEarly(packets) {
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
