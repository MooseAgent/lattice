package lattice

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-box/transport/lattice/node"
	"github.com/sagernet/sing-box/transport/lattice/session"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const defaultMTU = 1280

var (
	_ adapter.OutboundWithPreferredRoutes = (*ClientEndpoint)(nil)
	_ adapter.FlowOutbound                = (*ClientEndpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*ClientEndpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*ClientEndpoint)(nil)
	_ tun.Handler                         = (*ClientEndpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.LatticeClientEndpointOptions](registry, C.TypeLatticeClient, NewClientEndpoint)
}

type ClientEndpoint struct {
	endpoint.Adapter
	ctx           context.Context
	router        adapter.Router
	logger        log.ContextLogger
	network       adapter.NetworkManager
	dnsRouter     adapter.DNSRouter
	node          *node.Node
	mtu           uint32
	deviceOptions *device.Options
	device        device.Device

	access   sync.Mutex
	started  bool
	address  []netip.Prefix
	addrWait chan struct{}
	// early: rebind on first sign of a network change. see followsRoutes
	early            bool
	defaultInterface atomic.Int64
}

func NewClientEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.LatticeClientEndpointOptions) (adapter.Endpoint, error) {
	id, err := wire.ParseID(options.ID)
	if err != nil {
		return nil, E.Cause(err, "id")
	}
	key, err := wire.ParseKey(options.Key)
	if err != nil {
		return nil, E.Cause(err, "key")
	}
	if options.MTU == 0 {
		options.MTU = defaultMTU
	}
	network := service.FromContext[adapter.NetworkManager](ctx)
	dialCtx := ctx
	early := followsRoutes(network, options.DialerOptions)
	if early {
		dialCtx = untracked(ctx)
	}
	dialHub, err := newHubDialer(dialCtx, logger, options)
	if err != nil {
		return nil, err
	}
	if hubLinkInClear(options) {
		logger.Warn("hub link uses no TLS: relayed packets are sent in clear, and anyone on the path can take the link over")
	}
	e := &ClientEndpoint{
		Adapter:   endpoint.NewAdapterWithDialerOptions(C.TypeLatticeClient, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:       ctx,
		router:    router,
		logger:    logger,
		network:   network,
		early:     early,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		mtu:       options.MTU,
		address:   options.Address,
		addrWait:  make(chan struct{}),
	}
	udpTimeout := time.Duration(options.UDPTimeout)
	if udpTimeout == 0 {
		udpTimeout = C.UDPTimeout
	}
	e.deviceOptions = &device.Options{
		Context:         ctx,
		Logger:          logger,
		Handler:         e,
		UDPTimeout:      udpTimeout,
		ICMPTimeout:     C.ICMPTimeout,
		InterfaceFinder: e.network.InterfaceFinder(),
		NamePrefix:      "lattice",
		MTU:             options.MTU,
		// a packet is sealed or framed where it lies
		PacketFrontHeadroom: max(session.Header, wire.RelayHeadroom),
		PacketRearHeadroom:  session.Tag,
		Configuration:       device.Configuration{MTU: options.MTU, Address: options.Address},
	}
	nodeOptions := node.Options{
		Context:    ctx,
		Logger:     logger,
		ID:         id,
		Key:        key,
		Address:    options.Address,
		ExitNode:   options.ExitNode,
		DialHub:    dialHub,
		ListenPort: options.ListenPort,
		Handler:    e,
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return e.dnsRouter.Lookup(ctx, host, adapter.DNSQueryOptions{})
		},
	}
	if !options.DisableDirect {
		nodeOptions.ListenPacket, err = newUDPListener(dialCtx, options.DialerOptions)
		if err != nil {
			return nil, err
		}
	}
	e.node, err = node.New(nodeOptions)
	if err != nil {
		return nil, err
	}
	return e, nil
}

func (e *ClientEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		e.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(e.ctx)
		d, err := device.New(*e.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(d.Close)
		d.SetPacketWriter(e.writePacketBuffers)
		e.device = d
		e.deviceOptions = nil
		scope.Add(e.node.Close)
	case adapter.StartStatePostStart:
		if len(e.address) > 0 {
			if err := e.startDevice(e.address); err != nil {
				return err
			}
		}
		e.defaultInterface.Store(e.interfaceIndex())
		if monitor := e.network.NetworkMonitor(); e.early && monitor != nil {
			callback := monitor.RegisterCallback(func() { go e.node.NetworkChanged() })
			scope.Add(func() error {
				monitor.UnregisterCallback(callback)
				return nil
			})
		}
		return e.node.Start()
	}
	return nil
}

func (e *ClientEndpoint) startDevice(address []netip.Prefix) error {
	e.access.Lock()
	defer e.access.Unlock()
	if e.started && slices.Equal(e.address, address) {
		return nil
	}
	err := e.device.UpdateConfiguration(device.Configuration{MTU: e.mtu, Address: address})
	if err != nil {
		return E.Cause(err, "configure device")
	}
	if !e.started {
		if err = e.device.Start(); err != nil {
			return E.Cause(err, "start device")
		}
		e.started = true
		close(e.addrWait)
	}
	e.address = address
	return nil
}

func (e *ClientEndpoint) SelfUpdated(self wire.Node) {
	if err := e.startDevice(self.Address); err != nil {
		e.logger.Error("apply the address the hub assigned: ", err)
	}
}

func (e *ClientEndpoint) localAddresses() []netip.Prefix {
	e.access.Lock()
	defer e.access.Unlock()
	return e.address
}

func (e *ClientEndpoint) Headroom() int { return e.device.FrontHeadroom() }

func (e *ClientEndpoint) DeliverPackets(packets []*buf.Buffer) {
	err := e.device.WaitWriteInboundBuffers(packets)
	if err != nil {
		e.logger.Debug("deliver packets to the stack: ", err)
	}
}

func (e *ClientEndpoint) writePacketBuffers(buffers []*buf.Buffer) error {
	e.node.WritePackets(buffers)
	return nil
}

func (e *ClientEndpoint) WritePackets(packets [][]byte) error {
	e.node.WritePackets(common.Map(packets, buf.As))
	return nil
}

func (e *ClientEndpoint) waitReady(ctx context.Context) error {
	select {
	case <-e.addrWait:
		return nil
	default:
	}
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	select {
	case <-e.addrWait:
		return nil
	case <-waitCtx.Done():
		return E.New("no address yet: set address, or wait for the hub to assign one")
	}
}

func (e *ClientEndpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (e *ClientEndpoint) PortAddresses() (netip.Addr, netip.Addr) { return e.device.PortAddresses() }

func (e *ClientEndpoint) PortMTU() uint32 { return e.device.PortMTU() }

func (e *ClientEndpoint) UpstreamPort() any { return e.device }

func (e *ClientEndpoint) AttachReturn(returnPath tun.Return) error {
	return e.device.AttachReturn(returnPath)
}

func (e *ClientEndpoint) DetachReturn(returnPath tun.Return) error {
	return e.device.DetachReturn(returnPath)
}

func (e *ClientEndpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return false
}

func (e *ClientEndpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	return e.node.Routes(address)
}

func (e *ClientEndpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if isLocalAddress(e.localAddresses(), destination.Addr()) {
		return adapter.JudgeHostFlow(e.ctx, e.network, e.logger, network, source, destination)
	}
	return adapter.JudgeFlow(e.router, adapter.InboundContext{Inbound: e.Tag(), InboundType: e.Type()}, network, source, destination, firstPacket)
}

func (e *ClientEndpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(e.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	e.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	e.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (e *ClientEndpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	metadata := e.inboundMetadata(source, &destination)
	e.logger.InfoContext(ctx, "inbound connection from ", source)
	e.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	e.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (e *ClientEndpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	metadata := e.inboundMetadata(source, &destination)
	if metadata.OriginDestination.IsValid() {
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, destination)
	}
	e.logger.InfoContext(ctx, "inbound packet connection from ", source)
	e.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	e.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

// connections to our own mesh address land on loopback, like a host service.
func (e *ClientEndpoint) inboundMetadata(source M.Socksaddr, destination *M.Socksaddr) adapter.InboundContext {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	if isLocalAddress(e.localAddresses(), destination.Addr) {
		metadata.OriginDestination = *destination
		destination.Addr = loopbackAddressFor(destination.Addr)
	}
	metadata.Destination = *destination
	return metadata
}

func (e *ClientEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := e.waitReady(ctx); err != nil {
		return nil, err
	}
	if destination.IsDomain() {
		addresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, e.device, network, destination, addresses)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return e.device.DialContext(ctx, network, destination)
}

func (e *ClientEndpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := e.waitReady(ctx); err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsDomain() {
		addresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, address, err := N.ListenSerial(ctx, e.device, destination, addresses)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return iponly.NewPacketConn(e.logger, packetConn), address, nil
	}
	packetConn, err := e.device.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return iponly.NewPacketConn(e.logger, packetConn), destination.Addr, nil
}

func (e *ClientEndpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, address, err := e.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if address.IsValid() && destination != M.SocksaddrFrom(address, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(address, destination.Port), destination), nil
	}
	return packetConn, nil
}

func isLocalAddress(prefixes []netip.Prefix, address netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Addr() == address })
}

func loopbackAddressFor(address netip.Addr) netip.Addr {
	if address.Is4() {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	return netip.IPv6Loopback()
}
