package lattice

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	boxService "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/lattice/hub"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing-box/transport/v2ray"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var defaultReflectPorts = []uint16{3478, 3479}

func RegisterService(registry *boxService.Registry) {
	boxService.Register[option.LatticeServerServiceOptions](registry, C.TypeLatticeServer, NewServer)
}

type Server struct {
	boxService.Adapter
	ctx       context.Context
	logger    log.ContextLogger
	hub       *hub.Hub
	listener  *listener.Listener
	tlsConfig tls.ServerConfig
	transport adapter.V2RayServerTransport
	reflect   []*listener.Listener
}

func NewServer(ctx context.Context, logger log.ContextLogger, tag string, options option.LatticeServerServiceOptions) (adapter.Service, error) {
	config, reflectListen, err := hubConfig(options)
	if err != nil {
		return nil, err
	}
	h, err := hub.New(config, logger)
	if err != nil {
		return nil, err
	}
	s := &Server{
		Adapter: boxService.NewAdapter(C.TypeLatticeServer, tag),
		ctx:     ctx,
		logger:  logger,
		hub:     h,
	}
	if options.TLS != nil {
		s.tlsConfig, err = tls.NewServerWithOptions(tls.ServerOptions{Context: ctx, Logger: logger, Options: *options.TLS})
		if err != nil {
			return nil, err
		}
	}
	if options.Transport != nil {
		s.transport, err = v2ray.NewServerTransport(ctx, logger, *options.Transport, s.tlsConfig, (*transportHandler)(s))
		if err != nil {
			return nil, E.Cause(err, "create server transport: ", options.Transport.Type)
		}
	}
	s.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           []string{N.NetworkTCP},
		Listen:            options.ListenOptions,
		ConnectionHandler: s,
	})
	for _, listen := range reflectListen {
		s.reflect = append(s.reflect, listener.New(listener.Options{
			Context: ctx,
			Logger:  logger,
			Network: []string{N.NetworkUDP},
			Listen:  listen,
		}))
	}
	return s, nil
}

func hubConfig(options option.LatticeServerServiceOptions) (hub.Config, []option.ListenOptions, error) {
	master, err := wire.ParseKey(options.MasterKey)
	if err != nil {
		return hub.Config{}, nil, E.Cause(err, "master_key")
	}
	config := hub.Config{Master: master, Clients: make(map[wire.ID]hub.Client, len(options.Clients))}
	for text, c := range options.Clients {
		id, err := wire.ParseID(text)
		if err != nil {
			return hub.Config{}, nil, E.Cause(err, "clients[", text, "]")
		}
		config.Clients[id] = hub.Client{Name: c.Name, Address: c.Address, Tags: c.Tags, Routes: c.Routes, Disabled: c.Disabled}
	}
	for _, rule := range options.ACL {
		config.ACL = append(config.ACL, hub.Rule{From: rule.From, To: rule.To})
	}
	if options.Reflect == nil {
		return config, nil, nil
	}
	ports := options.Reflect.ListenPort
	if len(ports) == 0 {
		ports = defaultReflectPorts
	}
	var listens []option.ListenOptions
	for _, port := range ports {
		listens = append(listens, option.ListenOptions{Listen: options.Reflect.Listen, ListenPort: port})
		for _, addr := range options.Reflect.Advertise {
			config.Reflectors = append(config.Reflectors, netip.AddrPortFrom(addr, port))
		}
	}
	if len(config.Reflectors) == 0 {
		return hub.Config{}, nil, E.New("reflect: missing advertise address")
	}
	return config, listens, nil
}

func (s *Server) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	scope.Add(func() error { s.hub.Close(); return nil })
	if s.tlsConfig != nil {
		if err := s.tlsConfig.Start(); err != nil {
			return err
		}
		scope.Add(s.tlsConfig.Close)
	}
	for _, l := range s.reflect {
		conn, err := l.ListenUDP()
		if err != nil {
			return E.Cause(err, "listen reflect")
		}
		scope.Add(l.Close)
		go s.serveReflect(conn)
	}
	if s.transport == nil {
		scope.Add(s.listener.Close)
		return s.listener.Start()
	}
	scope.Add(s.transport.Close)
	scope.Add(s.listener.Close)
	tcpListener, err := s.listener.ListenTCP()
	if err != nil {
		return err
	}
	go func() {
		if err := s.transport.Serve(tcpListener); err != nil && !E.IsClosed(err) {
			s.logger.Error("transport serve error: ", err)
		}
	}()
	return nil
}

func (s *Server) serveReflect(conn net.PacketConn) {
	buffer := make([]byte, wire.ReflectRequestLen+1)
	for {
		n, addr, err := conn.ReadFrom(buffer)
		if err != nil {
			return
		}
		source := M.SocksaddrFromNet(addr).Unwrap().AddrPort()
		if reply := s.hub.HandleReflect(buffer[:n], source, time.Now()); reply != nil {
			conn.WriteTo(reply, addr)
		}
	}
}

func (s *Server) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if s.tlsConfig != nil && s.transport == nil {
		tlsConn, err := tls.ServerHandshake(ctx, conn, s.tlsConfig)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			s.logger.DebugContext(ctx, E.Cause(err, "TLS handshake from ", metadata.Source))
			return
		}
		conn = tlsConn
	}
	s.serve(ctx, conn, metadata.Source, onClose)
}

func (s *Server) serve(ctx context.Context, conn net.Conn, source M.Socksaddr, onClose N.CloseHandlerFunc) {
	err := s.hub.Serve(ctx, conn)
	if err != nil && !E.IsClosedOrCanceled(err) {
		s.logger.DebugContext(ctx, E.Cause(err, "client session from ", source))
	}
	if onClose != nil {
		onClose(err)
	}
}

type transportHandler Server

func (h *transportHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	(*Server)(h).serve(ctx, conn, source, onClose)
}
