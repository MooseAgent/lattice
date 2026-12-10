package lattice

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2ray"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

const (
	helloEarlyData   = 2048
	helloEarlyHeader = "Sec-WebSocket-Protocol"
)

// hello rides in the WebSocket upgrade request, unless the user set early
// data: one round trip less per hub connect.
func hubTransport(options option.V2RayTransportOptions) option.V2RayTransportOptions {
	ws := &options.WebsocketOptions
	if options.Type == C.V2RayTransportTypeWebsocket && ws.MaxEarlyData == 0 && ws.EarlyDataHeaderName == "" {
		ws.MaxEarlyData = helloEarlyData
		ws.EarlyDataHeaderName = helloEarlyHeader
	}
	return options
}

func newHubDialer(ctx context.Context, logger log.ContextLogger, options option.LatticeClientEndpointOptions) (func(context.Context) (net.Conn, error), error) {
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   options.ServerIsDomain(),
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	server := options.ServerOptions.Build()
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        common.PtrValueOrDefault(options.TLS),
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, err
	}
	if options.Transport != nil {
		transport, err := v2ray.NewClientTransport(ctx, outboundDialer, server, hubTransport(*options.Transport), tlsConfig)
		if err != nil {
			return nil, E.Cause(err, "create client transport: ", options.Transport.Type)
		}
		return transport.DialContext, nil
	}
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := outboundDialer.DialContext(ctx, N.NetworkTCP, server)
		if err != nil || tlsConfig == nil {
			return conn, err
		}
		tlsConn, err := tls.ClientHandshake(ctx, conn, tlsConfig)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}, nil
}

func hubLinkInClear(options option.LatticeClientEndpointOptions) bool {
	if options.TLS != nil && options.TLS.Enabled || options.Transport != nil && options.Transport.Type == C.V2RayTransportTypeQUIC {
		return false
	}
	server := options.ServerOptions.Build()
	if server.IsDomain() {
		return server.Fqdn != "localhost"
	}
	return !server.Addr.IsLoopback()
}
