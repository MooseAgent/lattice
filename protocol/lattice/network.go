package lattice

import (
	"context"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// sing-box reports a new default interface about 1 s after the change, and
// closes every tracked connection when it does.
const (
	interfaceSettle  = 2 * time.Second
	unknownInterface = -1
)

// followsRoutes: no socket pinned to an interface. routes alone decide, a
// change shows at once as a new source address, and the node can rebind
// without waiting for sing-box.
func followsRoutes(network adapter.NetworkManager, options option.DialerOptions) bool {
	return !network.AutoDetectInterface() && options.BindInterface == "" && network.DefaultOptions().BindInterface == ""
}

// untracked hides the connection manager from dialers built with ctx. the
// node replaces its own sockets on a change; sing-box closing the new ones
// 1 s later would cut everything again.
func untracked(ctx context.Context) context.Context {
	ctx = service.ExtendContext(ctx)
	return service.ContextWith[adapter.ConnectionManager](ctx, nil)
}

// direct sockets bypass detour: hole punching needs real UDP.
func newUDPListener(ctx context.Context, options option.DialerOptions) (func(context.Context, uint16) (net.PacketConn, error), error) {
	options.Detour = option.OutboundReference{}
	ephemeral, err := dialer.NewDefault(ctx, options)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, port uint16) (net.PacketConn, error) {
		if port == 0 {
			return ephemeral.ListenPacket(ctx, M.Socksaddr{})
		}
		bound := options
		bound.UDPBindPort = port
		d, err := dialer.NewDefault(ctx, bound)
		if err != nil {
			return nil, err
		}
		return d.ListenPacket(ctx, M.Socksaddr{})
	}, nil
}

func (e *ClientEndpoint) InterfaceUpdated(ctx context.Context) {
	if !e.early {
		e.node.Rebind()
		return
	}
	index := e.interfaceIndex()
	if last := e.defaultInterface.Swap(index); last != index && last != unknownInterface {
		e.node.RebindUnlessRecent(interfaceSettle)
	} else {
		// same interface: the node's own checks decide
		go e.node.NetworkChanged()
	}
}

func (e *ClientEndpoint) interfaceIndex() int64 {
	if monitor := e.network.InterfaceMonitor(); monitor != nil {
		if defaultInterface := monitor.DefaultInterface(); defaultInterface != nil {
			return int64(defaultInterface.Index)
		}
	}
	return unknownInterface
}
