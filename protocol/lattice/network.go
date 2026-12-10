package lattice

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

// sing-box reports a new default interface about a second after the change,
// and closes every tracked connection when it does.
const (
	interfaceSettle  = 2 * time.Second
	unknownInterface = -1
)

// followsRoutes: no socket is pinned to an interface, so the routing table alone
// decides where they go and a change shows at once as a new source address.
// Then the node can rebind right away instead of waiting for sing-box.
func followsRoutes(network adapter.NetworkManager, options option.DialerOptions) bool {
	return !network.AutoDetectInterface() && options.BindInterface == "" && network.DefaultOptions().BindInterface == ""
}

// untracked hides the connection manager from dialers built with the context.
// The node replaces its own sockets on a change; sing-box closing them again
// a second later would cut the hub link and every tunnel a second time.
func untracked(ctx context.Context) context.Context {
	ctx = service.ExtendContext(ctx)
	return service.ContextWith[adapter.ConnectionManager](ctx, nil)
}
