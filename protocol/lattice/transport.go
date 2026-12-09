package lattice

import (
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

const (
	helloEarlyData   = 2048
	helloEarlyHeader = "Sec-WebSocket-Protocol"
)

// hubTransport lets the hello ride in the WebSocket upgrade request unless the
// user configured early data: one round trip less on every hub connect.
func hubTransport(options option.V2RayTransportOptions) option.V2RayTransportOptions {
	ws := &options.WebsocketOptions
	if options.Type == C.V2RayTransportTypeWebsocket && ws.MaxEarlyData == 0 && ws.EarlyDataHeaderName == "" {
		ws.MaxEarlyData = helloEarlyData
		ws.EarlyDataHeaderName = helloEarlyHeader
	}
	return options
}
