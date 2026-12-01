package lattice

import (
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func TestHubLinkInClear(t *testing.T) {
	endpoint := func(server string, tls bool, transport string) option.LatticeClientEndpointOptions {
		o := option.LatticeClientEndpointOptions{ServerOptions: option.ServerOptions{Server: server, ServerPort: 443}}
		if tls {
			o.TLS = &option.OutboundTLSOptions{Enabled: true}
		}
		if transport != "" {
			o.Transport = &option.V2RayTransportOptions{Type: transport}
		}
		return o
	}
	cases := []struct {
		name    string
		options option.LatticeClientEndpointOptions
		warn    bool
	}{
		{"plain TCP", endpoint("hub.example.com", false, ""), true},
		{"plain WebSocket", endpoint("203.0.113.1", false, C.V2RayTransportTypeWebsocket), true},
		{"TLS", endpoint("hub.example.com", true, C.V2RayTransportTypeWebsocket), false},
		{"QUIC transport", endpoint("hub.example.com", false, C.V2RayTransportTypeQUIC), false},
		{"loopback IP", endpoint("127.0.0.1", false, ""), false},
		{"localhost", endpoint("localhost", false, ""), false},
	}
	for _, c := range cases {
		if got := hubLinkInClear(c.options); got != c.warn {
			t.Errorf("%s: warn=%v", c.name, got)
		}
	}
}
