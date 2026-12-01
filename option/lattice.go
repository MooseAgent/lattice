package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

type LatticeServerServiceOptions struct {
	ListenOptions
	InboundTLSOptionsContainer
	Transport *V2RayTransportOptions   `json:"transport,omitempty"`
	MasterKey string                   `json:"master_key"`
	Clients   map[string]LatticeClient `json:"clients,omitempty"`
	ACL       []LatticeACLRule         `json:"acl,omitempty"`
	Reflect   *LatticeReflectOptions   `json:"reflect,omitempty"`
}

type LatticeClient struct {
	Name     string                           `json:"name,omitempty"`
	Address  badoption.Listable[netip.Prefix] `json:"address"`
	Tags     badoption.Listable[string]       `json:"tags,omitempty"`
	Routes   badoption.Listable[netip.Prefix] `json:"routes,omitempty"`
	Disabled bool                             `json:"disabled,omitempty"`
}

type LatticeACLRule struct {
	From badoption.Listable[string] `json:"from"`
	To   badoption.Listable[string] `json:"to"`
}

type LatticeReflectOptions struct {
	Listen     *badoption.Addr                `json:"listen,omitempty"`
	ListenPort badoption.Listable[uint16]     `json:"listen_port,omitempty"`
	Advertise  badoption.Listable[netip.Addr] `json:"advertise"`
}

type LatticeClientEndpointOptions struct {
	DialerOptions
	ServerOptions
	OutboundTLSOptionsContainer
	Transport     *V2RayTransportOptions           `json:"transport,omitempty"`
	ID            string                           `json:"id"`
	Key           string                           `json:"key"`
	Address       badoption.Listable[netip.Prefix] `json:"address,omitempty"`
	ExitNode      string                           `json:"exit_node,omitempty"`
	ListenPort    uint16                           `json:"listen_port,omitempty"`
	DisableDirect bool                             `json:"disable_direct,omitempty"`
	MTU           uint32                           `json:"mtu,omitempty"`
	UDPTimeout    badoption.Duration               `json:"udp_timeout,omitempty"`
}
