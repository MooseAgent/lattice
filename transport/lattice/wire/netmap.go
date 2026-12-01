package wire

import (
	"crypto/ed25519"
	"net/netip"
)

type Node struct {
	ID      ID             `json:"id"`
	Name    string         `json:"name,omitempty"`
	Address []netip.Prefix `json:"address"`
	Routes  []netip.Prefix `json:"routes,omitempty"`
}

type Peer struct {
	Node
	PublicKey ed25519.PublicKey `json:"public_key"`
	PairKey   Key               `json:"pair_key"`
	// Dial: self may open flows to peer. Accept: peer may open flows to self.
	Dial   bool `json:"dial,omitempty"`
	Accept bool `json:"accept,omitempty"`
}

type Netmap struct {
	Self       Node             `json:"self"`
	Peers      []Peer           `json:"peers"`
	MeshKey    Key              `json:"mesh_key"`
	Reflectors []netip.AddrPort `json:"reflectors,omitempty"`
}
