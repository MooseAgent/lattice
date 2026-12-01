package wire

import (
	"crypto/ed25519"
	"encoding/json"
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
	Endpoints json.RawMessage   `json:"endpoints,omitempty"`
	// Dial: self may open flows to peer. Accept: peer may open flows to self.
	Dial   bool `json:"dial,omitempty"`
	Accept bool `json:"accept,omitempty"`
}

type Netmap struct {
	Self  Node   `json:"self"`
	Peers []Peer `json:"peers"`
	// public STUN servers as host:port; empty means the client defaults
	STUN []string `json:"stun,omitempty"`
}
