package hub

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
)

type Client struct {
	Name     string
	Address  []netip.Prefix
	Tags     []string
	Routes   []netip.Prefix
	Disabled bool
}

// Rule lets clients tagged From open flows to clients tagged To; "*" matches all.
type Rule struct {
	From []string
	To   []string
}

const AnyTag = "*"

type Config struct {
	Master  wire.Key
	Clients map[wire.ID]Client
	ACL     []Rule
	STUN    []string
	// tests only: hold back the first netmap to exercise clients that start without it
	NetmapDelay time.Duration
}

type registry struct {
	clients map[wire.ID]Client
	keys    map[wire.ID]wire.Key
	dial    map[wire.ID]map[wire.ID]bool
}

func compile(c Config) (*registry, error) {
	r := &registry{
		clients: make(map[wire.ID]Client, len(c.Clients)),
		keys:    make(map[wire.ID]wire.Key, len(c.Clients)),
		dial:    make(map[wire.ID]map[wire.ID]bool),
	}
	shorts := make(map[uint32]wire.ID)
	owners := make(map[netip.Addr]wire.ID)
	for id, client := range c.Clients {
		if id.IsZero() {
			return nil, errors.New("client ID is all zeros")
		}
		if other, ok := shorts[id.Short()]; ok {
			return nil, fmt.Errorf("clients %s and %s share a 32-bit prefix; issue a new ID", id, other)
		}
		shorts[id.Short()] = id
		if _, err := wire.ParseID(client.Name); err == nil {
			return nil, fmt.Errorf("client %s: name %q has the form of an ID", id, client.Name)
		}
		if len(client.Address) == 0 {
			return nil, fmt.Errorf("client %s: missing address", id)
		}
		for _, prefix := range client.Address {
			if !prefix.IsValid() || prefix.Bits() != prefix.Addr().BitLen() {
				return nil, fmt.Errorf("client %s: address %s must be one host, /32 or /128", id, prefix)
			}
			if other, ok := owners[prefix.Addr()]; ok {
				return nil, fmt.Errorf("clients %s and %s share address %s", id, other, prefix.Addr())
			}
			owners[prefix.Addr()] = id
		}
		for _, route := range client.Routes {
			if !route.IsValid() || route.Masked() != route {
				return nil, fmt.Errorf("client %s: route %s is not a prefix with zero host bits", id, route)
			}
		}
		r.clients[id] = client
		r.keys[id] = wire.ClientKey(c.Master, id)
	}
	for i, rule := range c.ACL {
		if len(rule.From) == 0 || len(rule.To) == 0 {
			return nil, fmt.Errorf("acl[%d]: from and to must each name a tag", i)
		}
	}
	for a, ca := range r.clients {
		for b, cb := range r.clients {
			if a == b || ca.Disabled || cb.Disabled {
				continue
			}
			if slices.ContainsFunc(c.ACL, func(rule Rule) bool { return matches(rule.From, ca.Tags) && matches(rule.To, cb.Tags) }) {
				if r.dial[a] == nil {
					r.dial[a] = make(map[wire.ID]bool)
				}
				r.dial[a][b] = true
			}
		}
	}
	return r, nil
}

func matches(ruleTags, clientTags []string) bool {
	return slices.ContainsFunc(ruleTags, func(tag string) bool {
		return tag == AnyTag || slices.Contains(clientTags, tag)
	})
}

func (r *registry) related(a, b wire.ID) bool { return r.dial[a][b] || r.dial[b][a] }

func (r *registry) key(id wire.ID) (wire.Key, bool) {
	k, ok := r.keys[id]
	return k, ok
}

func (r *registry) netmap(master wire.Key, self wire.ID, stun []string, endpoints map[wire.ID]json.RawMessage) wire.Netmap {
	c := r.clients[self]
	m := wire.Netmap{
		Self:  wire.Node{ID: self, Name: c.Name, Address: c.Address, Routes: c.Routes},
		STUN:  stun,
		Peers: []wire.Peer{},
	}
	for id, peer := range r.clients {
		if !r.related(self, id) {
			continue
		}
		m.Peers = append(m.Peers, wire.Peer{
			Node:      wire.Node{ID: id, Name: peer.Name, Address: peer.Address, Routes: peer.Routes},
			PublicKey: wire.NodePublicKey(master, id),
			Endpoints: endpoints[id],
			Dial:      r.dial[self][id],
			Accept:    r.dial[id][self],
		})
	}
	slices.SortFunc(m.Peers, func(a, b wire.Peer) int { return a.ID.Compare(b.ID) })
	return m
}
