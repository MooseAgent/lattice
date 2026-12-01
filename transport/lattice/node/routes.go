package node

import (
	"cmp"
	"net/netip"
	"slices"
)

type route struct {
	prefix netip.Prefix
	peer   *peer
}

type routeTable []route

func newRouteTable(routes []route) routeTable {
	slices.SortStableFunc(routes, func(a, b route) int { return cmp.Compare(b.prefix.Bits(), a.prefix.Bits()) })
	return routes
}

func (t routeTable) lookup(addr netip.Addr) *peer {
	addr = addr.Unmap()
	for _, r := range t {
		if r.prefix.Contains(addr) {
			return r.peer
		}
	}
	return nil
}

func containsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}
