package punch

import (
	"net/netip"
	"slices"
)

type CandidateKind uint8

const (
	KindLocal   CandidateKind = iota + 1
	KindLearned               // from authenticated incoming probe (ICE peer-reflexive)
	KindReflexive
	KindPortMapped
	KindLocalPort // outside IP + local port: guess for manual forward on hard NAT
	KindStatic
	KindPredicted
)

func (k CandidateKind) String() string {
	switch k {
	case KindLocal:
		return "local"
	case KindLearned:
		return "learned"
	case KindReflexive:
		return "reflexive"
	case KindPortMapped:
		return "portmapped"
	case KindLocalPort:
		return "localport"
	case KindStatic:
		return "static"
	case KindPredicted:
		return "predicted"
	default:
		return "unknown"
	}
}

// RFC 8445 5.1.2.2 order; kinds ICE lacks slotted between.
func (k CandidateKind) typePreference() uint32 {
	switch k {
	case KindLocal:
		return 126
	case KindLearned:
		return 110
	case KindPortMapped, KindStatic:
		return 105
	case KindReflexive:
		return 100
	case KindLocalPort:
		return 90
	case KindPredicted:
		return 80
	default:
		return 0
	}
}

type Candidate struct {
	Addr netip.AddrPort
	Kind CandidateKind
}

func (c Candidate) Priority() uint32 {
	local := uint32(32767)
	if c.Addr.Addr().Is6() && !c.Addr.Addr().Is4In6() {
		local = 65535
	}
	return c.Kind.typePreference()<<24 | local<<8 | 255
}

// RFC 8445 6.1.2.3; g controlling side, d controlled.
func PairPriority(g, d uint32) uint64 {
	lo, hi := min(g, d), max(g, d)
	p := uint64(lo)<<32 + 2*uint64(hi)
	if g > d {
		p++
	}
	return p
}

func sortCandidates(candidates []Candidate) []Candidate {
	slices.SortStableFunc(candidates, func(a, b Candidate) int {
		pa, pb := a.Priority(), b.Priority()
		switch {
		case pa > pb:
			return -1
		case pa < pb:
			return 1
		default:
			return 0
		}
	})
	seen := make(map[netip.AddrPort]struct{}, len(candidates))
	out := candidates[:0]
	for _, c := range candidates {
		if !c.Addr.IsValid() || c.Addr.Port() == 0 {
			continue
		}
		if _, ok := seen[c.Addr]; ok {
			continue
		}
		seen[c.Addr] = struct{}{}
		out = append(out, c)
	}
	return out
}
