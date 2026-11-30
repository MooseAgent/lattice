package punch

import (
	"net/netip"
	"time"
)

type pathQuality struct {
	socket SocketID
	addr   netip.AddrPort
	rtt    time.Duration
}

func (p pathQuality) valid() bool { return p.addr.IsValid() }

func addressBonus(addr netip.Addr) int {
	addr = addr.Unmap()
	switch {
	case addr.IsLoopback():
		return 50
	case addr.IsLinkLocalUnicast():
		return 30
	case addr.IsPrivate():
		return 20
	case addr.Is6():
		return 10
	default:
		return 0
	}
}

func betterPath(candidate, current pathQuality) bool {
	if !current.valid() {
		return candidate.valid()
	}
	if !candidate.valid() || candidate.addr == current.addr && candidate.socket == current.socket {
		return false
	}
	candidateScore := addressBonus(candidate.addr.Addr())
	currentScore := addressBonus(current.addr.Addr())
	switch {
	case candidate.rtt < current.rtt && current.rtt > 0:
		candidateScore += int((current.rtt - candidate.rtt) * 100 / current.rtt)
	case current.rtt < candidate.rtt && candidate.rtt > 0:
		currentScore += int((candidate.rtt - current.rtt) * 100 / candidate.rtt)
	}
	return candidateScore-currentScore > 1 // lead >1 point: no flapping between near-equal paths
}
