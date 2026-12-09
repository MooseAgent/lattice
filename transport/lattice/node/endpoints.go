package node

import (
	"maps"
	"slices"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const reportDelay = 200 * time.Millisecond

// reportSoonLocked coalesces local endpoint changes into one hub update.
func (pu *puncher) reportSoonLocked() {
	if pu.reportPending || pu.closed {
		return
	}
	pu.reportPending = true
	time.AfterFunc(reportDelay, func() { pu.report(false) })
}

// report sends our candidates and NAT profile to the hub, which caches them for peers.
func (pu *puncher) report(force bool) {
	pu.access.Lock()
	pu.reportPending = false
	if pu.closed {
		pu.access.Unlock()
		return
	}
	current := wire.Endpoints{Candidates: pu.agent.Candidates(), Profile: pu.agent.Profile(), Epoch: pu.epoch}
	last := pu.reported
	if !force && slices.Equal(current.Candidates, last.Candidates) && current.Profile == last.Profile && current.Epoch == last.Epoch {
		pu.access.Unlock()
		return
	}
	body, err := wire.EncodeEndpoints(current, time.Now())
	if err != nil {
		pu.access.Unlock()
		return
	}
	pu.reported, pu.reportBody = current, body
	peers := slices.Collect(maps.Values(pu.byShort))
	pu.access.Unlock()
	pu.node.hub.sendEndpoints(body)
	for _, p := range peers {
		p.tell(body)
	}
}

func (pu *puncher) lastReport() []byte {
	pu.access.Lock()
	defer pu.access.Unlock()
	return pu.reportBody
}

// inTunnel: the report came over the direct tunnel, which proves that path
// whatever the epoch says.
func (pu *puncher) endpoints(from wire.ID, body []byte, inTunnel bool) {
	e, err := wire.DecodeEndpoints(body, time.Now())
	if err != nil {
		pu.node.logger.Debug("bad endpoints from ", from, ": ", err)
		return
	}
	pu.access.Lock()
	defer pu.access.Unlock()
	if p := pu.byShort[from.Short()]; !pu.closed && p != nil && p.id == from {
		pu.setRemoteLocked(from.Short(), e, inTunnel)
		pu.scheduleLocked()
	}
}
