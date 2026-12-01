package node

import (
	"slices"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const reportDelay = 200 * time.Millisecond

type endpointReport struct {
	candidates []punch.Candidate
	profile    punch.Profile
}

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
	current := endpointReport{candidates: pu.agent.Candidates(), profile: pu.agent.Profile()}
	last := pu.reported
	if !force && slices.Equal(current.candidates, last.candidates) && current.profile == last.profile {
		pu.access.Unlock()
		return
	}
	pu.reported = current
	pu.access.Unlock()
	if body, err := wire.EncodeEndpoints(current.candidates, current.profile, time.Now()); err == nil {
		pu.node.hub.sendEndpoints(body)
	}
}

func (pu *puncher) endpoints(from wire.ID, body []byte) {
	candidates, profile, err := wire.DecodeEndpoints(body, time.Now())
	if err != nil {
		pu.node.logger.Debug("bad endpoints from ", from, ": ", err)
		return
	}
	pu.access.Lock()
	defer pu.access.Unlock()
	if p := pu.byShort[from.Short()]; !pu.closed && p != nil && p.id == from {
		pu.agent.SetRemote(from.Short(), candidates, profile)
		pu.scheduleLocked()
	}
}
