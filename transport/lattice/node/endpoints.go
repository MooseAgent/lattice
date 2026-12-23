package node

import (
	"context"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const (
	reportDelay      = 200 * time.Millisecond
	reportDelayFirst = 10 * time.Millisecond
	controlTimeout   = 5 * time.Second
)

// reportSoonLocked coalesces local endpoint changes into one hub update.
func (pu *puncher) reportSoonLocked() {
	if pu.reportPending || pu.closed {
		return
	}
	pu.reportPending = true
	delay := reportDelay
	if !slices.ContainsFunc(pu.reported.Candidates, func(c punch.Candidate) bool { return c.Kind == punch.KindReflexive }) {
		// peers cannot punch before they know our public address
		delay = reportDelayFirst
	}
	time.AfterFunc(delay, func() { pu.report(false) })
}

// report: candidates, NAT profile and epoch go to the hub, which caches them,
// and to each peer over its tunnel, which works without the hub.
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

func (pu *puncher) endpoints(from wire.ID, body []byte, inTunnel bool) {
	e, err := wire.DecodeEndpoints(body, time.Now())
	if err != nil {
		pu.node.logger.Debug("ignored endpoint report from ", from, ": ", err)
		return
	}
	pu.access.Lock()
	defer pu.access.Unlock()
	if p := pu.byShort[from.Short()]; !pu.closed && p != nil && p.id == from {
		pu.setRemoteLocked(from.Short(), e, inTunnel)
		pu.scheduleLocked()
	}
}

// An epoch names one generation of the peer's sockets. A report that came
// through the tunnel proves the tunnel runs on that generation. A newer epoch
// from the hub alone means the peer moved and has not redialed us yet.
func (pu *puncher) setRemoteLocked(short uint32, e wire.Endpoints, inTunnel bool) {
	last := pu.remotes[short]
	if e.Epoch == 0 {
		e.Epoch = last.Epoch
	} else if e.Epoch < last.Epoch {
		return
	}
	pu.remotes[short] = e
	pu.agent.SetRemote(short, e.Candidates, e.Profile)
	if inTunnel {
		pu.proven[short] = e.Epoch
	} else if e.Epoch > pu.proven[short] {
		pu.agent.Distrust(short, time.Now())
		if p := pu.byShort[short]; p != nil {
			p.doubt()
		}
	}
}

func (p *peer) tell(endpoints []byte) {
	if t := p.direct.Load(); t != nil && len(endpoints) > 0 {
		t.report(p.node, endpoints)
	}
}

// report sends our endpoints on a stream of their own.
func (t *tunnel) report(n *Node, endpoints []byte) {
	n.goroutine(func() {
		ctx, cancel := context.WithTimeout(n.ctx, controlTimeout)
		defer cancel()
		stream, err := t.conn.OpenUniStreamSync(ctx)
		if err != nil {
			return
		}
		stream.SetWriteDeadline(time.Now().Add(controlTimeout))
		stream.Write(endpoints)
		stream.Close()
	})
}

func (p *peer) readReport(stream *quic.ReceiveStream) {
	stream.SetReadDeadline(time.Now().Add(controlTimeout))
	body, err := io.ReadAll(io.LimitReader(stream, wire.MaxEndpointsSize+1))
	stream.CancelRead(0)
	if err == nil && len(body) > 0 && len(body) <= wire.MaxEndpointsSize {
		p.node.punch.endpoints(p.id, body, true)
	}
}

// controlLoop ends with the connection. The tunnel ends with it, unless our
// own move closed it: then the session waits for the redial.
func (p *peer) controlLoop(t *tunnel) {
	for {
		stream, err := t.conn.AcceptUniStream(p.node.ctx)
		if err != nil {
			if t.stranded.Load() == 0 {
				p.drop(t)
			}
			return
		}
		p.readReport(stream)
	}
}
