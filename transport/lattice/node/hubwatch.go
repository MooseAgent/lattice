package node

import (
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	hubSilenceMin   = time.Second
	hubStandbyMin   = 400 * time.Millisecond
	hubProbeMin     = 100 * time.Millisecond
	hubWatchdogTick = 100 * time.Millisecond
)

// abort closes the socket first, the layers above it after. A WebSocket conn
// takes no deadlines and writes a close frame first, which waits behind a
// stalled write on a dead path.
func abort(conn net.Conn) {
	var layers []io.Closer
	for layer := any(conn); layer != nil; {
		if closer, ok := layer.(io.Closer); ok {
			layers = append(layers, closer)
		}
		upstream, ok := layer.(interface{ Upstream() any })
		if !ok {
			break
		}
		layer = upstream.Upstream()
	}
	layers[len(layers)-1].Close()
	go func() {
		for _, layer := range slices.Backward(layers[:len(layers)-1]) {
			layer.Close()
		}
	}()
}

func (h *hubLink) RTT() time.Duration { return time.Duration(h.rtt.Load()) }

// smoothed RTT and variation, as TCP keeps them (RFC 6298)
func (h *hubLink) sampleRTT(sample time.Duration) {
	srtt, rttVar := time.Duration(h.rtt.Load()), time.Duration(h.rttVar.Load())
	if srtt == 0 {
		srtt, rttVar = sample, sample/2
	} else {
		rttVar = (3*rttVar + (srtt - sample).Abs()) / 4
		srtt = (7*srtt + sample) / 8
	}
	h.rtt.Store(int64(srtt))
	h.rttVar.Store(int64(rttVar))
}

func (h *hubLink) rto() time.Duration {
	return h.RTT() + 4*time.Duration(h.rttVar.Load())
}

// standby: second connection prepared while the first is silent.
type standby struct {
	access sync.Mutex
	busy   bool
	over   bool
	conn   net.Conn
	done   sync.WaitGroup
}

func (s *standby) start(prepare func()) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.busy || s.over {
		return
	}
	s.busy = true
	s.done.Go(func() {
		prepare()
		s.access.Lock()
		s.busy = false
		s.access.Unlock()
	})
}

// end stops preparation and returns the connection that took over, if one did.
func (s *standby) end() net.Conn {
	s.access.Lock()
	s.over = true
	s.access.Unlock()
	s.done.Wait()
	return s.conn
}

// prepare connects again. If the old connection is still silent by then, the
// new one sends the hello and takes over.
func (h *hubLink) prepare(ctx context.Context, s *standby, old net.Conn, owing int64) {
	probed := time.Now()
	conn, err := h.open(ctx)
	if err != nil {
		return
	}
	// on a fast path the dial beats the pong: give the ping its time
	select {
	case <-time.After(time.Until(probed.Add(max(hubProbeMin, h.rto())))):
	case <-ctx.Done():
	}
	s.access.Lock()
	_, still := h.owed.age(time.Now())
	stale := s.over || still != owing
	s.access.Unlock()
	if stale || h.hello(conn) != nil {
		abort(conn)
		return
	}
	s.access.Lock()
	s.conn = conn
	s.access.Unlock()
	abort(old)
}

// watchdog catches a path that died with no error. Sent but silent for a short
// budget: ping, and prepare a standby, which is cheap since the old connection
// stays in use. Silent for two long budgets: close.
func (h *hubLink) watchdog(ctx context.Context, conn net.Conn, spare *standby) {
	tick := time.NewTicker(hubWatchdogTick)
	defer tick.Stop()
	var probed int64
	pinged := time.Now()
	for {
		var now time.Time
		select {
		case now = <-tick.C:
		case <-ctx.Done():
			return
		}
		if now.Sub(pinged) >= hubPingInterval {
			pinged = now
			h.sendPing()
		}
		silent, owing := h.owed.age(now)
		if owing == 0 {
			continue
		}
		if silent > 2*max(hubSilenceMin, h.rto()) {
			h.node.logger.Warn("hub silent for ", silent.Round(time.Millisecond), ", reconnecting")
			abort(conn)
			return
		}
		if silent > max(hubStandbyMin, h.rto()) && probed != owing {
			probed, pinged = owing, now
			h.sendPing()
			// a hub that never answered would only be asked again, for ever
			if h.heard.Load() {
				spare.start(func() { h.prepare(ctx, spare, conn, owing) })
			}
		}
	}
}
