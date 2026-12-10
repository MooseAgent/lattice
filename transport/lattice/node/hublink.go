package node

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	hubPingInterval  = 10 * time.Second
	hubReadTimeout   = 4 * hubPingInterval
	hubWriteTimeout  = 10 * time.Second
	hubDialTimeout   = 4 * time.Second
	hubBackoffMin    = time.Second
	hubBackoffMax    = 30 * time.Second
	hubStableSession = 5 * time.Second
	hubSendQueue     = 1024
	hubEarlyFrames   = 256
	hubFrameMaxAge   = time.Second
	hubSilenceMin    = time.Second
	hubStandbyMin    = 400 * time.Millisecond
	hubWatchdogTick  = 100 * time.Millisecond
)

type hubHandler interface {
	hubNetmap(m wire.Netmap)
	hubRelay(from wire.ID, payload []byte)
	hubSignal(from wire.ID, payload []byte)
	hubEndpoints(from wire.ID, body []byte)
	hubConnected()
}

type queued struct {
	frame []byte
	at    time.Time
}

// abort closes the socket first and the layers above it after. A WebSocket
// conn refuses deadlines and writes a close frame before closing, which would
// wait behind a stalled write on a dead path.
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

type dialError struct{ error }

func (e dialError) Error() string { return "dial: " + e.error.Error() }

type hubLink struct {
	node    *Node
	handler hubHandler
	dial    func(ctx context.Context) (net.Conn, error)
	outbox  chan queued
	kick    chan struct{}
	rtt     atomic.Int64
	rttVar  atomic.Int64
	up      atomic.Bool
	owed    atomic.Int64
	heard   atomic.Bool // this session received something
	cancel  atomic.Pointer[context.CancelFunc]
	remote  atomic.Pointer[netip.AddrPort]
	carry   *queued // taken by a writer that died before sending it; sessions run one at a time
}

func newHubLink(node *Node, handler hubHandler, dial func(context.Context) (net.Conn, error)) *hubLink {
	return &hubLink{
		node: node, handler: handler, dial: dial,
		outbox: make(chan queued, hubSendQueue),
		kick:   make(chan struct{}, 1),
	}
}

// reset drops the session or dial in progress and redials at once.
func (h *hubLink) reset() {
	select {
	case h.kick <- struct{}{}:
	default:
	}
	if cancel := h.cancel.Load(); cancel != nil {
		(*cancel)()
	}
}

func (h *hubLink) RTT() time.Duration { return time.Duration(h.rtt.Load()) }

// sampleRTT keeps a smoothed RTT and its variation as TCP does (RFC 6298).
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

// silenceBudget is how long the hub may stay quiet while we wait on it. A lossy
// link stalls the stream now and then, which widens the budget like a TCP RTO.
func (h *hubLink) silenceBudget() time.Duration {
	return max(hubSilenceMin, h.RTT()+4*time.Duration(h.rttVar.Load()))
}

// frames queued while down leave right after the next hello, unless older than
// hubFrameMaxAge by then; past hubEarlyFrames the oldest are dropped.
func (h *hubLink) enqueue(frame []byte) bool {
	if !h.up.Load() && len(h.outbox) >= hubEarlyFrames {
		select {
		case <-h.outbox:
		default:
		}
	}
	select {
	case h.outbox <- queued{frame, time.Now()}:
		return true
	default:
		return false
	}
}

func (h *hubLink) sendRelay(to wire.ID, payload []byte) bool {
	return h.enqueue(wire.AppendFrame(nil, wire.FrameRelay, to[:], payload))
}

func (h *hubLink) sendEndpoints(body []byte) bool {
	return h.enqueue(wire.AppendFrame(nil, wire.FrameEndpoints, body))
}

func (h *hubLink) sendSignal(to wire.ID, payload []byte) bool {
	return h.enqueue(wire.AppendFrame(nil, wire.FrameSignal, to[:], payload))
}

// standbyBudget is the silence after which a second connection is prepared.
// It may be short: the old connection stays in use until the new one is up,
// so a false alarm costs one handshake.
func (h *hubLink) standbyBudget() time.Duration {
	return max(hubStandbyMin, h.RTT()+4*time.Duration(h.rttVar.Load()))
}

func (h *hubLink) run(ctx context.Context) {
	backoff := hubBackoffMin
	var conn net.Conn
	for ctx.Err() == nil {
		started := time.Now()
		successor, err := h.session(ctx, conn)
		if ctx.Err() != nil {
			if successor != nil {
				abort(successor)
			}
			return
		}
		if conn = successor; conn != nil {
			h.node.logger.Debug("hub connection replaced after silence")
			continue
		}
		if time.Since(started) > hubStableSession {
			backoff = 0
		}
		if _, unreachable := err.(dialError); unreachable {
			// SYN retransmits back off on their own; a fresh dial every second or
			// two finds a returned network sooner than a long wait would
			backoff = min(backoff, hubBackoffMin)
		}
		if rejected, ok := err.(rejectError); ok {
			h.node.logger.Error("hub rejected this client: ", string(rejected))
			backoff = hubBackoffMax
		}
		select {
		case <-h.kick:
			backoff = 0
		default:
		}
		h.node.logger.Warn("hub connection: ", err, "; retrying in ", backoff)
		select {
		case <-time.After(backoff):
		case <-h.kick:
			backoff = 0
		case <-ctx.Done():
			return
		}
		backoff = min(max(backoff*2, hubBackoffMin), hubBackoffMax)
	}
}

type rejectError string

func (e rejectError) Error() string { return "rejected: " + string(e) }

// connect dials and sends the hello; from then on the hub sends to this connection only.
func (h *hubLink) connect(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, hubDialTimeout)
	defer cancel()
	conn, err := h.dial(ctx)
	if err != nil {
		return nil, dialError{err}
	}
	stop := context.AfterFunc(ctx, func() { abort(conn) })
	_, err = conn.Write(wire.AppendFrame(nil, wire.FrameHello, wire.SealHello(h.node.id, h.node.key)))
	if !stop() || err != nil {
		abort(conn)
		return nil, E.Cause(E.Errors(err, ctx.Err()), "hello")
	}
	return conn, nil
}

// standby is a second connection prepared while the first is silent.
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

// prepare connects again and, unless the old connection has spoken meanwhile,
// takes over from it.
func (h *hubLink) prepare(ctx context.Context, s *standby, old net.Conn, owed int64) {
	dialCtx, cancel := context.WithTimeout(ctx, hubDialTimeout)
	conn, err := h.dial(dialCtx)
	cancel()
	if err != nil {
		return
	}
	s.access.Lock()
	stale := s.over || h.owed.Load() != owed
	s.access.Unlock()
	if stale {
		abort(conn)
		return
	}
	stop := time.AfterFunc(hubDialTimeout, func() { abort(conn) })
	_, err = conn.Write(wire.AppendFrame(nil, wire.FrameHello, wire.SealHello(h.node.id, h.node.key)))
	if !stop.Stop() || err != nil {
		abort(conn)
		return
	}
	s.access.Lock()
	s.conn = conn
	s.access.Unlock()
	abort(old)
}

// session runs one hub connection to its end. It returns a successor when a
// standby connection took over.
func (h *hubLink) session(ctx context.Context, conn net.Conn) (successor net.Conn, err error) {
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	h.cancel.Store(&cancel)
	defer h.cancel.Store(nil)
	if conn == nil {
		if conn, err = h.connect(sessionCtx); err != nil {
			return nil, err
		}
	}
	defer abort(conn)
	context.AfterFunc(sessionCtx, func() { abort(conn) })
	if remote, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		h.remote.Store(new(remote.AddrPort()))
		h.node.noteEgress()
	}
	h.owed.Store(0)
	h.heard.Store(false)
	h.up.Store(true)
	probe := make(chan struct{}, 1)
	spare := new(standby)
	var writer sync.WaitGroup
	writer.Go(func() { h.writeLoop(sessionCtx, conn, probe) })
	defer func() {
		spare.access.Lock()
		spare.over = true
		spare.access.Unlock()
		cancel()
		writer.Wait()
		spare.done.Wait()
		successor = spare.conn
		h.up.Store(successor != nil)
	}()
	go h.watchdog(sessionCtx, conn, probe, spare)
	h.handler.hubConnected()

	reader := bufio.NewReader(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(hubReadTimeout))
		frame, err := wire.ReadFrame(reader)
		if err != nil {
			return nil, err
		}
		h.owed.Store(0)
		h.heard.Store(true)
		switch frame.Type {
		case wire.FrameReject:
			return nil, rejectError(frame.Body)
		case wire.FrameNetmap:
			var m wire.Netmap
			if err = json.Unmarshal(frame.Body, &m); err != nil {
				return nil, E.Cause(err, "decode netmap")
			}
			h.handler.hubNetmap(m)
		case wire.FrameRelay:
			if from, payload, err := wire.SplitAddressed(frame.Body); err == nil {
				h.handler.hubRelay(from, payload)
			}
		case wire.FrameSignal:
			if from, payload, err := wire.SplitAddressed(frame.Body); err == nil {
				h.handler.hubSignal(from, payload)
			}
		case wire.FrameEndpoints:
			if from, body, err := wire.SplitAddressed(frame.Body); err == nil {
				h.handler.hubEndpoints(from, body)
			}
		case wire.FramePong:
			if len(frame.Body) == 8 {
				h.sampleRTT(time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(frame.Body)))))
			}
		}
	}
}

func (h *hubLink) writeLoop(ctx context.Context, conn net.Conn, probe <-chan struct{}) {
	ping := time.NewTicker(hubPingInterval)
	defer ping.Stop()
	write := func(frame []byte) bool {
		conn.SetWriteDeadline(time.Now().Add(hubWriteTimeout))
		if _, err := conn.Write(frame); err != nil {
			abort(conn)
			return false
		}
		h.owed.CompareAndSwap(0, time.Now().UnixNano())
		return true
	}
	send := func(item queued) bool {
		if time.Since(item.at) > hubFrameMaxAge {
			return true
		}
		if ctx.Err() == nil && write(item.frame) {
			return true
		}
		h.carry = &item
		return false
	}
	if !write(pingFrame()) {
		return
	}
	if item := h.carry; item != nil {
		h.carry = nil
		if !send(*item) {
			return
		}
	}
	for {
		var ok bool
		select {
		case item := <-h.outbox:
			ok = send(item)
		case <-ping.C:
			ok = write(pingFrame())
		case <-probe:
			ok = write(pingFrame())
		case <-ctx.Done():
			return
		}
		if !ok {
			return
		}
	}
}

// watchdog catches a path that died without an error. When something sent has
// gone unanswered for a standby budget it pings and prepares a replacement;
// after two silence budgets it gives up on the connection either way.
func (h *hubLink) watchdog(ctx context.Context, conn net.Conn, probe chan<- struct{}, spare *standby) {
	tick := time.NewTicker(hubWatchdogTick)
	defer tick.Stop()
	var probed int64
	for {
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
		owed := h.owed.Load()
		if owed == 0 {
			continue
		}
		silent := time.Since(time.Unix(0, owed))
		budget := h.silenceBudget()
		if silent > 2*budget {
			h.node.logger.Warn("hub silent for ", silent.Round(time.Millisecond), ", reconnecting")
			abort(conn)
			return
		}
		if silent > h.standbyBudget() && probed != owed {
			probed = owed
			select {
			case probe <- struct{}{}:
			default:
			}
			// a hub that never answered would only be asked again, at once and for ever
			if h.heard.Load() {
				spare.start(func() { h.prepare(ctx, spare, conn, owed) })
			}
		}
	}
}

func pingFrame() []byte {
	return wire.AppendFrame(nil, wire.FramePing, binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano())))
}
