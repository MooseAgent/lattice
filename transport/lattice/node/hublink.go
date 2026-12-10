package node

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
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

type (
	dialError   struct{ error }
	rejectError string
)

func (e dialError) Error() string   { return "dial: " + e.error.Error() }
func (e rejectError) Error() string { return "rejected: " + string(e) }

// hubLink keeps one session with the hub: control frames and relayed packets.
type hubLink struct {
	node    *Node
	handler hubHandler
	dial    func(ctx context.Context) (net.Conn, error)
	outbox  chan queued
	kick    chan struct{}
	cancel  atomic.Pointer[context.CancelFunc]
	remote  atomic.Pointer[netip.AddrPort]
	up      atomic.Bool
	// heard: this session received something
	heard  atomic.Bool
	owed   debt
	rtt    atomic.Int64
	rttVar atomic.Int64
	// frame a dead writer took but did not send. sessions run one at a time.
	carry *queued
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

// frames queued while down leave after the next hello, unless older than
// hubFrameMaxAge by then. past hubEarlyFrames the oldest go.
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
		switch err := err.(type) {
		case dialError:
			// SYN retransmits back off. a fresh dial finds a returned network sooner.
			backoff = min(backoff, hubBackoffMin)
		case rejectError:
			h.node.logger.Error("hub rejected this client: ", string(err))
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

func (h *hubLink) open(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, hubDialTimeout)
	defer cancel()
	conn, err := h.dial(ctx)
	if err != nil {
		return nil, dialError{err}
	}
	return conn, nil
}

// after the hello the hub sends to this connection only.
func (h *hubLink) hello(conn net.Conn) error {
	stop := time.AfterFunc(hubDialTimeout, func() { abort(conn) })
	_, err := conn.Write(wire.AppendFrame(nil, wire.FrameHello, wire.SealHello(h.node.id, h.node.key)))
	if !stop.Stop() && err == nil {
		err = context.DeadlineExceeded
	}
	return err
}

// session runs one hub connection to its end, and returns the standby that took over, if any.
func (h *hubLink) session(ctx context.Context, conn net.Conn) (successor net.Conn, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	h.cancel.Store(&cancel)
	defer h.cancel.Store(nil)
	if conn == nil {
		if conn, err = h.open(ctx); err != nil {
			return nil, err
		}
		if err = h.hello(conn); err != nil {
			abort(conn)
			return nil, E.Cause(err, "hello")
		}
	}
	defer abort(conn)
	context.AfterFunc(ctx, func() { abort(conn) })
	if remote, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		h.remote.Store(new(remote.AddrPort()))
		h.node.noteEgress()
	}
	h.owed.settle()
	h.heard.Store(false)
	h.up.Store(true)
	probe := make(chan struct{}, 1)
	spare := new(standby)
	var writer sync.WaitGroup
	writer.Go(func() { h.writeLoop(ctx, conn, probe) })
	defer func() {
		cancel()
		writer.Wait()
		successor = spare.end()
		h.up.Store(successor != nil)
	}()
	go h.watchdog(ctx, conn, probe, spare)
	h.handler.hubConnected()
	return nil, h.readLoop(conn)
}

func (h *hubLink) readLoop(conn net.Conn) error {
	reader := bufio.NewReader(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(hubReadTimeout))
		frame, err := wire.ReadFrame(reader)
		if err != nil {
			return err
		}
		h.owed.settle()
		h.heard.Store(true)
		switch frame.Type {
		case wire.FrameReject:
			return rejectError(frame.Body)
		case wire.FrameNetmap:
			var m wire.Netmap
			if err = json.Unmarshal(frame.Body, &m); err != nil {
				return E.Cause(err, "decode netmap")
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

func pingFrame() []byte {
	return wire.AppendFrame(nil, wire.FramePing, binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano())))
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
		h.owed.owe(time.Now())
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
