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

	"github.com/sagernet/sing-box/transport/lattice/outbox"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/buf"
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
)

type hubHandler interface {
	hubNetmap(m wire.Netmap)
	hubRelay(from wire.ID, packet *buf.Buffer, now time.Time)
	hubSignal(from wire.ID, payload []byte)
	hubEndpoints(from wire.ID, body []byte)
	hubConnected()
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
	out     *outbox.Outbox
	kick    chan struct{}
	cancel  atomic.Pointer[context.CancelFunc]
	remote  atomic.Pointer[netip.AddrPort]
	// heard: this session received something
	heard  atomic.Bool
	owed   debt
	rtt    atomic.Int64
	rttVar atomic.Int64
}

func newHubLink(node *Node, handler hubHandler, dial func(context.Context) (net.Conn, error)) *hubLink {
	return &hubLink{
		node: node, handler: handler, dial: dial,
		out:  outbox.New(),
		kick: make(chan struct{}, 1),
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

// sendRelay takes over a relay frame.
func (h *hubLink) sendRelay(frame *buf.Buffer, now time.Time) {
	h.out.Data(frame, now)
}

func (h *hubLink) sendEndpoints(body []byte) {
	h.out.State(outbox.Slot{Type: wire.FrameEndpoints}, wire.AppendFrame(nil, wire.FrameEndpoints, body))
}

func (h *hubLink) sendSignal(to wire.ID, payload []byte) {
	h.out.Signal(wire.NewFrame(wire.FrameSignal, to[:], payload), time.Now())
}

func (h *hubLink) sendPing() {
	ping := binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano()))
	h.out.State(outbox.Slot{Type: wire.FramePing}, wire.AppendFrame(nil, wire.FramePing, ping))
}

func (h *hubLink) run(ctx context.Context) {
	backoff := hubBackoffMin
	var conn net.Conn
	for ctx.Err() == nil {
		started := time.Now()
		successor, err := h.session(ctx, conn)
		if ctx.Err() != nil {
			if successor != nil {
				wire.Abort(successor)
			}
			return
		}
		if conn = successor; conn != nil {
			h.node.logger.Debug("switched to a standby hub connection after silence")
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
			h.node.logger.Debug("hub connection reset; connecting again")
		default:
			h.node.logger.Warn("hub connection failed: ", err, "; retrying in ", backoff)
		}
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
	stop := time.AfterFunc(hubDialTimeout, func() { wire.Abort(conn) })
	_, err := conn.Write(wire.AppendFrame(nil, wire.FrameHello, wire.Hello(h.node.id, h.node.key, time.Now())))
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
			wire.Abort(conn)
			return nil, E.Cause(err, "hello")
		}
	}
	defer wire.Abort(conn)
	context.AfterFunc(ctx, func() { wire.Abort(conn) })
	if remote, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		h.remote.Store(new(remote.AddrPort()))
		h.node.noteEgress()
	}
	h.owed.settle()
	h.heard.Store(false)
	h.sendPing()
	spare := new(standby)
	var writer sync.WaitGroup
	writer.Go(func() { h.writeLoop(ctx, conn) })
	defer func() {
		cancel()
		writer.Wait()
		successor = spare.end()
	}()
	go h.watchdog(ctx, conn, spare)
	h.handler.hubConnected()
	return nil, h.readLoop(conn)
}

func (h *hubLink) readLoop(conn net.Conn) error {
	reader := bufio.NewReaderSize(conn, wire.ReadBuffer)
	now := time.Now()
	conn.SetReadDeadline(now.Add(hubReadTimeout))
	for {
		frame, err := wire.ReadFrame(reader, wire.MaxHubFrame)
		if err != nil {
			return err
		}
		if frame.Arrived {
			now = time.Now()
			conn.SetReadDeadline(now.Add(hubReadTimeout))
			h.owed.settle()
			h.heard.Store(true)
		}
		if err = h.handle(frame, now); err != nil {
			return err
		}
	}
}

// handle takes over a frame. A relayed packet goes on in the frame's buffer.
func (h *hubLink) handle(frame wire.Frame, now time.Time) error {
	if frame.Type == wire.FrameRelay {
		from, payload, err := wire.SplitAddressed(frame.Body)
		if err != nil {
			frame.Raw.Release()
			return nil
		}
		frame.Raw.Advance(frame.Raw.Len() - len(payload))
		h.handler.hubRelay(from, frame.Raw, now)
		return nil
	}
	defer frame.Raw.Release()
	switch frame.Type {
	case wire.FrameReject:
		return rejectError(frame.Body)
	case wire.FrameNetmap:
		var m wire.Netmap
		if err := json.Unmarshal(frame.Body, &m); err != nil {
			return E.Cause(err, "decode netmap")
		}
		h.handler.hubNetmap(m)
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
	return nil
}

func (h *hubLink) writeLoop(ctx context.Context, conn net.Conn) {
	var batch []byte
	for {
		now := time.Now()
		if batch = h.out.Take(batch[:0], now); len(batch) == 0 {
			select {
			case <-h.out.Ready():
				continue
			case <-ctx.Done():
				return
			}
		}
		err := ctx.Err()
		if err == nil {
			conn.SetWriteDeadline(now.Add(hubWriteTimeout))
			_, err = conn.Write(batch)
		}
		if err != nil {
			wire.Abort(conn)
			h.out.Return(batch, now)
			return
		}
		h.owed.owe(now)
	}
}
