package node

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	hubPingInterval  = 10 * time.Second
	hubReadTimeout   = 4 * hubPingInterval
	hubWriteTimeout  = 10 * time.Second
	hubBackoffMin    = time.Second
	hubBackoffMax    = 30 * time.Second
	hubStableSession = 30 * time.Second
	hubSendQueue     = 1024
	hubEarlyFrames   = 256
)

type hubHandler interface {
	hubNetmap(m wire.Netmap)
	hubRelay(from wire.ID, payload []byte)
	hubSignal(from wire.ID, payload []byte)
	hubEndpoints(from wire.ID, body []byte)
	hubConnected()
}

type hubLink struct {
	node    *Node
	handler hubHandler
	dial    func(ctx context.Context) (net.Conn, error)
	outbox  chan []byte
	rtt     atomic.Int64
	up      atomic.Bool
	conn    atomic.Pointer[net.Conn]
}

func (h *hubLink) reset() {
	if conn := h.conn.Load(); conn != nil {
		(*conn).Close()
	}
}

func newHubLink(node *Node, handler hubHandler, dial func(context.Context) (net.Conn, error)) *hubLink {
	return &hubLink{node: node, handler: handler, dial: dial, outbox: make(chan []byte, hubSendQueue)}
}

func (h *hubLink) RTT() time.Duration { return time.Duration(h.rtt.Load()) }

// frames queued while dialing leave right after the hello, so startup data is not lost.
func (h *hubLink) enqueue(frame []byte) bool {
	if !h.up.Load() && len(h.outbox) >= hubEarlyFrames {
		return false
	}
	select {
	case h.outbox <- frame:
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
	for ctx.Err() == nil {
		started := time.Now()
		err := h.session(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > hubStableSession {
			backoff = hubBackoffMin
		}
		if rejected, ok := err.(rejectError); ok {
			h.node.logger.Error("hub rejected this client: ", string(rejected))
			backoff = hubBackoffMax
		} else {
			h.node.logger.Warn("hub connection: ", err, "; retrying in ", backoff)
		}
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}
		backoff = min(backoff*2, hubBackoffMax)
	}
}

type rejectError string

func (e rejectError) Error() string { return "rejected: " + string(e) }

func (h *hubLink) session(ctx context.Context) error {
	conn, err := h.dial(ctx)
	if err != nil {
		return E.Cause(err, "dial")
	}
	defer conn.Close()
	h.conn.Store(&conn)
	defer h.conn.Store(nil)
	conn.SetWriteDeadline(time.Now().Add(hubWriteTimeout))
	if _, err = conn.Write(wire.AppendFrame(nil, wire.FrameHello, wire.SealHello(h.node.id, h.node.key))); err != nil {
		return E.Cause(err, "hello")
	}
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(sessionCtx, func() { conn.Close() })
	h.up.Store(true)
	defer func() {
		h.up.Store(false)
		h.drain()
	}()
	go h.writeLoop(sessionCtx, conn)
	h.handler.hubConnected()

	reader := bufio.NewReader(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(hubReadTimeout))
		frame, err := wire.ReadFrame(reader)
		if err != nil {
			return err
		}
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
				sent := time.Unix(0, int64(binary.BigEndian.Uint64(frame.Body)))
				h.rtt.Store(int64(time.Since(sent)))
			}
		}
	}
}

func (h *hubLink) drain() {
	for {
		select {
		case <-h.outbox:
		default:
			return
		}
	}
}

func (h *hubLink) writeLoop(ctx context.Context, conn net.Conn) {
	ping := time.NewTicker(hubPingInterval)
	defer ping.Stop()
	write := func(frame []byte) bool {
		conn.SetWriteDeadline(time.Now().Add(hubWriteTimeout))
		_, err := conn.Write(frame)
		return err == nil
	}
	if !write(pingFrame()) {
		conn.Close()
		return
	}
	for {
		select {
		case frame := <-h.outbox:
			if !write(frame) {
				conn.Close()
				return
			}
		case <-ping.C:
			if !write(pingFrame()) {
				conn.Close()
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

func pingFrame() []byte {
	return wire.AppendFrame(nil, wire.FramePing, binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano())))
}
