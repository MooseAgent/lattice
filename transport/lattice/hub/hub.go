package hub

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/outbox"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	helloTimeout = 10 * time.Second
	writeTimeout = 10 * time.Second
)

type Hub struct {
	logger      logger.ContextLogger
	master      wire.Key
	stun        []string
	netmapDelay time.Duration
	registry    *registry

	access    sync.RWMutex
	sessions  map[wire.ID]*session
	endpoints map[wire.ID]json.RawMessage
	closed    bool
}

type session struct {
	id   wire.ID
	conn net.Conn
	out  *outbox.Outbox
	done chan struct{}
	once sync.Once
}

func (s *session) close() {
	s.once.Do(func() {
		close(s.done)
		wire.Abort(s.conn)
	})
}

func New(config Config, logger logger.ContextLogger) (*Hub, error) {
	r, err := compile(config)
	if err != nil {
		return nil, err
	}
	return &Hub{
		logger:      logger,
		master:      config.Master,
		stun:        slices.Clone(config.STUN),
		netmapDelay: config.NetmapDelay,
		registry:    r,
		sessions:    make(map[wire.ID]*session),
		endpoints:   make(map[wire.ID]json.RawMessage),
	}, nil
}

func (h *Hub) Close() {
	h.access.Lock()
	h.closed = true
	sessions := h.sessions
	h.sessions = make(map[wire.ID]*session)
	h.access.Unlock()
	for _, s := range sessions {
		s.close()
	}
}

func (h *Hub) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, wire.ReadBuffer)
	conn.SetReadDeadline(time.Now().Add(helloTimeout))
	first, err := wire.ReadFrame(reader, wire.HelloLen)
	if err != nil {
		return E.Cause(err, "read hello")
	}
	if first.Type != wire.FrameHello {
		return errors.New("first frame is not hello")
	}
	id, err := wire.VerifyHello(first.Body, h.registry.key, time.Now())
	first.Raw.Release()
	if err != nil {
		h.reject(conn, err.Error())
		return err
	}
	if h.registry.clients[id].Disabled {
		h.reject(conn, "client disabled")
		return E.New("client ", id, " is disabled")
	}
	conn.SetReadDeadline(time.Time{})

	s := &session{id: id, conn: conn, out: outbox.New(), done: make(chan struct{})}
	if !h.register(s) {
		return net.ErrClosed
	}
	defer h.unregister(s)
	h.logger.InfoContext(ctx, "client ", h.describe(id), " connected")
	defer h.logger.InfoContext(ctx, "client ", h.describe(id), " disconnected")

	go h.writeLoop(s)
	now := time.Now()
	for {
		frame, err := wire.ReadFrame(reader, wire.MaxClientFrame)
		if err != nil {
			return err
		}
		if frame.Arrived {
			now = time.Now()
		}
		switch frame.Type {
		case wire.FrameRelay, wire.FrameSignal:
			h.forward(s, frame, now)
			continue
		case wire.FrameEndpoints:
			if len(frame.Body) <= wire.MaxEndpointsSize {
				h.setEndpoints(s.id, slices.Clone(frame.Body))
			}
		case wire.FramePing:
			s.out.State(outbox.Slot{Type: wire.FramePong}, wire.AppendFrame(nil, wire.FramePong, frame.Body))
		}
		frame.Raw.Release()
	}
}

func (h *Hub) describe(id wire.ID) string {
	if name := h.registry.clients[id].Name; name != "" {
		return name + " (" + id.String() + ")"
	}
	return id.String()
}

func (h *Hub) reject(conn net.Conn, reason string) {
	conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	conn.Write(wire.AppendFrame(nil, wire.FrameReject, []byte(reason)))
}

// netmap built and queued under the lock: no endpoint update slips past it.
func (h *Hub) register(s *session) bool {
	h.access.Lock()
	if h.closed {
		h.access.Unlock()
		return false
	}
	old := h.sessions[s.id]
	h.sessions[s.id] = s
	netmap, _ := json.Marshal(h.registry.netmap(h.master, s.id, h.stun, h.endpoints))
	send := func() {
		s.out.State(outbox.Slot{Type: wire.FrameNetmap}, wire.AppendFrame(nil, wire.FrameNetmap, netmap))
	}
	if h.netmapDelay > 0 {
		time.AfterFunc(h.netmapDelay, send)
	} else {
		send()
	}
	h.access.Unlock()
	if old != nil {
		old.close()
	}
	return true
}

func (h *Hub) unregister(s *session) {
	h.access.Lock()
	if h.sessions[s.id] == s {
		delete(h.sessions, s.id)
		if _, ok := h.endpoints[s.id]; ok {
			delete(h.endpoints, s.id)
			h.broadcastEndpointsLocked(s.id, nil)
		}
	}
	h.access.Unlock()
	s.close()
}

func (h *Hub) setEndpoints(id wire.ID, body []byte) {
	h.access.Lock()
	defer h.access.Unlock()
	if h.closed {
		return
	}
	h.endpoints[id] = body
	h.broadcastEndpointsLocked(id, body)
}

// empty body: the client is gone
func (h *Hub) broadcastEndpointsLocked(from wire.ID, body []byte) {
	frame := wire.AppendFrame(nil, wire.FrameEndpoints, from[:], body)
	for id, s := range h.sessions {
		if h.registry.related(from, id) {
			s.out.State(outbox.Slot{Type: wire.FrameEndpoints, Peer: from}, frame)
		}
	}
}

func (h *Hub) writeLoop(s *session) {
	defer s.close()
	var batch []byte
	for {
		if batch = s.out.Take(batch[:0], time.Now()); len(batch) == 0 {
			select {
			case <-s.out.Ready():
				continue
			case <-s.done:
				return
			}
		}
		s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := s.conn.Write(batch); err != nil {
			return
		}
	}
}

func (h *Hub) peerSession(from *session, to wire.ID) *session {
	if !h.registry.related(from.id, to) {
		return nil
	}
	h.access.RLock()
	defer h.access.RUnlock()
	return h.sessions[to]
}

// forward takes over a frame: on to the client it names, with the sender's
// ID in place of that client's.
func (h *Hub) forward(from *session, frame wire.Frame, now time.Time) {
	var target *session
	if to, _, err := wire.SplitAddressed(frame.Body); err == nil {
		target = h.peerSession(from, to)
	}
	if target == nil {
		frame.Raw.Release()
		return
	}
	copy(frame.Body, from.id[:])
	if frame.Type == wire.FrameSignal {
		target.out.Signal(frame.Raw, now)
	} else {
		target.out.Data(frame.Raw, now)
	}
}
