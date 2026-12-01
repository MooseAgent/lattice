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

	"github.com/sagernet/sing-box/transport/lattice/wire"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	helloTimeout = 10 * time.Second
	writeTimeout = 10 * time.Second
	sendQueue    = 512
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
	send chan []byte
	done chan struct{}
	once sync.Once
}

func (s *session) close() {
	s.once.Do(func() {
		close(s.done)
		s.conn.Close()
	})
}

// enqueue drops when the client is slow; relayed payloads are datagrams.
func (s *session) enqueue(frame []byte) bool {
	select {
	case s.send <- frame:
		return true
	case <-s.done:
		return false
	default:
		return false
	}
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
	reader := bufio.NewReader(conn)
	conn.SetReadDeadline(time.Now().Add(helloTimeout))
	first, err := wire.ReadFrame(reader)
	if err != nil {
		return E.Cause(err, "read hello")
	}
	if first.Type != wire.FrameHello {
		return errors.New("first frame is not hello")
	}
	id, err := wire.OpenHello(first.Body, h.registry.key)
	if err != nil {
		h.reject(conn, "authentication failed")
		return err
	}
	if h.registry.clients[id].Disabled {
		h.reject(conn, "client disabled")
		return E.New("client ", id, " is disabled")
	}
	conn.SetReadDeadline(time.Time{})

	s := &session{id: id, conn: conn, send: make(chan []byte, sendQueue), done: make(chan struct{})}
	if !h.register(s) {
		return net.ErrClosed
	}
	defer h.unregister(s)
	h.logger.InfoContext(ctx, "client ", h.describe(id), " connected")
	defer h.logger.InfoContext(ctx, "client ", h.describe(id), " disconnected")

	go h.writeLoop(s)
	for {
		frame, err := wire.ReadFrame(reader)
		if err != nil {
			return err
		}
		switch frame.Type {
		case wire.FrameRelay, wire.FrameSignal:
			h.forward(s, frame)
		case wire.FrameEndpoints:
			if len(frame.Body) <= wire.MaxEndpointsSize {
				h.setEndpoints(s.id, frame.Body)
			}
		case wire.FramePing:
			s.enqueue(wire.AppendFrame(nil, wire.FramePong, frame.Body))
		}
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

// the netmap is built and queued under the lock, so no endpoint update can slip past it.
func (h *Hub) register(s *session) bool {
	h.access.Lock()
	if h.closed {
		h.access.Unlock()
		return false
	}
	old := h.sessions[s.id]
	h.sessions[s.id] = s
	netmap, _ := json.Marshal(h.registry.netmap(h.master, s.id, h.stun, h.endpoints))
	frame := wire.AppendFrame(nil, wire.FrameNetmap, netmap)
	if h.netmapDelay > 0 {
		time.AfterFunc(h.netmapDelay, func() { s.enqueue(frame) })
	} else {
		s.send <- frame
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
			h.broadcastLocked(s.id, wire.AppendFrame(nil, wire.FrameEndpoints, s.id[:]))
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
	h.broadcastLocked(id, wire.AppendFrame(nil, wire.FrameEndpoints, id[:], body))
}

func (h *Hub) broadcastLocked(from wire.ID, frame []byte) {
	for id, s := range h.sessions {
		if h.registry.related(from, id) {
			s.enqueue(frame)
		}
	}
}

func (h *Hub) writeLoop(s *session) {
	defer s.close()
	for {
		select {
		case frame := <-s.send:
			s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if _, err := s.conn.Write(frame); err != nil {
				return
			}
		case <-s.done:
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

func (h *Hub) forward(from *session, frame wire.Frame) {
	to, payload, err := wire.SplitAddressed(frame.Body)
	if err != nil {
		return
	}
	if target := h.peerSession(from, to); target != nil {
		target.enqueue(wire.AppendFrame(nil, frame.Type, from.id[:], payload))
	}
}
