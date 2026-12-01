package hub

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	helloTimeout  = 10 * time.Second
	writeTimeout  = 10 * time.Second
	sendQueue     = 512
	vouchLifetime = 10 * time.Minute
	maxVouched    = 4
)

type Hub struct {
	logger     logger.ContextLogger
	master     wire.Key
	reflectors []netip.AddrPort
	registry   *registry

	access    sync.RWMutex
	sessions  map[wire.ID]*session
	reflected map[wire.ID][]reflection
	closed    bool
}

type reflection struct {
	addr netip.Addr
	at   time.Time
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
		logger:     logger,
		master:     config.Master,
		reflectors: slices.Clone(config.Reflectors),
		registry:   r,
		sessions:   make(map[wire.ID]*session),
		reflected:  make(map[wire.ID][]reflection),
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

	netmap, err := json.Marshal(h.registry.netmap(h.master, id, h.reflectors))
	if err != nil {
		return err
	}
	s := &session{id: id, conn: conn, send: make(chan []byte, sendQueue), done: make(chan struct{})}
	s.send <- wire.AppendFrame(nil, wire.FrameNetmap, netmap)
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
		case wire.FrameRelay:
			h.forward(s, frame)
		case wire.FrameSignal:
			h.forwardSignal(ctx, s, frame)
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

func (h *Hub) register(s *session) bool {
	h.access.Lock()
	if h.closed {
		h.access.Unlock()
		return false
	}
	old := h.sessions[s.id]
	h.sessions[s.id] = s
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
	}
	h.access.Unlock()
	s.close()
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

func (h *Hub) forwardSignal(ctx context.Context, from *session, frame wire.Frame) {
	to, payload, err := wire.SplitAddressed(frame.Body)
	if err != nil {
		return
	}
	target := h.peerSession(from, to)
	if target == nil {
		return
	}
	var envelope wire.SignalEnvelope
	if err = json.Unmarshal(payload, &envelope); err != nil {
		h.logger.DebugContext(ctx, "bad signal from ", from.id, ": ", err)
		return
	}
	envelope.Vouched = h.vouched(from.id, time.Now())
	payload, err = json.Marshal(envelope)
	if err != nil {
		return
	}
	target.enqueue(wire.AppendFrame(nil, wire.FrameSignal, from.id[:], payload))
}

// HandleReflect answers a sealed reflect request and records the source as vouched.
func (h *Hub) HandleReflect(request []byte, source netip.AddrPort, now time.Time) []byte {
	id, key, err := wire.OpenReflectRequest(request, h.registry.key)
	if err != nil {
		return nil
	}
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	h.access.Lock()
	recent := slices.DeleteFunc(h.reflected[id], func(r reflection) bool {
		return r.addr == source.Addr() || now.Sub(r.at) > vouchLifetime
	})
	recent = append(recent, reflection{addr: source.Addr(), at: now})
	if len(recent) > maxVouched {
		recent = recent[len(recent)-maxVouched:]
	}
	h.reflected[id] = recent
	h.access.Unlock()
	return wire.SealReflectReply(key, source)
}

func (h *Hub) vouched(id wire.ID, now time.Time) []netip.Addr {
	h.access.RLock()
	defer h.access.RUnlock()
	var out []netip.Addr
	for _, r := range h.reflected[id] {
		if now.Sub(r.at) <= vouchLifetime {
			out = append(out, r.addr)
		}
	}
	return out
}
