package node

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	reflectInterval   = 20 * time.Second
	candidateInterval = time.Minute
)

type socket struct {
	id        punch.SocketID
	conn      net.PacketConn
	transport *quic.Transport
}

func (s *socket) close() {
	s.transport.Close()
	s.conn.Close()
}

// puncher owns the UDP sockets and drives punch.Agent; lock order is Node, puncher, peer.
type puncher struct {
	node       *Node
	listen     func(ctx context.Context, port uint16) (net.PacketConn, error)
	listenPort uint16
	localAddrs func() []netip.Addr
	config     punch.Config
	refresh    chan struct{}

	access     sync.Mutex
	agent      *punch.Agent
	timer      *time.Timer
	sockets    map[punch.SocketID]*socket
	nextSocket punch.SocketID
	byShort    map[uint32]*peer
	meshKey    wire.Key
	reflectors []netip.AddrPort
	mainPort   uint16
	closed     bool
}

func newPuncher(n *Node, config punch.Config, listen func(context.Context, uint16) (net.PacketConn, error), port uint16, localAddrs func() []netip.Addr) (*puncher, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if localAddrs == nil {
		localAddrs = interfaceAddrs
	}
	return &puncher{
		node:       n,
		listen:     listen,
		listenPort: port,
		localAddrs: localAddrs,
		config:     config,
		refresh:    make(chan struct{}, 1),
		sockets:    make(map[punch.SocketID]*socket),
		byShort:    make(map[uint32]*peer),
	}, nil
}

func (pu *puncher) start() error {
	pu.access.Lock()
	defer pu.access.Unlock()
	main, err := pu.openSocketLocked(pu.listenPort)
	if err != nil {
		return E.Cause(err, "listen direct UDP")
	}
	if addr, ok := main.conn.LocalAddr().(*net.UDPAddr); ok {
		pu.mainPort = uint16(addr.Port)
	}
	pu.agent, err = punch.NewAgent(pu.config, pu, pu, pu.mainPort)
	if err != nil {
		return err
	}
	pu.timer = time.AfterFunc(time.Hour, pu.tick)
	pu.node.goroutine(pu.refreshLoop)
	return nil
}

func (pu *puncher) close() {
	pu.access.Lock()
	pu.closed = true
	sockets := pu.sockets
	pu.sockets = make(map[punch.SocketID]*socket)
	if pu.timer != nil {
		pu.timer.Stop()
	}
	pu.access.Unlock()
	for _, s := range sockets {
		s.close()
	}
}

func (pu *puncher) openSocketLocked(port uint16) (*socket, error) {
	n := pu.node
	conn, err := pu.listen(n.ctx, port)
	if err != nil {
		return nil, err
	}
	id := pu.nextSocket
	pu.nextSocket++
	s := &socket{id: id, conn: conn}
	s.transport = &quic.Transport{
		Conn:              conn,
		PacketInterceptor: func(b []byte, addr net.Addr, _ quic.PacketInfo) bool { return pu.intercept(id, b, addr) },
	}
	listener, err := s.transport.Listen(n.serverTLS(n.verifyRelayClient), quicConfig(false))
	if err != nil {
		conn.Close()
		return nil, err
	}
	n.accept(listener, directPath, id)
	pu.sockets[id] = s
	return s, nil
}

func (pu *puncher) transport(id punch.SocketID) *quic.Transport {
	pu.access.Lock()
	defer pu.access.Unlock()
	if s, ok := pu.sockets[id]; ok {
		return s.transport
	}
	return nil
}

func addrPortOf(addr net.Addr) netip.AddrPort {
	if u, ok := addr.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}

// runs on QUIC's read goroutine for every datagram on a direct socket.
func (pu *puncher) intercept(id punch.SocketID, b []byte, addr net.Addr) bool {
	src := addrPortOf(addr)
	if wire.IsReflectReply(b) {
		pu.reflectReply(id, src, b)
		return true
	}
	if !punch.MaybeProbe(b) {
		return false
	}
	pu.access.Lock()
	defer pu.access.Unlock()
	if pu.closed {
		return true
	}
	consumed := pu.agent.HandlePacket(id, src, b, time.Now())
	pu.scheduleLocked()
	return consumed
}

func (pu *puncher) reflectReply(id punch.SocketID, src netip.AddrPort, b []byte) {
	mapped, err := wire.OpenReflectReply(pu.node.key, b)
	if err != nil || id != punch.MainSocket {
		return
	}
	pu.access.Lock()
	defer pu.access.Unlock()
	if pu.closed || !slices.Contains(pu.reflectors, src) {
		return
	}
	pu.agent.AddObservation(punch.Observation{Observer: src, Mapped: mapped, At: time.Now()})
}

func (pu *puncher) tick() {
	pu.access.Lock()
	defer pu.access.Unlock()
	if pu.closed {
		return
	}
	pu.agent.Tick(time.Now())
	pu.scheduleLocked()
}

func (pu *puncher) scheduleLocked() {
	if next := pu.agent.NextDeadline(); !next.IsZero() {
		pu.timer.Reset(time.Until(next))
	}
}

func (pu *puncher) refreshLoop() {
	reflect := time.NewTicker(reflectInterval)
	defer reflect.Stop()
	candidates := time.NewTicker(candidateInterval)
	defer candidates.Stop()
	pu.updateCandidates()
	for {
		select {
		case <-pu.refresh:
			pu.updateCandidates()
			pu.sendReflect()
		case <-reflect.C:
			pu.sendReflect()
		case <-candidates.C:
			pu.updateCandidates()
		case <-pu.node.ctx.Done():
			return
		}
	}
}

func (pu *puncher) sendReflect() {
	pu.access.Lock()
	main, reflectors := pu.sockets[punch.MainSocket], slices.Clone(pu.reflectors)
	pu.access.Unlock()
	if main == nil {
		return
	}
	request := wire.SealReflectRequest(pu.node.id, pu.node.key)
	for _, r := range reflectors {
		main.conn.WriteTo(request, net.UDPAddrFromAddrPort(r))
	}
}

func (pu *puncher) updateCandidates() {
	self := pu.node.self.Load()
	var candidates []punch.Candidate
	for _, addr := range pu.localAddrs() {
		if !containsAddr(self.Address, addr) {
			candidates = append(candidates, punch.Candidate{Addr: netip.AddrPortFrom(addr, pu.mainPort), Kind: punch.KindLocal})
		}
	}
	pu.access.Lock()
	defer pu.access.Unlock()
	if !pu.closed {
		pu.agent.SetLocalCandidates(candidates)
	}
}

func interfaceAddrs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		prefix, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		addr := prefix.Addr().Unmap()
		if addr.IsGlobalUnicast() && !(addr.Is6() && addr.IsLinkLocalUnicast()) {
			out = append(out, addr)
		}
	}
	return out
}

// netmapUpdated runs under the Node lock.
func (pu *puncher) netmapUpdated(m wire.Netmap, removed []*peer) {
	pu.access.Lock()
	pu.meshKey = m.MeshKey
	pu.reflectors = slices.Clone(m.Reflectors)
	clear(pu.byShort)
	for _, p := range pu.node.peers {
		pu.byShort[p.id.Short()] = p
	}
	if !pu.closed {
		for _, p := range removed {
			pu.agent.RemovePeer(p.id.Short())
		}
	}
	pu.access.Unlock()
	pu.rebind()
}

func (pu *puncher) rebind() {
	select {
	case pu.refresh <- struct{}{}:
	default:
	}
}

func (pu *puncher) connect(p *peer, now time.Time) {
	pu.access.Lock()
	defer pu.access.Unlock()
	if pu.closed || pu.byShort[p.id.Short()] != p {
		return
	}
	short := p.id.Short()
	pu.agent.SetRelayRTT(short, 2*pu.node.hub.RTT())
	pu.agent.Connect(short, now)
	pu.scheduleLocked()
}

func (pu *puncher) signal(from wire.ID, envelope wire.SignalEnvelope) {
	now := time.Now()
	s, err := wire.DecodeSignal(envelope.Signal, now)
	if err != nil {
		pu.node.logger.Debug("bad signal from ", from, ": ", err)
		return
	}
	s.Vouched = envelope.Vouched
	pu.access.Lock()
	defer pu.access.Unlock()
	if pu.closed || pu.byShort[from.Short()] == nil || pu.byShort[from.Short()].id != from {
		return
	}
	pu.agent.SetRelayRTT(from.Short(), 2*pu.node.hub.RTT())
	pu.agent.HandleSignal(from.Short(), s, now)
	pu.scheduleLocked()
}

func (pu *puncher) LocalID() uint32 { return pu.node.id.Short() }

func (pu *puncher) MeshKey() []byte { return pu.meshKey[:] }

func (pu *puncher) PairKey(short uint32) ([]byte, bool) {
	p, ok := pu.byShort[short]
	if !ok {
		return nil, false
	}
	key := p.info.Load().PairKey
	return key[:], true
}

func (pu *puncher) SendUDP(id punch.SocketID, dst netip.AddrPort, b []byte, _ int) {
	if s, ok := pu.sockets[id]; ok {
		s.conn.WriteTo(b, net.UDPAddrFromAddrPort(dst))
	}
}

func (pu *puncher) Signal(short uint32, m punch.Signal) {
	p, ok := pu.byShort[short]
	if !ok {
		return
	}
	payload, err := wire.EncodeSignal(m, time.Now())
	if err != nil {
		return
	}
	pu.node.hub.sendSignal(p.id, wire.SignalEnvelope{Signal: payload})
}

func (pu *puncher) OpenSockets(count int) []punch.SocketID {
	var ids []punch.SocketID
	for range count {
		s, err := pu.openSocketLocked(0)
		if err != nil {
			pu.node.logger.Debug("open birthday socket: ", err)
			break
		}
		ids = append(ids, s.id)
	}
	return ids
}

// closing waits for QUIC's reader, which may be blocked on our lock in intercept.
func (pu *puncher) CloseSocket(id punch.SocketID) {
	if s, ok := pu.sockets[id]; ok && id != punch.MainSocket {
		delete(pu.sockets, id)
		pu.node.goroutine(s.close)
	}
}

func (pu *puncher) PathChanged(short uint32, path punch.Path) {
	if p, ok := pu.byShort[short]; ok {
		if path.Valid() {
			pu.node.logger.Debug("direct path to ", describe(p.info.Load().Node), ": ", path.Addr, " rtt ", path.RTT)
		}
		p.pathChanged(path)
	}
}
