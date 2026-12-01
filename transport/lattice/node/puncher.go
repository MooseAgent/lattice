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
	"github.com/sagernet/tailscale/net/stun"
)

const candidateInterval = time.Minute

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
	lookup     func(ctx context.Context, host string) ([]netip.Addr, error)
	config     punch.Config
	refresh    chan struct{}

	access      sync.Mutex
	agent       *punch.Agent
	timer       *time.Timer
	sockets     map[punch.SocketID]*socket
	nextSocket  punch.SocketID
	byShort     map[uint32]*peer
	stunServers []string
	stunPending map[stun.TxID]stunRequest
	mainPort    uint16

	reportPending bool
	reported      endpointReport
	closed        bool
}

func newPuncher(n *Node, options Options) (*puncher, error) {
	config := punch.DefaultConfig()
	if options.Punch != nil {
		config = *options.Punch
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	pu := &puncher{
		node:        n,
		listen:      options.ListenPacket,
		listenPort:  options.ListenPort,
		localAddrs:  options.LocalAddrs,
		lookup:      options.Lookup,
		config:      config,
		refresh:     make(chan struct{}, 1),
		sockets:     make(map[punch.SocketID]*socket),
		byShort:     make(map[uint32]*peer),
		stunPending: make(map[stun.TxID]stunRequest),
	}
	if pu.localAddrs == nil {
		pu.localAddrs = interfaceAddrs
	}
	if pu.lookup == nil {
		pu.lookup = defaultLookup
	}
	return pu, nil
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
	pu.agent, err = punch.NewAgent(pu.config, pu.node.id.Short(), pu, pu.mainPort)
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
	listener, err := s.transport.Listen(n.serverTLS(), quicConfig())
	if err != nil {
		conn.Close()
		return nil, err
	}
	n.accept(listener, id)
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
	if stun.Is(b) {
		pu.stunReply(id, src, b)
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

func (pu *puncher) tick() {
	pu.access.Lock()
	defer pu.access.Unlock()
	if pu.closed {
		return
	}
	pu.agent.Tick(time.Now())
	pu.scheduleLocked()
}

// scheduleLocked follows every agent call: rearm the tick and report any local change.
func (pu *puncher) scheduleLocked() {
	if next := pu.agent.NextDeadline(); !next.IsZero() {
		pu.timer.Reset(time.Until(next))
	}
	pu.reportSoonLocked()
}

func (pu *puncher) refreshLoop() {
	stunTicker := time.NewTicker(stunInterval)
	defer stunTicker.Stop()
	candidates := time.NewTicker(candidateInterval)
	defer candidates.Stop()
	pu.updateCandidates()
	for {
		select {
		case <-pu.refresh:
			pu.updateCandidates()
			pu.sendSTUN()
		case <-stunTicker.C:
			pu.sendSTUN()
		case <-candidates.C:
			pu.updateCandidates()
		case <-pu.node.ctx.Done():
			return
		}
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
		pu.reportSoonLocked()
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
	pu.stunServers = slices.Clone(m.STUN)
	clear(pu.byShort)
	now := time.Now()
	for _, p := range pu.node.peers {
		pu.byShort[p.id.Short()] = p
		if pu.closed {
			continue
		}
		info := p.info.Load()
		candidates, profile, err := wire.DecodeEndpoints(info.Endpoints, now)
		if err != nil {
			pu.node.logger.Debug("bad endpoints for ", describe(info.Node), ": ", err)
		}
		pu.agent.SetRemote(p.id.Short(), candidates, profile)
	}
	if !pu.closed {
		for _, p := range removed {
			pu.agent.RemovePeer(p.id.Short())
		}
	}
	pu.access.Unlock()
	pu.refreshNow()
}

func (pu *puncher) rebind() {
	pu.access.Lock()
	if !pu.closed {
		pu.agent.ClearObservations()
		pu.reportSoonLocked()
	}
	pu.access.Unlock()
	pu.refreshNow()
}

func (pu *puncher) refreshNow() {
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

func (pu *puncher) signal(from wire.ID, payload []byte) {
	now := time.Now()
	s, err := wire.DecodeSignal(payload)
	if err != nil {
		pu.node.logger.Debug("bad signal from ", from, ": ", err)
		return
	}
	pu.access.Lock()
	defer pu.access.Unlock()
	if pu.closed || pu.byShort[from.Short()] == nil || pu.byShort[from.Short()].id != from {
		return
	}
	pu.agent.SetRelayRTT(from.Short(), 2*pu.node.hub.RTT())
	pu.agent.HandleSignal(from.Short(), s, now)
	pu.scheduleLocked()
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
	payload, err := wire.EncodeSignal(m)
	if err != nil {
		return
	}
	pu.node.hub.sendSignal(p.id, payload)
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
