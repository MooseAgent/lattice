package node

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/session"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing-tailscale/stun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const candidateInterval = time.Minute

// puncher owns the UDP sockets and drives punch.Agent. lock order: Node, puncher, peer.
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
	stunPending map[[12]byte]stunRequest
	observed    map[netip.AddrPort]netip.AddrPort
	remotes     map[uint32]wire.Endpoints
	proven      map[uint32]uint64
	epoch       uint64
	mapped      bool
	stale       bool
	mainPort    uint16

	reportPending bool
	reported      wire.Endpoints
	reportBody    []byte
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
		stunPending: make(map[[12]byte]stunRequest),
		observed:    make(map[netip.AddrPort]netip.AddrPort),
		remotes:     make(map[uint32]wire.Endpoints),
		proven:      make(map[uint32]uint64),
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
	pu.timer = time.AfterFunc(time.Hour, pu.tick)
	if err := pu.rebuild(); err != nil {
		return err
	}
	pu.node.goroutine(pu.refreshLoop)
	return nil
}

// rebuild replaces every socket and the agent: after a network change the old
// ones are closed or face a dead path.
func (pu *puncher) rebuild() error {
	pu.access.Lock()
	old := pu.sockets
	pu.sockets = make(map[punch.SocketID]*socket)
	pu.nextSocket = 0
	// before the sockets close: connections die with them, sessions do not
	for _, p := range pu.byShort {
		if t := p.direct.Load(); t != nil {
			t.strand(time.Now().Add(strandedFor))
		}
	}
	pu.access.Unlock()
	// unlocked: closing waits for QUIC to wind down
	for _, s := range old {
		s.close()
	}
	pu.access.Lock()
	defer pu.access.Unlock()
	if pu.closed {
		return net.ErrClosed
	}
	main, err := pu.openSocketLocked(pu.listenPort)
	pu.stale = err != nil
	if err != nil {
		return E.Cause(err, "open direct UDP socket")
	}
	if addr, ok := main.conn.LocalAddr().(*net.UDPAddr); ok {
		pu.mainPort = uint16(addr.Port)
	}
	agent, err := punch.NewAgent(pu.config, pu.node.id.Short(), pu, pu.mainPort)
	if err != nil {
		return err
	}
	for short, r := range pu.remotes {
		agent.SetRemote(short, r.Candidates, r.Profile)
	}
	pu.agent = agent
	pu.epoch = max(uint64(time.Now().UnixNano()), pu.epoch+1)
	clear(pu.stunPending)
	clear(pu.observed)
	pu.reported, pu.reportBody = wire.Endpoints{}, nil
	for _, p := range pu.byShort {
		p.redial(main)
	}
	pu.scheduleLocked()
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
	s := newSocket(pu.nextSocket, conn, n.handler.Headroom())
	pu.nextSocket++
	if s.buffer < socketBuffer {
		n.smallBuffer.Do(func() {
			n.logger.Warn("the kernel gave the direct UDP socket a buffer of ", s.buffer>>10, " KiB, where ", socketBuffer>>10,
				" KiB were asked for. On a path of 1 Gbit/s or more, packets are lost while this process waits for a CPU. ",
				"On Linux, net.core.rmem_max and net.core.wmem_max set the limit; ", socketBuffer, " allows the full size")
		})
	}
	listener, err := s.transport.Listen(n.serverTLS, quicConfig())
	if err != nil {
		conn.Close()
		return nil, err
	}
	n.accept(listener, s)
	n.goroutine(func() { pu.readLoop(s) })
	pu.sockets[s.id] = s
	return s, nil
}

func (pu *puncher) socket(id punch.SocketID) *socket {
	pu.access.Lock()
	defer pu.access.Unlock()
	return pu.sockets[id]
}

func addrPortOf(addr net.Addr) netip.AddrPort {
	if u, ok := addr.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}

// readLoop sorts what arrives on a socket: data to its tunnel, STUN and
// probes to the puncher, the rest to QUIC.
func (pu *puncher) readLoop(s *socket) {
	n := pu.node
	err := s.read(func(src netip.AddrPort, datagram *buf.Buffer, now time.Time) {
		b := datagram.Bytes()
		if index, ok := session.Index(b); ok {
			n.open(s, src, index, datagram, now)
		} else if stun.Is(b) {
			pu.stunReply(s.id, src, b)
			datagram.Release()
		} else if punch.MaybeProbe(b) && pu.probe(s, src, b, now) {
			datagram.Release()
		} else {
			s.quic.offer(src, datagram)
		}
	}, func(now time.Time) { n.deliver(&s.intake, now) })
	pu.access.Lock()
	defer pu.access.Unlock()
	if !pu.closed && pu.sockets[s.id] == s {
		n.logger.Debug("direct UDP socket stopped reading: ", err)
		pu.stale = true
	}
}

func (pu *puncher) probe(s *socket, src netip.AddrPort, b []byte, now time.Time) bool {
	pu.access.Lock()
	defer pu.access.Unlock()
	if pu.closed || pu.sockets[s.id] != s {
		return true
	}
	consumed := pu.agent.HandlePacket(s.id, src, b, now)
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

// after every agent call: rearm the tick, report local changes.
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
			pu.access.Lock()
			stale := pu.stale
			pu.access.Unlock()
			if stale {
				pu.rebind()
			}
			pu.updateCandidates()
		case <-pu.node.ctx.Done():
			return
		}
	}
}

func (pu *puncher) updateCandidates() {
	self := pu.node.self.Load()
	addrs := pu.localAddrs()
	pu.access.Lock()
	defer pu.access.Unlock()
	var candidates []punch.Candidate
	for _, addr := range addrs {
		if !containsAddr(self.Address, addr) {
			candidates = append(candidates, punch.Candidate{Addr: netip.AddrPortFrom(addr, pu.mainPort), Kind: punch.KindLocal})
		}
	}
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

// under Node lock.
func (pu *puncher) netmapUpdated(m wire.Netmap, removed []*peer) {
	pu.access.Lock()
	pu.stunServers = slices.Clone(m.STUN)
	pu.mapped = true
	clear(pu.byShort)
	now := time.Now()
	for _, p := range pu.node.peers {
		pu.byShort[p.id.Short()] = p
		if pu.closed {
			continue
		}
		info := p.info.Load()
		e, err := wire.DecodeEndpoints(info.Endpoints, now)
		if err != nil {
			pu.node.logger.Debug("ignored endpoints of ", describe(info.Node), " from the hub: ", err)
		}
		pu.setRemoteLocked(p.id.Short(), e, false)
	}
	if !pu.closed {
		for _, p := range removed {
			delete(pu.remotes, p.id.Short())
			delete(pu.proven, p.id.Short())
			pu.agent.RemovePeer(p.id.Short())
		}
	}
	pu.access.Unlock()
	pu.refreshNow()
}

func (pu *puncher) rebind() {
	if err := pu.rebuild(); err != nil {
		pu.node.logger.Warn("reopen direct UDP socket: ", err, "; peers stay on relay until it opens")
	}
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
	// a path without a tunnel, e.g. its connection died: dial again
	if path, _ := pu.agent.Path(short); path.Valid() {
		p.pathChanged(path)
	}
	pu.scheduleLocked()
}

func (pu *puncher) heard(p *peer, t *tunnel, now time.Time) {
	pu.access.Lock()
	defer pu.access.Unlock()
	if !pu.closed && pu.byShort[p.id.Short()] == p {
		v := t.via.Load()
		pu.agent.Heard(p.id.Short(), v.socket.id, v.addr, now)
	}
}

func (pu *puncher) adopt(p *peer, t *tunnel) {
	pu.access.Lock()
	defer pu.access.Unlock()
	v := t.via.Load()
	if pu.closed || pu.byShort[p.id.Short()] != p || pu.sockets[v.socket.id] != v.socket {
		return
	}
	pu.agent.Adopt(p.id.Short(), v.socket.id, v.addr, t.conn.ConnectionStats().SmoothedRTT, time.Now())
	pu.scheduleLocked()
}

func (pu *puncher) signal(from wire.ID, payload []byte) {
	now := time.Now()
	s, err := wire.DecodeSignal(payload)
	if err != nil {
		pu.node.logger.Debug("ignored signal from ", from, ": ", err)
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
			pu.node.logger.Debug("open extra direct UDP socket: ", err)
			break
		}
		ids = append(ids, s.id)
	}
	return ids
}

// async: closing waits for QUIC to wind down.
func (pu *puncher) CloseSocket(id punch.SocketID) {
	if s, ok := pu.sockets[id]; ok && id != punch.MainSocket {
		delete(pu.sockets, id)
		pu.node.goroutine(s.close)
	}
}

func (pu *puncher) PathChanged(short uint32, path punch.Path) {
	if p, ok := pu.byShort[short]; ok {
		if path.Valid() {
			pu.node.logger.Debug("found a path to ", describe(p.info.Load().Node), " at ", path.Addr, ", RTT ", path.RTT)
		}
		p.pathChanged(path)
	}
}
