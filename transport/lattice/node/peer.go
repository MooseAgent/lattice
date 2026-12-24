package node

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/buf"
)

const (
	touchInterval = time.Second
	heardInterval = 500 * time.Millisecond

	watchInterval = 50 * time.Millisecond
	suspectSlack  = heardDelay + watchInterval
	suspectBlind  = 250 * time.Millisecond
)

type peer struct {
	node *Node
	id   wire.ID
	info atomic.Pointer[wire.Peer]

	direct atomic.Pointer[tunnel]
	owed   debt
	// suspect: direct may be dead, relay gets a copy
	suspect   atomic.Bool
	oversized atomic.Bool

	touched stamp
	heardAt stamp

	access   sync.Mutex
	dialing  *attempt
	lastFail time.Time
	lastAddr netip.AddrPort
	lastUp   time.Time
	closed   bool
}

func newPeer(n *Node, info wire.Peer) *peer {
	p := &peer{node: n, id: info.ID}
	p.info.Store(&info)
	return p
}

func (p *peer) name() string { return describe(p.info.Load().Node) }

func (p *peer) update(info wire.Peer) {
	p.access.Lock()
	old := p.info.Swap(&info)
	p.access.Unlock()
	if !old.PublicKey.Equal(info.PublicKey) {
		p.closeTunnel()
	}
}

func (p *peer) touch(now time.Time) {
	if pu := p.node.punch; pu != nil && p.touched.due(now, touchInterval) {
		pu.connect(p, now)
	}
}

// send takes over IP packets for this peer: direct if there is a tunnel and
// they fit, by relay if not, both ways while the tunnel is suspect. A packet
// goes by relay in its own buffer. One that goes both ways is sealed where
// it lies, so its copy for the relay is made first.
func (p *peer) send(packets []*buf.Buffer, now time.Time) {
	p.touch(now)
	t := p.direct.Load()
	suspect := p.suspect.Load()
	direct := packets[:0]
	for _, packet := range packets {
		large := packet.Len() > maxDirectIP
		if large && t != nil && p.oversized.CompareAndSwap(false, true) {
			p.node.logger.Warn("a ", packet.Len(), "-byte packet to ", p.name(), " is larger than a direct path carries (",
				maxDirectIP, " bytes); packets of this size go by relay. Set mtu to ", maxDirectIP, " or less to keep them direct")
		}
		if t == nil || large {
			p.node.hub.sendRelay(wire.Addressed(wire.FrameRelay, p.id, packet), now)
			continue
		}
		if suspect {
			p.node.hub.sendRelay(wire.NewFrame(wire.FrameRelay, p.id[:], packet.Bytes()), now)
		}
		direct = append(direct, packet)
	}
	if len(direct) == 0 {
		return
	}
	if t.send(direct, now) {
		p.owed.owe(now)
	} else {
		// those packets are gone; the next ones also go by relay
		p.suspect.Store(true)
	}
}

// watch: sent but silent too long makes the path suspect, until it hears again.
func (p *peer) watch(now time.Time) {
	t := p.direct.Load()
	if t == nil {
		return
	}
	if t.expired(now) {
		p.drop(t)
		return
	}
	if silent, owing := p.owed.age(now); owing != 0 && silent > t.patience() {
		p.suspect.Store(true)
	}
}

// doubt: hint that the path died. hedge until the tunnel hears news.
func (p *peer) doubt() {
	if p.direct.Load() != nil {
		p.suspect.Store(true)
	}
}

func (p *peer) heard(t *tunnel, now time.Time) {
	if p.heardAt.due(now, heardInterval) {
		p.node.punch.heard(p, t, now)
	}
}

func (p *peer) drop(t *tunnel) {
	if p.direct.CompareAndSwap(t, nil) {
		p.access.Lock()
		p.lastUp = time.Now()
		p.access.Unlock()
		p.suspect.Store(false)
		p.node.logger.Info("direct path to ", p.name(), " closed; its packets go by relay")
	}
	p.node.discard(t)
}

// under puncher lock: hand off only. lower ID dials a punched path.
func (p *peer) pathChanged(path punch.Path) {
	if !path.Valid() {
		if t := p.direct.Load(); t != nil {
			p.node.goroutine(func() { p.drop(t) })
		}
		return
	}
	if p.node.id.Compare(p.id) < 0 {
		p.ensureDirect(path, false)
	}
}

func (p *peer) closeTunnel() {
	if t := p.direct.Swap(nil); t != nil {
		p.node.discard(t)
	}
}

func (p *peer) close() {
	p.access.Lock()
	p.closed = true
	if p.dialing != nil {
		p.dialing.cancel()
	}
	p.access.Unlock()
	p.closeTunnel()
}
