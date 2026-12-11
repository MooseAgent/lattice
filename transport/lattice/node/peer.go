package node

import (
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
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
	old := p.info.Swap(&info)
	if !old.PublicKey.Equal(info.PublicKey) {
		p.closeTunnel()
	}
}

func (p *peer) touch(now time.Time) {
	if pu := p.node.punch; pu != nil && p.touched.due(now, touchInterval) {
		pu.connect(p, now)
	}
}

func tooLarge(packet []byte) bool { return len(packet) > maxDirectIP }

// send takes IP packets for this peer: direct if there is a tunnel and they
// fit, by relay if not, both ways while the tunnel is suspect.
func (p *peer) send(packets [][]byte, now time.Time) {
	p.touch(now)
	sent := false
	if t := p.direct.Load(); t != nil {
		direct := packets
		if slices.ContainsFunc(packets, tooLarge) {
			if p.oversized.CompareAndSwap(false, true) {
				p.node.logger.Warn("packets to ", p.name(), " exceed the direct path's ", maxDirectIP,
					" bytes; such packets go by relay, consider a lower mtu")
			}
			direct = slices.DeleteFunc(slices.Clone(packets), tooLarge)
		}
		if sent = len(direct) == 0 || t.send(direct, now); sent && len(direct) > 0 {
			p.owed.owe(now)
		}
	}
	relayAll := !sent || p.suspect.Load()
	for _, packet := range packets {
		if relayAll || tooLarge(packet) {
			p.node.hub.sendRelay(p.id, packet, now)
		}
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
		p.node.logger.Debug("direct tunnel to ", p.name(), " closed")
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
