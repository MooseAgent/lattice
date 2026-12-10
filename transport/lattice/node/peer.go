package node

import (
	"crypto/tls"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const (
	touchInterval = time.Second
	heardInterval = 500 * time.Millisecond

	watchInterval = 50 * time.Millisecond
	// ack delay + one watch tick
	suspectSlack = 75 * time.Millisecond
	suspectBlind = 250 * time.Millisecond
)

type peer struct {
	node *Node
	id   wire.ID
	info atomic.Pointer[wire.Peer]

	direct atomic.Pointer[tunnel]
	// handshake not done: receive, send copies, rely on nothing. [0] ours, [1] theirs.
	unproven [2]atomic.Pointer[tunnel]
	owed     debt
	// suspect: direct may be dead, relay gets a copy
	suspect   atomic.Bool
	oversized atomic.Bool

	touched stamp
	heardAt stamp

	access   sync.Mutex
	sessions tls.ClientSessionCache
	dialing  *attempt
	priming  bool
	lastFail time.Time
	lastAddr netip.AddrPort
	lastUp   time.Time
	closed   bool
}

func newPeer(n *Node, info wire.Peer) *peer {
	p := &peer{node: n, id: info.ID, sessions: tls.NewLRUClientSessionCache(1)}
	p.info.Store(&info)
	return p
}

func (p *peer) name() string { return describe(p.info.Load().Node) }

func (p *peer) update(info wire.Peer) {
	old := p.info.Swap(&info)
	if !old.PublicKey.Equal(info.PublicKey) {
		p.access.Lock()
		p.sessions = tls.NewLRUClientSessionCache(1)
		p.access.Unlock()
		p.closeTunnels()
	}
}

func (p *peer) touch(now time.Time) {
	if pu := p.node.punch; pu != nil && p.touched.due(now, touchInterval) {
		pu.connect(p, now)
	}
}

func (p *peer) send(packet []byte, now time.Time) {
	p.touch(now)
	t := p.direct.Load()
	sent := t != nil && p.sendOn(t, packet)
	if sent {
		p.owed.owe(now)
	}
	for i := range p.unproven {
		if u := p.unproven[i].Load(); u != nil {
			p.sendOn(u, packet)
		}
	}
	if !sent || p.suspect.Load() {
		p.node.hub.sendRelay(p.id, packet, now)
	}
}

func (p *peer) sendOn(t *tunnel, packet []byte) bool {
	err := t.conn.SendDatagram(packet)
	if err == nil {
		return true
	}
	if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		if p.oversized.CompareAndSwap(false, true) {
			p.node.logger.Warn("packet of ", len(packet), " bytes to ", p.name(), " exceeds the direct path's ",
				tooLarge.MaxDatagramPayloadSize, "; such packets go by relay, consider a lower mtu")
		}
		return false
	}
	if !errors.Is(err, quic.Err0RTTRejected) {
		p.drop(t)
	}
	return false
}

// watch: sent but silent past the budget makes the path suspect, until it hears again.
func (p *peer) watch(now time.Time) {
	t := p.direct.Load()
	silent, owing := p.owed.age(now)
	if t == nil || owing == 0 && !p.suspect.Load() {
		return
	}
	stats := t.conn.ConnectionStats()
	if t.progress(stats) {
		p.owed.settle()
		p.suspect.Store(false)
		p.heard(t, now)
		return
	}
	budget := suspectBlind
	if stats.SmoothedRTT > 0 {
		budget = stats.SmoothedRTT + 4*stats.MeanDeviation + suspectSlack
	}
	if silent > budget {
		p.suspect.Store(true)
	}
}

// doubt: hint that the path died. hedge until the tunnel hears news.
func (p *peer) doubt() {
	if t := p.direct.Load(); t != nil {
		t.progress(t.conn.ConnectionStats())
		p.suspect.Store(true)
	}
}

func (p *peer) heard(t *tunnel, now time.Time) {
	if p.heardAt.due(now, heardInterval) {
		p.node.punch.heard(p, t, now)
	}
}

func (p *peer) receiveLoop(t *tunnel) {
	n := p.node
	for {
		packet, err := t.conn.ReceiveDatagram(n.ctx)
		if errors.Is(err, quic.Err0RTTRejected) {
			if _, err = t.conn.NextConnection(n.ctx); err == nil {
				continue
			}
		}
		if err != nil {
			p.drop(t)
			return
		}
		now := time.Now()
		p.touch(now)
		if p.direct.Load() == t {
			p.heard(t, now)
		}
		n.receive(p, packet, now)
	}
}

func (p *peer) drop(t *tunnel) {
	for i := range p.unproven {
		p.unproven[i].CompareAndSwap(t, nil)
	}
	if p.direct.CompareAndSwap(t, nil) {
		p.access.Lock()
		p.lastUp = time.Now()
		p.access.Unlock()
		p.suspect.Store(false)
		p.node.logger.Debug("direct tunnel to ", p.name(), " closed")
	}
	t.close()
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

func (p *peer) closeTunnels() {
	if t := p.direct.Swap(nil); t != nil {
		t.close()
	}
	for i := range p.unproven {
		if t := p.unproven[i].Swap(nil); t != nil {
			t.close()
		}
	}
}

func (p *peer) close() {
	p.access.Lock()
	p.closed = true
	if p.dialing != nil {
		p.dialing.cancel()
	}
	p.access.Unlock()
	p.closeTunnels()
}
