package node

import (
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/buf"
)

const maxEarlyPackets = 256

// WritePackets takes over IP packets from the local stack. Packets in a row
// for one peer go out together.
func (n *Node) WritePackets(packets []*buf.Buffer) {
	if !n.fastStart && !n.mapped.Load() && n.queueEarly(packets) {
		return
	}
	now := time.Now()
	routes := n.routes.Load()
	var (
		to    *peer
		start int
		last  verdict
	)
	for i, packet := range packets {
		p := n.route(routes, packet.Bytes(), now, &last)
		if p == nil {
			packet.Release()
		}
		if p == to {
			continue
		}
		if to != nil {
			to.send(packets[start:i], now)
		}
		to, start = p, i
	}
	if to != nil {
		to.send(packets[start:], now)
	}
}

// route names the peer an outbound packet goes to, if it may go at all.
func (n *Node) route(routes *routeTable, packet []byte, now time.Time, last *verdict) *peer {
	flow, ok := parseFlow(packet)
	if !ok {
		return nil
	}
	if last.flow == flow && last.now.Equal(now) {
		return last.peer
	}
	p := routes.lookup(flow.dst.Addr())
	if p != nil {
		if p.info.Load().Dial {
			n.flows.open(flow, p.id, now)
		} else if !n.flows.replyTo(flow, p.id, now) {
			p = nil
		}
	}
	*last = verdict{flow: flow, now: now, peer: p}
	return p
}

// before the first netmap packets wait, so the device can be up at once.
func (n *Node) queueEarly(packets []*buf.Buffer) bool {
	n.early.Lock()
	defer n.early.Unlock()
	if n.mapped.Load() {
		return false
	}
	for _, packet := range packets {
		if len(n.earlyQueue) < maxEarlyPackets {
			n.earlyQueue = append(n.earlyQueue, packet)
		} else {
			packet.Release()
		}
	}
	return true
}

func (n *Node) flushEarly() {
	n.early.Lock()
	queue := n.earlyQueue
	n.earlyQueue = nil
	n.early.Unlock()
	if len(queue) > 0 {
		n.WritePackets(queue)
	}
}

// receive takes over an IP packet a peer sent: for the stack, if the peer may send it.
func (n *Node) receive(p *peer, packet *buf.Buffer, now time.Time, in *intake) {
	if n.admits(p, packet.Bytes(), now, &in.judged) {
		in.packets = append(in.packets, packet)
	} else {
		packet.Release()
	}
}

// deliver hands what a reader gathered to the stack.
func (n *Node) deliver(in *intake, now time.Time) {
	n.inbox.push(in.packets, now)
	clear(in.packets)
	in.packets = in.packets[:0]
}

func (n *Node) admits(p *peer, packet []byte, now time.Time, last *verdict) bool {
	flow, ok := parseFlow(packet)
	if !ok {
		return false
	}
	if last.flow != flow || !last.now.Equal(now) || last.peer != p {
		*last = verdict{flow: flow, now: now, peer: p, ok: n.admitsFlow(p, flow, now)}
	}
	return last.ok
}

func (n *Node) admitsFlow(p *peer, flow flowKey, now time.Time) bool {
	info := p.info.Load()
	src := flow.src.Addr()
	if !containsAddr(info.Address, src) && n.routes.Load().lookup(src) != p {
		return false
	}
	self := n.self.Load()
	if dst := flow.dst.Addr(); !containsAddr(self.Address, dst) && !containsAddr(self.Routes, dst) {
		return false
	}
	if info.Accept {
		n.flows.open(flow, p.id, now)
		return true
	}
	return n.flows.replyTo(flow, p.id, now)
}

// hubRelay takes over a relayed IP packet, in the buffer its frame came in.
func (n *Node) hubRelay(from wire.ID, packet *buf.Buffer, now time.Time) {
	p := n.peerByID(from)
	if p == nil {
		packet.Release()
		return
	}
	p.touch(now)
	n.receive(p, packet, now, &n.relayed)
	n.deliver(&n.relayed, now)
}
