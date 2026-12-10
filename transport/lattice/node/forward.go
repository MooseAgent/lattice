package node

import (
	"slices"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const maxEarlyPackets = 256

// WritePackets takes IP packets from the local stack.
func (n *Node) WritePackets(packets [][]byte) {
	if !n.fastStart && !n.mapped.Load() && n.queueEarly(packets) {
		return
	}
	now := time.Now()
	routes := n.routes.Load()
	for _, packet := range packets {
		flow, ok := parseFlow(packet)
		if !ok {
			continue
		}
		p := routes.lookup(flow.dst.Addr())
		if p == nil {
			continue
		}
		if p.info.Load().Dial {
			n.flows.open(flow, p.id, now)
		} else if !n.flows.replyTo(flow, p.id, now) {
			continue
		}
		p.send(packet, now)
	}
}

// before the first netmap packets wait, so the device can be up at once.
func (n *Node) queueEarly(packets [][]byte) bool {
	n.early.Lock()
	defer n.early.Unlock()
	if n.mapped.Load() {
		return false
	}
	for _, packet := range packets {
		if len(n.earlyQueue) < maxEarlyPackets {
			n.earlyQueue = append(n.earlyQueue, slices.Clone(packet))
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

func (n *Node) receive(p *peer, packet []byte, now time.Time) {
	flow, ok := parseFlow(packet)
	if !ok {
		return
	}
	info := p.info.Load()
	src := flow.src.Addr()
	if !containsAddr(info.Address, src) && n.routes.Load().lookup(src) != p {
		return
	}
	self := n.self.Load()
	if dst := flow.dst.Addr(); !containsAddr(self.Address, dst) && !containsAddr(self.Routes, dst) {
		return
	}
	if info.Accept {
		n.flows.open(flow, p.id, now)
	} else if !n.flows.replyTo(flow, p.id, now) {
		return
	}
	n.handler.DeliverPackets([][]byte{packet})
}

func (n *Node) hubRelay(from wire.ID, packet []byte) {
	if p := n.peerByID(from); p != nil {
		now := time.Now()
		p.touch(now)
		n.receive(p, packet, now)
	}
}
