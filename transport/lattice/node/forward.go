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
	)
	for i, packet := range packets {
		p := n.route(routes, packet.Bytes(), now)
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
func (n *Node) route(routes *routeTable, packet []byte, now time.Time) *peer {
	flow, ok := parseFlow(packet)
	if !ok {
		return nil
	}
	p := routes.lookup(flow.dst.Addr())
	if p == nil {
		return nil
	}
	if p.info.Load().Dial {
		n.flows.open(flow, p.id, now)
	} else if !n.flows.replyTo(flow, p.id, now) {
		return nil
	}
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

// buffer makes room for an IP packet the way the handler wants it.
func (n *Node) buffer(size int) *buf.Buffer {
	headroom := n.handler.Headroom()
	buffer := buf.NewSize(headroom + size)
	buffer.Resize(headroom, 0)
	return buffer
}

// receive takes over an IP packet a peer sent: to the stack, if the peer may send it.
func (n *Node) receive(p *peer, packet *buf.Buffer, now time.Time) {
	if n.admits(p, packet.Bytes(), now) {
		n.inbox.push(packet, now)
	} else {
		packet.Release()
	}
}

func (n *Node) admits(p *peer, packet []byte, now time.Time) bool {
	flow, ok := parseFlow(packet)
	if !ok {
		return false
	}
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

func (n *Node) hubRelay(from wire.ID, packet []byte) {
	if p := n.peerByID(from); p != nil {
		now := time.Now()
		p.touch(now)
		buffer := n.buffer(len(packet))
		buffer.Write(packet)
		n.receive(p, buffer, now)
	}
}
