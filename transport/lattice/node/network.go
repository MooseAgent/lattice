package node

import (
	"net"
	"net/netip"
	"time"
)

const (
	egressSettle = 1500 * time.Millisecond
	egressPoll   = 25 * time.Millisecond
)

// local address the kernel would use toward addr. sends nothing.
func routeSource(addr netip.AddrPort) netip.Addr {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

func (n *Node) noteEgress() {
	if remote := n.hub.remote.Load(); remote != nil {
		n.egress.Store(new(routeSource(*remote)))
	}
}

// NetworkChanged takes a hint that routes or addresses changed, and rebinds
// if our way out toward the hub did. A change comes in steps and later hints
// may be held back, so it keeps looking for a while.
func (n *Node) NetworkChanged() {
	if !n.settling.CompareAndSwap(false, true) {
		return
	}
	defer n.settling.Store(false)
	for deadline := time.Now().Add(egressSettle); time.Now().Before(deadline) && n.ctx.Err() == nil; time.Sleep(egressPoll) {
		remote, last := n.hub.remote.Load(), n.egress.Load()
		if remote == nil || last == nil || routeSource(*remote) == *last {
			continue
		}
		n.logger.Debug("local address toward the hub changed; reopening direct sockets")
		n.Rebind()
	}
}

func (n *Node) RebindUnlessRecent(window time.Duration) {
	if n.rebound.since(time.Now()) > window {
		n.Rebind()
	}
}

// Rebind replaces the hub connection and every direct socket.
func (n *Node) Rebind() {
	n.rebound.set(time.Now())
	n.noteEgress()
	n.hub.reset()
	if n.punch != nil {
		n.punch.rebind()
	}
}
