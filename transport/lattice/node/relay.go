package node

import (
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
)

type relayAddr wire.ID

func (a relayAddr) Network() string { return "lattice-relay" }
func (a relayAddr) String() string  { return wire.ID(a).String() }

type relayPacket struct {
	from    wire.ID
	payload []byte
}

// relayConn is the PacketConn QUIC sees for hub-relayed paths; addresses are peer IDs.
type relayConn struct {
	self     wire.ID
	send     func(to wire.ID, payload []byte) bool
	incoming chan relayPacket
	done     chan struct{}
	once     sync.Once
	deadline deadline
}

func newRelayConn(self wire.ID, send func(wire.ID, []byte) bool) *relayConn {
	return &relayConn{
		self:     self,
		send:     send,
		incoming: make(chan relayPacket, 1024),
		done:     make(chan struct{}),
		deadline: newDeadline(),
	}
}

func (c *relayConn) deliver(from wire.ID, payload []byte) {
	select {
	case c.incoming <- relayPacket{from: from, payload: payload}:
	default:
	}
}

func (c *relayConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-c.incoming:
		return copy(b, p.payload), relayAddr(p.from), nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-c.deadline.wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *relayConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	to, ok := addr.(relayAddr)
	if !ok {
		return 0, net.InvalidAddrError("not a relay address")
	}
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	c.send(wire.ID(to), b)
	return len(b), nil
}

func (c *relayConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

func (c *relayConn) LocalAddr() net.Addr { return relayAddr(c.self) }

func (c *relayConn) SetDeadline(t time.Time) error     { return c.SetReadDeadline(t) }
func (c *relayConn) SetReadDeadline(t time.Time) error { c.deadline.set(t); return nil }
func (c *relayConn) SetWriteDeadline(time.Time) error  { return nil }

type deadline struct {
	access sync.Mutex
	timer  *time.Timer
	fired  chan struct{}
}

func newDeadline() deadline { return deadline{fired: make(chan struct{})} }

func (d *deadline) wait() <-chan struct{} {
	d.access.Lock()
	defer d.access.Unlock()
	return d.fired
}

func (d *deadline) set(t time.Time) {
	d.access.Lock()
	defer d.access.Unlock()
	if d.timer != nil {
		d.timer.Stop()
	}
	select {
	case <-d.fired:
		d.fired = make(chan struct{})
	default:
	}
	if t.IsZero() {
		return
	}
	fired := d.fired
	d.timer = time.AfterFunc(time.Until(t), func() { close(fired) })
}
