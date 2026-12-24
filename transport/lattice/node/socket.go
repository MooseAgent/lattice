package node

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	// what a 10 Gbit/s path delivers in the 10 ms a reader may wait for a CPU.
	// The kernel grants no more than its own limit.
	socketBuffer = 16 << 20
	// ours and QUIC's end at directPacket; a path of Ethernet carries no
	// datagram longer than this
	maxDatagram = 1500
	quicBacklog = 256
	// read errors in a row before a socket counts as dead
	readPatience = 64
)

// socket: one UDP socket of ours. We read it and take what is ours; QUIC,
// which shares the port, gets the rest through quicConn. Reads and writes
// go many datagrams per system call, with the kernel's segmentation offload
// where it has one.
type socket struct {
	id   punch.SocketID
	conn net.PacketConn
	udp  *udp.Socket
	// IPv6 socket: IPv4 peers are addressed in mapped form
	mapped bool
	// smaller of the receive and send buffers the kernel granted
	buffer int
	// the reader's
	intake    intake
	quic      *quicConn
	transport *quic.Transport
}

// headroom: bytes to keep free in front of every datagram read.
func newSocket(id punch.SocketID, conn net.PacketConn, headroom int) *socket {
	s := &socket{id: id, conn: conn, buffer: socketBuffer}
	s.quic = &quicConn{socket: s, inbound: make(chan datagram, quicBacklog), closed: make(chan struct{}), expired: make(chan struct{})}
	s.transport = &quic.Transport{Conn: s.quic}
	if raw, isUDP := conn.(*net.UDPConn); isUDP {
		// "udp" sets the option for both families, as a dual-stack socket needs
		family := "udp4"
		if local, ok := raw.LocalAddr().(*net.UDPAddr); ok && local.IP.To4() == nil {
			family, s.mapped = "udp", true
		}
		if syscallConn, err := raw.SyscallConn(); err == nil {
			// a path proves its MTU only if its packets cannot be fragmented
			control.DisableUDPFragment()(family, "", syscallConn)
		}
		raw.SetReadBuffer(socketBuffer)
		raw.SetWriteBuffer(socketBuffer)
		s.buffer = granted(raw)
	}
	s.udp = udp.NewDetourSocket(conn, N.ReadWaitOptions{FrontHeadroom: headroom, MTU: maxDatagram})
	return s
}

func (s *socket) close() {
	s.transport.Close()
	s.udp.Close()
	close(s.quic.closed)
}

// read hands every datagram, and its buffer, to handle until the socket
// closes or fails, and calls after once for the datagrams of each read.
func (s *socket) read(handle func(src netip.AddrPort, datagram *buf.Buffer, now time.Time), after func(now time.Time)) error {
	var (
		raw M.Socksaddr
		src netip.AddrPort
	)
	for failures := 0; ; {
		datagrams, sources, err := s.udp.ReadPackets()
		switch {
		case err == nil:
			failures = 0
			now := time.Now()
			for i, datagram := range datagrams {
				// a read is mostly one peer's
				if sources[i] != raw {
					raw, src = sources[i], sources[i].Unwrap().AddrPort()
				}
				handle(src, datagram, now)
			}
			after(now)
		case s.udp.Closed() || errors.Is(err, net.ErrClosed):
			return err
		default:
			// e.g. an ICMP error for a packet sent earlier
			if failures++; failures > readPatience {
				return err
			}
		}
	}
}

// write sends datagrams to one address and releases them.
func (s *socket) write(datagrams []*buf.Buffer, v *via) error {
	return s.udp.WritePackets(datagrams, v.wire)
}

// via: where a tunnel sends, and expects to hear from.
type via struct {
	socket *socket
	addr   netip.AddrPort
	wire   M.Socksaddr
}

func newVia(s *socket, addr netip.AddrPort) *via {
	wire := addr
	if s.mapped {
		wire = netip.AddrPortFrom(netip.AddrFrom16(addr.Addr().As16()), addr.Port())
	}
	return &via{socket: s, addr: addr, wire: M.SocksaddrFromNetIP(wire)}
}

type datagram struct {
	data *buf.Buffer
	from net.Addr
}

// quicConn is the socket as QUIC sees it: the datagrams that were not ours.
type quicConn struct {
	socket  *socket
	inbound chan datagram
	closed  chan struct{}

	access  sync.Mutex
	expired chan struct{}
}

var _ net.PacketConn = (*quicConn)(nil)

// offer queues a datagram for QUIC, which resends what does not fit.
func (c *quicConn) offer(src netip.AddrPort, data *buf.Buffer) {
	select {
	case c.inbound <- datagram{data, net.UDPAddrFromAddrPort(src)}:
	default:
		data.Release()
	}
}

func (c *quicConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.access.Lock()
	expired := c.expired
	c.access.Unlock()
	select {
	case d := <-c.inbound:
		defer d.data.Release()
		return copy(p, d.data.Bytes()), d.from, nil
	case <-expired:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *quicConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.socket.conn.WriteTo(p, addr)
}

// SetReadDeadline knows now and never: QUIC asks for nothing else, to get
// its reader out of ReadFrom when it closes.
func (c *quicConn) SetReadDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	select {
	case <-c.expired:
		if t.IsZero() {
			c.expired = make(chan struct{})
		}
	default:
		if !t.IsZero() {
			close(c.expired)
		}
	}
	return nil
}

func (c *quicConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *quicConn) SetWriteDeadline(time.Time) error { return nil }
func (c *quicConn) LocalAddr() net.Addr              { return c.socket.conn.LocalAddr() }

// the socket's owner closes it
func (c *quicConn) Close() error { return nil }
