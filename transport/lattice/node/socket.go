package node

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/tailscale/net/batching"
	"github.com/sagernet/tailscale/net/neterror"
	"github.com/sagernet/tailscale/net/packet"
)

const (
	socketBuffer = 8 << 20
	// system call slots per read on a batched socket. the kernel may fill
	// each with up to 64 datagrams from one sender.
	readSlots = 8
	// largest datagram that can be ours or QUIC's, with room to spare
	maxDatagram = 2048
	quicBacklog = 256
	// read errors in a row before a socket counts as dead
	readPatience = 64
)

// socket: one UDP socket of ours. We read it and take what is ours; QUIC,
// which shares the port, gets the rest through quicConn.
type socket struct {
	id   punch.SocketID
	conn net.PacketConn
	// main socket on Linux: many datagrams per system call, and the kernel's
	// segmentation offload where it has one
	batch batching.Conn
	// batched writes failed where plain ones work
	plainWrites atomic.Bool
	// IPv6 socket: IPv4 peers are addressed in mapped form
	mapped    bool
	quic      *quicConn
	transport *quic.Transport
}

func newSocket(id punch.SocketID, conn net.PacketConn) *socket {
	s := &socket{id: id, conn: conn}
	s.quic = &quicConn{socket: s, inbound: make(chan datagram, quicBacklog), closed: make(chan struct{}), expired: make(chan struct{})}
	s.transport = &quic.Transport{Conn: s.quic}
	udp, isUDP := conn.(*net.UDPConn)
	if !isUDP {
		return s
	}
	// "udp" sets the option for both families, as a dual-stack socket needs
	network, family := "udp4", "udp4"
	if local, ok := udp.LocalAddr().(*net.UDPAddr); ok && local.IP.To4() == nil {
		network, family, s.mapped = "udp6", "udp", true
	}
	if raw, err := udp.SyscallConn(); err == nil {
		// a path proves its MTU only if its packets cannot be fragmented
		control.DisableUDPFragment()(family, "", raw)
	}
	udp.SetReadBuffer(socketBuffer)
	udp.SetWriteBuffer(socketBuffer)
	if id == punch.MainSocket {
		s.batch, _ = batching.TryUpgradeToConn(udp, network, "", nil).(batching.Conn)
	}
	return s
}

func (s *socket) close() {
	s.transport.Close()
	s.conn.Close()
	close(s.quic.closed)
}

func unmapped(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// read hands every datagram to handle until the socket closes or fails.
// A datagram is only valid during the call.
func (s *socket) read(handle func(src netip.AddrPort, datagram []byte, now time.Time)) error {
	var (
		slab     []byte
		received []batching.ReceivedPacket
		failures int
	)
	if s.batch != nil {
		slab = make([]byte, readSlots*batching.ReadSlabMultiple)
		received = make([]batching.ReceivedPacket, readSlots*batching.MinimumReadBatchSize)
	} else {
		slab = make([]byte, maxDatagram)
	}
	for {
		var err error
		if s.batch != nil {
			var n int
			if n, err = s.batch.ReadBatch(slab, received); err == nil {
				now := time.Now()
				for _, r := range received[:n] {
					handle(unmapped(r.Source), slab[r.Offset:r.Offset+r.Size], now)
				}
			}
		} else {
			var (
				n    int
				from net.Addr
			)
			if n, from, err = s.conn.ReadFrom(slab); err == nil {
				handle(addrPortOf(from), slab[:n], time.Now())
			}
		}
		switch {
		case err == nil:
			failures = 0
		case errors.Is(err, net.ErrClosed):
			return err
		default:
			// e.g. an ICMP error for a packet sent earlier
			if failures++; failures > readPatience {
				return err
			}
		}
	}
}

// write sends datagrams to one address in as few system calls as the socket allows.
func (s *socket) write(datagrams [][]byte, v *via) error {
	if s.batch != nil && !s.plainWrites.Load() {
		err := s.writeBatched(datagrams, v)
		if err == nil {
			return nil
		}
		// some may go twice; the receiver opens each once
		if s.writePlain(datagrams, v) != nil {
			return err
		}
		s.plainWrites.Store(true)
		return nil
	}
	return s.writePlain(datagrams, v)
}

func (s *socket) writePlain(datagrams [][]byte, v *via) error {
	for _, datagram := range datagrams {
		if _, err := s.conn.WriteTo(datagram, v.udp); err != nil {
			return err
		}
	}
	return nil
}

func (s *socket) writeBatched(datagrams [][]byte, v *via) error {
	for len(datagrams) > 0 {
		n := min(len(datagrams), batching.MaximumWriteBatchSize)
		err := s.batch.WriteBatchTo(datagrams[:n], v.wire, packet.GeneveHeader{}, 0)
		// the kernel refused offload on this route; the batch was sent again without
		if disabled, ok := errors.AsType[neterror.ErrUDPGSODisabled](err); ok {
			err = disabled.RetryErr
		}
		if err != nil {
			return err
		}
		datagrams = datagrams[n:]
	}
	return nil
}

// via: where a tunnel sends, and expects to hear from.
type via struct {
	socket *socket
	addr   netip.AddrPort
	// addr as each way of writing wants it
	udp  *net.UDPAddr
	wire netip.AddrPort
}

func newVia(s *socket, addr netip.AddrPort) *via {
	v := &via{socket: s, addr: addr, udp: net.UDPAddrFromAddrPort(addr), wire: addr}
	if s.mapped {
		v.wire = netip.AddrPortFrom(netip.AddrFrom16(addr.Addr().As16()), addr.Port())
	}
	return v
}

type datagram struct {
	data []byte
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
func (c *quicConn) offer(src netip.AddrPort, b []byte) {
	select {
	case c.inbound <- datagram{bytes.Clone(b), net.UDPAddrFromAddrPort(src)}:
	default:
	}
}

func (c *quicConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.access.Lock()
	expired := c.expired
	c.access.Unlock()
	select {
	case d := <-c.inbound:
		return copy(p, d.data), d.from, nil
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
