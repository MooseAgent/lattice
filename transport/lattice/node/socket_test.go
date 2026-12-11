package node

import (
	"bytes"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"

	"github.com/stretchr/testify/require"
)

type arrival struct {
	src  netip.AddrPort
	data []byte
}

func listenSocket(t *testing.T, network, address string, id punch.SocketID) (*socket, chan arrival) {
	conn, err := net.ListenPacket(network, address)
	require.NoError(t, err)
	s := newSocket(id, conn)
	arrivals := make(chan arrival, 1024)
	var done sync.WaitGroup
	done.Go(func() {
		s.read(func(src netip.AddrPort, b []byte, _ time.Time) {
			arrivals <- arrival{src, bytes.Clone(b)}
		})
	})
	t.Cleanup(func() {
		s.close()
		done.Wait()
	})
	return s, arrivals
}

func portOf(s *socket) uint16 { return uint16(s.conn.LocalAddr().(*net.UDPAddr).Port) }

// every datagram arrives whole, in order and once, whatever the kernel
// joined on the way out or on the way in.
func TestSocketCarriesBatchesIntact(t *testing.T) {
	for _, c := range []struct{ name, network, listen, loopback string }{
		{"IPv4", "udp4", "127.0.0.1:0", "127.0.0.1"},
		{"dual stack to IPv4", "udp", "[::]:0", "127.0.0.1"},
		{"dual stack to IPv6", "udp", "[::]:0", "::1"},
	} {
		for _, id := range []punch.SocketID{punch.MainSocket, punch.MainSocket + 1} {
			name := c.name + ", batched"
			if id != punch.MainSocket {
				name = c.name + ", plain"
			}
			t.Run(name, func(t *testing.T) {
				if probe, err := net.ListenPacket("udp6", "[::1]:0"); err != nil && c.network == "udp" {
					t.Skip("no IPv6 on this machine")
				} else if err == nil {
					probe.Close()
				}
				from, _ := listenSocket(t, c.network, c.listen, id)
				to, arrivals := listenSocket(t, c.network, c.listen, id)
				if runtime.GOOS == "linux" {
					require.Equal(t, id == punch.MainSocket, to.batch != nil, "only the main socket is batched")
				}
				var datagrams [][]byte
				for i := range 300 {
					size := 1309
					switch {
					case i%50 == 49:
						size = 40
					case i >= 200:
						size = 100 + i
					}
					datagram := bytes.Repeat([]byte{byte(i)}, size)
					datagram[0], datagram[1] = byte(i>>8), byte(i)
					datagrams = append(datagrams, datagram)
				}
				dst := netip.AddrPortFrom(netip.MustParseAddr(c.loopback), portOf(to))
				require.NoError(t, from.write(datagrams, newVia(from, dst)))
				for i, want := range datagrams {
					select {
					case got := <-arrivals:
						require.Equal(t, want, got.data, "datagram %d", i)
						require.Equal(t, netip.AddrPortFrom(netip.MustParseAddr(c.loopback), portOf(from)), got.src)
					case <-time.After(5 * time.Second):
						t.Fatalf("datagram %d of %d did not arrive", i, len(datagrams))
					}
				}
				select {
				case extra := <-arrivals:
					t.Fatalf("unexpected datagram of %d bytes", len(extra.data))
				case <-time.After(50 * time.Millisecond):
				}
			})
		}
	}
}

// what is not ours reaches QUIC as it came, and QUIC's reader leaves when told.
func TestSocketHandsTheRestToQUIC(t *testing.T) {
	s, _ := listenSocket(t, "udp4", "127.0.0.1:0", punch.MainSocket)
	src := netip.MustParseAddrPort("192.0.2.1:443")
	s.quic.offer(src, []byte("quic"))
	buffer := make([]byte, 64)
	n, from, err := s.quic.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "quic", string(buffer[:n]))
	require.Equal(t, src, addrPortOf(from))

	require.NoError(t, s.quic.SetReadDeadline(time.Now()))
	_, _, err = s.quic.ReadFrom(buffer)
	var netErr net.Error
	require.ErrorAs(t, err, &netErr)
	require.True(t, netErr.Timeout())
	require.NoError(t, s.quic.SetReadDeadline(time.Time{}))
	s.quic.offer(src, []byte("again"))
	n, _, err = s.quic.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "again", string(buffer[:n]))
}
