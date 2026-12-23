package session

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"math/rand/v2"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/transport/lattice/xaes"

	"github.com/stretchr/testify/require"
)

// exporter stands in for a TLS handshake: same secret, same output.
func exporter(secret string) Exporter {
	return func(label string, context []byte, length int) ([]byte, error) {
		return sha3.SumSHAKE256([]byte(secret+"|"+label+"|"+string(context)), length), nil
	}
}

func pair(t testing.TB, secret string) (dialer, acceptor *Session) {
	dialer, err := New(exporter(secret), true)
	require.NoError(t, err)
	acceptor, err = New(exporter(secret), false)
	require.NoError(t, err)
	return dialer, acceptor
}

func seal(t testing.TB, s *Session, packet string) []byte {
	datagram := make([]byte, Header+len(packet)+Tag)
	copy(datagram[Header:], packet)
	s.Seal(datagram)
	return datagram
}

// open leaves the datagram as it was, so a test can offer it again.
func open(s *Session, datagram []byte) (string, bool, error) {
	packet, newest, err := s.Open(bytes.Clone(datagram))
	return string(packet), newest, err
}

func TestBothDirectionsOpen(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	datagram := seal(t, dialer, "ping")
	require.Len(t, datagram, len("ping")+Overhead)
	index, ok := Index(datagram)
	require.True(t, ok)
	require.Equal(t, acceptor.Index(), index)
	packet, newest, err := open(acceptor, datagram)
	require.NoError(t, err)
	require.True(t, newest)
	require.Equal(t, "ping", packet)

	datagram = seal(t, acceptor, "pong")
	index, _ = Index(datagram)
	require.Equal(t, dialer.Index(), index)
	packet, _, err = open(dialer, datagram)
	require.NoError(t, err)
	require.Equal(t, "pong", packet)
}

func TestEmptyPacketOpens(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	datagram := seal(t, dialer, "")
	require.Len(t, datagram, Overhead)
	packet, newest, err := open(acceptor, datagram)
	require.NoError(t, err)
	require.True(t, newest)
	require.Empty(t, packet)
}

func TestOnlyThePeerOpens(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	_, stranger := pair(t, "b")
	datagram := seal(t, dialer, "ping")
	_, _, err := open(stranger, datagram)
	require.Error(t, err)
	_, _, err = open(dialer, datagram)
	require.Error(t, err, "a packet must not open at its sender")
	_, _, err = open(acceptor, datagram)
	require.NoError(t, err)
}

func TestEveryByteIsAuthenticated(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	datagram := seal(t, dialer, "ping")
	for i := range datagram {
		forged := append([]byte(nil), datagram...)
		forged[i] ^= 1
		_, _, err := open(acceptor, forged)
		require.Error(t, err, "byte %d", i)
	}
	_, _, err := open(acceptor, datagram)
	require.NoError(t, err, "a forgery must not use up the counter")
}

func TestReplayIsRefused(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	datagram := seal(t, dialer, "once")
	_, _, err := open(acceptor, datagram)
	require.NoError(t, err)
	_, _, err = open(acceptor, datagram)
	require.ErrorIs(t, err, errReplay)
}

func TestReorderedPacketsOpenOnceAndOnlyTheLatestIsNewest(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	first, second, third := seal(t, dialer, "1"), seal(t, dialer, "2"), seal(t, dialer, "3")
	_, newest, err := open(acceptor, third)
	require.NoError(t, err)
	require.True(t, newest)
	for _, late := range [][]byte{first, second} {
		_, newest, err = open(acceptor, late)
		require.NoError(t, err)
		require.False(t, newest, "a late packet says nothing about where the peer is now")
	}
	_, _, err = open(acceptor, first)
	require.ErrorIs(t, err, errReplay)
}

func TestPacketsOlderThanTheWindowAreRefused(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	old := seal(t, dialer, "old")
	dialer.out.counter.Add(windowSize)
	_, _, err := open(acceptor, seal(t, dialer, "new"))
	require.NoError(t, err)
	_, _, err = open(acceptor, old)
	require.ErrorIs(t, err, errReplay)
}

func TestKeysChangeAcrossARangeUnnoticed(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	edge := uint64(1) << rangeBits
	dialer.out.counter.Store(edge - 2)
	var datagrams [][]byte
	for i := range 4 {
		datagrams = append(datagrams, seal(t, dialer, string(rune('a'+i))))
	}
	// reordered across the edge
	for _, i := range []int{2, 0, 3, 1} {
		packet, _, err := open(acceptor, datagrams[i])
		require.NoError(t, err)
		require.Equal(t, string(rune('a'+i)), packet)
	}
}

// what a session sends is XAES-256-GCM as specified, whole nonce and all:
// nothing but the specification is needed to open it.
func TestAPacketIsXAES256GCM(t *testing.T) {
	export := exporter("a")
	dialer, acceptor := pair(t, "a")
	both, err := export(keyLabel, nil, 2*xaes.KeySize)
	require.NoError(t, err)
	for _, direction := range []struct {
		from *Session
		key  []byte
	}{{dialer, both[:xaes.KeySize]}, {acceptor, both[xaes.KeySize:]}} {
		for _, counter := range []uint64{0, 1<<rangeBits - 1, 1 << rangeBits, 5<<rangeBits + 3, 1<<40 + 7} {
			direction.from.out.counter.Store(counter)
			datagram := seal(t, direction.from, "packet")
			head := datagram[:Header]
			require.Equal(t, counter, binary.BigEndian.Uint64(head[5:]))
			nonce := binary.BigEndian.AppendUint64(make([]byte, 4, xaes.NonceSize), counter>>rangeBits)
			nonce = append(nonce, head[1:]...)
			packet, err := xaes.New([xaes.KeySize]byte(direction.key)).Open(nil, nonce, datagram[Header:], head)
			require.NoError(t, err, "counter %d", counter)
			require.Equal(t, "packet", string(packet))
		}
	}
}

// several goroutines seal across range edges, each choosing its key as it
// goes: every packet is under the key of its own range.
func TestConcurrentSealersCrossRanges(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	const sealers, each = 4, 3 << rangeBits / 4
	datagrams := make([][]byte, sealers*each)
	var group sync.WaitGroup
	for range sealers {
		group.Go(func() {
			for range each {
				datagram := seal(t, dialer, "packet")
				datagrams[binary.BigEndian.Uint64(datagram[5:])] = datagram
			}
		})
	}
	group.Wait()
	for counter, datagram := range datagrams {
		_, _, err := open(acceptor, datagram)
		require.NoError(t, err, "counter %d", counter)
	}
}

// a burst of loss longer than a range, as a path that was down leaves
func TestTheSessionOutlivesLostRanges(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	for _, counter := range []uint64{0, 2<<rangeBits + 5, 1 << 40} {
		dialer.out.counter.Store(counter)
		packet, newest, err := open(acceptor, seal(t, dialer, "packet"))
		require.NoError(t, err, "counter %d", counter)
		require.True(t, newest && packet == "packet")
	}
}

// a forged packet costs its own check and changes nothing the receiver keeps
func TestAForgedPacketLeavesTheKeysAlone(t *testing.T) {
	dialer, acceptor := pair(t, "a")
	_, _, err := open(acceptor, seal(t, dialer, "real"))
	require.NoError(t, err)
	kept := acceptor.in.ranges
	for _, counter := range []uint64{7, 1 << rangeBits, 2 << rangeBits, 1 << 50} {
		forged := seal(t, dialer, "forged")
		binary.BigEndian.PutUint64(forged[5:], counter)
		_, _, err = open(acceptor, forged)
		require.Error(t, err)
	}
	require.Equal(t, kept, acceptor.in.ranges)
	require.Equal(t, uint64(1), acceptor.in.window.next)
}

func TestDataPacketsAreNeverQUIC(t *testing.T) {
	require.Zero(t, Kind&0xc0, "QUIC v1 sets one of the top two bits")
	_, ok := Index(make([]byte, Overhead))
	require.False(t, ok)
	_, ok = Index([]byte{Kind})
	require.False(t, ok)
}

// the window against a plain set, under reordering, repeats and jumps.
func TestWindowMatchesModel(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	var w window
	seen := make(map[uint64]bool)
	var next, top uint64
	for range 200000 {
		var counter uint64
		switch random.IntN(10) {
		case 0:
			next += uint64(random.IntN(3 * windowSize))
			counter = next
		case 1, 2, 3:
			counter = next - min(next, uint64(random.IntN(2*windowSize)))
		default:
			next++
			counter = next
		}
		tooOld := top > 0 && counter < top && top-counter > windowSize
		// the window may forget a little early, never late
		fresh := w.fresh(counter)
		if seen[counter] || tooOld {
			require.False(t, fresh, "counter %d, top %d", counter, top-1)
			continue
		}
		if !fresh {
			require.Greater(t, top-counter, uint64(windowSize-64), "counter %d refused within the window, top %d", counter, top-1)
			continue
		}
		require.Equal(t, counter >= top, w.mark(counter))
		seen[counter] = true
		top = max(top, counter+1)
	}
}

func BenchmarkSealOpen(b *testing.B) {
	dialer, acceptor := pair(b, "a")
	datagram := make([]byte, Header+1280+Tag)
	b.SetBytes(1280)
	for b.Loop() {
		dialer.Seal(datagram)
		if _, _, err := acceptor.Open(datagram); err != nil {
			b.Fatal(err)
		}
	}
}
