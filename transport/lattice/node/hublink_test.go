package node

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/outbox"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/buf"

	"github.com/stretchr/testify/require"
)

type nopHandler struct{ connected chan struct{} }

func (nopHandler) hubNetmap(wire.Netmap)                               {}
func (nopHandler) hubRelay(_ wire.ID, packet *buf.Buffer, _ time.Time) { packet.Release() }
func (nopHandler) hubSignal(wire.ID, []byte)                           {}
func (nopHandler) hubEndpoints(wire.ID, []byte)                        {}
func (h nopHandler) hubConnected()                                     { h.connected <- struct{}{} }

// fakeHub hands out pipe ends and reports what each session wrote.
type fakeHub struct {
	t      *testing.T
	frames chan wire.Frame
	conns  chan net.Conn
	pong   bool
	dialed atomic.Int32
	deaf   atomic.Int32 // connections up to this one stop answering pings
}

func (f *fakeHub) dial(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	index := f.dialed.Add(1)
	f.conns <- server
	go func() {
		reader := bufio.NewReader(server)
		for {
			frame, err := wire.ReadFrame(reader, wire.MaxClientFrame)
			if err != nil {
				return
			}
			if frame.Type == wire.FrameHello {
				continue
			}
			if frame.Type == wire.FramePing {
				if f.pong && index > f.deaf.Load() {
					server.Write(wire.AppendFrame(nil, wire.FramePong, frame.Body))
				}
				continue
			}
			f.frames <- frame
		}
	}()
	return client, nil
}

func startLink(t *testing.T, pong bool) (*hubLink, *fakeHub, nopHandler) {
	f := &fakeHub{t: t, frames: make(chan wire.Frame, 64), conns: make(chan net.Conn, 8), pong: pong}
	handler := nopHandler{connected: make(chan struct{}, 8)}
	h := newHubLink(&Node{logger: testLogger()}, handler, f.dial)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		h.run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return h, f, handler
}

func receive[T any](t *testing.T, ch <-chan T, within time.Duration) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(within):
		t.Fatalf("nothing within %v", within)
		var zero T
		return zero
	}
}

func relayTo(b byte) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(b))
}

func TestHubResetRedialsAtOnce(t *testing.T) {
	h, f, handler := startLink(t, true)
	first := receive(t, f.conns, time.Second)
	receive(t, handler.connected, time.Second)

	first.Close()
	receive(t, f.conns, 2*time.Second)
	receive(t, handler.connected, time.Second)

	// a second failure inside the stable window backs off; reset cuts the wait short
	started := time.Now()
	h.reset()
	receive(t, f.conns, time.Second)
	require.Less(t, time.Since(started), 200*time.Millisecond)
}

func TestHubKeepsFreshFramesAcrossReconnect(t *testing.T) {
	h, f, handler := startLink(t, true)
	conn := receive(t, f.conns, time.Second)
	receive(t, handler.connected, time.Second)
	conn.Close()
	var peer wire.ID
	h.out.Data(wire.NewFrame(wire.FrameRelay, peer[:], relayTo(1)), time.Now().Add(-2*outbox.MaxDataAge))
	h.sendRelay(wire.NewFrame(wire.FrameRelay, peer[:], relayTo(2)), time.Now())
	h.reset()
	frame := receive(t, f.frames, 2*time.Second)
	_, payload, err := wire.SplitAddressed(frame.Body)
	require.NoError(t, err)
	require.Equal(t, relayTo(2), payload, "stale frame should have been dropped, fresh one kept")
}

// relayed traffic that fills the queue must not delay or drop control frames.
func TestHubControlPassesQueuedData(t *testing.T) {
	h, f, handler := startLink(t, true)
	conn := receive(t, f.conns, time.Second)
	receive(t, handler.connected, time.Second)
	conn.Close()
	var peer wire.ID
	now := time.Now()
	for range 500 {
		h.sendRelay(wire.NewFrame(wire.FrameRelay, peer[:], relayTo(1)), now)
	}
	h.sendSignal(peer, []byte("signal"))
	h.sendEndpoints([]byte("endpoints"))
	h.reset()
	require.Equal(t, wire.FrameEndpoints, receive(t, f.frames, 2*time.Second).Type)
	require.Equal(t, wire.FrameSignal, receive(t, f.frames, time.Second).Type)
	require.Equal(t, wire.FrameRelay, receive(t, f.frames, time.Second).Type)
}

func TestHubSilentPathReconnects(t *testing.T) {
	h, f, handler := startLink(t, false)
	receive(t, f.conns, time.Second)
	receive(t, handler.connected, time.Second)
	started := time.Now()
	var peer wire.ID
	h.sendRelay(wire.NewFrame(wire.FrameRelay, peer[:], relayTo(1)), time.Now())
	receive(t, f.conns, 5*time.Second)
	// young session, so the redial waits one backoff step
	elapsed := time.Since(started)
	require.Greater(t, elapsed, 2*hubSilenceMin+hubBackoffMin-time.Second/2)
	require.Less(t, elapsed, 2*hubSilenceMin+hubBackoffMin+time.Second/2)
}

// a connection that goes quiet is replaced by a standby, without waiting for
// it to be declared dead.
func TestHubStandbyTakesOver(t *testing.T) {
	h, f, handler := startLink(t, true)
	receive(t, f.conns, time.Second)
	receive(t, handler.connected, time.Second)
	for !h.heard.Load() {
		time.Sleep(time.Millisecond)
	}
	f.deaf.Store(1)
	started := time.Now()
	var peer wire.ID
	h.sendRelay(wire.NewFrame(wire.FrameRelay, peer[:], relayTo(1)), time.Now())
	receive(t, f.frames, time.Second)
	receive(t, f.conns, 2*time.Second)
	receive(t, handler.connected, time.Second)
	elapsed := time.Since(started)
	require.Greater(t, elapsed, hubStandbyMin-50*time.Millisecond)
	require.Less(t, elapsed, hubSilenceMin)
	h.sendRelay(wire.NewFrame(wire.FrameRelay, peer[:], relayTo(2)), time.Now())
	_, payload, err := wire.SplitAddressed(receive(t, f.frames, time.Second).Body)
	require.NoError(t, err)
	require.Equal(t, relayTo(2), payload)
}
