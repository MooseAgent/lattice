package node

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/hub"
	"github.com/sagernet/sing-box/transport/lattice/session"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/buf"
)

type countHandler struct {
	packets atomic.Int64
	more    chan struct{}
}

func (h *countHandler) Headroom() int { return 0 }

func (h *countHandler) DeliverPackets(packets []*buf.Buffer) {
	h.packets.Add(int64(len(packets)))
	buf.ReleaseMulti(packets)
	select {
	case h.more <- struct{}{}:
	default:
	}
}
func (h *countHandler) SelfUpdated(wire.Node) {}

func benchmarkPath(b *testing.B, direct bool) {
	m := newMesh(b, map[string]hub.Client{
		"laptop": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"server": {Address: host("100.100.0.2/32"), Tags: []string{"machine"}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"machine"}}})
	// the hub over TCP, as deployed: a pipe would measure its own handoffs
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go m.hub.Serve(context.Background(), conn)
		}
	}()
	overTCP := func(o *Options) {
		o.DialHub = func(ctx context.Context) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
		}
	}
	sink := &countHandler{more: make(chan struct{}, 1)}
	server, _ := m.joinWith("server", direct, "", nil, func(o *Options) { o.Handler = sink; overTCP(o) })
	waitFor(b, "server in mesh", server.Ready)
	laptop, _ := m.joinWith("laptop", direct, "", nil, overTCP)
	packet := udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), strings.Repeat("x", 1200))
	// as the stack does under load: a few dozen packets at a time, each in a
	// pooled buffer with room around it
	batch := func(size int) []*buf.Buffer {
		buffers := make([]*buf.Buffer, size)
		for i := range buffers {
			buffers[i] = buf.NewSize(wire.RelayHeadroom + len(packet) + session.Tag)
			buffers[i].Resize(wire.RelayHeadroom, 0)
			buffers[i].Write(packet)
		}
		return buffers
	}
	waitFor(b, "path", func() bool {
		laptop.WritePackets(batch(1))
		p := laptop.peerByID(m.ids["server"])
		return sink.packets.Load() > 0 && p != nil && (p.direct.Load() != nil) == direct
	})
	time.Sleep(100 * time.Millisecond)
	start := sink.packets.Load()
	b.SetBytes(int64(len(packet)))
	b.ResetTimer()
	sent := 0
	for int(sink.packets.Load()-start) < b.N {
		// pace on delivery: a queue that overflows drops
		if sent-int(sink.packets.Load()-start) < 4*32 {
			laptop.WritePackets(batch(32))
			sent += 32
		} else {
			<-sink.more
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(sent)/float64(b.N), "sent/delivered")
}

func BenchmarkDirect(b *testing.B) { benchmarkPath(b, true) }
func BenchmarkRelay(b *testing.B)  { benchmarkPath(b, false) }
