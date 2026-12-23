package node

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/hub"
	"github.com/sagernet/sing-box/transport/lattice/session"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/buf"
)

type countHandler struct{ packets atomic.Int64 }

func (h *countHandler) Headroom() int { return 0 }

func (h *countHandler) DeliverPackets(packets []*buf.Buffer) {
	h.packets.Add(int64(len(packets)))
	buf.ReleaseMulti(packets)
}
func (h *countHandler) SelfUpdated(wire.Node) {}

func benchmarkPath(b *testing.B, direct bool) {
	m := newMesh(b, map[string]hub.Client{
		"laptop": {Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		"server": {Address: host("100.100.0.2/32"), Tags: []string{"machine"}},
	}, []hub.Rule{{From: []string{"human"}, To: []string{"machine"}}})
	sink := new(countHandler)
	server, _ := m.joinWith("server", direct, "", nil, func(o *Options) { o.Handler = sink })
	waitFor(b, "server in mesh", server.Ready)
	laptop, _ := m.join("laptop", direct, "")
	packet := udpPacket(ap("100.100.0.1:5000"), ap("100.100.0.2:53"), strings.Repeat("x", 1200))
	// as the stack does under load: a few dozen packets at a time, each in a
	// pooled buffer with room around it
	batch := func(size int) []*buf.Buffer {
		buffers := make([]*buf.Buffer, size)
		for i := range buffers {
			buffers[i] = buf.NewSize(session.Header + len(packet) + session.Tag)
			buffers[i].Resize(session.Header, 0)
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
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(sent)/float64(b.N), "sent/delivered")
}

func BenchmarkDirect(b *testing.B) { benchmarkPath(b, true) }
func BenchmarkRelay(b *testing.B)  { benchmarkPath(b, false) }
