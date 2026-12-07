//go:build linux && lattice_testnet

package testnet

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Traffic is a 1000-byte UDP datagram from a to b every 50 ms, echoed back.
// The core counts bytes between attachments, so "direct" means bytes flow
// between the two client upstreams and almost nothing goes to the hub.

const payload = 1000

type sample struct {
	at        time.Time
	sent      uint64
	recv      uint64
	relay     uint64
	directAB  uint64
	directBA  uint64
	directVia map[string]uint64
}

func (w *world) snapshot() sample {
	s := sample{at: time.Now(), sent: w.sent.Load(), recv: w.recv.Load(), directVia: make(map[string]uint64)}
	stats := w.stats.Load()
	if stats == nil {
		return s
	}
	for key, n := range stats.Bytes {
		from, to, _ := strings.Cut(key, ">")
		switch {
		case from == "hub" || to == "hub":
			s.relay += n
		case to == "b" && w.isA(from):
			s.directAB += n
			s.directVia[from] += n
		case from == "b" && w.isA(to):
			s.directBA += n
			s.directVia[to] += n
		}
	}
	return s
}

func (w *world) isA(link string) bool { return slices.Contains(w.aNetworks, link) }

type verdict int

const (
	unclear verdict = iota
	direct
	relayed
)

func (v verdict) String() string { return [...]string{"unclear", "direct", "relayed"}[v] }

// classify judges the traffic between two samples; via, if set, names the a-side link the direct bytes must use.
func classify(prev, cur sample, via string) verdict {
	offered := (cur.sent - prev.sent) * payload
	if offered < 10*payload {
		return unclear
	}
	relay := cur.relay - prev.relay
	both := cur.directAB > prev.directAB && cur.directBA > prev.directBA
	viaOK := via == "" || (cur.directVia[via]-prev.directVia[via])*5 > offered
	switch {
	case relay*10 < offered && both && viaOK && (cur.directAB-prev.directAB)*5 > offered:
		return direct
	case relay*2 > offered:
		return relayed
	}
	return unclear
}

const window = 2 * time.Second

// watch samples every 250 ms and calls judge with the verdict over the last window.
func (w *world) watch(d time.Duration, via string, judge func(v verdict, prev, cur sample) bool) bool {
	var history []sample
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
		cur := w.snapshot()
		history = append(history, cur)
		var prev *sample
		for i := len(history) - 1; i >= 0; i-- {
			if cur.at.Sub(history[i].at) >= window {
				prev = &history[i]
				break
			}
		}
		if prev != nil && judge(classify(*prev, cur, via), *prev, cur) {
			return true
		}
	}
	return false
}

func (w *world) requireDirect(within time.Duration, via string) time.Duration {
	w.t.Helper()
	start := time.Now()
	if !w.watch(within, via, func(v verdict, _, _ sample) bool { return v == direct }) {
		w.t.Fatalf("no direct path within %v (via %q)", within, via)
	}
	return time.Since(start)
}

func (w *world) requireConnected(within time.Duration) time.Duration {
	w.t.Helper()
	start := time.Now()
	if !w.watch(within, "", func(_ verdict, prev, cur sample) bool { return cur.recv > prev.recv }) {
		w.t.Fatalf("no echo replies within %v", within)
	}
	return time.Since(start)
}

func (w *world) requireRelayedFor(d time.Duration) {
	w.t.Helper()
	var last verdict
	w.watch(d, "", func(v verdict, _, _ sample) bool {
		if v == direct {
			w.t.Fatal("went direct, but both NATs are endpoint dependent")
		}
		last = v
		return false
	})
	if last != relayed {
		w.t.Fatalf("last window was %v, want relayed", last)
	}
}

// requireDelivery checks the echo ratio over the next window against the expected round trip success.
func (w *world) requireDelivery(expected float64) {
	w.t.Helper()
	before := w.snapshot()
	time.Sleep(4 * time.Second)
	after := w.snapshot()
	sent, recv := after.sent-before.sent, after.recv-before.recv
	ratio := float64(recv) / float64(max(sent, 1))
	w.t.Logf("delivery %d/%d = %.2f (expected about %.2f)", recv, sent, ratio, expected)
	if ratio < expected*0.75 {
		w.t.Fatalf("delivery %.2f is well below the %.2f the link loss allows", ratio, expected)
	}
}

func roundTrip(losses ...float64) float64 {
	p := 1.0
	for _, l := range losses {
		p *= 1 - l
	}
	return p
}

var (
	aWifi = network{link: "a-wifi", wan: "198.51.100.101", lan: "10.0.1"}
	aCell = network{link: "a-cell", wan: "203.0.113.101", lan: "10.0.3"}
	bHome = network{link: "b", wan: "198.51.100.102", lan: "10.0.2"}
)

func behind(n network, nat natKind) network {
	n.nat = nat
	return n
}

func shaped(n network, up, down shape) network {
	n.up, n.down = up, down
	return n
}

func TestOpenInternet(t *testing.T) {
	w := newWorld(t, []network{behind(aWifi, natNone)}, behind(bHome, natNone))
	w.requireConnected(10 * time.Second)
	t.Logf("direct after %v", w.requireDirect(20*time.Second, ""))
	w.requireDelivery(1)
}

func TestConeToCone(t *testing.T) {
	w := newWorld(t, []network{behind(aWifi, natCone)}, behind(bHome, natCone))
	w.requireConnected(10 * time.Second)
	t.Logf("direct after %v", w.requireDirect(30*time.Second, ""))
	w.requireDelivery(1)
	dropsA, dropsB := w.unsolicitedDrops("a-wifi"), w.unsolicitedDrops("b")
	t.Logf("unsolicited packets dropped: a's NAT %d, b's NAT %d", dropsA, dropsB)
	if dropsA+dropsB == 0 {
		t.Fatal("no probe was dropped, so the NAT filters were never exercised")
	}
}

// One endpoint-dependent NAT with random ports against a cone NAT: only the
// birthday stage can find a path, and with 256 sockets and 4096 probes over
// 64512 ports it succeeds with probability about 1 - e^-16.
func TestConeToSymmetric(t *testing.T) {
	w := newWorld(t, []network{behind(aWifi, natCone)}, behind(bHome, natSymmetric))
	w.requireConnected(10 * time.Second)
	t.Logf("direct after %v", w.requireDirect(150*time.Second, ""))
	w.requireDelivery(1)
}

func TestSymmetricToSymmetric(t *testing.T) {
	w := newWorld(t, []network{behind(aWifi, natSymmetric)}, behind(bHome, natSymmetric))
	w.requireConnected(10 * time.Second)
	w.requireRelayedFor(45 * time.Second)
	w.requireDelivery(1)
}

// a moves from wifi to cellular: b now sees a new public address and port.
func TestNetworkSwitch(t *testing.T) {
	w := newWorld(t, []network{behind(aWifi, natCone), behind(aCell, natCone)}, behind(bHome, natCone))
	w.requireConnected(10 * time.Second)
	w.requireDirect(30*time.Second, "a-wifi")
	w.switchNetwork("a-wifi", "a-cell")
	t.Log("switched a from wifi to cellular")
	t.Logf("replies again after %v", w.requireConnected(20*time.Second))
	t.Logf("direct over cellular after %v", w.requireDirect(60*time.Second, "a-cell"))
	w.requireDelivery(1)
}

// a's access link goes dark for longer than the 6.5 s trust window, then returns.
func TestLinkFlap(t *testing.T) {
	w := newWorld(t, []network{behind(aWifi, natCone)}, behind(bHome, natCone))
	w.requireConnected(10 * time.Second)
	w.requireDirect(30*time.Second, "")
	w.setLink("a-wifi", shape{Blackhole: true}, shape{Blackhole: true})
	time.Sleep(10 * time.Second)
	w.setLink("a-wifi", shape{}, shape{})
	t.Log("link restored after 10 s")
	t.Logf("replies again after %v", w.requireConnected(30*time.Second))
	t.Logf("direct again after %v", w.requireDirect(45*time.Second, ""))
	w.requireDelivery(1)
}

func TestLinkConditions(t *testing.T) {
	cases := []struct {
		name     string
		a, b     shape
		aDown    shape
		bDown    shape
		within   time.Duration
		expected float64
	}{
		{
			name: "high latency and jitter", within: 60 * time.Second, expected: 1,
			a: shape{DelayMs: 150, JitterMs: 30}, aDown: shape{DelayMs: 150, JitterMs: 30},
			b: shape{DelayMs: 80, JitterMs: 10}, bDown: shape{DelayMs: 80, JitterMs: 10},
		},
		{
			name: "10% loss", within: 60 * time.Second, expected: roundTrip(0.1, 0.1, 0.1, 0.1),
			a: shape{DelayMs: 20, Loss: 0.1}, aDown: shape{DelayMs: 20, Loss: 0.1},
			b: shape{DelayMs: 20, Loss: 0.1}, bDown: shape{DelayMs: 20, Loss: 0.1},
		},
		{
			name: "20% loss", within: 90 * time.Second, expected: roundTrip(0.2, 0.2, 0.2, 0.2),
			a: shape{DelayMs: 20, Loss: 0.2}, aDown: shape{DelayMs: 20, Loss: 0.2},
			b: shape{DelayMs: 20, Loss: 0.2}, bDown: shape{DelayMs: 20, Loss: 0.2},
		},
		{
			name: "1 Mbit uplink", within: 45 * time.Second, expected: 1,
			a: shape{DelayMs: 30, RateKbps: 1000, QueueMs: 200}, aDown: shape{DelayMs: 30, RateKbps: 20000},
			b: shape{DelayMs: 10}, bDown: shape{DelayMs: 10},
		},
		{
			name: "cellular", within: 60 * time.Second, expected: roundTrip(0.01, 0.01),
			a: shape{DelayMs: 50, JitterMs: 20, Loss: 0.01, RateKbps: 2000, QueueMs: 300}, aDown: shape{DelayMs: 50, JitterMs: 20, Loss: 0.01, RateKbps: 10000, QueueMs: 300},
			b: shape{DelayMs: 10}, bDown: shape{DelayMs: 10},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, []network{shaped(behind(aWifi, natCone), c.a, c.aDown)}, shaped(behind(bHome, natCone), c.b, c.bDown))
			w.requireConnected(20 * time.Second)
			t.Logf("direct after %v", w.requireDirect(c.within, ""))
			w.requireDelivery(c.expected)
		})
	}
}
