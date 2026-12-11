//go:build linux && lattice_testnet

package testnet

import (
	"fmt"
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

const settled = 500 * time.Millisecond

// directAfter returns how long after t0 the traffic moved off the relay for
// good: the first moment from which, for a settled span, both directions flow
// directly (through via, if set) and the relay carries next to nothing.
func (w *world) directAfter(t0 time.Time, via string, within time.Duration) time.Duration {
	w.t.Helper()
	for deadline := t0.Add(within); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		w.seriesAccess.Lock()
		series := slices.Clone(w.series)
		w.seriesAccess.Unlock()
		for i, from := range series {
			if from.at.Before(t0) {
				continue
			}
			for _, to := range series[i+1:] {
				if to.at.Sub(from.at) < settled {
					continue
				}
				ab, ba, relay := to.directAB-from.directAB, to.directBA-from.directBA, to.relay-from.relay
				if ab > 0 && ba > 0 && relay*20 < ab && (via == "" || to.directVia[via] > from.directVia[via]) {
					return from.at.Sub(t0)
				}
				break
			}
		}
	}
	w.t.Fatalf("no direct path within %v (via %q)", within, via)
	return 0
}

func (w *world) requireConnected(within time.Duration) time.Duration {
	w.t.Helper()
	start := time.Now()
	if !w.watch(within, "", func(_ verdict, prev, cur sample) bool { return cur.recv > prev.recv }) {
		w.t.Fatalf("no echo replies within %v", within)
	}
	return time.Since(start)
}

// outage watches echo replies for a while after an event at t0 and returns the
// longest silence between replies (counting from the last one before t0), and
// how long after t0 that silence ended. Replies in flight at t0 do not end it.
func (w *world) outage(t0 time.Time, settle time.Duration) (gap, resumed time.Duration) {
	w.t.Helper()
	time.Sleep(time.Until(t0.Add(settle)))
	w.replyAccess.Lock()
	defer w.replyAccess.Unlock()
	var last time.Time
	for _, r := range w.replies {
		if !r.After(t0) {
			last = r
			continue
		}
		if !last.IsZero() && r.Sub(last) > gap {
			gap, resumed = r.Sub(last), r.Sub(t0)
		}
		last = r
	}
	if last.Before(t0) {
		w.t.Fatalf("no echo reply within %v of the event", settle)
	}
	w.t.Logf("longest silence %v, ended %v after the event", gap.Round(time.Millisecond), resumed.Round(time.Millisecond))
	return gap, resumed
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
	started := time.Now()
	w := newWorld(t, []network{behind(aWifi, natCone)}, behind(bHome, natCone))
	w.requireConnected(10 * time.Second)
	cold := w.directAfter(started, "", 30*time.Second)
	t.Logf("direct %v after start", cold.Round(10*time.Millisecond))
	if cold > 1500*time.Millisecond {
		t.Errorf("cold start took %v to reach a direct path, want at most 1.5 s", cold)
	}
	w.requireDirect(10*time.Second, "")
	w.requireDelivery(1)
	// punching may succeed with no probe dropped, so show the filter is there
	before := w.unsolicitedDrops("a-wifi")
	w.sh("ip", "netns", "exec", w.ns("stun"), "bash", "-c", "echo unsolicited > /dev/udp/"+aWifi.wan+"/40000")
	// the packet crosses the core before the NAT sees it
	for deadline := time.Now().Add(2 * time.Second); w.unsolicitedDrops("a-wifi") == before; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a's NAT let an unsolicited packet in, so nothing here needed a hole punched")
		}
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

var (
	wifiLink = shape{DelayMs: 10}
	cellLink = shape{DelayMs: 40, JitterMs: 5}
	homeLink = shape{DelayMs: 10}
)

// a moves from wifi to cellular: b now sees a new public address and port.
func TestNetworkSwitch(t *testing.T) {
	w := newWorld(t,
		[]network{shaped(behind(aWifi, natCone), wifiLink, wifiLink), shaped(behind(aCell, natCone), cellLink, cellLink)},
		shaped(behind(bHome, natCone), homeLink, homeLink))
	w.requireConnected(10 * time.Second)
	w.requireDirect(30*time.Second, "a-wifi")
	t0 := time.Now()
	w.switchNetwork("a-wifi", "a-cell")
	// the node sees the route change itself; the bound is about two hub round trips
	if gap, _ := w.outage(t0, 10*time.Second); gap > 700*time.Millisecond {
		t.Errorf("switch interrupted traffic for %v, want at most 700 ms", gap)
	}
	back := w.directAfter(t0, "a-cell", 60*time.Second)
	t.Logf("direct over cellular %v after the switch", back.Round(10*time.Millisecond))
	if back > 2*time.Second {
		t.Errorf("direct path took %v to return, want at most 2 s", back)
	}
	w.requireDelivery(1)
}

// b accepts packets from any source, so a's packets reach it from the new
// network under the keys they already share, with no rendezvous and even
// with the hub down.
func TestNetworkSwitchReachablePeer(t *testing.T) {
	for _, hubDown := range []bool{false, true} {
		name := "hub up"
		if hubDown {
			name = "hub down"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t,
				[]network{shaped(behind(aWifi, natCone), wifiLink, wifiLink), shaped(behind(aCell, natCone), cellLink, cellLink)},
				shaped(behind(bHome, natNone), homeLink, homeLink))
			w.requireConnected(10 * time.Second)
			w.requireDirect(30*time.Second, "a-wifi")
			if hubDown {
				w.setLink("hub", shape{Blackhole: true}, shape{Blackhole: true})
				time.Sleep(5 * time.Second)
				w.requireDelivery(1)
			}
			t0 := time.Now()
			w.switchNetwork("a-wifi", "a-cell")
			if gap, _ := w.outage(t0, 10*time.Second); gap > 700*time.Millisecond {
				t.Errorf("switch interrupted traffic for %v, want at most 700 ms", gap)
			}
			w.requireDirect(30*time.Second, "a-cell")
			w.requireDelivery(1)
		})
	}
}

// a carrier NAT loses its state with no interface event: the hub connection
// dies silently while the network still works.
func TestNATStateLoss(t *testing.T) {
	w := newWorld(t,
		[]network{shaped(behind(aWifi, natSymmetric), cellLink, cellLink)},
		shaped(behind(bHome, natSymmetric), homeLink, homeLink))
	w.requireConnected(10 * time.Second)
	w.requireRelayedFor(5 * time.Second)
	t0 := time.Now()
	w.loseNATState("a-wifi")
	if _, resumed := w.outage(t0, 10*time.Second); resumed > 1500*time.Millisecond {
		t.Errorf("traffic took %v to resume after the NAT lost its state, want at most 1.5 s", resumed)
	}
	w.requireDelivery(1)
}

// a's access link goes dark with no interface event for longer than the 6.5 s
// trust window, then returns. Behind symmetric NATs only the hub link can recover.
func TestLinkFlap(t *testing.T) {
	for _, nat := range []natKind{natCone, natSymmetric} {
		t.Run(nat.String(), func(t *testing.T) {
			w := newWorld(t,
				[]network{shaped(behind(aWifi, nat), cellLink, cellLink)},
				shaped(behind(bHome, nat), homeLink, homeLink))
			w.requireConnected(10 * time.Second)
			if nat == natCone {
				w.requireDirect(30*time.Second, "")
			}
			w.setLink("a-wifi", shape{Blackhole: true}, shape{Blackhole: true})
			time.Sleep(10 * time.Second)
			t1 := time.Now()
			w.setLink("a-wifi", cellLink, cellLink)
			if _, resumed := w.outage(t1, 10*time.Second); resumed > 2*time.Second {
				t.Errorf("traffic took %v to resume after the link returned, want at most 2 s", resumed)
			}
			if nat == natCone {
				t.Logf("direct again after %v", w.requireDirect(45*time.Second, ""))
			}
			w.requireDelivery(1)
		})
	}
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

// throughput runs one TCP stream from a to b's sink, through the mesh or
// straight across the emulated internet, and returns Mbit/s after a warm-up.
func (w *world) throughput(target string, mesh bool, d time.Duration) float64 {
	w.t.Helper()
	const warmup = 3 * time.Second
	env := []string{"BULK_TARGET=" + target, fmt.Sprintf("BULK_SECONDS=%d", int((warmup+d).Seconds())+1)}
	if mesh {
		env = append(env, "BULK_SOCKS="+socksAddr)
	}
	bulk := w.helper("a", "bulk", env, nil, nil)
	time.Sleep(warmup)
	before := w.sunk.Load()
	time.Sleep(d)
	mbit := float64(w.sunk.Load()-before) * 8 / d.Seconds() / 1e6
	bulk.Wait()
	return mbit
}

// One TCP stream, on links from 50 Mbit/s to as fast as this machine goes.
// Direct, the tunnel should cost little against the bare path. Relayed, there
// is no bare path to compare with (the NATs block it), so the floor is a share
// of the link rate.
func TestThroughput(t *testing.T) {
	const (
		slow = 50_000
		mid  = 200_000
		fast = 1_000_000
	)
	cases := []struct {
		name    string
		relayed bool
		link    shape
		floor   float64
	}{
		{name: "unshaped", link: shape{}},
		{name: "1 Gbit 8 ms", link: shape{DelayMs: 2, RateKbps: fast, QueueMs: 50}},
		{name: "200 Mbit 40 ms", link: shape{DelayMs: 10, RateKbps: mid, QueueMs: 100}, floor: 0.7},
		{name: "50 Mbit 20 ms", link: shape{DelayMs: 5, RateKbps: slow, QueueMs: 100}, floor: 0.7},
		{name: "50 Mbit 20 ms 1% loss", link: shape{DelayMs: 5, RateKbps: slow, QueueMs: 100, Loss: 0.005}, floor: 0.5},
		{name: "relayed unshaped", relayed: true, link: shape{}},
		{name: "relayed 1 Gbit 8 ms", relayed: true, link: shape{DelayMs: 2, RateKbps: fast, QueueMs: 50}},
		{name: "relayed 200 Mbit 40 ms", relayed: true, link: shape{DelayMs: 10, RateKbps: mid, QueueMs: 100}, floor: 0.6},
		{name: "relayed 50 Mbit 20 ms", relayed: true, link: shape{DelayMs: 5, RateKbps: slow, QueueMs: 100}, floor: 0.7},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if (c.link.RateKbps == 0 || c.link.RateKbps >= fast) && virtualTime() {
				t.Skip("measures this machine, which virtual time takes out of the picture")
			}
			nat := natNone
			if c.relayed {
				nat = natSymmetric
			}
			w := newWorld(t, []network{shaped(behind(aWifi, nat), c.link, c.link)}, shaped(behind(bHome, nat), c.link, c.link))
			w.requireConnected(10 * time.Second)
			var reference float64
			if c.relayed {
				w.requireRelayedFor(3 * time.Second)
				reference = float64(c.link.RateKbps) / 1000
			} else {
				w.requireDirect(30*time.Second, "")
				reference = w.throughput(bHome.wan+":"+sinkPort, false, 8*time.Second)
			}
			mesh := w.throughput(meshB+":"+sinkPort, true, 8*time.Second)
			t.Logf("mesh %.0f Mbit/s, reference %.0f Mbit/s", mesh, reference)
			if mesh < c.floor*reference {
				t.Errorf("mesh throughput is %.2f of the reference, want at least %.2f", mesh/reference, c.floor)
			}
		})
	}
}
