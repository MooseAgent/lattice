package punch

import (
	"net/netip"
	"testing"
	"time"
)

type recordOutput struct {
	nopOutput
	sent [][]byte
	to   []netip.AddrPort
}

func (o *recordOutput) SendUDP(_ SocketID, dst netip.AddrPort, b []byte, _ int) {
	o.sent = append(o.sent, b)
	o.to = append(o.to, dst)
}

func TestProbeRoundTrip(t *testing.T) {
	for _, m := range []Message{
		{Type: MsgPing, TxID: TxID{1, 2, 3}},
		{Type: MsgPong, TxID: TxID{4, 5, 6}, Observed: netip.MustParseAddrPort("203.0.113.7:41641")},
		{Type: MsgPong, TxID: TxID{7}, Observed: netip.MustParseAddrPort("[2001:db8::1]:9")},
	} {
		for _, size := range []int{0, 40, 300, 5000} {
			b := Encode(7, m, size)
			if b[0]&0xC0 != 0 || !MaybeProbe(b) {
				t.Fatalf("bad header %#x", b[0])
			}
			if want := min(max(size, MinProbeLen), MaxProbeLen); len(b) != want {
				t.Fatalf("length %d, want %d", len(b), want)
			}
			sender, got, err := Decode(b)
			if err != nil || sender != 7 || got != m {
				t.Fatalf("got %d %+v %v, want 7 %+v", sender, got, err, m)
			}
		}
	}
	stun := make([]byte, 40)
	stun[1] = 0x01
	stun[4], stun[5], stun[6], stun[7] = 0x21, 0x12, 0xA4, 0x42
	quic := Encode(7, Message{Type: MsgPing}, 0)
	quic[0] |= 0x40
	for _, b := range [][]byte{stun, quic, Encode(7, Message{Type: MsgPing}, 0)[:39]} {
		if MaybeProbe(b) {
			t.Fatalf("accepted %x", b[:8])
		}
	}
}

func newProbeAgent(t *testing.T, out Output, peers ...uint32) *Agent {
	agent, err := NewAgent(DefaultConfig(), 1, out, 41641)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range peers {
		agent.SetRemote(p, nil, Profile{})
	}
	return agent
}

func TestPongMatchesPingLength(t *testing.T) {
	out := &recordOutput{}
	agent := newProbeAgent(t, out, 2)
	src := netip.MustParseAddrPort("198.51.100.2:41641")
	now := time.Unix(1000, 0)
	for size := MinProbeLen; size <= DefaultConfig().MaxProbeSize; size++ {
		out.sent = nil
		ping := Encode(2, Message{Type: MsgPing, TxID: TxID{byte(size), byte(size >> 8), 1}}, size)
		agent.HandlePacket(MainSocket, src, ping, now)
		if len(out.sent) != 1 {
			t.Fatalf("size %d: %d replies", size, len(out.sent))
		}
		if len(out.sent[0]) != len(ping) {
			t.Fatalf("size %d: pong is %d bytes", size, len(out.sent[0]))
		}
	}
}

func TestProbeDrops(t *testing.T) {
	out := &recordOutput{}
	agent := newProbeAgent(t, out, 2)
	src := netip.MustParseAddrPort("198.51.100.2:41641")
	now := time.Unix(1000, 0)
	cases := map[string][]byte{
		"own ID":         Encode(1, Message{Type: MsgPing, TxID: TxID{1}}, 64),
		"unknown sender": Encode(3, Message{Type: MsgPing, TxID: TxID{2}}, 64),
	}
	for name, b := range cases {
		if !agent.HandlePacket(MainSocket, src, b, now) {
			t.Fatalf("%s: probe passed to QUIC", name)
		}
		if len(out.sent) != 0 {
			t.Fatalf("%s: answered", name)
		}
	}
	ping := Encode(2, Message{Type: MsgPing, TxID: TxID{9}}, 64)
	agent.HandlePacket(MainSocket, src, ping, now)
	agent.HandlePacket(MainSocket, src, ping, now)
	if len(out.sent) != 1 {
		t.Fatalf("duplicate ping got %d pongs", len(out.sent))
	}
	agent.Tick(now.Add(DefaultConfig().PingTimeout))
	if len(agent.answered) != 0 {
		t.Fatal("answered TxIDs never expire")
	}
}

func TestPongMustMatchOutstandingPing(t *testing.T) {
	out := &recordOutput{}
	agent := newProbeAgent(t, out, 2)
	target := netip.MustParseAddrPort("198.51.100.2:41641")
	now := time.Unix(1000, 0)
	agent.AddObservation(Observation{Observer: netip.MustParseAddrPort("192.0.2.1:3478"), Mapped: netip.MustParseAddrPort("203.0.113.1:41641"), At: now})
	tx := TxID{5}
	agent.sent[tx] = sentPing{peer: 2, socket: MainSocket, to: target, at: now}
	pong := func(sender uint32, id TxID) []byte {
		return Encode(sender, Message{Type: MsgPong, TxID: id, Observed: target}, 40)
	}
	agent.HandlePacket(MainSocket, netip.MustParseAddrPort("198.51.100.9:41641"), pong(2, tx), now)
	agent.HandlePacket(1, target, pong(2, tx), now)
	agent.HandlePacket(MainSocket, target, pong(2, TxID{6}), now)
	if p, _ := agent.Path(2); p.Valid() {
		t.Fatal("accepted a pong from the wrong address, socket or TxID")
	}
	agent.HandlePacket(MainSocket, target, pong(2, tx), now)
	if p, _ := agent.Path(2); !p.Valid() {
		t.Fatal("matching pong rejected")
	}
}

func TestBetterPath(t *testing.T) {
	pub := netip.MustParseAddrPort("198.51.100.1:1000")
	pub2 := netip.MustParseAddrPort("198.51.100.2:1000")
	lan := netip.MustParseAddrPort("192.168.1.5:1000")
	v6 := netip.MustParseAddrPort("[2001:db8::5]:1000")
	ms := time.Millisecond
	cases := []struct {
		name      string
		candidate pathQuality
		current   pathQuality
		want      bool
	}{
		{"anything beats nothing", pathQuality{addr: pub, rtt: 90 * ms}, pathQuality{}, true},
		{"same path", pathQuality{addr: pub, rtt: 1 * ms}, pathQuality{addr: pub, rtt: 9 * ms}, false},
		{"much faster wins", pathQuality{addr: pub2, rtt: 20 * ms}, pathQuality{addr: pub, rtt: 40 * ms}, true},
		{"1% faster is not enough", pathQuality{addr: pub2, rtt: 99 * ms}, pathQuality{addr: pub, rtt: 100 * ms}, false},
		{"LAN wins at equal latency", pathQuality{addr: lan, rtt: 10 * ms}, pathQuality{addr: pub, rtt: 10 * ms}, true},
		{"IPv6 wins at equal latency", pathQuality{addr: v6, rtt: 10 * ms}, pathQuality{addr: pub, rtt: 10 * ms}, true},
		{"IPv6 loses when much slower", pathQuality{addr: v6, rtt: 30 * ms}, pathQuality{addr: pub, rtt: 10 * ms}, false},
	}
	for _, c := range cases {
		if got := betterPath(c.candidate, c.current); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestConnectPingsKnownEndpointsAtOnce(t *testing.T) {
	out := &recordOutput{}
	agent := newProbeAgent(t, out)
	exit := netip.MustParseAddrPort("198.51.100.7:41641")
	agent.SetRemote(2, []Candidate{{Addr: exit, Kind: KindReflexive}}, Profile{})
	now := time.Unix(1000, 0)
	agent.Connect(2, now)
	agent.Tick(now)
	if len(out.to) != 1 || out.to[0] != exit {
		t.Fatalf("pinged %v before any signal reply, want %v", out.to, exit)
	}
}
