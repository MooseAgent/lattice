package punch

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

type testKeys struct {
	id     uint32
	secret []byte
}

func (k testKeys) LocalID() uint32 { return k.id }
func (k testKeys) MeshKey() []byte { return DerivePairKey(k.secret, 0, 0) }
func (k testKeys) PairKey(peer uint32) ([]byte, bool) {
	if peer == 0 || peer == k.id {
		return nil, false
	}
	return DerivePairKey(k.secret, k.id, peer), true
}

func TestProbeRoundTrip(t *testing.T) {
	secret := []byte("lattice test secret")
	a, b := testKeys{1, secret}, testKeys{2, secret}
	observed := netip.MustParseAddrPort("203.0.113.7:41641")
	for _, m := range []Message{
		{Type: MsgPing, TxID: TxID{1, 2, 3}},
		{Type: MsgPong, TxID: TxID{4, 5, 6}, Observed: observed},
		{Type: MsgPong, TxID: TxID{7}, Observed: netip.MustParseAddrPort("[2001:db8::1]:9")},
	} {
		for _, size := range []int{0, 300, 5000} {
			wire, err := Encode(a, 2, m, size, nil)
			if err != nil {
				t.Fatal(err)
			}
			if wire[0]&0xC0 != 0 {
				t.Fatalf("top bits set: %#x", wire[0])
			}
			if !MaybeProbe(wire) || IsSTUN(wire) {
				t.Fatal("classifier rejected a probe")
			}
			if len(wire) > MaxProbeLen || len(wire) < max(size, MinProbeLen) && size <= MaxProbeLen {
				t.Fatalf("length %d for requested %d", len(wire), size)
			}
			sender, got, err := Decode(b, wire)
			if err != nil {
				t.Fatal(err)
			}
			if sender != 1 || got != m {
				t.Fatalf("got %d %+v, want 1 %+v", sender, got, m)
			}
		}
	}
}

func TestProbeRejects(t *testing.T) {
	secret := []byte("lattice test secret")
	a, b := testKeys{1, secret}, testKeys{2, secret}
	wire, err := Encode(a, 2, Message{Type: MsgPing}, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(wire)
	tampered[len(tampered)-1] ^= 1
	if _, _, err := Decode(b, tampered); err == nil {
		t.Fatal("accepted a tampered probe")
	}
	header := bytes.Clone(wire)
	header[0] ^= 1
	if _, _, err := Decode(b, header); err == nil {
		t.Fatal("accepted a changed header")
	}
	other := testKeys{2, []byte("another mesh")}
	if _, _, err := Decode(other, wire); err == nil {
		t.Fatal("accepted a probe from another mesh")
	}
	quicShort := append([]byte{0x40}, wire[1:]...)
	if MaybeProbe(quicShort) {
		t.Fatal("a QUIC short header passed the probe check")
	}
	stun := make([]byte, 20)
	stun[1] = 0x01
	stun[4], stun[5], stun[6], stun[7] = 0x21, 0x12, 0xA4, 0x42
	if !IsSTUN(stun) || MaybeProbe(stun) {
		t.Fatal("STUN classified wrong")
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
