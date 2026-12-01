package wire

import (
	"bufio"
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
)

func TestIDText(t *testing.T) {
	id := NewID()
	s := id.String()
	if len(s) != 32 {
		t.Fatalf("length %d", len(s))
	}
	parsed, err := ParseID(s)
	if err != nil || parsed != id {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"", s[:31], s + "a", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "abcdefghijklmnopqrstuvwxyz234561"} {
		if _, err := ParseID(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestKeyDerivation(t *testing.T) {
	var master Key
	master[0] = 1
	a, b := NewID(), NewID()
	if ClientKey(master, a) == ClientKey(master, b) {
		t.Fatal("client keys collide")
	}
	if PairKey(master, a, b) != PairKey(master, b, a) {
		t.Fatal("pair key depends on order")
	}
	if !NodePublicKey(master, a).Equal(NodeKey(ClientKey(master, a)).Public()) {
		t.Fatal("hub and client disagree on node key")
	}
	parsed, err := ParseKey(master.String())
	if err != nil || parsed != master {
		t.Fatalf("key text: %v", err)
	}
}

func TestHello(t *testing.T) {
	var master Key
	master[5] = 9
	id := NewID()
	keyOf := func(i ID) (Key, bool) { return ClientKey(master, i), i == id }
	hello := SealHello(id, ClientKey(master, id))
	got, err := OpenHello(hello, keyOf)
	if err != nil || got != id {
		t.Fatalf("open: %v", err)
	}
	hello[len(hello)-1] ^= 1
	if _, err = OpenHello(hello, keyOf); err == nil {
		t.Fatal("tampered hello accepted")
	}
	other := NewID()
	if _, err = OpenHello(SealHello(other, ClientKey(master, other)), keyOf); err == nil {
		t.Fatal("unknown ID accepted")
	}
}

func TestReflect(t *testing.T) {
	var master Key
	id := NewID()
	key := ClientKey(master, id)
	req := SealReflectRequest(id, key)
	gotID, gotKey, err := OpenReflectRequest(req, func(i ID) (Key, bool) { return ClientKey(master, i), true })
	if err != nil || gotID != id || gotKey != key {
		t.Fatalf("request: %v", err)
	}
	observed := netip.MustParseAddrPort("203.0.113.9:40000")
	reply := SealReflectReply(key, observed)
	if !IsReflectReply(reply) || IsReflectRequest(reply) {
		t.Fatal("tags confused")
	}
	got, err := OpenReflectReply(key, reply)
	if err != nil || got != observed {
		t.Fatalf("reply: %v %v", got, err)
	}
	if _, err = OpenReflectReply(ClientKey(master, NewID()), reply); err == nil {
		t.Fatal("reply opened with wrong key")
	}
}

func TestFrames(t *testing.T) {
	id := NewID()
	var stream []byte
	stream = AppendFrame(stream, FrameRelay, id[:], []byte("payload"))
	stream = AppendFrame(stream, FramePing)
	r := bufio.NewReader(bytes.NewReader(stream))
	f, err := ReadFrame(r)
	if err != nil || f.Type != FrameRelay {
		t.Fatalf("first: %v", err)
	}
	peer, payload, err := SplitAddressed(f.Body)
	if err != nil || peer != id || string(payload) != "payload" {
		t.Fatalf("addressed: %v", err)
	}
	if f, err = ReadFrame(r); err != nil || f.Type != FramePing || len(f.Body) != 0 {
		t.Fatalf("second: %v", err)
	}
	huge := AppendFrame(nil, FrameNetmap, make([]byte, MaxFrameSize+1))
	if _, err = ReadFrame(bufio.NewReader(bytes.NewReader(huge))); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestSignalRoundTrip(t *testing.T) {
	sent := time.Unix(1_700_000_000, 0)
	outside := netip.MustParseAddr("203.0.113.4")
	profiles := []punch.Profile{
		{},
		{Mapping: punch.Independent{Preserved: true}, OutsideIP: outside, Filtering: punch.FilterAddressPortDependent},
		{Mapping: punch.Dependent{Ports: punch.Random{Low: 20480, Size: 1024}}, OutsideIP: outside},
		{Mapping: punch.Dependent{Ports: punch.Sequential{Last: 30000, At: sent.Add(-time.Second), Rate: 12}}, OutsideIP: outside},
	}
	for i, p := range profiles {
		s := punch.Signal{Attempt: 2, Reply: true, Profile: p, Candidates: []punch.Candidate{
			{Addr: netip.MustParseAddrPort("192.168.1.2:41641"), Kind: punch.KindLocal},
		}}
		b, err := EncodeSignal(s, sent)
		if err != nil {
			t.Fatal(err)
		}
		received := sent.Add(time.Hour)
		got, err := DecodeSignal(b, received)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if seq, ok := p.Mapping.(punch.Dependent); ok {
			if want, ok := seq.Ports.(punch.Sequential); ok {
				want.At = received.Add(-time.Second)
				p.Mapping = punch.Dependent{Ports: want}
			}
		}
		if got.Profile != p || got.Attempt != 2 || !got.Reply || len(got.Candidates) != 1 {
			t.Fatalf("case %d: got %+v", i, got)
		}
	}
	if _, err := DecodeSignal([]byte(`{"profile":{"mapping":"random","low":20000,"size":1000,"outside":"203.0.113.4"}}`), sent); err == nil {
		t.Fatal("invalid profile accepted")
	}
}
