package wire

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing/common/buf"

	"lukechampine.com/blake3"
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
	if !NodePublicKey(master, a).Equal(NodeKey(ClientKey(master, a)).Public()) {
		t.Fatal("hub and client disagree on node key")
	}
	parsed, err := ParseKey(master.String())
	if err != nil || parsed != master {
		t.Fatalf("key text: %v", err)
	}
}

// a derived value is the BLAKE3 keyed hash of its label, then the variable part
func TestDerivationIsBLAKE3Keyed(t *testing.T) {
	keyed := func(key Key, message string) Key {
		h := blake3.New(KeySize, key[:])
		h.Write([]byte(message))
		return Key(h.Sum(nil))
	}
	master, id := NewKey(), NewID()
	client := keyed(master, "lattice client v1"+string(id[:]))
	if ClientKey(master, id) != client {
		t.Fatal("client key")
	}
	seed := keyed(client, "lattice node v1")
	if !NodeKey(client).Equal(ed25519.NewKeyFromSeed(seed[:])) {
		t.Fatal("node key")
	}
	now := time.Unix(1798070400, 0)
	hello := Hello(id, client, now)
	sent := binary.BigEndian.AppendUint64(nil, uint64(now.Unix()))
	tag := keyed(client, "lattice hello v1"+string(sent))
	if !bytes.Equal(hello, slices.Concat(id[:], sent, tag[:])) {
		t.Fatalf("hello %x", hello)
	}
}

func TestHello(t *testing.T) {
	var master Key
	master[5] = 9
	id, now := NewID(), time.Unix(1798070400, 0)
	keyOf := func(i ID) (Key, bool) { return ClientKey(master, i), i == id }
	hello := Hello(id, ClientKey(master, id), now)
	got, err := VerifyHello(hello, keyOf, now)
	if err != nil || got != id || len(hello) != HelloLen {
		t.Fatalf("verify: %v", err)
	}
	hello[len(hello)-1] ^= 1
	if _, err = VerifyHello(hello, keyOf, now); err != errAuth {
		t.Fatalf("tampered hello: %v", err)
	}
	other := NewID()
	if _, err = VerifyHello(Hello(other, ClientKey(master, other), now), keyOf, now); err != errAuth {
		t.Fatalf("unknown ID: %v", err)
	}
}

func TestHelloIsHeldToTheHubsClock(t *testing.T) {
	id, key := NewID(), NewKey()
	keyOf := func(ID) (Key, bool) { return key, true }
	// the last base is 100 s before the seconds wrap
	for _, base := range []time.Time{time.Unix(1798070400, 0), time.Unix(0, 0), time.Unix(-100, 0)} {
		for offset, want := range map[time.Duration]error{
			0: nil, 300 * time.Second: nil, -300 * time.Second: nil,
			301 * time.Second: errClock, -301 * time.Second: errClock, 24 * time.Hour: errClock,
		} {
			if _, err := VerifyHello(Hello(id, key, base), keyOf, base.Add(offset)); err != want {
				t.Errorf("hello at %d read at %+v: %v", base.Unix(), offset, err)
			}
		}
	}
}

// a payload becomes its frame where it lies, if it has the room in front
func TestAddressedFramesInPlace(t *testing.T) {
	id, payload := NewID(), bytes.Repeat([]byte{7}, 1280)
	want := AppendFrame(nil, FrameRelay, id[:], payload)
	for _, headroom := range []int{RelayHeadroom, RelayHeadroom - 1, 13, 0} {
		buffer := buf.NewSize(headroom + len(payload))
		buffer.Resize(headroom, 0)
		buffer.Write(payload)
		frame := Addressed(FrameRelay, id, buffer)
		if !bytes.Equal(frame.Bytes(), want) {
			t.Fatalf("headroom %d: frame differs", headroom)
		}
		if inPlace := frame == buffer; inPlace != (headroom >= len(want)-len(payload)) {
			t.Fatalf("headroom %d: in place %v", headroom, inPlace)
		}
		frame.Release()
	}
	// the longest payload a client may relay fits the headroom
	if n := len(AppendFrame(nil, FrameRelay, make([]byte, MaxClientFrame))) - (MaxClientFrame - len(id)); n > RelayHeadroom {
		t.Fatalf("header of %d bytes", n)
	}
}

func TestFrames(t *testing.T) {
	id := NewID()
	var stream []byte
	stream = AppendFrame(stream, FrameRelay, id[:], []byte("payload"))
	stream = AppendFrame(stream, FramePing)
	r := bufio.NewReader(bytes.NewReader(stream))
	f, err := ReadFrame(r, MaxClientFrame)
	if err != nil || f.Type != FrameRelay {
		t.Fatalf("first: %v", err)
	}
	peer, payload, err := SplitAddressed(f.Body)
	if err != nil || peer != id || string(payload) != "payload" {
		t.Fatalf("addressed: %v", err)
	}
	if f, err = ReadFrame(r, MaxClientFrame); err != nil || f.Type != FramePing || len(f.Body) != 0 {
		t.Fatalf("second: %v", err)
	}
	// two frames in one read arrive once; a frame cut in two arrives with its end
	slow := iotest.OneByteReader(bytes.NewReader(stream))
	r = bufio.NewReaderSize(io.MultiReader(bytes.NewReader(stream), slow), 4096)
	for i, arrived := range []bool{true, false, true, true} {
		if f, err = ReadFrame(r, MaxClientFrame); err != nil || f.Arrived != arrived {
			t.Fatalf("frame %d: arrived %v, want %v: %v", i, f.Arrived, arrived, err)
		}
	}
	// the length field alone is enough to refuse
	huge := AppendFrame(nil, FrameRelay, make([]byte, MaxClientFrame+1))[:4]
	if _, err = ReadFrame(bufio.NewReader(bytes.NewReader(huge)), MaxClientFrame); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestEndpointsRoundTrip(t *testing.T) {
	sent := time.Unix(1_700_000_000, 0)
	outside := netip.MustParseAddr("203.0.113.4")
	profiles := []punch.Profile{
		{},
		{Mapping: punch.Independent{Preserved: true}, OutsideIP: outside, Filtering: punch.FilterAddressPortDependent},
		{Mapping: punch.Dependent{Ports: punch.Random{Low: 20480, Size: 1024}}, OutsideIP: outside},
		{Mapping: punch.Dependent{Ports: punch.Sequential{Last: 30000, At: sent.Add(-time.Second), Rate: 12}}, OutsideIP: outside},
	}
	candidates := []punch.Candidate{{Addr: netip.MustParseAddrPort("192.168.1.2:41641"), Kind: punch.KindLocal}}
	for i, p := range profiles {
		b, err := EncodeEndpoints(Endpoints{Candidates: candidates, Profile: p, Epoch: uint64(i)}, sent)
		if err != nil {
			t.Fatal(err)
		}
		received := sent.Add(time.Hour)
		e, err := DecodeEndpoints(b, received)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if seq, ok := p.Mapping.(punch.Dependent); ok {
			if want, ok := seq.Ports.(punch.Sequential); ok {
				want.At = received.Add(-time.Second)
				p.Mapping = punch.Dependent{Ports: want}
			}
		}
		if e.Profile != p || e.Epoch != uint64(i) || len(e.Candidates) != 1 || e.Candidates[0] != candidates[0] {
			t.Fatalf("case %d: got %+v", i, e)
		}
	}
	if e, err := DecodeEndpoints(nil, sent); err != nil || e.Candidates != nil || e.Profile != (punch.Profile{}) || e.Epoch != 0 {
		t.Fatal("empty endpoints not treated as unknown")
	}
	if _, err := DecodeEndpoints([]byte(`{"profile":{"mapping":"random","low":20000,"size":1000,"outside":"203.0.113.4"}}`), sent); err == nil {
		t.Fatal("invalid profile accepted")
	}
}

func TestSignalRoundTrip(t *testing.T) {
	b, err := EncodeSignal(punch.Signal{Attempt: 3, Reply: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeSignal(b); err != nil || got != (punch.Signal{Attempt: 3, Reply: true}) {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err = DecodeSignal([]byte(`{"attempt":-1}`)); err == nil {
		t.Fatal("negative attempt accepted")
	}
}
