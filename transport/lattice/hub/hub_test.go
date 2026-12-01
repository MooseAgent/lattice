package hub

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/logger"
)

type testClient struct {
	t      *testing.T
	id     wire.ID
	conn   net.Conn
	reader *bufio.Reader
}

func (c *testClient) send(t wire.FrameType, parts ...[]byte) {
	c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := c.conn.Write(wire.AppendFrame(nil, t, parts...)); err != nil {
		c.t.Fatal(err)
	}
}

func (c *testClient) read() wire.Frame {
	c.conn.SetReadDeadline(time.Now().Add(time.Second))
	f, err := wire.ReadFrame(c.reader)
	if err != nil {
		c.t.Fatal(err)
	}
	return f
}

func (c *testClient) expectNothing() {
	c.conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if f, err := wire.ReadFrame(c.reader); err == nil {
		c.t.Fatalf("unexpected frame %d", f.Type)
	}
}

type fixture struct {
	t      *testing.T
	hub    *Hub
	master wire.Key
}

func newFixture(t *testing.T, clients map[wire.ID]Client, acl []Rule) *fixture {
	var master wire.Key
	master[0] = 7
	h, err := New(Config{Master: master, Clients: clients, ACL: acl}, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return &fixture{t: t, hub: h, master: master}
}

func (f *fixture) connect(id wire.ID) (*testClient, wire.Netmap) {
	server, client := net.Pipe()
	go f.hub.Serve(context.Background(), server)
	c := &testClient{t: f.t, id: id, conn: client, reader: bufio.NewReader(client)}
	f.t.Cleanup(func() { client.Close() })
	c.send(wire.FrameHello, wire.SealHello(id, wire.ClientKey(f.master, id)))
	frame := c.read()
	if frame.Type != wire.FrameNetmap {
		f.t.Fatalf("got frame %d: %s", frame.Type, frame.Body)
	}
	var m wire.Netmap
	if err := json.Unmarshal(frame.Body, &m); err != nil {
		f.t.Fatal(err)
	}
	return c, m
}

func host(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }

func TestHubRelayAndACL(t *testing.T) {
	laptop, server, printer := wire.NewID(), wire.NewID(), wire.NewID()
	f := newFixture(t, map[wire.ID]Client{
		laptop:  {Name: "laptop", Address: host("100.100.0.1/32"), Tags: []string{"human"}},
		server:  {Name: "server", Address: host("100.100.0.2/32"), Tags: []string{"machine"}, Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
		printer: {Name: "printer", Address: host("100.100.0.3/32"), Tags: []string{"iot"}},
	}, []Rule{{From: []string{"human"}, To: []string{"machine"}}})

	a, mapA := f.connect(laptop)
	b, mapB := f.connect(server)
	c, mapC := f.connect(printer)
	if len(mapA.Peers) != 1 || !mapA.Peers[0].Dial || mapA.Peers[0].Accept || mapA.Peers[0].Name != "server" {
		t.Fatalf("laptop netmap: %+v", mapA.Peers)
	}
	if len(mapB.Peers) != 1 || mapB.Peers[0].Dial || !mapB.Peers[0].Accept {
		t.Fatalf("server netmap: %+v", mapB.Peers)
	}
	if len(mapC.Peers) != 0 {
		t.Fatalf("printer sees %d peers", len(mapC.Peers))
	}
	if mapA.Peers[0].PairKey != mapB.Peers[0].PairKey || mapA.MeshKey != mapB.MeshKey {
		t.Fatal("peers disagree on keys")
	}
	if !mapA.Peers[0].PublicKey.Equal(wire.NodeKey(wire.ClientKey(f.master, server)).Public()) {
		t.Fatal("netmap public key does not match the client's own derivation")
	}

	a.send(wire.FrameRelay, server[:], []byte("hello"))
	frame := b.read()
	src, payload, _ := wire.SplitAddressed(frame.Body)
	if frame.Type != wire.FrameRelay || src != laptop || string(payload) != "hello" {
		t.Fatalf("relay: %d %s %q", frame.Type, src, payload)
	}
	b.send(wire.FrameRelay, laptop[:], []byte("back"))
	if frame = a.read(); frame.Type != wire.FrameRelay {
		t.Fatal("reply not relayed")
	}
	c.send(wire.FrameRelay, server[:], []byte("intrude"))
	a.send(wire.FrameRelay, printer[:], []byte("intrude"))
	b.expectNothing()
	c.expectNothing()

	a.send(wire.FramePing, []byte{1, 2})
	if frame = a.read(); frame.Type != wire.FramePong || string(frame.Body) != "\x01\x02" {
		t.Fatal("no pong")
	}
}

func TestHubSignalVouching(t *testing.T) {
	a, b := wire.NewID(), wire.NewID()
	f := newFixture(t, map[wire.ID]Client{
		a: {Address: host("100.100.0.1/32"), Tags: []string{"x"}},
		b: {Address: host("100.100.0.2/32"), Tags: []string{"x"}},
	}, []Rule{{From: []string{AnyTag}, To: []string{AnyTag}}})
	ca, _ := f.connect(a)
	cb, _ := f.connect(b)

	outside := netip.MustParseAddrPort("203.0.113.5:40000")
	reply := f.hub.HandleReflect(wire.SealReflectRequest(a, wire.ClientKey(f.master, a)), outside, time.Now())
	if got, err := wire.OpenReflectReply(wire.ClientKey(f.master, a), reply); err != nil || got != outside {
		t.Fatalf("reflect: %v %v", got, err)
	}
	if f.hub.HandleReflect(wire.SealReflectRequest(a, wire.ClientKey(f.master, b)), outside, time.Now()) != nil {
		t.Fatal("reflect with wrong key answered")
	}

	forged, _ := json.Marshal(wire.SignalEnvelope{Vouched: []netip.Addr{netip.MustParseAddr("192.0.2.66")}, Signal: json.RawMessage(`{}`)})
	ca.send(wire.FrameSignal, b[:], forged)
	frame := cb.read()
	src, payload, _ := wire.SplitAddressed(frame.Body)
	var envelope wire.SignalEnvelope
	if err := json.Unmarshal(payload, &envelope); err != nil || src != a {
		t.Fatal(err)
	}
	if len(envelope.Vouched) != 1 || envelope.Vouched[0] != outside.Addr() {
		t.Fatalf("vouched %v", envelope.Vouched)
	}
}

func TestHubRejects(t *testing.T) {
	enabled, disabled, stranger := wire.NewID(), wire.NewID(), wire.NewID()
	f := newFixture(t, map[wire.ID]Client{
		enabled:  {Address: host("100.100.0.1/32")},
		disabled: {Address: host("100.100.0.2/32"), Disabled: true},
	}, nil)
	for id, want := range map[wire.ID]string{disabled: "disabled", stranger: "authentication"} {
		server, client := net.Pipe()
		go f.hub.Serve(context.Background(), server)
		c := &testClient{t: t, conn: client, reader: bufio.NewReader(client)}
		c.send(wire.FrameHello, wire.SealHello(id, wire.ClientKey(f.master, id)))
		if frame := c.read(); frame.Type != wire.FrameReject || !strings.Contains(string(frame.Body), want) {
			t.Fatalf("got %d %q, want reject %q", frame.Type, frame.Body, want)
		}
		client.Close()
	}

	first, _ := f.connect(enabled)
	f.connect(enabled)
	first.conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := wire.ReadFrame(first.reader); err == nil {
		t.Fatal("replaced session still open")
	}
}

func TestCompileErrors(t *testing.T) {
	id := wire.NewID()
	twin := id
	twin[19] ^= 1
	cases := map[string]Config{
		"no address":   {Clients: map[wire.ID]Client{id: {}}},
		"not a host":   {Clients: map[wire.ID]Client{id: {Address: host("100.100.0.0/24")}}},
		"short clash":  {Clients: map[wire.ID]Client{id: {Address: host("100.100.0.1/32")}, twin: {Address: host("100.100.0.2/32")}}},
		"shared addr":  {Clients: map[wire.ID]Client{id: {Address: host("100.100.0.1/32")}, wire.NewID(): {Address: host("100.100.0.1/32")}}},
		"bad route":    {Clients: map[wire.ID]Client{id: {Address: host("100.100.0.1/32"), Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/8")}}}},
		"empty acl to": {Clients: map[wire.ID]Client{id: {Address: host("100.100.0.1/32")}}, ACL: []Rule{{From: []string{"a"}}}},
	}
	for name, config := range cases {
		if _, err := New(config, logger.NOP()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
