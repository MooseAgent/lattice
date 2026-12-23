package hub

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/outbox"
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
	f, err := wire.ReadFrame(c.reader, wire.MaxHubFrame)
	if err != nil {
		c.t.Fatal(err)
	}
	return f
}

func (c *testClient) expectNothing() {
	c.conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if f, err := wire.ReadFrame(c.reader, wire.MaxHubFrame); err == nil {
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
	return f.connectThrough(id, func(conn net.Conn) net.Conn { return conn })
}

// layer wraps the hub's end of the connection, as a transport would.
func (f *fixture) connectThrough(id wire.ID, layer func(net.Conn) net.Conn) (*testClient, wire.Netmap) {
	server, client := net.Pipe()
	go f.hub.Serve(context.Background(), layer(server))
	c := &testClient{t: f.t, id: id, conn: client, reader: bufio.NewReader(client)}
	f.t.Cleanup(func() { client.Close() })
	c.send(wire.FrameHello, wire.Hello(id, wire.ClientKey(f.master, id), time.Now()))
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

func TestHubForwardsSignalsOpaquely(t *testing.T) {
	a, b := wire.NewID(), wire.NewID()
	f := newFixture(t, map[wire.ID]Client{
		a: {Address: host("100.100.0.1/32"), Tags: []string{"x"}},
		b: {Address: host("100.100.0.2/32"), Tags: []string{"x"}},
	}, []Rule{{From: []string{AnyTag}, To: []string{AnyTag}}})
	ca, _ := f.connect(a)
	cb, _ := f.connect(b)
	ca.send(wire.FrameSignal, b[:], []byte("not json"))
	frame := cb.read()
	src, payload, _ := wire.SplitAddressed(frame.Body)
	if frame.Type != wire.FrameSignal || src != a || string(payload) != "not json" {
		t.Fatalf("got %d %s %q", frame.Type, src, payload)
	}
}

func TestHubRejects(t *testing.T) {
	enabled, disabled, stranger := wire.NewID(), wire.NewID(), wire.NewID()
	f := newFixture(t, map[wire.ID]Client{
		enabled:  {Address: host("100.100.0.1/32")},
		disabled: {Address: host("100.100.0.2/32"), Disabled: true},
	}, nil)
	now, hourAgo := time.Now(), time.Now().Add(-time.Hour)
	for _, hello := range []struct {
		id   wire.ID
		sent time.Time
		want string
	}{{disabled, now, "disabled"}, {stranger, now, "authentication"}, {enabled, hourAgo, "clock"}} {
		server, client := net.Pipe()
		go f.hub.Serve(context.Background(), server)
		c := &testClient{t: t, conn: client, reader: bufio.NewReader(client)}
		c.send(wire.FrameHello, wire.Hello(hello.id, wire.ClientKey(f.master, hello.id), hello.sent))
		if frame := c.read(); frame.Type != wire.FrameReject || !strings.Contains(string(frame.Body), hello.want) {
			t.Fatalf("got %d %q, want reject %q", frame.Type, frame.Body, hello.want)
		}
		client.Close()
	}

	first, _ := f.connect(enabled)
	f.connect(enabled)
	first.conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := wire.ReadFrame(first.reader, wire.MaxHubFrame); err == nil {
		t.Fatal("replaced session still open")
	}
}

// slowClose is a layer that says goodbye on a path that no longer answers.
type slowClose struct {
	net.Conn
	wait chan struct{}
}

func (c slowClose) Upstream() any { return c.Conn }
func (c slowClose) Close() error  { <-c.wait; return c.Conn.Close() }

func TestReconnectDoesNotWaitForTheOldConnectionToClose(t *testing.T) {
	id := wire.NewID()
	f := newFixture(t, map[wire.ID]Client{id: {Address: host("100.100.0.1/32")}}, nil)
	wait := make(chan struct{})
	t.Cleanup(func() { close(wait) })
	first, _ := f.connectThrough(id, func(conn net.Conn) net.Conn { return slowClose{conn, wait} })
	f.connect(id)
	first.conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := wire.ReadFrame(first.reader, wire.MaxHubFrame); err == nil {
		t.Fatal("replaced session still open")
	}
}

// a client may send its first frames in the segment that carries the hello
func TestFramesBehindTheHelloAreRelayed(t *testing.T) {
	a, b := wire.NewID(), wire.NewID()
	f := newFixture(t, map[wire.ID]Client{
		a: {Address: host("100.100.0.1/32"), Tags: []string{"x"}},
		b: {Address: host("100.100.0.2/32"), Tags: []string{"x"}},
	}, []Rule{{From: []string{"x"}, To: []string{"x"}}})
	cb, _ := f.connect(b)
	server, client := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go f.hub.Serve(context.Background(), server)
	hello := wire.AppendFrame(nil, wire.FrameHello, wire.Hello(a, wire.ClientKey(f.master, a), time.Now()))
	go client.Write(wire.AppendFrame(hello, wire.FrameRelay, b[:], []byte("early")))
	go io.Copy(io.Discard, client)
	for {
		frame := cb.read()
		if frame.Type == wire.FrameRelay {
			from, payload, err := wire.SplitAddressed(frame.Body)
			if err != nil || from != a || string(payload) != "early" {
				t.Fatalf("got %q from %s: %v", payload, from, err)
			}
			return
		}
	}
}

func TestHelloIsHeldToItsSize(t *testing.T) {
	f := newFixture(t, map[wire.ID]Client{wire.NewID(): {Address: host("100.100.0.1/32")}}, nil)
	server, client := net.Pipe()
	defer client.Close()
	served := make(chan error, 1)
	go func() { served <- f.hub.Serve(context.Background(), server) }()
	// a length field only: the hub must not wait for, or make room for, the body
	go client.Write(wire.AppendFrame(nil, wire.FrameHello, make([]byte, wire.HelloLen+1))[:3])
	select {
	case err := <-served:
		if err == nil {
			t.Fatal("oversized hello accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("hub waits for an oversized hello")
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
		"ID as name":   {Clients: map[wire.ID]Client{id: {Name: wire.NewID().String(), Address: host("100.100.0.1/32")}}},
		"empty acl to": {Clients: map[wire.ID]Client{id: {Address: host("100.100.0.1/32")}}, ACL: []Rule{{From: []string{"a"}}}},
	}
	for name, config := range cases {
		if _, err := New(config, logger.NOP()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHubEndpointCache(t *testing.T) {
	a, b, c := wire.NewID(), wire.NewID(), wire.NewID()
	f := newFixture(t, map[wire.ID]Client{
		a: {Address: host("100.100.0.1/32"), Tags: []string{"x"}},
		b: {Address: host("100.100.0.2/32"), Tags: []string{"x"}},
		c: {Address: host("100.100.0.3/32"), Tags: []string{"x"}},
	}, []Rule{{From: []string{AnyTag}, To: []string{AnyTag}}})
	endpointsOf := func(m wire.Netmap, id wire.ID) string {
		for _, p := range m.Peers {
			if p.ID == id {
				return string(p.Endpoints)
			}
		}
		t.Fatalf("peer %s missing", id)
		return ""
	}
	ca, _ := f.connect(a)
	cb, _ := f.connect(b)
	report := `{"candidates":[],"profile":{}}`
	ca.send(wire.FrameEndpoints, []byte(report))
	frame := cb.read()
	src, body, _ := wire.SplitAddressed(frame.Body)
	if frame.Type != wire.FrameEndpoints || src != a || string(body) != report {
		t.Fatalf("update: %d %s %q", frame.Type, src, body)
	}
	if _, m := f.connect(c); endpointsOf(m, a) != report || endpointsOf(m, b) != "" {
		t.Fatalf("first netmap lacks cached endpoints: %+v", m.Peers)
	}

	ca.conn.Close()
	frame = cb.read()
	if src, body, _ = wire.SplitAddressed(frame.Body); frame.Type != wire.FrameEndpoints || src != a || len(body) != 0 {
		t.Fatalf("removal: %d %s %q", frame.Type, src, body)
	}
	if _, m := f.connect(c); endpointsOf(m, a) != "" {
		t.Fatal("endpoints kept after disconnect")
	}
}

// a client slow to read, with relayed traffic piling up for it, still gets
// its control frames first and only the newest endpoints of a peer.
func TestHubControlPassesRelayedData(t *testing.T) {
	a, b := wire.NewID(), wire.NewID()
	f := newFixture(t, map[wire.ID]Client{
		a: {Address: host("100.100.0.1/32"), Tags: []string{"x"}},
		b: {Address: host("100.100.0.2/32"), Tags: []string{"x"}},
	}, []Rule{{From: []string{AnyTag}, To: []string{AnyTag}}})
	ca, _ := f.connect(a)
	cb, _ := f.connect(b)

	const flood = 200
	packet := make([]byte, 1000)
	for range flood {
		ca.send(wire.FrameRelay, b[:], packet)
	}
	ca.send(wire.FrameSignal, b[:], []byte("signal"))
	ca.send(wire.FrameEndpoints, []byte(`{"old":1}`))
	ca.send(wire.FrameEndpoints, []byte(`{"new":1}`))
	ca.send(wire.FramePing, []byte("12345678"))
	if pong := ca.read(); pong.Type != wire.FramePong {
		t.Fatalf("got frame %d, want pong", pong.Type)
	}

	// the batch the writer already held when b stopped reading comes first
	frame, relayed := cb.read(), 0
	for ; frame.Type == wire.FrameRelay; frame = cb.read() {
		relayed++
	}
	if relayed*len(packet) > outbox.Batch+len(packet) {
		t.Fatalf("%d relayed frames passed before control, more than one batch", relayed)
	}
	if _, body, _ := wire.SplitAddressed(frame.Body); frame.Type != wire.FrameEndpoints || string(body) != `{"new":1}` {
		t.Fatalf("got frame %d %q, want the newest endpoints", frame.Type, body)
	}
	if frame = cb.read(); frame.Type != wire.FrameSignal {
		t.Fatalf("got frame %d, want the signal", frame.Type)
	}
	for {
		cb.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		frame, err := wire.ReadFrame(cb.reader, wire.MaxHubFrame)
		if err != nil {
			break
		}
		if frame.Type != wire.FrameRelay {
			t.Fatalf("got frame %d after control", frame.Type)
		}
		relayed++
	}
	if relayed != flood {
		t.Fatalf("%d of %d relayed frames arrived", relayed, flood)
	}
}
