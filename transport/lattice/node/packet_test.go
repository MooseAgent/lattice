package node

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
)

func TestParseFlow(t *testing.T) {
	udp := udpPacket(ap("10.0.0.1:1234"), ap("10.0.0.2:53"), "x")
	k, ok := parseFlow(udp)
	if !ok || k.proto != protoUDP || k.src != ap("10.0.0.1:1234") || k.dst != ap("10.0.0.2:53") {
		t.Fatalf("udp: %+v", k)
	}
	fragment := append([]byte(nil), udp...)
	binary.BigEndian.PutUint16(fragment[6:], 5)
	if k, _ = parseFlow(fragment); k.src.Port() != 0 {
		t.Fatal("ports read from a non-first fragment")
	}
	echo := make([]byte, 48)
	echo[0] = 0x60
	echo[6] = protoICMPv6
	copy(echo[8:24], netip.MustParseAddr("fd00::1").AsSlice())
	copy(echo[24:40], netip.MustParseAddr("fd00::2").AsSlice())
	echo[40] = 128
	binary.BigEndian.PutUint16(echo[44:], 77)
	if k, ok = parseFlow(echo); !ok || k.src.Port() != 77 || k.dst.Port() != 77 {
		t.Fatalf("echo: %+v", k)
	}
	for _, bad := range [][]byte{nil, {0x45}, {0x60, 0}, {0x10}} {
		if _, ok = parseFlow(bad); ok {
			t.Errorf("parsed %x", bad)
		}
	}
}

func TestFlowTable(t *testing.T) {
	table := newFlowTable()
	a, b := wire.NewID(), wire.NewID()
	now := time.Unix(1000, 0)
	out := flowKey{proto: protoUDP, src: ap("100.100.0.1:5000"), dst: ap("1.1.1.1:53")}
	table.open(out, a, now)
	if !table.replyTo(out.reverse(), a, now.Add(time.Second)) {
		t.Fatal("reply rejected")
	}
	if table.replyTo(out.reverse(), b, now) {
		t.Fatal("reply accepted from another peer")
	}
	if table.replyTo(out, a, now) {
		t.Fatal("same-direction packet treated as reply")
	}
	if table.replyTo(out.reverse(), a, now.Add(time.Hour)) {
		t.Fatal("expired flow accepted")
	}
	table.sweep(now.Add(time.Hour))
	if len(table.flows) != 0 {
		t.Fatal("sweep kept an expired flow")
	}
}

func TestRouteTable(t *testing.T) {
	exit, subnet, host := &peer{}, &peer{}, &peer{}
	table := newRouteTable([]route{
		{prefix: netip.MustParsePrefix("0.0.0.0/0"), peer: exit},
		{prefix: netip.MustParsePrefix("192.168.0.0/16"), peer: subnet},
		{prefix: netip.MustParsePrefix("192.168.1.5/32"), peer: host},
	})
	cases := map[string]*peer{"192.168.1.5": host, "192.168.9.9": subnet, "8.8.8.8": exit, "::ffff:192.168.1.5": host, "2001:db8::1": nil}
	for addr, want := range cases {
		if got := table.lookup(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: wrong peer", addr)
		}
	}
}
