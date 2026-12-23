package main

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing-tailscale/stun"

	"github.com/stretchr/testify/require"
)

func TestLattice(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run("direct="+strconv.FormatBool(direct), func(t *testing.T) {
			testLattice(t, direct, false)
		})
	}
	t.Run("exit", func(t *testing.T) { testLattice(t, false, true) })
}

func port(p uint16) string { return strconv.Itoa(int(p)) }

// a local non-loopback address: the client netstack will not send 127.0.0.0/8 out.
func hostAddress(t *testing.T) netip.Addr {
	addrs, err := net.InterfaceAddrs()
	require.NoError(t, err)
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil && prefix.Addr().Is4() && !prefix.Addr().IsLoopback() {
			return prefix.Addr()
		}
	}
	t.Skip("no non-loopback IPv4 address")
	return netip.Addr{}
}

func startSTUNServer(t *testing.T, p uint16) string {
	conn, err := net.ListenPacket("udp", "127.0.0.1:"+port(p))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			if tx, err := stun.ParseBindingRequest(buffer[:n]); err == nil {
				conn.WriteTo(stun.Response(tx, addr.(*net.UDPAddr).AddrPort()), addr)
			}
		}
	}()
	return conn.LocalAddr().String()
}

// with exit, the laptop names the server's ID in exit_node and sends all traffic through it.
func testLattice(t *testing.T, direct, exit bool) {
	master := wire.NewKey()
	laptop, server := wire.NewID(), wire.NewID()
	disableDirect := strconv.FormatBool(!direct)
	hubOptions, err := json.UnmarshalExtendedContext[option.Options](globalCtx, []byte(`{
		"services": [{
			"type": "lattice-server",
			"listen": "127.0.0.1",
			"listen_port": `+port(serverPort)+`,
			"transport": {"type": "ws", "path": "/lattice"},
			"master_key": "`+master.String()+`",
			"stun_servers": ["`+startSTUNServer(t, otherPort)+`", "`+startSTUNServer(t, otherClientPort)+`"],
			"clients": {
				"`+laptop.String()+`": {"name": "laptop", "address": "100.100.0.1/32", "tags": "human"},
				"`+server.String()+`": {"name": "server", "address": "100.100.0.2/32", "tags": "machine", "routes": "0.0.0.0/0"}
			},
			"acl": [{"from": "human", "to": "machine"}]
		}]
	}`))
	require.NoError(t, err)
	startInstance(t, hubOptions)

	endpoint := func(id wire.ID, address, exitNode string) string {
		return `{
			"type": "lattice-client",
			"tag": "lattice",
			"server": "127.0.0.1",
			"server_port": ` + port(serverPort) + `,
			"transport": {"type": "ws", "path": "/lattice"},
			"id": "` + id.String() + `",
			"key": "` + wire.ClientKey(master, id).String() + `",
			"address": "` + address + `",
			"exit_node": "` + exitNode + `",
			"disable_direct": ` + disableDirect + `
		}`
	}
	serverOptions, err := json.UnmarshalExtendedContext[option.Options](globalCtx, []byte(`{
		"endpoints": [`+endpoint(server, "100.100.0.2/32", "")+`],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`))
	require.NoError(t, err)
	startInstance(t, serverOptions)

	exitNode, route, target := "", `{"rules": [{"ip_cidr": "100.100.0.0/24", "outbound": "lattice"}], "final": "direct"}`, M.ParseSocksaddrHostPort("100.100.0.2", testPort)
	if exit {
		exitNode, route, target = server.String(), `{"final": "lattice"}`, M.SocksaddrFrom(hostAddress(t), testPort)
	}
	laptopOptions, err := json.UnmarshalExtendedContext[option.Options](globalCtx, []byte(`{
		"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+port(clientPort)+`}],
		"endpoints": [`+endpoint(laptop, "100.100.0.1/32", exitNode)+`],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": `+route+`
	}`))
	require.NoError(t, err)
	startInstance(t, laptopOptions)

	dialer := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", clientPort), socks.Version5, "", "")
	dialTCP := func() (net.Conn, error) { return dialer.DialContext(context.Background(), N.NetworkTCP, target) }
	dialUDP := func() (net.PacketConn, error) { return dialer.ListenPacket(context.Background(), target) }
	require.NoError(t, testPingPongWithConn(t, testPort, dialTCP))
	if direct {
		time.Sleep(time.Second)
	}
	require.NoError(t, testLargeDataWithConn(t, testPort, dialTCP))
	if exit {
		return // the UDP helpers write to 127.0.0.1, which the client netstack never sends out
	}
	require.NoError(t, testPingPongWithPacketConn(t, testPort, dialUDP))
	require.NoError(t, testLargeDataWithPacketConnSize(t, testPort, 1000, dialUDP))
}
