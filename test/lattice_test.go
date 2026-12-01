package main

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/tailscale/net/stun"

	"github.com/stretchr/testify/require"
)

func TestLattice(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run("direct="+strconv.FormatBool(direct), func(t *testing.T) {
			testLattice(t, direct)
		})
	}
}

func port(p uint16) string { return strconv.Itoa(int(p)) }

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

func testLattice(t *testing.T, direct bool) {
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
				"`+server.String()+`": {"name": "server", "address": "100.100.0.2/32", "tags": "machine"}
			},
			"acl": [{"from": "human", "to": "machine"}]
		}]
	}`))
	require.NoError(t, err)
	startInstance(t, hubOptions)

	endpoint := func(id wire.ID, address string) string {
		return `{
			"type": "lattice-client",
			"tag": "lattice",
			"server": "127.0.0.1",
			"server_port": ` + port(serverPort) + `,
			"transport": {"type": "ws", "path": "/lattice"},
			"id": "` + id.String() + `",
			"key": "` + wire.ClientKey(master, id).String() + `",
			"address": "` + address + `",
			"disable_direct": ` + disableDirect + `
		}`
	}
	serverOptions, err := json.UnmarshalExtendedContext[option.Options](globalCtx, []byte(`{
		"endpoints": [`+endpoint(server, "100.100.0.2/32")+`],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`))
	require.NoError(t, err)
	startInstance(t, serverOptions)

	laptopOptions, err := json.UnmarshalExtendedContext[option.Options](globalCtx, []byte(`{
		"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+port(clientPort)+`}],
		"endpoints": [`+endpoint(laptop, "100.100.0.1/32")+`],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"rules": [{"ip_cidr": "100.100.0.0/24", "outbound": "lattice"}], "final": "direct"}
	}`))
	require.NoError(t, err)
	startInstance(t, laptopOptions)

	dialer := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", clientPort), socks.Version5, "", "")
	target := M.ParseSocksaddrHostPort("100.100.0.2", testPort)
	dialTCP := func() (net.Conn, error) { return dialer.DialContext(context.Background(), N.NetworkTCP, target) }
	dialUDP := func() (net.PacketConn, error) { return dialer.ListenPacket(context.Background(), target) }
	require.NoError(t, testPingPongWithConn(t, testPort, dialTCP))
	require.NoError(t, testPingPongWithPacketConn(t, testPort, dialUDP))
	if direct {
		time.Sleep(time.Second)
	}
	require.NoError(t, testLargeDataWithConn(t, testPort, dialTCP))
	require.NoError(t, testLargeDataWithPacketConnSize(t, testPort, 1000, dialUDP))
}
