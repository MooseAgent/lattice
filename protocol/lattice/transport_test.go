package lattice

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2ray"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// the first write, the hello, must leave inside the upgrade request.
func TestHelloRidesInWebSocketUpgrade(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	header := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		header <- request.Header.Get(helloEarlyHeader)
	}()

	options := hubTransport(option.V2RayTransportOptions{Type: C.V2RayTransportTypeWebsocket})
	transport, err := v2ray.NewClientTransport(context.Background(), N.SystemDialer, M.SocksaddrFromNet(listener.Addr()), options, nil)
	require.NoError(t, err)
	conn, err := transport.DialContext(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	go conn.Write([]byte("hello"))

	select {
	case got := <-header:
		data, err := base64.RawURLEncoding.DecodeString(got)
		require.NoError(t, err)
		require.Equal(t, "hello", string(data))
	case <-time.After(5 * time.Second):
		t.Fatal("no upgrade request")
	}
}

func TestHubTransportKeepsUserEarlyData(t *testing.T) {
	custom := option.V2RayTransportOptions{Type: C.V2RayTransportTypeWebsocket}
	custom.WebsocketOptions.MaxEarlyData = 64
	require.Equal(t, custom, hubTransport(custom))
	upgrade := option.V2RayTransportOptions{Type: C.V2RayTransportTypeHTTPUpgrade}
	require.Equal(t, upgrade, hubTransport(upgrade))
}
