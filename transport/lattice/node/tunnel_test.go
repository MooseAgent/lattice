package node

import (
	"context"
	"crypto/ed25519"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/transport/lattice/wire"

	"github.com/stretchr/testify/require"
)

// before path MTU discovery has run, a tunnel must already carry an IP packet
// of the default mesh MTU.
func TestStartingPacketSizeCarriesDefaultMTU(t *testing.T) {
	const meshMTU = 1280
	var key wire.Key
	cert, err := nodeCertificate(wire.NodeKey(key))
	require.NoError(t, err)
	tlsConfig := baseTLS(cert, func(ed25519.PublicKey) error { return nil })
	config := quicConfig()
	config.DisablePathMTUDiscovery = true

	listen := func() *quic.Transport {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		transport := &quic.Transport{Conn: conn}
		t.Cleanup(func() { transport.Close(); conn.Close() })
		return transport
	}
	server, client := listen(), listen()
	listener, err := server.Listen(tlsConfig, config)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, server.Conn.LocalAddr(), tlsConfig, config)
	require.NoError(t, err)
	accepted, err := listener.Accept(ctx)
	require.NoError(t, err)

	require.NoError(t, conn.SendDatagram(make([]byte, meshMTU)))
	packet, err := accepted.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Len(t, packet, meshMTU)
	require.Error(t, conn.SendDatagram(make([]byte, meshMTU+8)), "directPacket is larger than it needs to be")
}
