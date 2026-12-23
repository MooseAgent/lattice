package wire

import (
	"io"
	"net"
	"slices"
)

// Abort closes a hub connection at once: the socket first, the layers above
// it after. A layer may write as it closes, a WebSocket close frame or a TLS
// alert, and on a dead path that write waits behind the stalled ones.
func Abort(conn net.Conn) {
	var layers []io.Closer
	for layer := any(conn); layer != nil; {
		if closer, ok := layer.(io.Closer); ok {
			layers = append(layers, closer)
		}
		upstream, ok := layer.(interface{ Upstream() any })
		if !ok {
			break
		}
		layer = upstream.Upstream()
	}
	layers[len(layers)-1].Close()
	go func() {
		for _, layer := range slices.Backward(layers[:len(layers)-1]) {
			layer.Close()
		}
	}()
}
