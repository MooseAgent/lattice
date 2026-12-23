//go:build !unix

package node

import "net"

func granted(*net.UDPConn) int { return socketBuffer }
