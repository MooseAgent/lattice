//go:build unix

package node

import (
	"net"
	"runtime"
	"syscall"
)

// granted: the smaller of the two buffers the kernel gave a socket.
func granted(conn *net.UDPConn) int {
	size := socketBuffer
	if raw, err := conn.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) {
			for _, option := range []int{syscall.SO_RCVBUF, syscall.SO_SNDBUF} {
				got, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, option)
				if runtime.GOOS == "linux" {
					// it reports twice what it grants, to count its own overhead
					got /= 2
				}
				if err == nil {
					size = min(size, got)
				}
			}
		})
	}
	return size
}
