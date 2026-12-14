//go:build linux

package proxy

import (
	"context"
	"net"
	"syscall"
)

// listenTCP creates a hardened Linux TCP listener with SO_REUSEADDR and TCP_DEFER_ACCEPT.
// TCP_DEFER_ACCEPT keeps empty TCP handshakes (e.g., port scanners like scan.c and empty
// connect floods) in the kernel until the client transmits its first payload byte.
func listenTCP(addr string, deferAcceptSec int) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				if deferAcceptSec > 0 {
					_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_DEFER_ACCEPT, deferAcceptSec)
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.Listen(context.Background(), "tcp", addr)
}
