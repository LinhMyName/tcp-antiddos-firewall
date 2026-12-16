//go:build linux

package proxy

import (
	"context"
	"net"
	"syscall"
)

const (
	soReusePort    = 15 // SO_REUSEPORT on Linux
	tcpFastOpen    = 23 // TCP_FASTOPEN on Linux
	tcpUserTimeout = 18 // TCP_USER_TIMEOUT on Linux (ms)
	tcpQuickAck    = 12 // TCP_QUICKACK on Linux
)

// listenTCP creates a high-performance Linux TCP listener with:
// - SO_REUSEADDR & SO_REUSEPORT (multi-core kernel accept queue scaling)
// - TCP_FASTOPEN (RFC 7413 zero-RTT data on SYN)
// - TCP_DEFER_ACCEPT (holds empty scans/connect floods like scan.c in kernel until payload arrives)
func listenTCP(addr string, deferAcceptSec int) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpFastOpen, 1024)
				if deferAcceptSec > 0 {
					_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_DEFER_ACCEPT, deferAcceptSec)
				}
			})
		},
	}
	return lc.Listen(context.Background(), "tcp", addr)
}

// tuneTCPConn applies low-latency and zombie-reaping Linux TCP socket options.
func tuneTCPConn(conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	if raw, err := tc.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			// Reap blackholed/dead TCP peers after 30s unacked data instead of hanging goroutines for 15+ min
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, 30000)
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpQuickAck, 1)
		})
	}
}

// raiseFileDescriptorLimit raises RLIMIT_NOFILE toward 1,048,576 so high-concurrency bursts never hit EMFILE.
func raiseFileDescriptorLimit() {
	var rLim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rLim); err != nil {
		return
	}
	target := uint64(1048576)
	if rLim.Max < target {
		tryMax := syscall.Rlimit{Cur: target, Max: target}
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &tryMax) == nil {
			return
		}
		target = rLim.Max
	}
	if rLim.Cur < target {
		rLim.Cur = target
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rLim)
	}
}
