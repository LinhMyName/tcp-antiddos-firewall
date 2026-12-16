//go:build linux

package proxy

import (
	"context"
	"net"
	"runtime"
	"strconv"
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
// - TCP_DEFER_ACCEPT (holds empty scans/connect floods in kernel until payload arrives)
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

// listenTCPMulti binds N SO_REUSEPORT sockets (one per core, up to 8) so the Linux kernel
// load-balances incoming SYN/accept queues across multiple accept goroutines without lock contention.
func listenTCPMulti(addr string, deferAcceptSec int) ([]net.Listener, error) {
	count := min(runtime.NumCPU(), 8)
	if count < 1 {
		count = 1
	}
	// If binding an ephemeral port (:0), only bind 1 socket so Addr() returns a deterministic port.
	if _, portStr, err := net.SplitHostPort(addr); err == nil {
		if p, perr := strconv.Atoi(portStr); perr == nil && p == 0 {
			count = 1
		}
	}

	listeners := make([]net.Listener, 0, count)
	for i := 0; i < count; i++ {
		ln, err := listenTCP(addr, deferAcceptSec)
		if err != nil {
			if i == 0 {
				return nil, err
			}
			// If secondary SO_REUSEPORT bind fails (e.g., restricted container), keep the primary socket(s).
			break
		}
		listeners = append(listeners, ln)
	}
	return listeners, nil
}

// listenUDPMulti binds N SO_REUSEPORT UDP sockets (up to 8) with 16MB kernel buffers for high-PPS batching.
func listenUDPMulti(addr string) ([]*net.UDPConn, error) {
	count := min(runtime.NumCPU(), 8)
	if count < 1 {
		count = 1
	}
	if _, portStr, err := net.SplitHostPort(addr); err == nil {
		if p, perr := strconv.Atoi(portStr); perr == nil && p == 0 {
			count = 1
		}
	}

	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
			})
		},
	}

	conns := make([]*net.UDPConn, 0, count)
	for i := 0; i < count; i++ {
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			if i == 0 {
				return nil, err
			}
			break
		}
		uc, ok := pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			if i == 0 {
				return nil, err
			}
			break
		}
		_ = uc.SetReadBuffer(16 * 1024 * 1024)
		_ = uc.SetWriteBuffer(16 * 1024 * 1024)
		conns = append(conns, uc)
	}
	return conns, nil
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
