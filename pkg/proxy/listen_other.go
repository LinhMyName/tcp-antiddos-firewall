//go:build !linux

package proxy

import "net"

func listenTCP(addr string, _ int) (net.Listener, error) {
	return net.Listen("tcp", addr)
}

func tuneTCPConn(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}
}

func raiseFileDescriptorLimit() {}
