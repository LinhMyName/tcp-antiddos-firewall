//go:build !linux

package proxy

import "net"

func listenTCP(addr string, _ int) (net.Listener, error) {
	return net.Listen("tcp", addr)
}

func listenTCPMulti(addr string, deferAcceptSec int) ([]net.Listener, error) {
	ln, err := listenTCP(addr, deferAcceptSec)
	if err != nil {
		return nil, err
	}
	return []net.Listener{ln}, nil
}

func listenUDPMulti(addr string) ([]*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	_ = uc.SetReadBuffer(8 * 1024 * 1024)
	_ = uc.SetWriteBuffer(8 * 1024 * 1024)
	return []*net.UDPConn{uc}, nil
}

func tuneTCPConn(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}
}

func raiseFileDescriptorLimit() {}
