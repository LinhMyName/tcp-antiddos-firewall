//go:build !linux

package proxy

import "net"

func listenTCP(addr string, _ int) (net.Listener, error) {
	return net.Listen("tcp", addr)
}
