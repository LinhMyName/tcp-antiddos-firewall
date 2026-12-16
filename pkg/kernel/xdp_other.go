//go:build !linux

package kernel

import "fmt"

func DetectDefaultXDPInterface() (string, error) {
	return "", fmt.Errorf("XDP requires Linux")
}

func attachXDP(_ string, _ bool, _ map[uint16]uint32, _ XDPTCPConfig) (xdpFilter, error) {
	return nil, fmt.Errorf("XDP requires Linux")
}
