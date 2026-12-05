//go:build !linux

package kernel

import "fmt"

func attachXDP(_ string, _ bool, _ map[uint16]uint32) (xdpFilter, error) {
	return nil, fmt.Errorf("XDP requires Linux")
}
