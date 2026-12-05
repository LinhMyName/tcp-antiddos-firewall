package kernel

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate clang -target bpfel -mcpu=v3 -O2 -g -fdebug-compilation-dir=. -Wall -Werror -c bpf/xdp.c -o bpf/xdp_bpfel.o
//go:embed bpf/xdp_bpfel.o
var xdpObject []byte

type xdpIPKey struct {
	Family  uint32
	Address [16]byte
}

type xdpPrefixKey struct {
	Length uint32
	IP     xdpIPKey
}

type xdpUDPLimit struct {
	WindowCount uint64
	PPS         uint32
	Reserved    uint32
}

type linuxXDP struct {
	objects *ebpf.Collection
	link    link.Link
	device  string
	mode    string
}

func attachXDP(device string, generic bool, limits map[uint16]uint32) (xdpFilter, error) {
	nic, err := net.InterfaceByName(device)
	if err != nil {
		return nil, err
	}
	if len(nic.HardwareAddr) != 6 {
		return nil, fmt.Errorf("XDP filter expects an Ethernet interface")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("prepare BPF memory limit: %w", err)
	}
	objects, err := loadXDP(limits)
	if err != nil {
		return nil, err
	}
	flags, mode := link.XDPDriverMode, "native"
	if generic {
		flags, mode = link.XDPGenericMode, "generic"
	}
	attachment, err := link.AttachXDP(link.XDPOptions{
		Program:   objects.Programs["firewall_xdp"],
		Interface: nic.Index,
		Flags:     flags,
	})
	if err != nil {
		objects.Close()
		return nil, fmt.Errorf("attach %s XDP to %s: %w", mode, device, err)
	}
	return &linuxXDP{objects: objects, link: attachment, device: device, mode: mode}, nil
}

func loadXDP(limits map[uint16]uint32) (*ebpf.Collection, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(xdpObject))
	if err != nil {
		return nil, err
	}
	objects, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load XDP program: %w", err)
	}
	for port, pps := range limits {
		if err := objects.Maps["fw_udp_limits"].Put(port, xdpUDPLimit{PPS: pps}); err != nil {
			objects.Close()
			return nil, fmt.Errorf("set UDP limit for port %d: %w", port, err)
		}
	}
	return objects, nil
}

func (x *linuxXDP) setBan(prefix netip.Prefix, add bool) error {
	addr := prefix.Addr()
	ip := xdpIPKey{Family: 6, Address: addr.As16()}
	if addr.Is4() {
		ip = xdpIPKey{Family: 4}
		v4 := addr.As4()
		copy(ip.Address[:], v4[:])
	}
	m, key := x.objects.Maps["fw_banned_ips"], any(ip)
	if prefix.Bits() != addr.BitLen() {
		m = x.objects.Maps["fw_banned_nets"]
		key = xdpPrefixKey{Length: uint32(32 + prefix.Bits()), IP: ip}
	}
	if add {
		return m.Put(key, uint8(1))
	}
	err := m.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (x *linuxXDP) status() (XDPStatus, error) {
	status := XDPStatus{Active: true, Interface: x.device, Mode: x.mode}
	for i, total := range []*uint64{&status.Banned, &status.InvalidUDP, &status.UDPRateLimited} {
		var perCPU []uint64
		if err := x.objects.Maps["fw_xdp_drops"].Lookup(uint32(i), &perCPU); err != nil {
			return status, err
		}
		for _, count := range perCPU {
			*total += count
		}
	}
	return status, nil
}

func (x *linuxXDP) Close() error {
	err := x.link.Close()
	x.objects.Close()
	return err
}
