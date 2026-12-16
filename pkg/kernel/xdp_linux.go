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
	Lock   uint32
	Window uint32
	Count  uint32
	PPS    uint32
}

type xdpTCPPortLimit struct {
	Lock   uint32
	Window uint32
	Count  uint32
	SynPPS uint32
	Policy uint32
}

type xdpTCPGlobalConfig struct {
	Lock           uint32
	DropInvalidTCP uint32
	SynAckPPS      uint32
	SynPPS         uint32
	RstPPS         uint32
	SynAckWindow   uint32
	SynAckCount    uint32
	SynWindow      uint32
	SynCount       uint32
	RstWindow      uint32
	RstCount       uint32
}

type linuxXDP struct {
	objects         *ebpf.Collection
	link            link.Link
	device          string
	mode            string
	activePorts     map[uint16]struct{}
	activeSafePorts map[uint16]struct{}
}

func attachXDP(device string, generic bool, limits map[uint16]uint32, tcpCfg XDPTCPConfig) (xdpFilter, error) {
	nic, err := net.InterfaceByName(device)
	if err != nil {
		return nil, err
	}
	if nic.Flags&net.FlagLoopback != 0 {
		return nil, fmt.Errorf("refusing to attach XDP to loopback interface %s", device)
	}
	if len(nic.HardwareAddr) != 6 {
		return nil, fmt.Errorf("XDP filter expects an Ethernet interface")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("prepare BPF memory limit: %w", err)
	}
	objects, err := loadXDP(limits, tcpCfg)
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
	if err != nil && !generic {
		// Safe fallback to generic XDP on virtual/cloud NICs (virtio-net, Hyper-V, Xen) lacking native XDP.
		fmt.Printf("[XDP] Native mode unavailable on %s (%v); falling back to generic XDP\n", device, err)
		mode = "generic"
		attachment, err = link.AttachXDP(link.XDPOptions{
			Program:   objects.Programs["firewall_xdp"],
			Interface: nic.Index,
			Flags:     link.XDPGenericMode,
		})
	}
	if err != nil {
		objects.Close()
		return nil, fmt.Errorf("attach %s XDP to %s: %w", mode, device, err)
	}
	x := &linuxXDP{
		objects:         objects,
		link:            attachment,
		device:          device,
		mode:            mode,
		activePorts:     make(map[uint16]struct{}),
		activeSafePorts: make(map[uint16]struct{}),
	}
	if tcpCfg.Enabled {
		for p := range tcpCfg.ProtectedPorts {
			x.activePorts[p] = struct{}{}
		}
		for p := range tcpCfg.StrictSynPorts {
			x.activePorts[p] = struct{}{}
		}
	}
	for _, p := range tcpCfg.SafePorts {
		if p > 0 {
			x.activeSafePorts[p] = struct{}{}
		}
	}
	return x, nil
}

func loadXDP(limits map[uint16]uint32, tcpCfg ...XDPTCPConfig) (*ebpf.Collection, error) {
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
	if len(tcpCfg) > 0 {
		if err := applyXDPTCPConfig(objects, tcpCfg[0], nil, nil); err != nil {
			objects.Close()
			return nil, err
		}
	}
	return objects, nil
}

func applyXDPTCPConfig(objects *ebpf.Collection, cfg XDPTCPConfig, prevPorts, prevSafe map[uint16]struct{}) error {
	globalMap := objects.Maps["fw_tcp_global"]
	portMap := objects.Maps["fw_tcp_ports"]
	safeMap := objects.Maps["fw_safe_ports"]
	if globalMap == nil || portMap == nil {
		return nil
	}

	if safeMap != nil {
		desiredSafe := make(map[uint16]struct{}, len(cfg.SafePorts))
		for _, p := range cfg.SafePorts {
			if p > 0 {
				desiredSafe[p] = struct{}{}
			}
		}
		for p := range prevSafe {
			if _, keep := desiredSafe[p]; !keep {
				if err := safeMap.Delete(p); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					return fmt.Errorf("remove XDP safe port %d: %w", p, err)
				}
			}
		}
		for p := range desiredSafe {
			if err := safeMap.Put(p, uint8(1)); err != nil {
				return fmt.Errorf("set XDP safe port %d: %w", p, err)
			}
		}
	}

	var g xdpTCPGlobalConfig
	if cfg.Enabled {
		if cfg.DropInvalidTCP {
			g.DropInvalidTCP = 1
		}
		g.SynAckPPS = cfg.SynAckGlobal
		g.SynPPS = cfg.SynGlobal
		g.RstPPS = cfg.RstGlobal
	}
	if err := globalMap.Put(uint32(0), g); err != nil {
		return fmt.Errorf("set XDP TCP global config: %w", err)
	}

	desired := make(map[uint16]xdpTCPPortLimit)
	if cfg.Enabled {
		for port, synPPS := range cfg.ProtectedPorts {
			policy := xdpTCPPolicyDropSynAck
			if synPPS > 0 {
				policy |= xdpTCPPolicySynLimit
			}
			desired[port] = xdpTCPPortLimit{
				SynPPS: synPPS,
				Policy: policy,
			}
		}
		for port, synPPS := range cfg.StrictSynPorts {
			desired[port] = xdpTCPPortLimit{
				SynPPS: synPPS,
				Policy: xdpTCPPolicyDropSynAck | xdpTCPPolicySynLimit,
			}
		}
	}

	for port := range prevPorts {
		if _, keep := desired[port]; !keep {
			if err := portMap.Delete(port); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("remove XDP TCP port %d: %w", port, err)
			}
		}
	}
	for port, val := range desired {
		if err := portMap.Put(port, val); err != nil {
			return fmt.Errorf("set XDP TCP policy for port %d: %w", port, err)
		}
	}
	return nil
}

func (x *linuxXDP) syncTCP(cfg XDPTCPConfig) error {
	if err := applyXDPTCPConfig(x.objects, cfg, x.activePorts, x.activeSafePorts); err != nil {
		return err
	}
	x.activePorts = make(map[uint16]struct{})
	if cfg.Enabled {
		for p := range cfg.ProtectedPorts {
			x.activePorts[p] = struct{}{}
		}
		for p := range cfg.StrictSynPorts {
			x.activePorts[p] = struct{}{}
		}
	}
	x.activeSafePorts = make(map[uint16]struct{})
	for _, p := range cfg.SafePorts {
		if p > 0 {
			x.activeSafePorts[p] = struct{}{}
		}
	}
	return nil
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
	if x.link != nil {
		if err := x.checkAttachment(); err != nil {
			status.Active = false
			return status, err
		}
	}
	counters := []*uint64{
		&status.Banned,
		&status.InvalidUDP,
		&status.UDPRateLimited,
		&status.InvalidTCP,
		&status.TCPSynAckDropped,
		&status.TCPSynRateLimited,
		&status.TCPRstRateLimited,
	}
	for i, total := range counters {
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

func (x *linuxXDP) checkAttachment() error {
	info, err := x.link.Info()
	if err != nil {
		return err
	}
	if details := info.XDP(); details == nil || details.Ifindex == 0 {
		return fmt.Errorf("XDP is detached from %s", x.device)
	}
	return nil
}

func (x *linuxXDP) Close() error {
	err := x.link.Close()
	x.objects.Close()
	return err
}
