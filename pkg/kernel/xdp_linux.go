//go:build linux

package kernel

import (
	"bufio"
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"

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

type xdpUDPPortCfg struct {
	Policy   uint32
	PPS      uint32
	PerIPPPS uint32
	PerIPBPS uint32
	MinLen   uint16
	MaxLen   uint16
	Pad      uint32
}

type xdpTCPPortCfg struct {
	SynPPS      uint32
	PerIPSynPPS uint32
	Policy      uint32
}

type xdpGlobalCfg struct {
	DropInvalidTCP       uint32
	SynAckPPS            uint32
	SynPPS               uint32
	RstPPS               uint32
	PerIPSynPPS          uint32
	StrictSynFingerprint uint32
	UDPShieldEnabled     uint32
	UDPDropFragments     uint32
	UDPBlockAmplifiers   uint32
	UDPDefaultPolicy     uint32
	UDPGlobalPPS         uint32
	UDPPerIPPPS          uint32
	UDPPerIPBPS          uint32
	UDPMinPayload        uint32
	UDPMaxPayload        uint32
	ICMPPPS              uint32
	GeoIPMode            uint32
	Pad                  uint32
}

// Well-known UDP amplification reflector source ports:
// 1 = unconditional drop; 2 = drop when aimed at protected UDP ports or under drop-default policy (preserves VPS outbound DNS/NTP).
var defaultUDPAmpSourcePorts = map[uint16]uint8{
	17:    1, // QOTD
	19:    1, // CharGEN
	53:    2, // DNS (allow VPS outbound replies on ephemeral ports, block reflection to service ports)
	69:    1, // TFTP
	111:   1, // RPC Portmapper
	123:   2, // NTP (allow VPS outbound clock sync, block reflection to service ports)
	161:   1, // SNMP
	389:   1, // CLDAP
	1900:  1, // SSDP
	3283:  1, // Apple Remote Desktop
	3702:  1, // WS-Discovery
	5353:  1, // mDNS
	10001: 1, // Ubiquiti
	11211: 1, // Memcached
}

type linuxXDP struct {
	objects         *ebpf.Collection
	link            link.Link
	device          string
	mode            string
	cliUDPLimits    map[uint16]uint32
	activeTCPPorts  map[uint16]struct{}
	activeUDPPorts  map[uint16]struct{}
	activeSafePorts map[uint16]struct{}
	whitelistIPs    map[xdpIPKey]struct{}
	whitelistNets   map[xdpPrefixKey]struct{}
	geoAllowNets    map[xdpPrefixKey]struct{}
	geoBlockNets    map[xdpPrefixKey]struct{}
	geoMode         uint32
	lastTCPCfg      XDPTCPConfig
}

func scalePerCPUPPS(total uint32) uint32 {
	if total == 0 {
		return 0
	}
	cpus := uint32(runtime.NumCPU())
	if cpus <= 1 {
		return total
	}
	per := (total + cpus - 1) / cpus
	if per == 0 {
		per = 1
	}
	return per
}

func prefixToXDPKey(prefix netip.Prefix) (xdpIPKey, xdpPrefixKey, bool) {
	addr := prefix.Addr().Unmap()
	ip := xdpIPKey{Family: 6, Address: addr.As16()}
	if addr.Is4() {
		ip = xdpIPKey{Family: 4}
		v4 := addr.As4()
		copy(ip.Address[:], v4[:])
	}
	isHost := prefix.Bits() == addr.BitLen()
	pk := xdpPrefixKey{Length: uint32(32 + prefix.Bits()), IP: ip}
	return ip, pk, isHost
}

// DetectDefaultXDPInterface finds the default-route Ethernet interface on Linux (for -xdp-interface auto).
func DetectDefaultXDPInterface() (string, error) {
	// 1. Parse /proc/net/route for default IPv4 gateway (Destination == 00000000)
	if f, err := os.Open("/proc/net/route"); err == nil {
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 && fields[1] == "00000000" {
				if nic, err := net.InterfaceByName(fields[0]); err == nil &&
					nic.Flags&net.FlagLoopback == 0 && len(nic.HardwareAddr) == 6 {
					_ = f.Close()
					return nic.Name, nil
				}
			}
		}
		_ = f.Close()
	}

	// 2. Fallback: first UP non-loopback non-virtual Ethernet interface
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, nic := range ifaces {
		if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 || len(nic.HardwareAddr) != 6 {
			continue
		}
		name := nic.Name
		if strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") ||
			strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "virbr") ||
			strings.HasPrefix(name, "cni") || strings.HasPrefix(name, "flannel") {
			continue
		}
		return name, nil
	}
	return "", fmt.Errorf("no suitable Ethernet interface found for XDP")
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

	cliCopy := make(map[uint16]uint32, len(limits))
	for p, r := range limits {
		cliCopy[p] = r
	}
	x := &linuxXDP{
		objects:         objects,
		link:            attachment,
		device:          device,
		mode:            mode,
		cliUDPLimits:    cliCopy,
		activeTCPPorts:  make(map[uint16]struct{}),
		activeUDPPorts:  make(map[uint16]struct{}),
		activeSafePorts: make(map[uint16]struct{}),
		whitelistIPs:    make(map[xdpIPKey]struct{}),
		whitelistNets:   make(map[xdpPrefixKey]struct{}),
		geoAllowNets:    make(map[xdpPrefixKey]struct{}),
		geoBlockNets:    make(map[xdpPrefixKey]struct{}),
		lastTCPCfg:      tcpCfg,
	}
	if tcpCfg.Enabled {
		for p := range tcpCfg.ProtectedPorts {
			x.activeTCPPorts[p] = struct{}{}
		}
		for p := range tcpCfg.StrictSynPorts {
			x.activeTCPPorts[p] = struct{}{}
		}
	}
	for p := range limits {
		x.activeUDPPorts[p] = struct{}{}
	}
	for p := range tcpCfg.UDP.PortPolicies {
		x.activeUDPPorts[p] = struct{}{}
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

	// Populate well-known UDP amplification source port table once on load.
	if ampMap := objects.Maps["fw_udp_amp_sports"]; ampMap != nil {
		for sport, kind := range defaultUDPAmpSourcePorts {
			if err := ampMap.Put(uint32(sport), kind); err != nil {
				objects.Close()
				return nil, fmt.Errorf("set UDP amp sport %d: %w", sport, err)
			}
		}
	}

	var cfg XDPTCPConfig
	if len(tcpCfg) > 0 {
		cfg = tcpCfg[0]
	}
	if err := applyXDPConfig(objects, limits, cfg, 0, nil, nil, nil); err != nil {
		objects.Close()
		return nil, err
	}
	return objects, nil
}

func parseUDPDefaultPolicy(p string) uint32 {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "drop", "block", "deny":
		return xdpUDPDefaultDrop
	case "ratelimit", "limit":
		return xdpUDPDefaultRateLimit
	default:
		return xdpUDPDefaultPass
	}
}

func applyXDPConfig(
	objects *ebpf.Collection,
	cliUDPLimits map[uint16]uint32,
	cfg XDPTCPConfig,
	geoMode uint32,
	prevTCPPorts, prevUDPPorts, prevSafe map[uint16]struct{},
) error {
	globalMap := objects.Maps["fw_global_cfg"]
	tcpPortMap := objects.Maps["fw_tcp_ports"]
	udpPortMap := objects.Maps["fw_udp_ports"]
	safeMap := objects.Maps["fw_safe_ports"]
	if globalMap == nil || tcpPortMap == nil || udpPortMap == nil {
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

	var g xdpGlobalCfg
	if cfg.Enabled {
		if cfg.DropInvalidTCP {
			g.DropInvalidTCP = 1
		}
		if cfg.StrictSynFingerprint {
			g.StrictSynFingerprint = 1
		}
		g.SynAckPPS = scalePerCPUPPS(cfg.SynAckGlobal)
		g.SynPPS = scalePerCPUPPS(cfg.SynGlobal)
		g.RstPPS = scalePerCPUPPS(cfg.RstGlobal)
		g.PerIPSynPPS = cfg.PerIPSynPPS
	}
	if cfg.UDP.Enabled {
		g.UDPShieldEnabled = 1
		if cfg.UDP.DropFragments {
			g.UDPDropFragments = 1
		}
		if cfg.UDP.BlockAmplifiers {
			g.UDPBlockAmplifiers = 1
		}
		g.UDPDefaultPolicy = parseUDPDefaultPolicy(cfg.UDP.DefaultPolicy)
		g.UDPGlobalPPS = scalePerCPUPPS(cfg.UDP.GlobalPPS)
		g.UDPPerIPPPS = cfg.UDP.PerIPPPS
		g.UDPPerIPBPS = cfg.UDP.PerIPBPS
		g.UDPMinPayload = uint32(cfg.UDP.MinPayloadBytes)
		g.UDPMaxPayload = uint32(cfg.UDP.MaxPayloadBytes)
	}
	g.ICMPPPS = scalePerCPUPPS(cfg.UDP.ICMPGlobalPPS)
	g.GeoIPMode = geoMode

	if err := globalMap.Put(uint32(0), g); err != nil {
		return fmt.Errorf("set XDP global config: %w", err)
	}

	// Sync TCP port array entries
	desiredTCP := make(map[uint16]xdpTCPPortCfg)
	if cfg.Enabled {
		for port, synPPS := range cfg.ProtectedPorts {
			policy := xdpTCPPolicyDropSynAck
			if synPPS > 0 {
				policy |= xdpTCPPolicySynLimit
			}
			if cfg.StrictSynFingerprint {
				policy |= xdpTCPPolicyStrictSyn
			}
			desiredTCP[port] = xdpTCPPortCfg{
				SynPPS:      scalePerCPUPPS(synPPS),
				PerIPSynPPS: cfg.PerIPSynPPS,
				Policy:      policy,
			}
		}
		for port, synPPS := range cfg.StrictSynPorts {
			policy := xdpTCPPolicyDropSynAck | xdpTCPPolicySynLimit
			if cfg.StrictSynFingerprint {
				policy |= xdpTCPPolicyStrictSyn
			}
			desiredTCP[port] = xdpTCPPortCfg{
				SynPPS:      scalePerCPUPPS(synPPS),
				PerIPSynPPS: cfg.PerIPSynPPS,
				Policy:      policy,
			}
		}
	}
	for port := range prevTCPPorts {
		if _, keep := desiredTCP[port]; !keep {
			if err := tcpPortMap.Put(uint32(port), xdpTCPPortCfg{}); err != nil {
				return fmt.Errorf("clear XDP TCP port %d: %w", port, err)
			}
		}
	}
	for port, val := range desiredTCP {
		if err := tcpPortMap.Put(uint32(port), val); err != nil {
			return fmt.Errorf("set XDP TCP policy for port %d: %w", port, err)
		}
	}

	// Sync UDP port array entries (merge CLI limits + dynamic config/route policies)
	desiredUDP := make(map[uint16]xdpUDPPortCfg)
	for port, pps := range cliUDPLimits {
		if pps == 0 {
			desiredUDP[port] = xdpUDPPortCfg{Policy: xdpUDPPolicyDrop}
		} else {
			desiredUDP[port] = xdpUDPPortCfg{
				Policy: xdpUDPPolicyLimit,
				PPS:    scalePerCPUPPS(pps),
			}
		}
	}
	for port, pol := range cfg.UDP.PortPolicies {
		var ucfg xdpUDPPortCfg
		if pol.DropAll {
			ucfg.Policy = xdpUDPPolicyDrop
		} else {
			if pol.Protected {
				ucfg.Policy |= xdpUDPPolicyProtected | xdpUDPPolicyAllow
			}
			if pol.PPS > 0 {
				ucfg.Policy |= xdpUDPPolicyLimit
				ucfg.PPS = scalePerCPUPPS(pol.PPS)
			}
			if ucfg.Policy == 0 {
				ucfg.Policy = xdpUDPPolicyAllow
			}
			ucfg.PerIPPPS = pol.PerIPPPS
			ucfg.PerIPBPS = pol.PerIPBPS
			ucfg.MinLen = pol.MinLen
			ucfg.MaxLen = pol.MaxLen
		}
		desiredUDP[port] = ucfg
	}
	for port := range prevUDPPorts {
		if _, keep := desiredUDP[port]; !keep {
			if err := udpPortMap.Put(uint32(port), xdpUDPPortCfg{}); err != nil {
				return fmt.Errorf("clear XDP UDP port %d: %w", port, err)
			}
		}
	}
	for port, val := range desiredUDP {
		if err := udpPortMap.Put(uint32(port), val); err != nil {
			return fmt.Errorf("set XDP UDP policy for port %d: %w", port, err)
		}
	}
	return nil
}

func (x *linuxXDP) syncTCP(cfg XDPTCPConfig) error {
	if err := applyXDPConfig(x.objects, x.cliUDPLimits, cfg, x.geoMode, x.activeTCPPorts, x.activeUDPPorts, x.activeSafePorts); err != nil {
		return err
	}
	x.lastTCPCfg = cfg
	x.activeTCPPorts = make(map[uint16]struct{})
	if cfg.Enabled {
		for p := range cfg.ProtectedPorts {
			x.activeTCPPorts[p] = struct{}{}
		}
		for p := range cfg.StrictSynPorts {
			x.activeTCPPorts[p] = struct{}{}
		}
	}
	x.activeUDPPorts = make(map[uint16]struct{})
	for p := range x.cliUDPLimits {
		x.activeUDPPorts[p] = struct{}{}
	}
	for p := range cfg.UDP.PortPolicies {
		x.activeUDPPorts[p] = struct{}{}
	}
	x.activeSafePorts = make(map[uint16]struct{})
	for _, p := range cfg.SafePorts {
		if p > 0 {
			x.activeSafePorts[p] = struct{}{}
		}
	}
	return nil
}

func (x *linuxXDP) syncWhitelist(prefixes []netip.Prefix) error {
	ipMap := x.objects.Maps["fw_whitelist_ips"]
	netMap := x.objects.Maps["fw_whitelist_nets"]
	if ipMap == nil || netMap == nil {
		return nil
	}
	wantIPs := make(map[xdpIPKey]struct{}, len(prefixes))
	wantNets := make(map[xdpPrefixKey]struct{})
	for _, p := range prefixes {
		ip, pk, isHost := prefixToXDPKey(p)
		if isHost {
			wantIPs[ip] = struct{}{}
		} else {
			wantNets[pk] = struct{}{}
		}
	}
	for k := range x.whitelistIPs {
		if _, ok := wantIPs[k]; !ok {
			_ = ipMap.Delete(k)
		}
	}
	for k := range wantIPs {
		if _, ok := x.whitelistIPs[k]; !ok {
			if err := ipMap.Put(k, uint8(1)); err != nil {
				return err
			}
		}
	}
	for k := range x.whitelistNets {
		if _, ok := wantNets[k]; !ok {
			_ = netMap.Delete(k)
		}
	}
	for k := range wantNets {
		if _, ok := x.whitelistNets[k]; !ok {
			if err := netMap.Put(k, uint8(1)); err != nil {
				return err
			}
		}
	}
	x.whitelistIPs = wantIPs
	x.whitelistNets = wantNets
	return nil
}

func (x *linuxXDP) syncGeoIP(enforce bool, allowPrefixes, blockPrefixes []netip.Prefix) error {
	allowMap := x.objects.Maps["fw_geoip_allow"]
	blockMap := x.objects.Maps["fw_geoip_block"]
	if allowMap == nil || blockMap == nil {
		return nil
	}

	var mode uint32 = xdpGeoIPModeOff
	wantAllow := make(map[xdpPrefixKey]struct{})
	wantBlock := make(map[xdpPrefixKey]struct{})

	if enforce {
		if len(allowPrefixes) > 0 {
			mode |= xdpGeoIPModeAllowlist
			for _, p := range allowPrefixes {
				_, pk, _ := prefixToXDPKey(p)
				wantAllow[pk] = struct{}{}
			}
		}
		if len(blockPrefixes) > 0 {
			mode |= xdpGeoIPModeBlocklist
			for _, p := range blockPrefixes {
				_, pk, _ := prefixToXDPKey(p)
				wantBlock[pk] = struct{}{}
			}
		}
	}

	// Populate new prefixes BEFORE activating mode so traffic is never dropped mid-sync.
	for k := range wantAllow {
		if _, ok := x.geoAllowNets[k]; !ok {
			if err := allowMap.Put(k, uint8(1)); err != nil {
				return err
			}
		}
	}
	for k := range wantBlock {
		if _, ok := x.geoBlockNets[k]; !ok {
			if err := blockMap.Put(k, uint8(1)); err != nil {
				return err
			}
		}
	}

	x.geoMode = mode
	if err := applyXDPConfig(x.objects, x.cliUDPLimits, x.lastTCPCfg, x.geoMode, x.activeTCPPorts, x.activeUDPPorts, x.activeSafePorts); err != nil {
		return err
	}

	for k := range x.geoAllowNets {
		if _, ok := wantAllow[k]; !ok {
			_ = allowMap.Delete(k)
		}
	}
	for k := range x.geoBlockNets {
		if _, ok := wantBlock[k]; !ok {
			_ = blockMap.Delete(k)
		}
	}
	x.geoAllowNets = wantAllow
	x.geoBlockNets = wantBlock
	return nil
}

func (x *linuxXDP) setBan(prefix netip.Prefix, add bool) error {
	ip, pk, isHost := prefixToXDPKey(prefix)
	m, key := x.objects.Maps["fw_banned_ips"], any(ip)
	if !isHost {
		m = x.objects.Maps["fw_banned_nets"]
		key = pk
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
		&status.IPFragmentDropped,
		&status.UDPAmpDropped,
		&status.UDPPerIPDropped,
		&status.UDPDefaultDropped,
		&status.GeoIPDropped,
		&status.ICMPRateLimited,
		&status.SynFingerprintDrops,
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
