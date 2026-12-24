package kernel

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	xdpTCPPolicyDropSynAck uint32 = 1 << 0
	xdpTCPPolicySynLimit   uint32 = 1 << 1
	xdpTCPPolicyStrictSyn  uint32 = 1 << 2

	xdpUDPPolicyDrop      uint32 = 1 << 0
	xdpUDPPolicyLimit     uint32 = 1 << 1
	xdpUDPPolicyProtected uint32 = 1 << 2
	xdpUDPPolicyAllow     uint32 = 1 << 3

	xdpUDPDefaultPass      uint32 = 0
	xdpUDPDefaultRateLimit uint32 = 1
	xdpUDPDefaultDrop      uint32 = 2

	xdpGeoIPModeOff       uint32 = 0
	xdpGeoIPModeAllowlist uint32 = 1
	xdpGeoIPModeBlocklist uint32 = 2
	xdpGeoIPModeBoth      uint32 = 3
)

// XDPUDPPortPolicy configures per-port UDP filtering in XDP.
type XDPUDPPortPolicy struct {
	PPS       uint32 // 0 = drop all UDP on this port when DropAll is true, or unlimited when Protected
	DropAll   bool
	Protected bool   // Active UDP listening port (blocks DNS/NTP reflection toward this port)
	PerIPPPS  uint32 // Optional per-source-IP PPS override
	PerIPBPS  uint32 // Optional per-source-IP BPS override
	MinLen    uint16 // Min UDP payload bytes
	MaxLen    uint16 // Max UDP payload bytes
}

// XDPUDPConfig configures the multi-layer XDP UDP, Fragmentation, and ICMP shields.
type XDPUDPConfig struct {
	Enabled         bool
	DropFragments   bool
	BlockAmplifiers bool
	DefaultPolicy   string // "pass", "ratelimit", "drop"
	GlobalPPS       uint32
	PerIPPPS        uint32
	PerIPBPS        uint32
	MinPayloadBytes uint16
	MaxPayloadBytes uint16
	ICMPGlobalPPS   uint32
	PortPolicies    map[uint16]XDPUDPPortPolicy
}

// XDPTCPConfig configures XDP-level TCP amplification / SYN-ACK reflection / flood filtering.
type XDPTCPConfig struct {
	Enabled              bool
	DropInvalidTCP       bool
	StrictSynFingerprint bool
	SynAckGlobal         uint32
	SynGlobal            uint32
	RstGlobal            uint32
	PerIPSynPPS          uint32
	ProtectedPorts       map[uint16]uint32 // dst port -> per-port SYN pps cap (0 = drop SYN+ACK only, no SYN cap)
	StrictSynPorts       map[uint16]uint32 // dst port -> explicit SYN pps cap (0 = drop all SYN on port)
	SafePorts            []uint16          // management ports (e.g. SSH) that ALWAYS bypass XDP bans/GeoIP
	UDP                  XDPUDPConfig      // Multi-layer UDP / Fragment / ICMP shield config
}

// ParseXDPLimits parses comma-separated destination port:packets/second pairs.
func ParseXDPLimits(value string) (map[uint16]uint32, error) {
	limits := make(map[uint16]uint32)
	if strings.TrimSpace(value) == "" {
		return limits, nil
	}
	for _, field := range strings.Split(value, ",") {
		port, rate, _ := strings.Cut(strings.TrimSpace(field), ":")
		p, portErr := strconv.ParseUint(strings.TrimSpace(port), 10, 16)
		r, rateErr := strconv.ParseUint(strings.TrimSpace(rate), 10, 32)
		if portErr != nil || rateErr != nil || p == 0 {
			return nil, fmt.Errorf("invalid port limit %q: expected port:packets_per_second", field)
		}
		if _, exists := limits[uint16(p)]; exists {
			return nil, fmt.Errorf("duplicate port %d", p)
		}
		limits[uint16(p)] = uint32(r)
	}
	return limits, nil
}

type xdpFilter interface {
	setBan(netip.Prefix, bool) error
	syncTCP(XDPTCPConfig) error
	syncWhitelist([]netip.Prefix) error
	syncGeoIP(enforce bool, allowPrefixes, blockPrefixes []netip.Prefix) error
	status() (XDPStatus, error)
	Close() error
}

type XDPStatus struct {
	Active              bool   `json:"active"`
	Interface           string `json:"interface,omitempty"`
	Mode                string `json:"mode,omitempty"`
	Banned              uint64 `json:"banned"`
	InvalidUDP          uint64 `json:"invalid_udp"`
	UDPRateLimited      uint64 `json:"udp_rate_limited"`
	InvalidTCP          uint64 `json:"invalid_tcp"`
	TCPSynAckDropped    uint64 `json:"tcp_synack_dropped"`
	TCPSynRateLimited   uint64 `json:"tcp_syn_rate_limited"`
	TCPRstRateLimited   uint64 `json:"tcp_rst_rate_limited"`
	IPFragmentDropped   uint64 `json:"ip_fragment_dropped"`
	UDPAmpDropped       uint64 `json:"udp_amp_dropped"`
	UDPPerIPDropped     uint64 `json:"udp_per_ip_dropped"`
	UDPDefaultDropped   uint64 `json:"udp_default_dropped"`
	GeoIPDropped        uint64 `json:"geoip_dropped"`
	ICMPRateLimited     uint64 `json:"icmp_rate_limited"`
	SynFingerprintDrops uint64 `json:"syn_fingerprint_drops"`
	CounterError        string `json:"counter_error,omitempty"`
}

// TotalDropped sums every XDP drop counter.
func (s XDPStatus) TotalDropped() uint64 {
	return s.Banned + s.InvalidUDP + s.UDPRateLimited + s.InvalidTCP + s.TCPSynAckDropped +
		s.TCPSynRateLimited + s.TCPRstRateLimited + s.IPFragmentDropped + s.UDPAmpDropped +
		s.UDPPerIPDropped + s.UDPDefaultDropped + s.GeoIPDropped + s.ICMPRateLimited + s.SynFingerprintDrops
}

func (b *Blocker) XDPStatus() XDPStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.xdp == nil {
		return XDPStatus{}
	}
	status, err := b.xdp.status()
	if err != nil {
		status.CounterError = err.Error()
	}
	return status
}

// StartXDP attaches the filter to one named interface and copies active kernel bans.
func (b *Blocker) StartXDP(iface string, generic bool, limits map[uint16]uint32, tcpCfg ...XDPTCPConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.xdp != nil {
		return fmt.Errorf("XDP is already attached")
	}
	var tc XDPTCPConfig
	if len(tcpCfg) > 0 {
		tc = tcpCfg[0]
	}
	filter, err := attachXDP(iface, generic, limits, tc)
	if err != nil {
		return err
	}
	for target := range b.blockedRules {
		if err := updateXDPBan(filter, target, true); err != nil {
			_ = filter.Close()
			return fmt.Errorf("copy kernel ban %s into XDP: %w", target, err)
		}
	}
	b.xdp = filter
	return nil
}

// SyncXDPTCP updates TCP amplification, SYN-ACK, UDP shield, and ICMP settings live on an attached XDP filter.
func (b *Blocker) SyncXDPTCP(cfg XDPTCPConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.xdp == nil {
		return nil
	}
	return b.xdp.syncTCP(cfg)
}

// SyncXDPWhitelist synchronizes trusted IPs/CIDRs into XDP fast-path whitelist maps.
func (b *Blocker) SyncXDPWhitelist(entries []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.xdp == nil {
		return nil
	}
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		if p, err := parseBanTarget(entry); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	return b.xdp.syncWhitelist(prefixes)
}

// SyncXDPGeoIP synchronizes GeoIP allow/block CIDR lists into XDP LPM_TRIE maps (covers TCP+UDP, IPv4+IPv6).
func (b *Blocker) SyncXDPGeoIP(enforce bool, allowedCIDRs, blockedCIDRs, extraAllowed []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.xdp == nil {
		return nil
	}
	if !enforce {
		return b.xdp.syncGeoIP(false, nil, nil)
	}
	allowPrefixes := make([]netip.Prefix, 0, len(allowedCIDRs)+len(extraAllowed)+8)
	if len(allowedCIDRs) > 0 {
		// Always allow local/private networks so XDP GeoIP never breaks local or backend traffic.
		for _, priv := range []string{
			"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
			"::1/128", "fc00::/7", "fe80::/10",
		} {
			if p, err := parseBanTarget(priv); err == nil {
				allowPrefixes = append(allowPrefixes, p)
			}
		}
		for _, extra := range extraAllowed {
			if p, err := parseBanTarget(extra); err == nil {
				allowPrefixes = append(allowPrefixes, p)
			}
		}
		for _, cidr := range allowedCIDRs {
			if p, err := parseBanTarget(cidr); err == nil {
				allowPrefixes = append(allowPrefixes, p)
			}
		}
	}
	blockPrefixes := make([]netip.Prefix, 0, len(blockedCIDRs))
	for _, cidr := range blockedCIDRs {
		if p, err := parseBanTarget(cidr); err == nil {
			blockPrefixes = append(blockPrefixes, p)
		}
	}
	return b.xdp.syncGeoIP(true, allowPrefixes, blockPrefixes)
}

func updateXDPBan(filter xdpFilter, target string, add bool) error {
	if filter == nil {
		return nil
	}
	prefix, err := parseBanTarget(target)
	if err != nil {
		return err
	}
	return filter.setBan(prefix, add)
}

func parseBanTarget(target string) (netip.Prefix, error) {
	target = strings.TrimSpace(target)
	prefix, err := netip.ParsePrefix(target)
	if err == nil {
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(target)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid IP address or network %q", target)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func normalizeBanTarget(target string) (string, error) {
	prefix, err := parseBanTarget(target)
	if err != nil {
		return "", err
	}
	if prefix.Bits() == prefix.Addr().BitLen() {
		return prefix.Addr().String(), nil
	}
	return prefix.String(), nil
}
