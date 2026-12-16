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
)

// XDPTCPConfig configures XDP-level TCP amplification / SYN-ACK reflection / flood filtering.
type XDPTCPConfig struct {
	Enabled        bool
	DropInvalidTCP bool
	SynAckGlobal   uint32
	SynGlobal      uint32
	RstGlobal      uint32
	ProtectedPorts map[uint16]uint32 // dst port -> per-port SYN pps cap (0 = drop SYN+ACK only, no SYN cap)
	StrictSynPorts map[uint16]uint32 // dst port -> explicit SYN pps cap (0 = drop all SYN on port)
	SafePorts      []uint16          // management ports (e.g. SSH) that ALWAYS bypass XDP drops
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
	status() (XDPStatus, error)
	Close() error
}

type XDPStatus struct {
	Active            bool   `json:"active"`
	Interface         string `json:"interface,omitempty"`
	Mode              string `json:"mode,omitempty"`
	Banned            uint64 `json:"banned"`
	InvalidUDP        uint64 `json:"invalid_udp"`
	UDPRateLimited    uint64 `json:"udp_rate_limited"`
	InvalidTCP        uint64 `json:"invalid_tcp"`
	TCPSynAckDropped  uint64 `json:"tcp_synack_dropped"`
	TCPSynRateLimited uint64 `json:"tcp_syn_rate_limited"`
	TCPRstRateLimited uint64 `json:"tcp_rst_rate_limited"`
	CounterError      string `json:"counter_error,omitempty"`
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

// SyncXDPTCP updates TCP amplification / SYN-ACK / malformed TCP shield settings live on an attached XDP filter.
func (b *Blocker) SyncXDPTCP(cfg XDPTCPConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.xdp == nil {
		return nil
	}
	return b.xdp.syncTCP(cfg)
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
