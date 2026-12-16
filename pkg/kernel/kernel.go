package kernel

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type banOp struct {
	target string
	add    bool
}

// Blocker interfaces with OS packet filtering:
//   - Linux: XDP/eBPF (line-rate driver) + Pure-Go Netlink nftables (atomic batch + auto-TTL)
//     with graceful fallback to batched ipset restore / iptables.
//   - Windows: Batched Windows Firewall chunked rules (500 targets/rule, zero netsh storm).
type Blocker struct {
	mu           sync.Mutex
	enabled      bool
	hasAdmin     bool
	useNFT       bool
	nft          *nftBanManager
	useIPSet     bool
	useNetSet    bool
	useIPSet6    bool
	useNetSet6   bool
	banTTL       time.Duration
	safePorts    []int
	blockedRules map[string]blockedRule
	xdp          xdpFilter

	banQueue chan banOp
	stopCh   chan struct{}
	stopOnce sync.Once
}

type blockedRule struct {
	added      time.Time
	osFirewall bool
}

// New creates a new Kernel Blocker, initializes Netlink nftables / ipset on Linux,
// and starts the async batch worker & TTL cleanup loop.
func New(enabled bool) *Blocker {
	b := &Blocker{
		enabled:      enabled,
		banTTL:       24 * time.Hour,
		safePorts:    DetectSSHPorts(),
		blockedRules: make(map[string]blockedRule),
		banQueue:     make(chan banOp, 8192),
		stopCh:       make(chan struct{}),
	}

	if enabled {
		b.hasAdmin = b.checkPrivileges()
		if b.hasAdmin && runtime.GOOS == "linux" {
			b.initLinuxFirewall()
		}
	}

	go b.batchWorkerLoop()
	go b.cleanupLoop()
	return b
}

// DetectSSHPorts inspects SSH_CONNECTION and /etc/ssh/sshd_config on Linux to protect active SSH ports from lockout.
func DetectSSHPorts() []int {
	if runtime.GOOS != "linux" {
		return nil
	}
	found := make(map[int]struct{})
	if sshConn := strings.Fields(os.Getenv("SSH_CONNECTION")); len(sshConn) >= 4 {
		if p, err := strconv.Atoi(sshConn[3]); err == nil && p > 0 && p <= 65535 {
			found[p] = struct{}{}
		}
	}
	if f, err := os.Open("/etc/ssh/sshd_config"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
				if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
					found[p] = struct{}{}
				}
			}
		}
		_ = f.Close()
	}
	if len(found) == 0 {
		found[22] = struct{}{}
	}
	ports := make([]int, 0, len(found))
	for p := range found {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	return ports
}

// SafePorts returns the management TCP ports (e.g., SSH) protected from kernel/XDP lockout.
func (b *Blocker) SafePorts() []int {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]int, len(b.safePorts))
	copy(out, b.safePorts)
	return out
}

// SafePortsUint16 returns management ports as uint16 slice for XDP configuration.
func (b *Blocker) SafePortsUint16() []uint16 {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]uint16, 0, len(b.safePorts))
	for _, p := range b.safePorts {
		if p > 0 && p <= 65535 {
			out = append(out, uint16(p))
		}
	}
	return out
}

// HasAdminRights returns true if current process can manipulate OS firewall.
func (b *Blocker) HasAdminRights() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hasAdmin
}

// BackendSummary describes the active OS-level kernel firewall engine.
func (b *Blocker) BackendSummary() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enabled {
		return "disabled"
	}
	var parts []string
	if b.xdp != nil {
		parts = append(parts, "XDP/eBPF")
	}
	if b.hasAdmin {
		switch runtime.GOOS {
		case "linux":
			if b.useNFT {
				parts = append(parts, "nftables-netlink")
			} else if b.useIPSet {
				parts = append(parts, "ipset-batch")
			} else {
				parts = append(parts, "iptables")
			}
		case "windows":
			parts = append(parts, "windows-fw-batch")
		}
	}
	if len(parts) == 0 {
		return "userspace-only"
	}
	return strings.Join(parts, " + ")
}

// SetEnabled dynamically toggles kernel-level packet dropping.
func (b *Blocker) SetEnabled(enabled bool) {
	b.mu.Lock()
	b.enabled = enabled
	if enabled && !b.hasAdmin {
		b.hasAdmin = b.checkPrivileges()
		if b.hasAdmin && runtime.GOOS == "linux" {
			b.initLinuxFirewall()
		}
	}
	b.mu.Unlock()
}

func (b *Blocker) SetBanTTL(ttl time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ttl > 0 {
		b.banTTL = ttl
		if b.useNFT && b.nft != nil {
			b.nft.SetTTL(ttl)
		}
	}
}

// ActiveRuleCount returns the number of OS-level rules managed by the blocker.
func (b *Blocker) ActiveRuleCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.blockedRules)
}

// ValidateSafeBanTarget refuses self-bricking bans (loopback, unspecified, link-local, or overly broad CIDRs).
func ValidateSafeBanTarget(target string) (string, error) {
	prefix, err := parseBanTarget(target)
	if err != nil {
		return "", err
	}
	addr := prefix.Addr()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return "", fmt.Errorf("refusing to ban protected local/unspecified address %s", prefix)
	}
	if addr.Is4() && prefix.Bits() < 16 {
		return "", fmt.Errorf("refusing to ban overly broad IPv4 subnet %s (minimum /16)", prefix)
	}
	if addr.Is6() && prefix.Bits() < 48 {
		return "", fmt.Errorf("refusing to ban overly broad IPv6 subnet %s (minimum /48)", prefix)
	}
	if prefix.Bits() == addr.BitLen() {
		return addr.String(), nil
	}
	return prefix.String(), nil
}

// BlockIPAsync enforces an immediate XDP ban (if attached, <5us) and queues the OS firewall
// update into the async batch worker so hot network goroutines NEVER block on OS firewall I/O.
func (b *Blocker) BlockIPAsync(target string, _ string) {
	target, err := ValidateSafeBanTarget(target)
	if err != nil {
		return
	}

	b.mu.Lock()
	if !b.enabled || (!b.hasAdmin && b.xdp == nil) {
		b.mu.Unlock()
		return
	}
	if _, exists := b.blockedRules[target]; exists {
		b.mu.Unlock()
		return
	}
	xdpErr := updateXDPBan(b.xdp, target, true)
	b.blockedRules[target] = blockedRule{added: time.Now(), osFirewall: b.hasAdmin}
	needOS := b.hasAdmin
	b.mu.Unlock()

	if xdpErr != nil {
		fmt.Printf("[XDP] Async ban %s failed: %v\n", target, xdpErr)
	}
	if needOS {
		select {
		case b.banQueue <- banOp{target: target, add: true}:
		default:
			// Queue saturated under massive flood; XDP/in-memory ACL already enforces drop
		}
	}
}

// BlockIP adds an OS-level kernel drop rule for the IP or subnet synchronously.
func (b *Blocker) BlockIP(target string, _ string) error {
	target, err := ValidateSafeBanTarget(target)
	if err != nil {
		return err
	}

	b.mu.Lock()
	if !b.enabled || (!b.hasAdmin && b.xdp == nil) {
		b.mu.Unlock()
		return nil
	}
	if _, exists := b.blockedRules[target]; exists {
		b.mu.Unlock()
		return nil
	}
	xdp := b.xdp
	hasAdmin := b.hasAdmin
	useNFT := b.useNFT
	nft := b.nft
	b.mu.Unlock()

	var osErr error
	if hasAdmin {
		if runtime.GOOS == "linux" && useNFT && nft != nil {
			b.mu.Lock()
			osErr = nft.ApplyBatch([]banOp{{target: target, add: true}})
			b.mu.Unlock()
		} else if runtime.GOOS == "linux" {
			osErr = b.linuxBanCommand(target, true).Run()
		} else if runtime.GOOS == "windows" {
			// Enqueue batched Windows Firewall sync without spawning per-IP netsh storm
			b.mu.Lock()
			b.blockedRules[target] = blockedRule{added: time.Now(), osFirewall: true}
			b.mu.Unlock()
			select {
			case b.banQueue <- banOp{target: target, add: true}:
			default:
			}
			return nil
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	osFirewall := hasAdmin && osErr == nil
	xdpErr := updateXDPBan(xdp, target, true)
	if xdp != nil && !osFirewall && xdpErr == nil {
		var status XDPStatus
		status, xdpErr = xdp.status()
		if xdpErr == nil && !status.Active {
			xdpErr = fmt.Errorf("XDP is detached")
		}
	}
	if xdp != nil && xdpErr == nil && osErr != nil {
		fmt.Printf("[KERNEL] Ban %s enforced by XDP only: %v\n", target, osErr)
	}
	if osFirewall || (xdp != nil && xdpErr == nil) {
		b.blockedRules[target] = blockedRule{added: time.Now(), osFirewall: osFirewall}
		if xdpErr != nil {
			fmt.Printf("[XDP] Ban %s enforced by OS firewall only: %v\n", target, xdpErr)
		}
		return nil
	}
	return errors.Join(osErr, xdpErr)
}

// UnblockIP removes the OS-level rule.
func (b *Blocker) UnblockIP(target string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	target, err := normalizeBanTarget(target)
	if err != nil {
		return err
	}
	return b.unblockIPLocked(target)
}

func (b *Blocker) unblockIPLocked(target string) error {
	if err := updateXDPBan(b.xdp, target, false); err != nil {
		return fmt.Errorf("remove XDP ban %s: %w", target, err)
	}
	rule, tracked := b.blockedRules[target]
	delete(b.blockedRules, target)
	if !b.hasAdmin || (tracked && !rule.osFirewall) {
		return nil
	}

	if runtime.GOOS == "windows" {
		select {
		case b.banQueue <- banOp{target: target, add: false}:
		default:
		}
		return nil
	}
	if runtime.GOOS == "linux" {
		if b.useNFT && b.nft != nil {
			return b.nft.ApplyBatch([]banOp{{target: target, add: false}})
		}
		return b.linuxBanCommand(target, false).Run()
	}
	return nil
}

func (b *Blocker) batchWorkerLoop() {
	ticker := time.NewTicker(75 * time.Millisecond)
	defer ticker.Stop()

	batch := make([]banOp, 0, 256)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		b.applyOSBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case op := <-b.banQueue:
			batch = append(batch, op)
			if len(batch) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-b.stopCh:
			return
		}
	}
}

func (b *Blocker) applyOSBatch(ops []banOp) {
	b.mu.Lock()
	hasAdmin := b.hasAdmin
	useNFT := b.useNFT
	nft := b.nft
	useIPSet := b.useIPSet
	useNetSet := b.useNetSet
	useIPSet6 := b.useIPSet6
	useNetSet6 := b.useNetSet6

	var winSnapshot []string
	if hasAdmin && runtime.GOOS == "windows" {
		winSnapshot = make([]string, 0, len(b.blockedRules))
		for target, r := range b.blockedRules {
			if r.osFirewall {
				winSnapshot = append(winSnapshot, target)
			}
		}
	}
	b.mu.Unlock()

	if !hasAdmin {
		return
	}

	if runtime.GOOS == "windows" {
		_ = syncWindowsFirewallBatched(winSnapshot)
		return
	}

	if runtime.GOOS != "linux" {
		return
	}

	// Tier 1: Pure-Go Netlink nftables atomic batch (zero fork/exec!)
	if useNFT && nft != nil {
		b.mu.Lock()
		err := nft.ApplyBatch(ops)
		b.mu.Unlock()
		if err == nil {
			return
		}
	}

	// Tier 2: Single atomic `ipset restore` stdin batch (1 process for up to 256 IPs!)
	if useIPSet || useNetSet || useIPSet6 || useNetSet6 {
		var sb strings.Builder
		var fallbackOps []banOp
		for _, op := range ops {
			isV6 := strings.Contains(op.target, ":")
			isNet := strings.Contains(op.target, "/")
			var setName string
			var supported bool
			switch {
			case !isV6 && !isNet:
				setName, supported = "antiddos_blacklist", useIPSet
			case !isV6 && isNet:
				setName, supported = "antiddos_subnets", useNetSet
			case isV6 && !isNet:
				setName, supported = "antiddos_blacklist6", useIPSet6
			case isV6 && isNet:
				setName, supported = "antiddos_subnets6", useNetSet6
			}
			if !supported {
				fallbackOps = append(fallbackOps, op)
				continue
			}
			action := "del"
			if op.add {
				action = "add"
			}
			sb.WriteString(action)
			sb.WriteByte(' ')
			sb.WriteString(setName)
			sb.WriteByte(' ')
			sb.WriteString(op.target)
			sb.WriteString(" -exist\n")
		}
		if sb.Len() > 0 {
			cmd := exec.Command("ipset", "restore")
			cmd.Stdin = strings.NewReader(sb.String())
			_ = cmd.Run()
		}
		for _, op := range fallbackOps {
			_ = b.linuxBanCommand(op.target, op.add).Run()
		}
		return
	}

	// Tier 3: Legacy iptables fallback
	for _, op := range ops {
		_ = b.linuxBanCommand(op.target, op.add).Run()
	}
}

// ClearAllAntiDDoSRules cleans up all rules created by the firewall.
func (b *Blocker) ClearAllAntiDDoSRules() {
	b.stopOnce.Do(func() {
		close(b.stopCh)
	})
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.xdp != nil {
		if err := b.xdp.Close(); err != nil {
			fmt.Printf("[XDP] Cleanup: %v\n", err)
		}
		b.xdp = nil
	}
	if b.useNFT && b.nft != nil {
		b.nft.Close()
		b.nft = nil
		b.useNFT = false
	}
	if !b.hasAdmin {
		return
	}

	if runtime.GOOS == "windows" {
		_ = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
			"Get-NetFirewallRule -Name 'AntiDDoS_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule").Run()
	} else if runtime.GOOS == "linux" {
		b.clearLinuxGeoIPRules()
		b.clearLinuxTCPAmpRules()
		b.clearLinuxUDPShieldRules()
		b.clearLinuxBans("iptables", "", b.useIPSet, b.useNetSet)
		b.clearLinuxBans("ip6tables", "6", b.useIPSet6, b.useNetSet6)
		b.clearLinuxSafeRules()
		if b.useIPSet || b.useNetSet {
			_ = exec.Command("ipset", "flush", "antiddos_geo_allow").Run()
		}
		if b.useIPSet6 || b.useNetSet6 {
			_ = exec.Command("ipset", "flush", "antiddos_geo_allow6").Run()
		}
	}
}

func (b *Blocker) clearLinuxBans(iptables, suffix string, ipSet, netSet bool) {
	if ipSet {
		_ = exec.Command("ipset", "flush", "antiddos_blacklist"+suffix).Run()
	}
	if netSet {
		_ = exec.Command("ipset", "flush", "antiddos_subnets"+suffix).Run()
	}
	if !ipSet || !netSet {
		deleteIptablesRulesByComment(iptables, "mangle", "PREROUTING", "AntiDDoS")
	}
}

// SyncGeoIPKernelRules configures OS-level ipset/iptables rules for BOTH TCP & UDP
// Inbound and Outbound country filtering on Linux (never SSH or loopback).
func (b *Blocker) SyncGeoIPKernelRules(enforce bool, direction string, protectedPorts []int, allowedCIDRs []string, extraAllowed []string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.hasAdmin || runtime.GOOS != "linux" || (!b.useIPSet && !b.useNetSet) {
		return true
	}

	if !enforce || len(allowedCIDRs) == 0 {
		b.clearLinuxGeoIPRules()
		return true
	}

	var sb4 strings.Builder
	sb4.WriteString("create antiddos_geo_allow hash:net family inet hashsize 16384 maxelem 500000 -exist\n")
	sb4.WriteString("create antiddos_geo_tmp hash:net family inet hashsize 16384 maxelem 500000 -exist\n")
	sb4.WriteString("flush antiddos_geo_tmp\n")

	privateNets := []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
	for _, netStr := range privateNets {
		sb4.WriteString(fmt.Sprintf("add antiddos_geo_tmp %s -exist\n", netStr))
	}
	for _, extra := range extraAllowed {
		extra = strings.TrimSpace(extra)
		if extra != "" && !strings.Contains(extra, ":") {
			sb4.WriteString(fmt.Sprintf("add antiddos_geo_tmp %s -exist\n", extra))
		}
	}
	for _, cidr := range allowedCIDRs {
		if !strings.Contains(cidr, ":") {
			sb4.WriteString(fmt.Sprintf("add antiddos_geo_tmp %s -exist\n", cidr))
		}
	}
	sb4.WriteString("swap antiddos_geo_tmp antiddos_geo_allow\n")
	sb4.WriteString("destroy antiddos_geo_tmp\n")

	cmd := exec.Command("ipset", "restore")
	cmd.Stdin = strings.NewReader(sb4.String())
	if err := cmd.Run(); err != nil {
		fmt.Printf("[KERNEL-GEOIP] Failed to load ipset antiddos_geo_allow: %v\n", err)
		return false
	}

	b.clearLinuxGeoIPRules()
	safeSet := make(map[int]struct{}, len(b.safePorts))
	for _, sp := range b.safePorts {
		safeSet[sp] = struct{}{}
	}
	dir := strings.ToLower(strings.TrimSpace(direction))
	if dir == "in" || dir == "both" || dir == "" {
		for _, port := range dedupPorts(protectedPorts) {
			if _, isSSH := safeSet[port]; isSSH {
				continue
			}
			for _, proto := range []string{"tcp", "udp"} {
				args := []string{
					"-t", "mangle", "-A", "PREROUTING",
					"!", "-i", "lo",
					"-p", proto, "--dport", strconv.Itoa(port),
					"-m", "set", "!", "--match-set", "antiddos_geo_allow", "src",
					"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_GeoIP_In",
				}
				if err := exec.Command("iptables", args...).Run(); err != nil && proto == "tcp" {
					fmt.Printf("[KERNEL-GEOIP] Inbound rule %s/%d: %v\n", proto, port, err)
					return false
				}
			}
		}
	}
	if dir == "out" || dir == "both" || dir == "" {
		args := []string{
			"-I", "OUTPUT", "1",
			"!", "-o", "lo",
			"-p", "tcp", "-m", "conntrack", "--ctstate", "NEW",
			"!", "--dport", "53",
			"-m", "set", "!", "--match-set", "antiddos_geo_allow", "dst",
			"-j", "REJECT", "-m", "comment", "--comment", "AntiDDoS_GeoIP_Out",
		}
		if err := exec.Command("iptables", args...).Run(); err != nil {
			fmt.Printf("[KERNEL-GEOIP] Outbound rules: %v\n", err)
			return false
		}
	}
	fmt.Printf("[KERNEL-GEOIP] Active OS-level GeoIP enforcement (TCP+UDP) [Direction: %s, Subnets: %d, Ports: %d]\n",
		strings.ToUpper(dir), len(allowedCIDRs), len(protectedPorts))
	return true
}

func (b *Blocker) clearLinuxGeoIPRules() {
	deleteIptablesRulesByComment("iptables", "mangle", "PREROUTING", "AntiDDoS_GeoIP_In")
	deleteIptablesRulesByComment("iptables", "filter", "OUTPUT", "AntiDDoS_GeoIP_Out")
}

// SyncUDPShieldKernelRules configures Linux iptables raw rules for UDP Fragmentation Drop
// and UDP Amplification Reflection defense when XDP is unavailable (works across all VPS types).
func (b *Blocker) SyncUDPShieldKernelRules(enabled, dropFragments, blockAmplifiers bool, defaultPolicy string, protectedUDPPorts []int, perIPPPS int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.hasAdmin || runtime.GOOS != "linux" {
		return true
	}
	b.clearLinuxUDPShieldRules()
	if !enabled {
		return true
	}

	ok := true
	// 1. Drop IPv4 fragmented packets before ip_defrag & conntrack
	if dropFragments {
		args := []string{
			"-t", "raw", "-I", "PREROUTING", "1",
			"!", "-i", "lo", "-f",
			"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_UDPShield",
		}
		if err := exec.Command("iptables", args...).Run(); err != nil {
			ok = false
		}
	}

	// 2. Drop unsolicited UDP amplification reflector source ports in raw PREROUTING (before conntrack)
	if blockAmplifiers {
		ampPorts := "17,19,69,111,161,389,1900,3283,3702,5353,10001,11211"
		for _, tool := range []string{"iptables", "ip6tables"} {
			if _, err := exec.LookPath(tool); err != nil {
				continue
			}
			args := []string{
				"-t", "raw", "-I", "PREROUTING", "1",
				"!", "-i", "lo",
				"-p", "udp", "-m", "multiport", "--sports", ampPorts,
				"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_UDPShield",
			}
			_ = exec.Command(tool, args...).Run()

			// Block DNS(53)/NTP(123) reflections specifically targeting protected UDP ports
			for _, p := range dedupPorts(protectedUDPPorts) {
				for _, sp := range []string{"53", "123"} {
					pArgs := []string{
						"-t", "raw", "-I", "PREROUTING", "1",
						"!", "-i", "lo",
						"-p", "udp", "--sport", sp, "--dport", strconv.Itoa(p),
						"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_UDPShield",
					}
					_ = exec.Command(tool, pArgs...).Run()
				}
			}
		}
	}

	// 3. Per-source-IP UDP flood guard via hashlimit (srcip,dstport -> zero collateral damage)
	if perIPPPS > 0 {
		burst := perIPPPS * 2
		if burst < 50 {
			burst = 50
		}
		for _, p := range dedupPorts(protectedUDPPorts) {
			args := []string{
				"-t", "mangle", "-A", "PREROUTING",
				"!", "-i", "lo",
				"-p", "udp", "--dport", strconv.Itoa(p),
				"-m", "hashlimit",
				"--hashlimit-above", fmt.Sprintf("%d/sec", perIPPPS),
				"--hashlimit-burst", fmt.Sprintf("%d", burst),
				"--hashlimit-mode", "srcip,dstport",
				"--hashlimit-name", fmt.Sprintf("antiddos_udp_%d", p),
				"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_UDPShield",
			}
			_ = exec.Command("iptables", args...).Run()
		}
	}

	// 4. Optional default-drop policy for unconfigured UDP ports (keeps established outbound DNS/NTP intact)
	if strings.EqualFold(strings.TrimSpace(defaultPolicy), "drop") {
		for _, p := range dedupPorts(protectedUDPPorts) {
			_ = exec.Command("iptables", "-t", "mangle", "-A", "PREROUTING",
				"!", "-i", "lo", "-p", "udp", "--dport", strconv.Itoa(p),
				"-j", "ACCEPT", "-m", "comment", "--comment", "AntiDDoS_UDPShield").Run()
		}
		_ = exec.Command("iptables", "-t", "mangle", "-A", "PREROUTING",
			"!", "-i", "lo", "-p", "udp",
			"-m", "conntrack", "--ctstate", "NEW",
			"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_UDPShield").Run()
	}

	fmt.Printf("[KERNEL-UDP] Anti-UDP Shield active (fragDrop=%v, ampBlock=%v, policy=%s, perIP=%d/s, ports=%d)\n",
		dropFragments, blockAmplifiers, defaultPolicy, perIPPPS, len(protectedUDPPorts))
	return ok
}

func (b *Blocker) clearLinuxUDPShieldRules() {
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			continue
		}
		deleteIptablesRulesByComment(tool, "raw", "PREROUTING", "AntiDDoS_UDPShield")
		deleteIptablesRulesByComment(tool, "mangle", "PREROUTING", "AntiDDoS_UDPShield")
	}
}

// SyncTCPAmpKernelRules configures Linux iptables raw/mangle rules to drop TCP amplification
// (unsolicited SYN-ACK reflections such as tcpamp), bogus TCP flag floods, INVALID TCP state packets,
// and per-source-IP SYN bursts before they exhaust conntrack or userspace sockets.
func (b *Blocker) SyncTCPAmpKernelRules(enabled bool, protectedPorts []int, synLimitPerSec int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.hasAdmin || runtime.GOOS != "linux" {
		return true
	}

	b.clearLinuxTCPAmpRules()
	if !enabled {
		return true
	}

	tools := []string{"iptables"}
	if _, err := exec.LookPath("ip6tables"); err == nil {
		tools = append(tools, "ip6tables")
	}

	safeSet := make(map[int]struct{}, len(b.safePorts))
	for _, sp := range b.safePorts {
		safeSet[sp] = struct{}{}
	}
	ports := make([]int, 0, len(protectedPorts))
	for _, p := range dedupPorts(protectedPorts) {
		if _, isSSH := safeSet[p]; isSSH {
			continue
		}
		ports = append(ports, p)
	}

	reserveEphemeralOverlapPorts(ports)

	bogusFlags := [][2]string{
		{"ALL", "NONE"},
		{"SYN,FIN", "SYN,FIN"},
		{"SYN,RST", "SYN,RST"},
		{"FIN,RST", "FIN,RST"},
		{"FIN,URG,PSH", "FIN,URG,PSH"},
		{"ALL", "ALL"},
	}

	ok := true
	for _, tool := range tools {
		for _, pair := range bogusFlags {
			args := []string{
				"-t", "raw", "-I", "PREROUTING", "1",
				"!", "-i", "lo",
				"-p", "tcp", "--tcp-flags", pair[0], pair[1],
				"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_TCPAmp",
			}
			if err := exec.Command(tool, args...).Run(); err != nil && tool == "iptables" {
				ok = false
			}
		}

		for _, port := range ports {
			portStr := strconv.Itoa(port)
			args := []string{
				"-t", "raw", "-I", "PREROUTING", "1",
				"!", "-i", "lo",
				"-p", "tcp", "--dport", portStr,
				"--tcp-flags", "SYN,ACK", "SYN,ACK",
				"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_TCPAmp",
			}
			if err := exec.Command(tool, args...).Run(); err != nil && tool == "iptables" {
				ok = false
			}
		}

		invArgs := []string{
			"-t", "mangle", "-A", "PREROUTING",
			"!", "-i", "lo",
			"-p", "tcp", "-m", "conntrack", "--ctstate", "INVALID",
			"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_TCPAmp",
		}
		_ = exec.Command(tool, invArgs...).Run()

		// Per-source-IP + dstport SYN flood guard (prevents 1 flooder starving real clients)
		if synLimitPerSec > 0 {
			perIPSyn := max(20, synLimitPerSec/10)
			burst := max(40, perIPSyn*2)
			for _, port := range ports {
				portStr := strconv.Itoa(port)
				synArgs := []string{
					"-t", "mangle", "-A", "PREROUTING",
					"!", "-i", "lo",
					"-p", "tcp", "--dport", portStr, "--syn",
					"-m", "hashlimit",
					"--hashlimit-above", fmt.Sprintf("%d/sec", perIPSyn),
					"--hashlimit-burst", fmt.Sprintf("%d", burst),
					"--hashlimit-mode", "srcip,dstport",
					"--hashlimit-name", fmt.Sprintf("antiddos_syn_%d", port),
					"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_TCPAmp",
				}
				_ = exec.Command(tool, synArgs...).Run()
			}
		}
	}

	if ok {
		fmt.Printf("[KERNEL-TCPAMP] Anti-TCPAmp / SYN-ACK Reflection shield active on %d protected port(s) (SYN cap: %d/s, SSH safe ports: %v)\n",
			len(ports), synLimitPerSec, b.safePorts)
	}
	return ok
}

func (b *Blocker) clearLinuxTCPAmpRules() {
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			continue
		}
		deleteIptablesRulesByComment(tool, "raw", "PREROUTING", "AntiDDoS_TCPAmp")
		deleteIptablesRulesByComment(tool, "mangle", "PREROUTING", "AntiDDoS_TCPAmp")
	}
}

func (b *Blocker) clearLinuxSafeRules() {
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			continue
		}
		deleteIptablesRulesByComment(tool, "mangle", "PREROUTING", "AntiDDoS_SafeSSH")
	}
}

func reserveEphemeralOverlapPorts(ports []int) {
	const procPath = "/proc/sys/net/ipv4/ip_local_reserved_ports"
	var toReserve []string
	for _, p := range ports {
		if p >= 32768 && p <= 60999 {
			toReserve = append(toReserve, strconv.Itoa(p))
		}
	}
	if len(toReserve) == 0 {
		return
	}
	existing, _ := os.ReadFile(procPath)
	cur := strings.TrimSpace(string(existing))
	if cur != "" {
		toReserve = append([]string{cur}, toReserve...)
	}
	_ = os.WriteFile(procPath, []byte(strings.Join(toReserve, ",")), 0644)
}

func (b *Blocker) checkPrivileges() bool {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("net", "session")
		return cmd.Run() == nil
	} else if runtime.GOOS == "linux" {
		out, err := exec.Command("id", "-u").Output()
		if err == nil && strings.TrimSpace(string(out)) == "0" {
			return true
		}
	}
	return false
}

func (b *Blocker) initLinuxFirewall() {
	b.installLinuxSafeRules()

	// Prefer pure-Go Netlink nftables (zero fork/exec, native kernel timeouts, IPv4+IPv6 unified)
	if nftMgr, err := newNFTBanManager(b.safePorts, b.banTTL); err == nil && nftMgr != nil {
		b.nft = nftMgr
		b.useNFT = true
		fmt.Println("[KERNEL] Pure-Go Netlink nftables engine ACTIVE (atomic batch + auto-TTL)")
	}

	if _, err := exec.LookPath("ipset"); err == nil {
		b.useIPSet = initIPSet("iptables", "inet", "antiddos_blacklist", "hash:ip", "65536")
		b.useNetSet = initIPSet("iptables", "inet", "antiddos_subnets", "hash:net", "4096")
		b.useIPSet6 = initIPSet("ip6tables", "inet6", "antiddos_blacklist6", "hash:ip", "65536")
		b.useNetSet6 = initIPSet("ip6tables", "inet6", "antiddos_subnets6", "hash:net", "4096")
	}
}

func (b *Blocker) installLinuxSafeRules() {
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			continue
		}
		deleteIptablesRulesByComment(tool, "mangle", "PREROUTING", "AntiDDoS_SafeSSH")
		_ = exec.Command(tool, "-t", "mangle", "-I", "PREROUTING", "1",
			"-i", "lo", "-j", "ACCEPT",
			"-m", "comment", "--comment", "AntiDDoS_SafeSSH").Run()
		for _, port := range b.safePorts {
			if port <= 0 || port > 65535 {
				continue
			}
			_ = exec.Command(tool, "-t", "mangle", "-I", "PREROUTING", "1",
				"-p", "tcp", "--dport", strconv.Itoa(port), "-j", "ACCEPT",
				"-m", "comment", "--comment", "AntiDDoS_SafeSSH").Run()
		}
	}
}

func initIPSet(iptables, family, name, kind, size string) bool {
	if _, err := exec.LookPath(iptables); err != nil {
		return false
	}
	if output, err := exec.Command("ipset", "create", name, kind, "family", family,
		"hashsize", size, "maxelem", "1000000", "-exist").CombinedOutput(); err != nil {
		fmt.Printf("[KERNEL] Cannot create %s: %v %s\n", name, err, output)
		return false
	}
	rule := []string{"-t", "mangle", "-C", "PREROUTING", "-m", "set", "--match-set", name, "src", "-j", "DROP"}
	if exec.Command(iptables, rule...).Run() != nil {
		rule[2] = "-A"
		if output, err := exec.Command(iptables, rule...).CombinedOutput(); err != nil {
			fmt.Printf("[KERNEL] Cannot hook %s: %v %s\n", name, err, output)
			return false
		}
	}
	return true
}

func (b *Blocker) linuxBanCommand(target string, add bool) *exec.Cmd {
	iptables, suffix, ipSet, netSet := "iptables", "", b.useIPSet, b.useNetSet
	if strings.Contains(target, ":") {
		iptables, suffix, ipSet, netSet = "ip6tables", "6", b.useIPSet6, b.useNetSet6
	}
	set, useSet := "antiddos_blacklist"+suffix, ipSet
	if strings.Contains(target, "/") {
		set, useSet = "antiddos_subnets"+suffix, netSet
	}
	if useSet {
		action := "del"
		if add {
			action = "add"
		}
		return exec.Command("ipset", action, set, target, "-exist")
	}
	action := "-D"
	if add {
		action = "-A"
	}
	return exec.Command(iptables, "-t", "mangle", action, "PREROUTING", "-s", target, "-j", "DROP", "-m", "comment", "--comment", "AntiDDoS")
}

func deleteIptablesRulesByComment(tool, table, chain, comment string) {
	if _, err := exec.LookPath(tool); err != nil {
		return
	}
	out, err := exec.Command(tool, "-t", table, "-S", chain).Output()
	if err != nil {
		return
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "-A ") || !strings.Contains(line, comment) {
			continue
		}
		tokens := splitRuleTokens(line)
		if len(tokens) < 2 {
			continue
		}
		tokens[0] = "-D"
		args := append([]string{"-t", table}, tokens...)
		_ = exec.Command(tool, args...).Run()
	}
}

func splitRuleTokens(line string) []string {
	var tokens []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if ch == ' ' && !inQuotes {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func dedupPorts(ports []int) []int {
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (b *Blocker) cleanupLoop() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-b.stopCh:
			return
		case <-ticker.C:
			b.mu.Lock()
			now := time.Now()
			for target, rule := range b.blockedRules {
				if now.Sub(rule.added) >= b.banTTL {
					_ = b.unblockIPLocked(target)
				}
			}
			b.mu.Unlock()
		}
	}
}
