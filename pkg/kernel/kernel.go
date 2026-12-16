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

// Blocker interfaces with OS packet filtering (Windows Firewall or Linux ipset/iptables/XDP).
type Blocker struct {
	mu           sync.Mutex
	enabled      bool
	hasAdmin     bool
	useIPSet     bool
	useNetSet    bool
	useIPSet6    bool
	useNetSet6   bool
	banTTL       time.Duration
	safePorts    []int
	blockedRules map[string]blockedRule
	xdp          xdpFilter
}

type blockedRule struct {
	added      time.Time
	osFirewall bool
}

// New creates a new Kernel Blocker and checks system privileges.
func New(enabled bool) *Blocker {
	b := &Blocker{
		enabled:      enabled,
		banTTL:       24 * time.Hour,
		safePorts:    DetectSSHPorts(),
		blockedRules: make(map[string]blockedRule),
	}

	if enabled {
		b.hasAdmin = b.checkPrivileges()
		if b.hasAdmin && runtime.GOOS == "linux" {
			b.initLinuxFirewall()
		}
	}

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
	}
}

// ActiveRuleCount returns the number of OS-level rules managed by the blocker.
func (b *Blocker) ActiveRuleCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.blockedRules)
}

// validateSafeBanTarget refuses self-bricking bans (loopback, unspecified, link-local, or overly broad CIDRs).
func validateSafeBanTarget(target string) (string, error) {
	prefix, err := parseBanTarget(target)
	if err != nil {
		return "", err
	}
	addr := prefix.Addr()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return "", fmt.Errorf("refusing to kernel-ban protected local/unspecified address %s", prefix)
	}
	if addr.Is4() && prefix.Bits() < 16 {
		return "", fmt.Errorf("refusing to kernel-ban overly broad IPv4 subnet %s (minimum /16)", prefix)
	}
	if addr.Is6() && prefix.Bits() < 48 {
		return "", fmt.Errorf("refusing to kernel-ban overly broad IPv6 subnet %s (minimum /48)", prefix)
	}
	if prefix.Bits() == addr.BitLen() {
		return addr.String(), nil
	}
	return prefix.String(), nil
}

// BlockIP adds an OS-level kernel drop rule for the IP or subnet.
func (b *Blocker) BlockIP(target string, _ string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.enabled || (!b.hasAdmin && b.xdp == nil) {
		return nil
	}

	target, err := validateSafeBanTarget(target)
	if err != nil {
		return err
	}
	if _, exists := b.blockedRules[target]; exists {
		return nil // already blocked
	}

	if b.hasAdmin && runtime.GOOS == "windows" {
		ruleName := fmt.Sprintf("AntiDDoS_%s", sanitizeName(target))
		cmd := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			"name="+ruleName, "dir=in", "action=block", "remoteip="+target)
		err = cmd.Run()
	} else if b.hasAdmin && runtime.GOOS == "linux" {
		err = b.linuxBanCommand(target, true).Run()
	}

	osFirewall := b.hasAdmin && err == nil
	xdpErr := updateXDPBan(b.xdp, target, true)
	if b.xdp != nil && !osFirewall && xdpErr == nil {
		var status XDPStatus
		status, xdpErr = b.xdp.status()
		if xdpErr == nil && !status.Active {
			xdpErr = fmt.Errorf("XDP is detached")
		}
	}
	if b.xdp != nil && xdpErr == nil && err != nil {
		fmt.Printf("[KERNEL] Ban %s enforced by XDP only: %v\n", target, err)
	}
	if osFirewall || (b.xdp != nil && xdpErr == nil) {
		b.blockedRules[target] = blockedRule{added: time.Now(), osFirewall: osFirewall}
		if xdpErr != nil {
			fmt.Printf("[XDP] Ban %s enforced by OS firewall only: %v\n", target, xdpErr)
		}
		return nil
	}
	return errors.Join(err, xdpErr)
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
	if !b.hasAdmin || (tracked && !rule.osFirewall) {
		delete(b.blockedRules, target)
		return nil
	}
	var err error

	if runtime.GOOS == "windows" {
		ruleName := fmt.Sprintf("AntiDDoS_%s", sanitizeName(target))
		cmd := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName)
		err = cmd.Run()
	} else if runtime.GOOS == "linux" {
		err = b.linuxBanCommand(target, false).Run()
	}
	if err == nil {
		delete(b.blockedRules, target)
	}
	return err
}

// ClearAllAntiDDoSRules cleans up all rules created by the firewall.
func (b *Blocker) ClearAllAntiDDoSRules() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.xdp != nil {
		if err := b.xdp.Close(); err != nil {
			fmt.Printf("[XDP] Cleanup: %v\n", err)
		}
		b.xdp = nil
	}
	if !b.hasAdmin {
		return
	}

	if runtime.GOOS == "windows" {
		_ = exec.Command("powershell", "-Command", "Get-NetFirewallRule -Name 'AntiDDoS_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule").Run()
	} else if runtime.GOOS == "linux" {
		b.clearLinuxGeoIPRules()
		b.clearLinuxTCPAmpRules()
		b.clearLinuxBans("iptables", "", b.useIPSet, b.useNetSet)
		b.clearLinuxBans("ip6tables", "6", b.useIPSet6, b.useNetSet6)
		b.clearLinuxSafeRules()
		if b.useIPSet || b.useNetSet {
			_ = exec.Command("ipset", "flush", "antiddos_geo_allow").Run()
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

// SyncGeoIPKernelRules configures OS-level ipset/iptables rules for Inbound and Outbound country filtering on Linux.
// It applies inbound filtering only to protectedPorts (never SSH or loopback) and preserves ESTABLISHED/loopback outbound.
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

	var sb strings.Builder
	sb.WriteString("create antiddos_geo_allow hash:net family inet hashsize 16384 maxelem 500000 -exist\n")
	sb.WriteString("create antiddos_geo_tmp hash:net family inet hashsize 16384 maxelem 500000 -exist\n")
	sb.WriteString("flush antiddos_geo_tmp\n")

	// Always allow private/loopback subnets in kernel set
	privateNets := []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
	for _, netStr := range privateNets {
		sb.WriteString(fmt.Sprintf("add antiddos_geo_tmp %s -exist\n", netStr))
	}
	for _, extra := range extraAllowed {
		extra = strings.TrimSpace(extra)
		if extra != "" && !strings.Contains(extra, ":") {
			sb.WriteString(fmt.Sprintf("add antiddos_geo_tmp %s -exist\n", extra))
		}
	}
	for _, cidr := range allowedCIDRs {
		sb.WriteString(fmt.Sprintf("add antiddos_geo_tmp %s -exist\n", cidr))
	}
	sb.WriteString("swap antiddos_geo_tmp antiddos_geo_allow\n")
	sb.WriteString("destroy antiddos_geo_tmp\n")

	cmd := exec.Command("ipset", "restore")
	cmd.Stdin = strings.NewReader(sb.String())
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
			args := []string{
				"-t", "mangle", "-A", "PREROUTING",
				"!", "-i", "lo",
				"-p", "tcp", "--dport", strconv.Itoa(port),
				"-m", "set", "!", "--match-set", "antiddos_geo_allow", "src",
				"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_GeoIP_In",
			}
			if err := exec.Command("iptables", args...).Run(); err != nil {
				fmt.Printf("[KERNEL-GEOIP] Inbound rule port %d: %v\n", port, err)
				return false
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
	fmt.Printf("[KERNEL-GEOIP] Active OS-level GeoIP enforcement [Direction: %s, Subnets: %d, Ports: %d]\n",
		strings.ToUpper(dir), len(allowedCIDRs), len(protectedPorts))
	return true
}

func (b *Blocker) clearLinuxGeoIPRules() {
	deleteIptablesRulesByComment("iptables", "mangle", "PREROUTING", "AntiDDoS_GeoIP_In")
	deleteIptablesRulesByComment("iptables", "filter", "OUTPUT", "AntiDDoS_GeoIP_Out")
}

// SyncTCPAmpKernelRules configures Linux iptables raw/mangle rules to drop TCP amplification
// (unsolicited SYN-ACK reflections such as tcpamp), bogus TCP flag floods, INVALID TCP state packets,
// and excessive SYN bursts before they exhaust conntrack or userspace sockets.
// Active SSH ports and loopback are ALWAYS spared to prevent VPS lockout.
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
			continue // Never apply SYN/SYN-ACK raw drops to SSH management port
		}
		ports = append(ports, p)
	}

	// Best-effort: reserve custom ports that fall in Linux ephemeral range so outbound connections never collide.
	reserveEphemeralOverlapPorts(ports)

	bogusFlags := [][2]string{
		{"ALL", "NONE"},                // NULL scan / flood
		{"SYN,FIN", "SYN,FIN"},         // SYN+FIN
		{"SYN,RST", "SYN,RST"},         // SYN+RST
		{"FIN,RST", "FIN,RST"},         // FIN+RST
		{"FIN,URG,PSH", "FIN,URG,PSH"}, // XMAS
		{"ALL", "ALL"},                 // ALL flags set
	}

	ok := true
	for _, tool := range tools {
		// 1. raw PREROUTING: drop bogus TCP flags before conntrack (skip loopback)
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

		// 2. raw PREROUTING: drop 100% of inbound SYN+ACK to protected listening ports before conntrack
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

		// 3. mangle PREROUTING: drop INVALID TCP packets (unsolicited SYN-ACK/ACK/RST to any non-SSH port)
		// Placed AFTER SSH/loopback ACCEPT rules via -A so SSH can never be affected.
		invArgs := []string{
			"-t", "mangle", "-A", "PREROUTING",
			"!", "-i", "lo",
			"-p", "tcp", "-m", "conntrack", "--ctstate", "INVALID",
			"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_TCPAmp",
		}
		_ = exec.Command(tool, invArgs...).Run()

		// 4. Optional per-port SYN flood guard using hashlimit (best-effort if xt_hashlimit module is present)
		if synLimitPerSec > 0 {
			burst := synLimitPerSec * 2
			if burst < 100 {
				burst = 100
			}
			for _, port := range ports {
				portStr := strconv.Itoa(port)
				synArgs := []string{
					"-t", "mangle", "-A", "PREROUTING",
					"!", "-i", "lo",
					"-p", "tcp", "--dport", portStr, "--syn",
					"-m", "hashlimit",
					"--hashlimit-above", fmt.Sprintf("%d/sec", synLimitPerSec),
					"--hashlimit-burst", fmt.Sprintf("%d", burst),
					"--hashlimit-mode", "dstport",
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

// reserveEphemeralOverlapPorts writes any protected listening port in 32768..60999 into ip_local_reserved_ports
// so Linux outbound connections never collide with a custom firewall port in the ephemeral range.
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
	// Ensure SSH management ports & loopback ALWAYS bypass mangle PREROUTING drops (prevents VPS lockout).
	b.installLinuxSafeRules()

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
		// Rule 1: always accept loopback traffic
		_ = exec.Command(tool, "-t", "mangle", "-I", "PREROUTING", "1",
			"-i", "lo", "-j", "ACCEPT",
			"-m", "comment", "--comment", "AntiDDoS_SafeSSH").Run()
		// Rule 2+: always accept SSH management ports before any AntiDDoS drop rule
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
	// Append after AntiDDoS_SafeSSH ACCEPT rules so SSH & loopback are always evaluated first.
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
		action = "-A" // Append after AntiDDoS_SafeSSH ACCEPT rules
	}
	return exec.Command(iptables, "-t", "mangle", action, "PREROUTING", "-s", target, "-j", "DROP", "-m", "comment", "--comment", "AntiDDoS")
}

// deleteIptablesRulesByComment safely removes only rules carrying the exact comment marker using pure Go.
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
	for range ticker.C {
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

func sanitizeName(target string) string {
	r := strings.ReplaceAll(target, ".", "_")
	r = strings.ReplaceAll(r, "/", "_")
	r = strings.ReplaceAll(r, ":", "_")
	return r
}
