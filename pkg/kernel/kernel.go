package kernel

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Blocker interfaces with OS packet filtering (Windows Firewall or Linux ipset/iptables).
type Blocker struct {
	mu           sync.Mutex
	enabled      bool
	hasAdmin     bool
	useIPSet     bool
	useNetSet    bool
	useIPSet6    bool
	useNetSet6   bool
	banTTL       time.Duration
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

// BlockIP adds an OS-level kernel drop rule for the IP or subnet.
func (b *Blocker) BlockIP(target string, _ string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.enabled || (!b.hasAdmin && b.xdp == nil) {
		return nil
	}

	target, err := normalizeBanTarget(target)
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
		rules := fmt.Sprintf("%s -t mangle -S PREROUTING | grep 'AntiDDoS' | sed 's/-A/-D/' | while read line; do %s -t mangle $line; done", iptables, iptables)
		_ = exec.Command("bash", "-c", rules).Run()
	}
}

// SyncGeoIPKernelRules configures OS-level ipset/iptables rules for Inbound and Outbound country filtering on Linux.
func (b *Blocker) SyncGeoIPKernelRules(enforce bool, direction string, firewallPort int, allowedCIDRs []string, extraAllowed []string) bool {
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
	dir := strings.ToLower(strings.TrimSpace(direction))
	if dir == "in" || dir == "both" || dir == "" {
		inCmd := fmt.Sprintf("iptables -t mangle -I PREROUTING 1 -p tcp --dport %d -m set ! --match-set antiddos_geo_allow src -j DROP -m comment --comment AntiDDoS_GeoIP_In", firewallPort)
		if err := exec.Command("bash", "-c", inCmd).Run(); err != nil {
			fmt.Printf("[KERNEL-GEOIP] Inbound rules: %v\n", err)
			return false
		}
	}
	if dir == "out" || dir == "both" || dir == "" {
		outCmd := "iptables -I OUTPUT 1 -p tcp -m conntrack --ctstate NEW ! --dport 53 -m set ! --match-set antiddos_geo_allow dst -j REJECT -m comment --comment AntiDDoS_GeoIP_Out"
		if err := exec.Command("bash", "-c", outCmd).Run(); err != nil {
			fmt.Printf("[KERNEL-GEOIP] Outbound rules: %v\n", err)
			return false
		}
	}
	fmt.Printf("[KERNEL-GEOIP] Active OS-level GeoIP enforcement [Direction: %s, Subnets: %d]\n", strings.ToUpper(dir), len(allowedCIDRs))
	return true
}

func (b *Blocker) clearLinuxGeoIPRules() {
	_ = exec.Command("bash", "-c", "iptables -t mangle -S PREROUTING | grep 'AntiDDoS_GeoIP_In' | sed 's/-A/-D/' | while read line; do iptables -t mangle $line; done").Run()
	_ = exec.Command("bash", "-c", "iptables -S OUTPUT | grep 'AntiDDoS_GeoIP_Out' | sed 's/-A/-D/' | while read line; do iptables $line; done").Run()
}

// SyncTCPAmpKernelRules configures Linux iptables raw/mangle rules to drop TCP amplification
// (unsolicited SYN-ACK reflections such as tcpamp), bogus TCP flag floods, INVALID TCP state packets,
// and excessive SYN bursts before they exhaust conntrack or userspace sockets.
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

	// Deduplicate valid ports
	seen := make(map[int]struct{}, len(protectedPorts))
	ports := make([]int, 0, len(protectedPorts))
	for _, p := range protectedPorts {
		if p > 0 && p <= 65535 {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				ports = append(ports, p)
			}
		}
	}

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
		// 1. raw PREROUTING: drop bogus TCP flags before conntrack
		for _, pair := range bogusFlags {
			args := []string{
				"-t", "raw", "-I", "PREROUTING", "1",
				"-p", "tcp", "--tcp-flags", pair[0], pair[1],
				"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_TCPAmp",
			}
			if err := exec.Command(tool, args...).Run(); err != nil && tool == "iptables" {
				ok = false
			}
		}

		// 2. raw PREROUTING: drop 100% of inbound SYN+ACK to protected listening ports before conntrack
		for _, port := range ports {
			portStr := fmt.Sprintf("%d", port)
			args := []string{
				"-t", "raw", "-I", "PREROUTING", "1",
				"-p", "tcp", "--dport", portStr,
				"--tcp-flags", "SYN,ACK", "SYN,ACK",
				"-j", "DROP", "-m", "comment", "--comment", "AntiDDoS_TCPAmp",
			}
			if err := exec.Command(tool, args...).Run(); err != nil && tool == "iptables" {
				ok = false
			}
		}

		// 3. mangle PREROUTING: drop INVALID TCP packets (unsolicited SYN-ACK/ACK/RST to any port)
		// without letting the kernel send RST amplification back.
		invArgs := []string{
			"-t", "mangle", "-I", "PREROUTING", "1",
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
				portStr := fmt.Sprintf("%d", port)
				synArgs := []string{
					"-t", "mangle", "-I", "PREROUTING", "1",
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
		fmt.Printf("[KERNEL-TCPAMP] Anti-TCPAmp / SYN-ACK Reflection shield active on %d protected port(s) (SYN cap: %d/s)\n",
			len(ports), synLimitPerSec)
	}
	return ok
}

func (b *Blocker) clearLinuxTCPAmpRules() {
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			continue
		}
		for _, table := range []string{"raw", "mangle"} {
			cmd := fmt.Sprintf("%s -t %s -S PREROUTING | grep 'AntiDDoS_TCPAmp' | sed 's/-A/-D/' | while read line; do %s -t %s $line; done",
				tool, table, tool, table)
			_ = exec.Command("bash", "-c", cmd).Run()
		}
	}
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
	if _, err := exec.LookPath("ipset"); err == nil {
		b.useIPSet = initIPSet("iptables", "inet", "antiddos_blacklist", "hash:ip", "65536")
		b.useNetSet = initIPSet("iptables", "inet", "antiddos_subnets", "hash:net", "4096")
		b.useIPSet6 = initIPSet("ip6tables", "inet6", "antiddos_blacklist6", "hash:ip", "65536")
		b.useNetSet6 = initIPSet("ip6tables", "inet6", "antiddos_subnets6", "hash:net", "4096")
	}
}

func initIPSet(iptables, family, name, kind, size string) bool {
	if output, err := exec.Command("ipset", "create", name, kind, "family", family,
		"hashsize", size, "maxelem", "1000000", "-exist").CombinedOutput(); err != nil {
		fmt.Printf("[KERNEL] Cannot create %s: %v %s\n", name, err, output)
		return false
	}
	rule := []string{"-t", "mangle", "-C", "PREROUTING", "-m", "set", "--match-set", name, "src", "-j", "DROP"}
	if exec.Command(iptables, rule...).Run() != nil {
		rule[2] = "-I"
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
		action = "-I"
	}
	return exec.Command(iptables, "-t", "mangle", action, "PREROUTING", "-s", target, "-j", "DROP", "-m", "comment", "--comment", "AntiDDoS")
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
