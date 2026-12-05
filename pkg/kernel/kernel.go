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
	useIPSet6    bool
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

// ActiveRuleCount returns the number of OS-level rules managed by the blocker.
func (b *Blocker) ActiveRuleCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.blockedRules)
}

// BlockIP adds an OS-level kernel drop rule for the IP or subnet.
func (b *Blocker) BlockIP(target string, reason string) error {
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
		if b.useIPSet {
			_ = exec.Command("ipset", "flush", "antiddos_blacklist").Run()
			_ = exec.Command("ipset", "flush", "antiddos_subnets").Run()
			_ = exec.Command("ipset", "flush", "antiddos_geo_allow").Run()
		} else {
			_ = exec.Command("bash", "-c", "iptables -t mangle -S PREROUTING | grep 'AntiDDoS' | sed 's/-A/-D/' | while read line; do iptables -t mangle $line; done").Run()
		}
		if b.useIPSet6 {
			_ = exec.Command("ipset", "flush", "antiddos_blacklist6").Run()
			_ = exec.Command("ipset", "flush", "antiddos_subnets6").Run()
		} else {
			_ = exec.Command("bash", "-c", "ip6tables -t mangle -S PREROUTING | grep 'AntiDDoS' | sed 's/-A/-D/' | while read line; do ip6tables -t mangle $line; done").Run()
		}
	}
}

// SyncGeoIPKernelRules configures OS-level ipset/iptables rules for Inbound and Outbound country filtering on Linux.
func (b *Blocker) SyncGeoIPKernelRules(enforce bool, direction string, firewallPort int, allowedCIDRs []string, extraAllowed []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enabled || !b.hasAdmin || runtime.GOOS != "linux" || !b.useIPSet {
		return
	}

	b.clearLinuxGeoIPRules()
	if !enforce || len(allowedCIDRs) == 0 {
		return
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
		return
	}

	dir := strings.ToLower(strings.TrimSpace(direction))
	if dir == "in" || dir == "both" || dir == "" {
		inCmd := fmt.Sprintf("iptables -t mangle -I PREROUTING 1 -p tcp --dport %d -m set ! --match-set antiddos_geo_allow src -j DROP -m comment --comment AntiDDoS_GeoIP_In", firewallPort)
		_ = exec.Command("bash", "-c", inCmd).Run()
	}
	if dir == "out" || dir == "both" || dir == "" {
		outCmd := "iptables -I OUTPUT 1 -p tcp -m conntrack --ctstate NEW ! --dport 53 -m set ! --match-set antiddos_geo_allow dst -j REJECT -m comment --comment AntiDDoS_GeoIP_Out"
		_ = exec.Command("bash", "-c", outCmd).Run()
	}
	fmt.Printf("[KERNEL-GEOIP] Active OS-level GeoIP enforcement [Direction: %s, Subnets: %d]\n", strings.ToUpper(dir), len(allowedCIDRs))
}

func (b *Blocker) clearLinuxGeoIPRules() {
	_ = exec.Command("bash", "-c", "iptables -t mangle -S PREROUTING | grep 'AntiDDoS_GeoIP_In' | sed 's/-A/-D/' | while read line; do iptables -t mangle $line; done").Run()
	_ = exec.Command("bash", "-c", "iptables -S OUTPUT | grep 'AntiDDoS_GeoIP_Out' | sed 's/-A/-D/' | while read line; do iptables $line; done").Run()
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
		b.useIPSet = initIPSets("iptables", "inet", "")
		b.useIPSet6 = initIPSets("ip6tables", "inet6", "6")
	}
}

func initIPSets(iptables, family, suffix string) bool {
	for _, set := range []struct{ name, kind, size string }{
		{"antiddos_blacklist" + suffix, "hash:ip", "65536"},
		{"antiddos_subnets" + suffix, "hash:net", "4096"},
	} {
		if output, err := exec.Command("ipset", "create", set.name, set.kind, "family", family,
			"hashsize", set.size, "maxelem", "1000000", "-exist").CombinedOutput(); err != nil {
			fmt.Printf("[KERNEL] Cannot create %s: %v %s\n", set.name, err, output)
			return false
		}
		rule := []string{"-t", "mangle", "-C", "PREROUTING", "-m", "set", "--match-set", set.name, "src", "-j", "DROP"}
		if exec.Command(iptables, rule...).Run() != nil {
			rule[2] = "-I"
			if output, err := exec.Command(iptables, rule...).CombinedOutput(); err != nil {
				fmt.Printf("[KERNEL] Cannot hook %s: %v %s\n", set.name, err, output)
				return false
			}
		}
	}
	return true
}

func (b *Blocker) linuxBanCommand(target string, add bool) *exec.Cmd {
	iptables, suffix, useSet := "iptables", "", b.useIPSet
	if strings.Contains(target, ":") {
		iptables, suffix, useSet = "ip6tables", "6", b.useIPSet6
	}
	if useSet {
		set := "antiddos_blacklist" + suffix
		if strings.Contains(target, "/") {
			set = "antiddos_subnets" + suffix
		}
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
			if now.Sub(rule.added) >= 24*time.Hour {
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
