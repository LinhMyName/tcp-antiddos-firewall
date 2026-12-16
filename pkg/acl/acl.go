package acl

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

type trieNode[V any] struct {
	child [2]*trieNode[V]
	has   bool
	val   V
}

type prefixTrie[V any] struct {
	root4 *trieNode[V]
	root6 *trieNode[V]
}

func (t *prefixTrie[V]) insert(p netip.Prefix, val V) {
	p = p.Masked()
	addr := p.Addr().Unmap()
	bits := p.Bits()
	if addr.Is4() {
		if t.root4 == nil {
			t.root4 = &trieNode[V]{}
		}
		b := addr.As4()
		cur := t.root4
		for i := 0; i < bits; i++ {
			bit := (b[i>>3] >> (7 - uint(i&7))) & 1
			if cur.child[bit] == nil {
				cur.child[bit] = &trieNode[V]{}
			}
			cur = cur.child[bit]
		}
		cur.has = true
		cur.val = val
		return
	}
	if addr.Is6() {
		if t.root6 == nil {
			t.root6 = &trieNode[V]{}
		}
		b := addr.As16()
		cur := t.root6
		for i := 0; i < bits; i++ {
			bit := (b[i>>3] >> (7 - uint(i&7))) & 1
			if cur.child[bit] == nil {
				cur.child[bit] = &trieNode[V]{}
			}
			cur = cur.child[bit]
		}
		cur.has = true
		cur.val = val
	}
}

func (t *prefixTrie[V]) lookup(addr netip.Addr) (V, bool) {
	var zero V
	addr = addr.Unmap()
	if addr.Is4() {
		cur := t.root4
		if cur == nil {
			return zero, false
		}
		b := addr.As4()
		var matched V
		found := cur.has
		if found {
			matched = cur.val
		}
		for i := 0; i < 32; i++ {
			bit := (b[i>>3] >> (7 - uint(i&7))) & 1
			cur = cur.child[bit]
			if cur == nil {
				break
			}
			if cur.has {
				matched = cur.val
				found = true
			}
		}
		return matched, found
	}
	if addr.Is6() {
		cur := t.root6
		if cur == nil {
			return zero, false
		}
		b := addr.As16()
		var matched V
		found := cur.has
		if found {
			matched = cur.val
		}
		for i := 0; i < 128; i++ {
			bit := (b[i>>3] >> (7 - uint(i&7))) & 1
			cur = cur.child[bit]
			if cur == nil {
				break
			}
			if cur.has {
				matched = cur.val
				found = true
			}
		}
		return matched, found
	}
	return zero, false
}

// AccessControl handles IP and CIDR whitelisting and blacklisting using O(1) hash maps,
// O(prefix-bits) binary radix tries, and non-blocking async batched disk persistence.
type AccessControl struct {
	mu            sync.RWMutex
	whitelistIPs  map[netip.Addr]struct{}
	whitelistNets map[netip.Prefix]struct{}
	whitelistTrie prefixTrie[struct{}]

	blacklistIPs  map[netip.Addr]string
	blacklistNets map[netip.Prefix]string
	blacklistTrie prefixTrie[string]

	whitelistPath string
	blacklistPath string

	lastWhitelistMod time.Time
	lastBlacklistMod time.Time

	diskMu   sync.Mutex
	appendCh chan string
	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once
}

// New creates an AccessControl instance.
func New(whitelistPath, blacklistPath string) *AccessControl {
	ac := &AccessControl{
		whitelistIPs:  make(map[netip.Addr]struct{}),
		whitelistNets: make(map[netip.Prefix]struct{}),
		blacklistIPs:  make(map[netip.Addr]string),
		blacklistNets: make(map[netip.Prefix]string),
		whitelistPath: whitelistPath,
		blacklistPath: blacklistPath,
		appendCh:      make(chan string, 8192),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}

	_ = ac.ReloadWhitelist()
	_ = ac.ReloadBlacklist()
	go ac.diskFlushLoop()
	return ac
}

// Stop flushes pending blacklist writes and waits for the background persistence worker to finish.
func (ac *AccessControl) Stop() {
	ac.stopOnce.Do(func() {
		close(ac.stopCh)
	})
	<-ac.doneCh
}

func (ac *AccessControl) diskFlushLoop() {
	defer close(ac.doneCh)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var batch []string
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ac.diskMu.Lock()
		f, err := os.OpenFile(ac.blacklistPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err == nil {
			var sb strings.Builder
			for _, line := range batch {
				sb.WriteString(line)
			}
			_, _ = f.WriteString(sb.String())
			if fi, statErr := f.Stat(); statErr == nil {
				ac.mu.Lock()
				ac.lastBlacklistMod = fi.ModTime()
				ac.mu.Unlock()
			}
			_ = f.Close()
		}
		ac.diskMu.Unlock()
		batch = batch[:0]
	}

	for {
		select {
		case line := <-ac.appendCh:
			batch = append(batch, line)
			if len(batch) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-ac.stopCh:
			for {
				select {
				case line := <-ac.appendCh:
					batch = append(batch, line)
				default:
					flush()
					return
				}
			}
		}
	}
}

func netIPToAddr(ip net.IP) (netip.Addr, bool) {
	if ip == nil {
		return netip.Addr{}, false
	}
	if v4 := ip.To4(); v4 != nil {
		return netip.AddrFrom4([4]byte(v4)), true
	}
	if len(ip) == net.IPv6len {
		return netip.AddrFrom16([16]byte(ip)).Unmap(), true
	}
	return netip.Addr{}, false
}

// ReloadWhitelist reads whitelist file and rebuilds in-memory O(1)/Trie index.
func (ac *AccessControl) ReloadWhitelist() error {
	ac.mu.Lock()
	defer ac.mu.Unlock()

	info, err := os.Stat(ac.whitelistPath)
	if err != nil {
		if os.IsNotExist(err) {
			_ = ac.createDefaultWhitelist()
		}
		return err
	}

	ac.lastWhitelistMod = info.ModTime()

	file, err := os.Open(ac.whitelistPath)
	if err != nil {
		return err
	}
	defer file.Close()

	newIPs := make(map[netip.Addr]struct{}, 16)
	newNets := make(map[netip.Prefix]struct{}, 8)
	var newTrie prefixTrie[struct{}]

	// Always whitelist localhost
	newIPs[netip.MustParseAddr("127.0.0.1")] = struct{}{}
	newIPs[netip.MustParseAddr("::1")] = struct{}{}

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "#"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.Contains(line, "/") {
			if p, err := netip.ParsePrefix(line); err == nil {
				p = p.Masked()
				newNets[p] = struct{}{}
				newTrie.insert(p, struct{}{})
			}
		} else if addr, err := netip.ParseAddr(line); err == nil {
			newIPs[addr.Unmap()] = struct{}{}
		}
	}

	ac.whitelistIPs = newIPs
	ac.whitelistNets = newNets
	ac.whitelistTrie = newTrie
	return nil
}

// ReloadBlacklist reads blacklist file and rebuilds in-memory O(1)/Trie index.
func (ac *AccessControl) ReloadBlacklist() error {
	ac.mu.Lock()
	defer ac.mu.Unlock()

	info, err := os.Stat(ac.blacklistPath)
	if err != nil {
		if os.IsNotExist(err) {
			_ = ac.createDefaultBlacklist()
		}
		return err
	}

	ac.lastBlacklistMod = info.ModTime()

	file, err := os.Open(ac.blacklistPath)
	if err != nil {
		return err
	}
	defer file.Close()

	newIPs := make(map[netip.Addr]string, 64)
	newNets := make(map[netip.Prefix]string, 16)
	var newTrie prefixTrie[string]

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		reason := "Blacklisted from file"
		if idx := strings.Index(line, "#"); idx != -1 {
			reason = strings.TrimSpace(line[idx+1:])
			line = strings.TrimSpace(line[:idx])
		}
		if strings.Contains(line, "/") {
			if p, err := netip.ParsePrefix(line); err == nil {
				p = p.Masked()
				newNets[p] = reason
				newTrie.insert(p, reason)
			}
		} else if addr, err := netip.ParseAddr(line); err == nil {
			newIPs[addr.Unmap()] = reason
		}
	}

	ac.blacklistIPs = newIPs
	ac.blacklistNets = newNets
	ac.blacklistTrie = newTrie
	return nil
}

// ReloadWhitelistIfModified checks if whitelist file changed on disk and reloads.
func (ac *AccessControl) ReloadWhitelistIfModified() (bool, int, error) {
	info, err := os.Stat(ac.whitelistPath)
	if err != nil {
		return false, 0, err
	}

	ac.mu.RLock()
	lastMod := ac.lastWhitelistMod
	ac.mu.RUnlock()

	if !info.ModTime().After(lastMod) {
		wlCount, _ := ac.Counts()
		return false, wlCount, nil
	}

	if err := ac.ReloadWhitelist(); err != nil {
		return false, 0, err
	}

	wlCount, _ := ac.Counts()
	return true, wlCount, nil
}

// ReloadBlacklistIfModified checks if blacklist file changed on disk and reloads.
func (ac *AccessControl) ReloadBlacklistIfModified() (bool, int, error) {
	info, err := os.Stat(ac.blacklistPath)
	if err != nil {
		return false, 0, err
	}

	ac.mu.RLock()
	lastMod := ac.lastBlacklistMod
	ac.mu.RUnlock()

	if !info.ModTime().After(lastMod) {
		_, blCount := ac.Counts()
		return false, blCount, nil
	}

	if err := ac.ReloadBlacklist(); err != nil {
		return false, 0, err
	}

	_, blCount := ac.Counts()
	return true, blCount, nil
}

// IsWhitelisted checks if the net.IP is whitelisted.
func (ac *AccessControl) IsWhitelisted(ip net.IP) bool {
	addr, ok := netIPToAddr(ip)
	if !ok {
		return false
	}
	return ac.IsAddrWhitelisted(addr)
}

// IsAddrWhitelisted is the zero-allocation netip.Addr whitelist lookup.
func (ac *AccessControl) IsAddrWhitelisted(addr netip.Addr) bool {
	addr = addr.Unmap()
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return ac.isWhitelistedLocked(addr)
}

func (ac *AccessControl) isWhitelistedLocked(addr netip.Addr) bool {
	if _, ok := ac.whitelistIPs[addr]; ok {
		return true
	}
	_, ok := ac.whitelistTrie.lookup(addr)
	return ok
}

// IsBlacklisted checks if the net.IP is blacklisted (whitelist always overrides).
func (ac *AccessControl) IsBlacklisted(ip net.IP) (bool, string) {
	addr, ok := netIPToAddr(ip)
	if !ok {
		return false, ""
	}
	return ac.IsAddrBlacklisted(addr)
}

// IsAddrBlacklisted is the zero-allocation netip.Addr blacklist lookup.
func (ac *AccessControl) IsAddrBlacklisted(addr netip.Addr) (bool, string) {
	addr = addr.Unmap()
	ac.mu.RLock()
	defer ac.mu.RUnlock()

	if ac.isWhitelistedLocked(addr) {
		return false, ""
	}
	if reason, ok := ac.blacklistIPs[addr]; ok {
		return true, reason
	}
	if reason, ok := ac.blacklistTrie.lookup(addr); ok {
		return true, reason
	}
	return false, ""
}

// CheckAddr performs a single-lock combined whitelist + blacklist lookup on the hot path.
func (ac *AccessControl) CheckAddr(addr netip.Addr) (whitelisted bool, blacklisted bool, reason string) {
	addr = addr.Unmap()
	ac.mu.RLock()
	defer ac.mu.RUnlock()

	if ac.isWhitelistedLocked(addr) {
		return true, false, ""
	}
	if r, ok := ac.blacklistIPs[addr]; ok {
		return false, true, r
	}
	if r, ok := ac.blacklistTrie.lookup(addr); ok {
		return false, true, r
	}
	return false, false, ""
}

// AddBlacklist adds an IP or CIDR to the in-memory blacklist immediately and queues async disk persistence.
func (ac *AccessControl) AddBlacklist(target, reason string) error {
	target = strings.TrimSpace(target)
	var normalized string

	ac.mu.Lock()
	if strings.Contains(target, "/") {
		p, err := netip.ParsePrefix(target)
		if err != nil {
			ac.mu.Unlock()
			return err
		}
		p = p.Masked()
		if _, exists := ac.blacklistNets[p]; exists {
			ac.mu.Unlock()
			return nil
		}
		ac.blacklistNets[p] = reason
		ac.blacklistTrie.insert(p, reason)
		normalized = p.String()
	} else {
		addr, err := netip.ParseAddr(target)
		if err != nil {
			ac.mu.Unlock()
			return fmt.Errorf("invalid IP: %s", target)
		}
		addr = addr.Unmap()
		if _, exists := ac.blacklistIPs[addr]; exists {
			ac.mu.Unlock()
			return nil
		}
		ac.blacklistIPs[addr] = reason
		normalized = addr.String()
	}
	ac.mu.Unlock()

	entry := fmt.Sprintf("%s # %s [%s]\n", normalized, reason, time.Now().Format("2006-01-02 15:04:05"))
	select {
	case ac.appendCh <- entry:
	default:
		// Queue saturated under extreme flood: keep in-memory ban active without stalling hot path
	}
	return nil
}

// Counts returns number of entries in whitelist and blacklist.
func (ac *AccessControl) Counts() (whitelistCount, blacklistCount int) {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return len(ac.whitelistIPs) + len(ac.whitelistNets), len(ac.blacklistIPs) + len(ac.blacklistNets)
}

// WhitelistEntries returns all currently whitelisted IPs and CIDRs.
func (ac *AccessControl) WhitelistEntries() []string {
	ac.mu.RLock()
	defer ac.mu.RUnlock()

	entries := make([]string, 0, len(ac.whitelistIPs)+len(ac.whitelistNets))
	for ip := range ac.whitelistIPs {
		entries = append(entries, ip.String())
	}
	for p := range ac.whitelistNets {
		entries = append(entries, p.String())
	}
	return entries
}

// BlacklistEntry represents an IP or CIDR on the blacklist with its reason.
type BlacklistEntry struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// BlacklistEntries returns all currently blacklisted IPs and CIDRs with reasons.
func (ac *AccessControl) BlacklistEntries() []BlacklistEntry {
	ac.mu.RLock()
	defer ac.mu.RUnlock()

	entries := make([]BlacklistEntry, 0, len(ac.blacklistIPs)+len(ac.blacklistNets))
	for ip, reason := range ac.blacklistIPs {
		entries = append(entries, BlacklistEntry{Target: ip.String(), Reason: reason})
	}
	for p, reason := range ac.blacklistNets {
		entries = append(entries, BlacklistEntry{Target: p.String(), Reason: reason})
	}
	return entries
}

// AddWhitelist adds an IP or CIDR to the whitelist and persists it to whitelist.txt.
func (ac *AccessControl) AddWhitelist(target string) error {
	ac.mu.Lock()
	defer ac.mu.Unlock()

	target = strings.TrimSpace(target)
	if strings.Contains(target, "/") {
		p, err := netip.ParsePrefix(target)
		if err != nil {
			return err
		}
		p = p.Masked()
		if _, exists := ac.whitelistNets[p]; exists {
			return nil
		}
		ac.whitelistNets[p] = struct{}{}
		ac.whitelistTrie.insert(p, struct{}{})
	} else {
		addr, err := netip.ParseAddr(target)
		if err != nil {
			return fmt.Errorf("invalid IP: %s", target)
		}
		addr = addr.Unmap()
		if _, exists := ac.whitelistIPs[addr]; exists {
			return nil
		}
		ac.whitelistIPs[addr] = struct{}{}
	}

	return ac.saveWhitelistLocked()
}

// RemoveWhitelist removes an IP or CIDR from the whitelist and updates whitelist.txt.
func (ac *AccessControl) RemoveWhitelist(target string) error {
	ac.mu.Lock()
	defer ac.mu.Unlock()

	target = strings.TrimSpace(target)
	if target == "127.0.0.1" || target == "::1" {
		return fmt.Errorf("cannot remove localhost from whitelist")
	}

	if strings.Contains(target, "/") {
		if p, err := netip.ParsePrefix(target); err == nil {
			delete(ac.whitelistNets, p.Masked())
			ac.rebuildWhitelistTrieLocked()
		}
	} else if addr, err := netip.ParseAddr(target); err == nil {
		delete(ac.whitelistIPs, addr.Unmap())
	}
	return ac.saveWhitelistLocked()
}

// RemoveBlacklist removes an IP or CIDR from the blacklist and updates blacklist.txt.
func (ac *AccessControl) RemoveBlacklist(target string) error {
	ac.mu.Lock()
	defer ac.mu.Unlock()

	target = strings.TrimSpace(target)
	if strings.Contains(target, "/") {
		if p, err := netip.ParsePrefix(target); err == nil {
			delete(ac.blacklistNets, p.Masked())
			ac.rebuildBlacklistTrieLocked()
		}
	} else if addr, err := netip.ParseAddr(target); err == nil {
		delete(ac.blacklistIPs, addr.Unmap())
	}
	return ac.saveBlacklistLocked()
}

func (ac *AccessControl) rebuildWhitelistTrieLocked() {
	var t prefixTrie[struct{}]
	for p := range ac.whitelistNets {
		t.insert(p, struct{}{})
	}
	ac.whitelistTrie = t
}

func (ac *AccessControl) rebuildBlacklistTrieLocked() {
	var t prefixTrie[string]
	for p, r := range ac.blacklistNets {
		t.insert(p, r)
	}
	ac.blacklistTrie = t
}

func (ac *AccessControl) saveWhitelistLocked() error {
	var sb strings.Builder
	sb.WriteString("# Anti-DDoS Firewall - Whitelist\n")
	for ip := range ac.whitelistIPs {
		sb.WriteString(ip.String() + "\n")
	}
	for p := range ac.whitelistNets {
		sb.WriteString(p.String() + "\n")
	}
	err := os.WriteFile(ac.whitelistPath, []byte(sb.String()), 0644)
	if err == nil {
		if fi, statErr := os.Stat(ac.whitelistPath); statErr == nil {
			ac.lastWhitelistMod = fi.ModTime()
		}
	}
	return err
}

func (ac *AccessControl) saveBlacklistLocked() error {
	var sb strings.Builder
	sb.WriteString("# Anti-DDoS Firewall - Blacklist\n")
	for ip, reason := range ac.blacklistIPs {
		sb.WriteString(fmt.Sprintf("%s # %s\n", ip.String(), reason))
	}
	for p, reason := range ac.blacklistNets {
		sb.WriteString(fmt.Sprintf("%s # %s\n", p.String(), reason))
	}
	ac.diskMu.Lock()
	err := os.WriteFile(ac.blacklistPath, []byte(sb.String()), 0644)
	if err == nil {
		if fi, statErr := os.Stat(ac.blacklistPath); statErr == nil {
			ac.lastBlacklistMod = fi.ModTime()
		}
	}
	ac.diskMu.Unlock()
	return err
}

func (ac *AccessControl) createDefaultWhitelist() error {
	content := `# Anti-DDoS Firewall - Whitelist
# IPs and subnets in this file bypass all rate limits and signatures.
# Examples:
#   127.0.0.1
#   192.168.1.100
#   10.0.0.0/8
127.0.0.1
`
	return os.WriteFile(ac.whitelistPath, []byte(content), 0644)
}

func (ac *AccessControl) createDefaultBlacklist() error {
	content := `# Anti-DDoS Firewall - Blacklist
# Blocked IPs and CIDR ranges
# Automatically updated when attackers are blocked.
# Examples:
#   1.2.3.4 # Malicious scanner
#   10.50.0.0/16 # Abusive botnet
`
	return os.WriteFile(ac.blacklistPath, []byte(content), 0644)
}
