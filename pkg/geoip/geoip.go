package geoip

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// zoneSources serve per-country IPv4 CIDR lists; %s is the lower-case ISO country code.
var zoneSources = []string{
	"https://www.ipdeny.com/ipblocks/data/countries/%s.zone",
	"https://raw.githubusercontent.com/ipverse/rir-ip/master/country/%s/ipv4-aggregated.txt",
}

// embeddedVNDate marks an exported copy of the embedded list as old, so the first refresh replaces it.
var embeddedVNDate = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

const maxZoneBytes = 8 << 20

type ipRange struct {
	start   uint32
	end     uint32
	country string
}

// Filter manages high-speed O(log N) GeoIP country filtering for Inbound and Outbound traffic.
type Filter struct {
	mu               sync.RWMutex
	enabled          bool
	direction        string // "both", "in", "out"
	allowedCountries []string
	blockedCountries []string
	allowedSet       map[string]bool
	blockedSet       map[string]bool
	ranges           []ipRange
	countryCIDRs     map[string][]string
	dataDir          string
	lastConfigSig    string
}

// New creates a new GeoIP Filter instance.
func New() *Filter {
	return &Filter{
		direction:    "both",
		allowedSet:   make(map[string]bool),
		blockedSet:   make(map[string]bool),
		countryCIDRs: make(map[string][]string),
		dataDir:      "geoip",
	}
}

// SyncConfig updates the GeoIP engine if configuration parameters changed.
// Returns (changed, totalCIDRsLoaded).
func (f *Filter) SyncConfig(enabled bool, direction string, allowedCountries, blockedCountries []string, dataDir string) (bool, int) {
	dirNorm := normalizeDirection(direction)
	allowNorm := normalizeCountryList(allowedCountries)
	blockNorm := normalizeCountryList(blockedCountries)
	if dataDir == "" {
		dataDir = "geoip"
	}

	sig := fmt.Sprintf("%v|%s|%s|%s|%s",
		enabled,
		dirNorm,
		strings.Join(allowNorm, ","),
		strings.Join(blockNorm, ","),
		dataDir,
	)

	f.mu.RLock()
	if f.lastConfigSig == sig {
		count := len(f.ranges)
		f.mu.RUnlock()
		return false, count
	}
	f.mu.RUnlock()

	if !enabled {
		f.mu.Lock()
		f.enabled = false
		f.direction = dirNorm
		f.allowedCountries = allowNorm
		f.blockedCountries = blockNorm
		f.allowedSet = make(map[string]bool)
		f.blockedSet = make(map[string]bool)
		f.lastConfigSig = sig
		f.mu.Unlock()
		return true, 0
	}

	// Collect all unique countries we need to load into the interval tree
	countriesToLoad := make(map[string]bool)
	countriesToLoad["VN"] = true // Always load VN embedded database for accurate logging
	for _, cc := range allowNorm {
		countriesToLoad[cc] = true
	}
	for _, cc := range blockNorm {
		countriesToLoad[cc] = true
	}

	newCountryCIDRs := make(map[string][]string)
	var rawRanges []ipRange

	for cc := range countriesToLoad {
		cidrs, err := loadOrFetchCountryCIDRs(cc, dataDir)
		if err != nil {
			fmt.Printf("[GEOIP] Warning: could not load CIDRs for country %s: %v\n", cc, err)
			continue
		}
		newCountryCIDRs[cc] = cidrs
		for _, cidr := range cidrs {
			start, end, ok := cidrToUint32Range(cidr)
			if ok {
				rawRanges = append(rawRanges, ipRange{
					start:   start,
					end:     end,
					country: cc,
				})
			}
		}
	}

	sortedRanges := buildDisjointRanges(rawRanges)

	allowMap := make(map[string]bool, len(allowNorm))
	for _, cc := range allowNorm {
		allowMap[cc] = true
	}
	blockMap := make(map[string]bool, len(blockNorm))
	for _, cc := range blockNorm {
		blockMap[cc] = true
	}

	f.mu.Lock()
	f.enabled = enabled
	f.direction = dirNorm
	f.allowedCountries = allowNorm
	f.blockedCountries = blockNorm
	f.allowedSet = allowMap
	f.blockedSet = blockMap
	f.ranges = sortedRanges
	f.countryCIDRs = newCountryCIDRs
	f.dataDir = dataDir
	f.lastConfigSig = sig
	f.mu.Unlock()

	return true, len(sortedRanges)
}

// CheckInbound verifies whether an incoming client IP is permitted by GeoIP rules.
func (f *Filter) CheckInbound(ip net.IP) (allowed bool, country string, reason string) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.enabled || f.direction == "out" {
		return true, "", ""
	}

	if IsPrivateOrLoopback(ip) {
		return true, "LOCAL", ""
	}

	country = f.lookupLocked(ip)

	if f.blockedSet[country] {
		return false, country, fmt.Sprintf("Inbound blocked from restricted country [%s]", country)
	}

	if len(f.allowedSet) > 0 && !f.allowedSet[country] {
		return false, country, fmt.Sprintf("Inbound international IP blocked (Origin: %s, Allowed: %s)",
			country, strings.Join(f.allowedCountries, ","))
	}

	return true, country, ""
}

// CheckOutbound verifies whether an outgoing connection to destIP is permitted by GeoIP rules.
func (f *Filter) CheckOutbound(ip net.IP) (allowed bool, country string, reason string) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.enabled || f.direction == "in" {
		return true, "", ""
	}

	if IsPrivateOrLoopback(ip) {
		return true, "LOCAL", ""
	}

	country = f.lookupLocked(ip)

	if f.blockedSet[country] {
		return false, country, fmt.Sprintf("Outbound blocked to restricted country [%s]", country)
	}

	if len(f.allowedSet) > 0 && !f.allowedSet[country] {
		return false, country, fmt.Sprintf("Outbound international IP blocked (Dest: %s, Allowed: %s)",
			country, strings.Join(f.allowedCountries, ","))
	}

	return true, country, ""
}

// LookupCountry returns the detected ISO country code for an IP (or "LOCAL" / "INTL").
func (f *Filter) LookupCountry(ip net.IP) string {
	if IsPrivateOrLoopback(ip) {
		return "LOCAL"
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.lookupLocked(ip)
}

func (f *Filter) lookupLocked(ip net.IP) string {
	ip4 := ip.To4()
	if ip4 == nil {
		return "INTL"
	}
	val := binary.BigEndian.Uint32(ip4)

	// Binary search for the last range with start <= val
	idx := sort.Search(len(f.ranges), func(i int) bool {
		return f.ranges[i].start > val
	}) - 1

	if idx >= 0 && idx < len(f.ranges) {
		if val >= f.ranges[idx].start && val <= f.ranges[idx].end {
			return f.ranges[idx].country
		}
	}
	return "INTL"
}

// CheckInboundAddr is the zero-allocation netip.Addr variant of CheckInbound.
func (f *Filter) CheckInboundAddr(addr netip.Addr) (allowed bool, country string, reason string) {
	addr = addr.Unmap()
	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.enabled || f.direction == "out" {
		return true, "", ""
	}
	if isPrivateAddr(addr) {
		return true, "LOCAL", ""
	}
	country = f.lookupAddrLocked(addr)
	if f.blockedSet[country] {
		return false, country, fmt.Sprintf("Inbound blocked from restricted country [%s]", country)
	}
	if len(f.allowedSet) > 0 && !f.allowedSet[country] {
		return false, country, fmt.Sprintf("Inbound international IP blocked (Origin: %s, Allowed: %s)",
			country, strings.Join(f.allowedCountries, ","))
	}
	return true, country, ""
}

// CheckOutboundAddr is the zero-allocation netip.Addr variant of CheckOutbound.
func (f *Filter) CheckOutboundAddr(addr netip.Addr) (allowed bool, country string, reason string) {
	addr = addr.Unmap()
	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.enabled || f.direction == "in" {
		return true, "", ""
	}
	if isPrivateAddr(addr) {
		return true, "LOCAL", ""
	}
	country = f.lookupAddrLocked(addr)
	if f.blockedSet[country] {
		return false, country, fmt.Sprintf("Outbound blocked to restricted country [%s]", country)
	}
	if len(f.allowedSet) > 0 && !f.allowedSet[country] {
		return false, country, fmt.Sprintf("Outbound international IP blocked (Dest: %s, Allowed: %s)",
			country, strings.Join(f.allowedCountries, ","))
	}
	return true, country, ""
}

func (f *Filter) lookupAddrLocked(addr netip.Addr) string {
	if !addr.Is4() {
		return "INTL"
	}
	b := addr.As4()
	val := binary.BigEndian.Uint32(b[:])
	idx := sort.Search(len(f.ranges), func(i int) bool {
		return f.ranges[i].start > val
	}) - 1
	if idx >= 0 && idx < len(f.ranges) {
		if val >= f.ranges[idx].start && val <= f.ranges[idx].end {
			return f.ranges[idx].country
		}
	}
	return "INTL"
}

func isPrivateAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
	}
	return false
}

// AllowedCIDRCount returns the total count of allowed country CIDRs without allocating a slice copy.
func (f *Filter) AllowedCIDRCount() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	total := 0
	for _, cc := range f.allowedCountries {
		total += len(f.countryCIDRs[cc])
	}
	return total
}

// BlockedCIDRs returns the combined list of CIDR blocks for explicitly blocked countries.
func (f *Filter) BlockedCIDRs() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var result []string
	for _, cc := range f.blockedCountries {
		if cidrs, ok := f.countryCIDRs[cc]; ok {
			result = append(result, cidrs...)
		}
	}
	return result
}

// AllowedCIDRs returns the combined list of CIDR blocks for all allowed countries.
func (f *Filter) AllowedCIDRs() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()

	var result []string
	for _, cc := range f.allowedCountries {
		if cidrs, ok := f.countryCIDRs[cc]; ok {
			result = append(result, cidrs...)
		}
	}
	return result
}

// Summary returns a human-readable summary of the active GeoIP policy for the dashboard.
func (f *Filter) Summary() string {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.enabled {
		return "DISABLED (All Countries Allowed)"
	}
	dirLabel := strings.ToUpper(f.direction)
	if len(f.allowedCountries) > 0 {
		return fmt.Sprintf("ENABLED [%s] Allow Only: %s (%d subnets)",
			dirLabel, strings.Join(f.allowedCountries, ","), len(f.ranges))
	}
	if len(f.blockedCountries) > 0 {
		return fmt.Sprintf("ENABLED [%s] Block: %s (%d subnets)",
			dirLabel, strings.Join(f.blockedCountries, ","), len(f.ranges))
	}
	return fmt.Sprintf("ENABLED [%s]", dirLabel)
}

// IsPrivateOrLoopback checks if an IP is loopback, RFC1918 LAN, link-local, or CGNAT.
func IsPrivateOrLoopback(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Carrier-Grade NAT (100.64.0.0/10)
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}

func loadOrFetchCountryCIDRs(cc string, dataDir string) ([]string, error) {
	ccUpper := strings.ToUpper(strings.TrimSpace(cc))
	ccLower := strings.ToLower(ccUpper)

	if dataDir != "" {
		_ = os.MkdirAll(dataDir, 0755)
		localFile := filepath.Join(dataDir, ccLower+".zone")
		if cidrs, err := readCIDRFile(localFile); err == nil && len(cidrs) > 0 {
			return cidrs, nil
		}

		// If Vietnam (VN) is requested and not yet on disk, write embedded VN database to disk and return it
		if ccUpper == "VN" {
			cidrs := parseCIDRString(EmbeddedVNCIDRs)
			_ = os.WriteFile(localFile, []byte(strings.TrimSpace(EmbeddedVNCIDRs)+"\n"), 0644)
			_ = os.Chtimes(localFile, embeddedVNDate, embeddedVNDate)
			return cidrs, nil
		}

		// Attempt to download from public CIDR registries
		if cidrs, err := downloadZone(ccLower, 0); err == nil {
			if err := writeZone(localFile, cidrs); err != nil {
				fmt.Printf("[GEOIP] Cannot save %s: %v\n", localFile, err)
			}
			fmt.Printf("[GEOIP] Downloaded %d CIDR blocks for country [%s] -> %s\n", len(cidrs), ccUpper, localFile)
			return cidrs, nil
		}
	}

	if ccUpper == "VN" {
		return parseCIDRString(EmbeddedVNCIDRs), nil
	}

	return nil, fmt.Errorf("no CIDR data available for country %s", ccUpper)
}

func readCIDRFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var result []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.Index(line, "#"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		if _, _, err := net.ParseCIDR(line); err == nil {
			result = append(result, line)
		}
	}
	return result, scanner.Err()
}

func parseCIDRString(content string) []string {
	var result []string
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.Index(line, "#"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		if _, _, err := net.ParseCIDR(line); err == nil {
			result = append(result, line)
		}
	}
	return result
}

func cidrToUint32Range(cidr string) (uint32, uint32, bool) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return 0, 0, false
	}
	ip4 := ip.To4()
	if ip4 == nil || len(ipNet.Mask) != 4 {
		return 0, 0, false
	}
	networkIP := ipNet.IP.To4()
	if networkIP == nil {
		return 0, 0, false
	}
	start := binary.BigEndian.Uint32(networkIP)
	mask := binary.BigEndian.Uint32(ipNet.Mask)
	end := start | (^mask)
	return start, end, true
}

func buildDisjointRanges(raw []ipRange) []ipRange {
	if len(raw) == 0 {
		return nil
	}
	// Sort by start ASC, then end DESC
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].start == raw[j].start {
			return raw[i].end > raw[j].end
		}
		return raw[i].start < raw[j].start
	})

	merged := make([]ipRange, 0, len(raw))
	for _, r := range raw {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if r.start <= last.end {
			// Overlapping range
			if r.country == last.country {
				if r.end > last.end {
					last.end = r.end
				}
			} else if r.end > last.end {
				// Disjoint tail for different country
				merged = append(merged, ipRange{
					start:   last.end + 1,
					end:     r.end,
					country: r.country,
				})
			}
		} else if r.start == last.end+1 && r.country == last.country {
			// Adjacent range of same country
			last.end = r.end
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

func normalizeDirection(dir string) string {
	switch strings.ToLower(strings.TrimSpace(dir)) {
	case "in", "inbound", "ingress":
		return "in"
	case "out", "outbound", "egress":
		return "out"
	default:
		return "both"
	}
}

func normalizeCountryList(list []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, item := range list {
		for _, part := range strings.Split(item, ",") {
			cc := strings.ToUpper(strings.TrimSpace(part))
			if len(cc) == 2 && !seen[cc] {
				seen[cc] = true
				out = append(out, cc)
			}
		}
	}
	return out
}

func addressCount(cidrs []string) uint64 {
	var total uint64
	for _, c := range cidrs {
		if start, end, ok := cidrToUint32Range(c); ok {
			total += uint64(end-start) + 1
		}
	}
	return total
}

// downloadZone fetches a country list from the first source returning a plausible one: no absurdly large
// block, and at least half of the addresses currently in use (a truncated list would lock out real users).
func downloadZone(ccLower string, currentAddrs uint64) ([]string, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	err := fmt.Errorf("no source available")
	for _, src := range zoneSources {
		resp, getErr := client.Get(fmt.Sprintf(src, ccLower))
		if getErr != nil {
			err = getErr
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxZoneBytes+1))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || readErr != nil || len(body) > maxZoneBytes {
			err = fmt.Errorf("HTTP %d or unreadable response", resp.StatusCode)
			continue
		}
		cidrs := parseCIDRString(string(body))
		if n := addressCount(cidrs); n == 0 || n < currentAddrs/2 {
			err = fmt.Errorf("rejected list with %d addresses (currently %d)", n, currentAddrs)
			continue
		}
		oversized := false
		for _, c := range cidrs {
			if p, perr := netip.ParsePrefix(c); perr != nil || p.Bits() < 5 {
				oversized = true
				break
			}
		}
		if oversized {
			err = fmt.Errorf("rejected list containing an implausibly large block")
			continue
		}
		return cidrs, nil
	}
	return nil, err
}

// writeZone replaces a zone file atomically and keeps the previous one as .bak.
func writeZone(path string, cidrs []string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(cidrs, "\n")+"\n"), 0644); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		if err := os.Rename(path, path+".bak"); err != nil {
			return err
		}
	}
	return os.Rename(tmp, path)
}

// RefreshStale re-downloads zone files that are missing or older than maxAge for every country in use.
// On failure the current list stays active. The caller must run SyncConfig afterwards if any were updated.
func (f *Filter) RefreshStale(maxAge time.Duration) []string {
	f.mu.RLock()
	enabled, dataDir := f.enabled, f.dataDir
	countries := append(append([]string(nil), f.allowedCountries...), f.blockedCountries...)
	current := make(map[string]uint64, len(countries))
	for _, cc := range countries {
		current[cc] = addressCount(f.countryCIDRs[cc])
	}
	f.mu.RUnlock()
	if !enabled || dataDir == "" {
		return nil
	}

	var updated []string
	for cc, count := range current {
		file := filepath.Join(dataDir, strings.ToLower(cc)+".zone")
		if info, err := os.Stat(file); err == nil && time.Since(info.ModTime()) < maxAge {
			continue
		}
		cidrs, err := downloadZone(strings.ToLower(cc), count)
		if err == nil {
			err = writeZone(file, cidrs)
		}
		if err != nil {
			fmt.Printf("[GEOIP] Refresh of [%s] failed, keeping current list: %v\n", cc, err)
			continue
		}
		fmt.Printf("[GEOIP] Refreshed [%s]: %d CIDR blocks\n", cc, len(cidrs))
		updated = append(updated, cc)
	}
	if len(updated) > 0 {
		f.mu.Lock()
		f.lastConfigSig = "" // make the next SyncConfig reload from disk
		f.mu.Unlock()
	}
	return updated
}
