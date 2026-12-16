package detector

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"firewall/pkg/config"
)

type blockedSubnetEntry struct {
	cidr  string
	until int64 // unix nanos
}

// SubnetTracker tracks blocked IPs per /24 and /16 IPv4 subnet (and /64 IPv6) with O(1) lookup
// and automatic TTL cleanup to prevent unbounded memory growth.
type SubnetTracker struct {
	mu          sync.RWMutex
	blocked24   map[uint32]map[uint32]int64 // net24 -> (ip -> lastSeenNano)
	blocked16   map[uint32]map[uint32]int64 // net16 -> (net24 -> lastSeenNano)
	auto24      map[uint32]blockedSubnetEntry
	auto16      map[uint32]blockedSubnetEntry
	auto64      map[[8]byte]blockedSubnetEntry
	hasBlocked  atomic.Int32
	onBlockCIDR func(cidr string, reason string)
}

// ClusterDetector detects rapid distributed attacks from many distinct IPs.
type ClusterDetector struct {
	mu               sync.Mutex
	recentIPs        map[netip.Addr]int64
	lastSweepNano    int64
	attackUntilNanos atomic.Int64
}

// Detector manages Layer 7 distributed and subnet cluster attack defenses.
type Detector struct {
	subnets *SubnetTracker
	cluster *ClusterDetector
	stopCh  chan struct{}
}

// New creates a new Detector instance with periodic memory reclamation.
func New(onBlockCIDR func(cidr, reason string)) *Detector {
	d := &Detector{
		subnets: &SubnetTracker{
			blocked24:   make(map[uint32]map[uint32]int64),
			blocked16:   make(map[uint32]map[uint32]int64),
			auto24:      make(map[uint32]blockedSubnetEntry),
			auto16:      make(map[uint32]blockedSubnetEntry),
			auto64:      make(map[[8]byte]blockedSubnetEntry),
			onBlockCIDR: onBlockCIDR,
		},
		cluster: &ClusterDetector{
			recentIPs: make(map[netip.Addr]int64, 512),
		},
		stopCh: make(chan struct{}),
	}
	go d.cleanupLoop()
	return d
}

// Stop terminates background cleanup.
func (d *Detector) Stop() {
	select {
	case <-d.stopCh:
	default:
		close(d.stopCh)
	}
}

type pendingBan struct {
	cidr   string
	reason string
}

// RecordIPBlocked reports a blocked IP to the subnet detector.
// If enough IPs in the same subnet are blocked, escalates to block the /24 or /16.
// Callbacks are executed strictly outside locks to prevent kernel/disk stalls.
func (d *Detector) RecordIPBlocked(ipStr string, cfg *config.Config) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return
	}
	d.RecordAddrBlocked(addr.Unmap(), cfg)
}

// RecordAddrBlocked is the zero-allocation netip.Addr variant of RecordIPBlocked.
func (d *Detector) RecordAddrBlocked(addr netip.Addr, cfg *config.Config) {
	addr = addr.Unmap()
	if !addr.Is4() {
		return
	}

	b4 := addr.As4()
	ipU32 := binary.BigEndian.Uint32(b4[:])
	net24 := ipU32 & 0xFFFFFF00
	net16 := ipU32 & 0xFFFF0000

	now := time.Now()
	nowNano := now.UnixNano()

	st := d.subnets
	var triggers []pendingBan

	st.mu.Lock()

	set24, ok := st.blocked24[net24]
	if !ok {
		set24 = make(map[uint32]int64, 8)
		st.blocked24[net24] = set24
	}
	set24[ipU32] = nowNano

	if len(set24) >= cfg.SubnetBlockThreshold24 {
		existing, already := st.auto24[net24]
		if !already || nowNano >= existing.until {
			cidr24 := fmt.Sprintf("%d.%d.%d.0/24", b4[0], b4[1], b4[2])
			st.auto24[net24] = blockedSubnetEntry{
				cidr:  cidr24,
				until: now.Add(cfg.BlockDuration3).UnixNano(),
			}
			st.hasBlocked.Store(1)
			triggers = append(triggers, pendingBan{
				cidr:   cidr24,
				reason: fmt.Sprintf("Cluster attack: %d IPs blocked in /24", len(set24)),
			})

			set16, ok16 := st.blocked16[net16]
			if !ok16 {
				set16 = make(map[uint32]int64, 4)
				st.blocked16[net16] = set16
			}
			set16[net24] = nowNano

			if len(set16) >= cfg.SubnetBlockThreshold16 {
				existing16, already16 := st.auto16[net16]
				if !already16 || nowNano >= existing16.until {
					cidr16 := fmt.Sprintf("%d.%d.0.0/16", b4[0], b4[1])
					st.auto16[net16] = blockedSubnetEntry{
						cidr:  cidr16,
						until: now.Add(cfg.BlockDuration4).UnixNano(),
					}
					triggers = append(triggers, pendingBan{
						cidr:   cidr16,
						reason: fmt.Sprintf("Massive cluster: %d /24 subnets blocked in /16", len(set16)),
					})
				}
			}
		}
	}

	cb := st.onBlockCIDR
	st.mu.Unlock()

	if cb != nil {
		for _, trig := range triggers {
			cb(trig.cidr, trig.reason)
		}
	}
}

// IsSubnetBlocked checks whether an IP string falls into an auto-blocked subnet in O(1) time.
func (d *Detector) IsSubnetBlocked(ipStr string) (bool, string) {
	if d.subnets.hasBlocked.Load() == 0 {
		return false, ""
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false, ""
	}
	return d.IsAddrSubnetBlocked(addr.Unmap())
}

// IsAddrSubnetBlocked checks whether a netip.Addr falls into an auto-blocked subnet in O(1) time.
func (d *Detector) IsAddrSubnetBlocked(addr netip.Addr) (bool, string) {
	st := d.subnets
	if st.hasBlocked.Load() == 0 {
		return false, ""
	}
	addr = addr.Unmap()
	nowNano := time.Now().UnixNano()

	st.mu.RLock()
	defer st.mu.RUnlock()

	if addr.Is4() {
		b4 := addr.As4()
		ipU32 := binary.BigEndian.Uint32(b4[:])
		if entry, ok := st.auto24[ipU32&0xFFFFFF00]; ok && nowNano < entry.until {
			return true, fmt.Sprintf("Subnet %s is blocked until %s", entry.cidr, time.Unix(0, entry.until).Format("15:04:05"))
		}
		if entry, ok := st.auto16[ipU32&0xFFFF0000]; ok && nowNano < entry.until {
			return true, fmt.Sprintf("Subnet %s is blocked until %s", entry.cidr, time.Unix(0, entry.until).Format("15:04:05"))
		}
		return false, ""
	}
	if addr.Is6() && len(st.auto64) > 0 {
		b16 := addr.As16()
		var p64 [8]byte
		copy(p64[:], b16[:8])
		if entry, ok := st.auto64[p64]; ok && nowNano < entry.until {
			return true, fmt.Sprintf("Subnet %s is blocked until %s", entry.cidr, time.Unix(0, entry.until).Format("15:04:05"))
		}
	}
	return false, ""
}

// RecordNewConnectionForCluster records a connection and tests for a distributed cluster burst.
func (d *Detector) RecordNewConnectionForCluster(ipStr string, cfg *config.Config) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	return d.RecordAddrForCluster(addr.Unmap(), cfg)
}

// RecordAddrForCluster is the zero-allocation netip.Addr variant.
func (d *Detector) RecordAddrForCluster(addr netip.Addr, cfg *config.Config) bool {
	cd := d.cluster
	nowNano := time.Now().UnixNano()

	cd.mu.Lock()
	defer cd.mu.Unlock()

	if nowNano-cd.lastSweepNano >= int64(250*time.Millisecond) {
		cutoff := nowNano - cfg.ClusterDetectWindowSec.Nanoseconds()
		for ip, ts := range cd.recentIPs {
			if ts < cutoff {
				delete(cd.recentIPs, ip)
			}
		}
		cd.lastSweepNano = nowNano
	}

	maxTracked := cfg.ClusterDetectMinIPs * 20
	if maxTracked < 4096 {
		maxTracked = 4096
	}
	if _, exists := cd.recentIPs[addr]; exists || len(cd.recentIPs) < maxTracked {
		cd.recentIPs[addr] = nowNano
	}

	if len(cd.recentIPs) >= cfg.ClusterDetectMinIPs {
		until := nowNano + cfg.SurgeCooldownSec.Nanoseconds()
		cd.attackUntilNanos.Store(until)
		return true
	}

	return nowNano < cd.attackUntilNanos.Load()
}

// IsUnderClusterAttack checks if the firewall is currently under distributed attack (lock-free).
func (d *Detector) IsUnderClusterAttack() bool {
	return time.Now().UnixNano() < d.cluster.attackUntilNanos.Load()
}

// ActiveBlockedSubnetCount returns the count of currently active blocked subnets.
func (d *Detector) ActiveBlockedSubnetCount() int {
	st := d.subnets
	if st.hasBlocked.Load() == 0 {
		return 0
	}
	nowNano := time.Now().UnixNano()
	st.mu.RLock()
	defer st.mu.RUnlock()

	count := 0
	for _, entry := range st.auto24 {
		if nowNano < entry.until {
			count++
		}
	}
	for _, entry := range st.auto16 {
		if nowNano < entry.until {
			count++
		}
	}
	for _, entry := range st.auto64 {
		if nowNano < entry.until {
			count++
		}
	}
	return count
}

func (d *Detector) cleanupLoop() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			d.sweepStale()
		}
	}
}

func (d *Detector) sweepStale() {
	nowNano := time.Now().UnixNano()
	staleCutoff := nowNano - int64(30*time.Minute)

	st := d.subnets
	st.mu.Lock()
	defer st.mu.Unlock()

	for k, e := range st.auto24 {
		if nowNano >= e.until {
			delete(st.auto24, k)
		}
	}
	for k, e := range st.auto16 {
		if nowNano >= e.until {
			delete(st.auto16, k)
		}
	}
	for k, e := range st.auto64 {
		if nowNano >= e.until {
			delete(st.auto64, k)
		}
	}
	for net24, ips := range st.blocked24 {
		for ip, ts := range ips {
			if ts < staleCutoff {
				delete(ips, ip)
			}
		}
		if len(ips) == 0 {
			delete(st.blocked24, net24)
		}
	}
	for net16, nets := range st.blocked16 {
		for n24, ts := range nets {
			if ts < staleCutoff {
				delete(nets, n24)
			}
		}
		if len(nets) == 0 {
			delete(st.blocked16, net16)
		}
	}
	if len(st.auto24) == 0 && len(st.auto16) == 0 && len(st.auto64) == 0 {
		st.hasBlocked.Store(0)
	}
}
