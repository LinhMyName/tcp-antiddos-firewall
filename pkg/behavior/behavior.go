package behavior

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	"firewall/pkg/config"
)

const (
	numBehaviorShards  = 64
	maxRecordsPerShard = 4096 // 262,144 total tracked IPs cap
)

// IPBehavior tracks behavioral penalties and temporary block states.
type IPBehavior struct {
	PenaltyScore    int
	OffenseCount    int
	BlockedUntil    int64 // unix nanos
	LastPenaltyNano int64
	BlockReason     string
}

type behaviorShard struct {
	mu      sync.Mutex
	records map[netip.Addr]*IPBehavior
}

// Manager orchestrates Layer 5 behavioral anomaly detection and penalties with 64-way sharding.
// Callbacks (onKernelBlock / onAutoBlacklist) are ALWAYS invoked outside locks to prevent stalls.
type Manager struct {
	shards          [numBehaviorShards]behaviorShard
	onAutoBlacklist func(ip string, reason string)
	onKernelBlock   func(ip string, level int)
	stopCh          chan struct{}
}

// New creates a new sharded behavior Manager.
func New(onBlacklist func(ip, reason string), onKernel func(ip string, level int)) *Manager {
	m := &Manager{
		onAutoBlacklist: onBlacklist,
		onKernelBlock:   onKernel,
		stopCh:          make(chan struct{}),
	}
	for i := range m.shards {
		m.shards[i].records = make(map[netip.Addr]*IPBehavior, 32)
	}
	go m.decayLoop()
	return m
}

// Stop stops background decay cleanup.
func (m *Manager) Stop() {
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
}

func behaviorShardIdx(addr netip.Addr) uint32 {
	addr = addr.Unmap()
	var h uint32 = 2166136261
	if addr.Is4() {
		b := addr.As4()
		h = (h ^ uint32(b[0])) * 16777619
		h = (h ^ uint32(b[1])) * 16777619
		h = (h ^ uint32(b[2])) * 16777619
		h = (h ^ uint32(b[3])) * 16777619
		return h & (numBehaviorShards - 1)
	}
	b := addr.As16()
	for i := 0; i < 16; i += 4 {
		v := uint32(b[i]) | uint32(b[i+1])<<8 | uint32(b[i+2])<<16 | uint32(b[i+3])<<24
		h = (h ^ v) * 16777619
	}
	return h & (numBehaviorShards - 1)
}

// AddPenalty adds penalty points to an IP string.
func (m *Manager) AddPenalty(ipStr string, points int, reason string, cfg *config.Config) (bool, time.Duration) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false, 0
	}
	return m.AddAddrPenalty(addr.Unmap(), points, reason, cfg)
}

// AddAddrPenalty is the zero-allocation netip.Addr variant.
func (m *Manager) AddAddrPenalty(addr netip.Addr, points int, reason string, cfg *config.Config) (bool, time.Duration) {
	addr = addr.Unmap()
	now := time.Now()
	nowNano := now.UnixNano()

	shard := &m.shards[behaviorShardIdx(addr)]
	shard.mu.Lock()

	rec, ok := shard.records[addr]
	if !ok {
		if len(shard.records) >= maxRecordsPerShard {
			evictOldBehavior(shard, nowNano)
		}
		rec = &IPBehavior{LastPenaltyNano: nowNano}
		shard.records[addr] = rec
	}

	rec.PenaltyScore += points
	rec.LastPenaltyNano = nowNano

	var (
		triggered         bool
		duration          time.Duration
		triggerKernel     bool
		triggerBlacklist  bool
		offenseCount      int
		blacklistReason   string
	)

	if rec.PenaltyScore >= cfg.PenaltyThreshold {
		triggered = true
		rec.OffenseCount++
		offenseCount = rec.OffenseCount
		rec.PenaltyScore = 0

		switch rec.OffenseCount {
		case 1:
			duration = cfg.BlockDuration1
		case 2:
			duration = cfg.BlockDuration2
		case 3:
			duration = cfg.BlockDuration3
		default:
			duration = cfg.BlockDuration4
		}

		rec.BlockedUntil = now.Add(duration).UnixNano()
		rec.BlockReason = reason

		if rec.OffenseCount >= cfg.KernelBlockMinLevel && m.onKernelBlock != nil && cfg.KernelBlockEnabled {
			triggerKernel = true
		}
		if rec.OffenseCount >= cfg.AutoBlacklistOffenses && m.onAutoBlacklist != nil {
			triggerBlacklist = true
			blacklistReason = fmt.Sprintf("Auto-blacklisted after %d offenses: %s", rec.OffenseCount, reason)
		}
	}
	shard.mu.Unlock()

	// Execute callbacks strictly outside shard mutex so kernel/disk latency cannot stall other IPs.
	if triggerKernel || triggerBlacklist {
		ipStr := addr.String()
		if triggerKernel {
			m.onKernelBlock(ipStr, offenseCount)
		}
		if triggerBlacklist {
			m.onAutoBlacklist(ipStr, blacklistReason)
		}
	}

	return triggered, duration
}

// IsBlocked checks if IP string is currently under a temporary penalty block.
func (m *Manager) IsBlocked(ipStr string) (bool, time.Duration, string) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false, 0, ""
	}
	return m.IsAddrBlocked(addr.Unmap())
}

// IsAddrBlocked is the zero-allocation netip.Addr block check.
func (m *Manager) IsAddrBlocked(addr netip.Addr) (bool, time.Duration, string) {
	addr = addr.Unmap()
	shard := &m.shards[behaviorShardIdx(addr)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	rec, ok := shard.records[addr]
	if !ok {
		return false, 0, ""
	}
	nowNano := time.Now().UnixNano()
	if nowNano < rec.BlockedUntil {
		return true, time.Duration(rec.BlockedUntil - nowNano), rec.BlockReason
	}
	return false, 0, ""
}

// RecordShortLivedConnection penalizes rapid connect-and-disconnect cycles.
func (m *Manager) RecordShortLivedConnection(ipStr string, duration time.Duration, bytesExchanged int64, cfg *config.Config) {
	if duration < 500*time.Millisecond && bytesExchanged < 32 {
		m.AddPenalty(ipStr, 25, "Short-lived connection violation", cfg)
	}
}

// RecordAddrShortLived penalizes rapid connect-and-disconnect cycles by netip.Addr.
func (m *Manager) RecordAddrShortLived(addr netip.Addr, duration time.Duration, bytesExchanged int64, cfg *config.Config) {
	if duration < 500*time.Millisecond && bytesExchanged < 32 {
		m.AddAddrPenalty(addr, 25, "Short-lived connection violation", cfg)
	}
}

// BlockedIPsCount returns the number of currently temporarily blocked IPs.
func (m *Manager) BlockedIPsCount() int {
	nowNano := time.Now().UnixNano()
	count := 0
	for i := range m.shards {
		shard := &m.shards[i]
		shard.mu.Lock()
		for _, rec := range shard.records {
			if nowNano < rec.BlockedUntil {
				count++
			}
		}
		shard.mu.Unlock()
	}
	return count
}

func evictOldBehavior(shard *behaviorShard, nowNano int64) {
	evicted := 0
	for ip, rec := range shard.records {
		if nowNano >= rec.BlockedUntil {
			delete(shard.records, ip)
			evicted++
			if evicted >= 64 {
				return
			}
		}
	}
}

func (m *Manager) decayLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			nowNano := time.Now().UnixNano()
			decayCut := nowNano - int64(60*time.Second)
			staleCut := nowNano - int64(2*time.Hour)
			for i := range m.shards {
				shard := &m.shards[i]
				shard.mu.Lock()
				for ip, rec := range shard.records {
					if rec.LastPenaltyNano < decayCut && rec.PenaltyScore > 0 {
						rec.PenaltyScore -= 15
						if rec.PenaltyScore < 0 {
							rec.PenaltyScore = 0
						}
					}
					if nowNano >= rec.BlockedUntil && rec.LastPenaltyNano < staleCut {
						delete(shard.records, ip)
					}
				}
				shard.mu.Unlock()
			}
		}
	}
}
