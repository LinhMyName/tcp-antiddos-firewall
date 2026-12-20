package limiter

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"firewall/pkg/config"
)

const (
	numLimiterShards   = 64
	maxEntriesPerShard = 8192 // 524,288 tracked IPs hard cap to prevent OOM
	windowBuckets      = 10   // 10 x 100ms = 1s sliding window, zero heap allocations
	bucketNanos        = int64(100 * time.Millisecond)
)

// rateWindow is a pointer-free, O(1) 1-second sliding window counter (10 x 100ms buckets).
type rateWindow struct {
	lastSlot int64
	slots    [windowBuckets]uint32
	total    uint32
}

func (w *rateWindow) advance(nowSlot int64) {
	if w.lastSlot == 0 {
		w.lastSlot = nowSlot
		return
	}
	diff := nowSlot - w.lastSlot
	if diff <= 0 {
		return
	}
	if diff >= windowBuckets {
		w.slots = [windowBuckets]uint32{}
		w.total = 0
		w.lastSlot = nowSlot
		return
	}
	for i := int64(1); i <= diff; i++ {
		idx := (w.lastSlot + i) % windowBuckets
		if idx < 0 {
			idx += windowBuckets
		}
		w.total -= w.slots[idx]
		w.slots[idx] = 0
	}
	w.lastSlot = nowSlot
}

func (w *rateWindow) count(now time.Time) int {
	w.advance(now.UnixNano() / bucketNanos)
	return int(w.total)
}

func (w *rateWindow) add(t time.Time) {
	slot := t.UnixNano() / bucketNanos
	if w.lastSlot == 0 {
		w.lastSlot = slot
	} else if slot > w.lastSlot {
		w.advance(slot)
	}
	age := w.lastSlot - slot
	if age >= 0 && age < windowBuckets {
		idx := slot % windowBuckets
		if idx < 0 {
			idx += windowBuckets
		}
		w.slots[idx]++
		w.total++
	}
}

// IPTracker maintains real-time statistics for a single IP address (pointer-free).
type IPTracker struct {
	ActiveConns   int32
	LastSeenNano  int64
	ConnWindow    rateWindow
	MsgWindow     rateWindow
	BytesThisSec  int64
	LastByteReset int64
}

type limiterShard struct {
	mu       sync.Mutex
	trackers map[netip.Addr]*IPTracker
}

// Limiter manages Layer 2 connection tracking and rate limits with 64-way sharding.
type Limiter struct {
	shards          [numLimiterShards]limiterShard
	globalActive    int64
	globalWindow    rateWindow
	windowMu        sync.Mutex
	cleanupInterval time.Duration
	stopCh          chan struct{}
}

// New creates a new 64-sharded Limiter.
func New() *Limiter {
	l := &Limiter{
		cleanupInterval: 30 * time.Second,
		stopCh:          make(chan struct{}),
	}
	for i := range l.shards {
		l.shards[i].trackers = make(map[netip.Addr]*IPTracker, 64)
	}
	go l.cleanupLoop()
	return l
}

// Stop terminates background cleanup.
func (l *Limiter) Stop() {
	select {
	case <-l.stopCh:
	default:
		close(l.stopCh)
	}
}

func shardIndex(addr netip.Addr) uint32 {
	addr = addr.Unmap()
	var h uint32 = 2166136261
	if addr.Is4() {
		b := addr.As4()
		h = (h ^ uint32(b[0])) * 16777619
		h = (h ^ uint32(b[1])) * 16777619
		h = (h ^ uint32(b[2])) * 16777619
		h = (h ^ uint32(b[3])) * 16777619
		return h & (numLimiterShards - 1)
	}
	b := addr.As16()
	for i := 0; i < 16; i += 4 {
		v := uint32(b[i]) | uint32(b[i+1])<<8 | uint32(b[i+2])<<16 | uint32(b[i+3])<<24
		h = (h ^ v) * 16777619
	}
	return h & (numLimiterShards - 1)
}

// CheckAndRecordConnection checks if a new connection from ipStr is allowed.
func (l *Limiter) CheckAndRecordConnection(ipStr string, isWhitelisted bool, cfg *config.Config) (bool, string) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false, "Invalid client IP address"
	}
	return l.CheckAndRecordAddr(addr.Unmap(), isWhitelisted, cfg)
}

// CheckAndRecordAddr is the zero-allocation netip.Addr variant.
func (l *Limiter) CheckAndRecordAddr(addr netip.Addr, isWhitelisted bool, cfg *config.Config) (bool, string) {
	addr = addr.Unmap()
	now := time.Now()

	// Per-IP limits are checked BEFORE the global budget is consumed, so one flooding IP
	// that keeps getting rejected cannot burn the global rate window and starve everyone else.
	shard := &l.shards[shardIndex(addr)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	tracker, ok := shard.trackers[addr]
	if !ok {
		if len(shard.trackers) >= maxEntriesPerShard {
			evictIdleInShard(shard, now.UnixNano()-int64(time.Minute))
		}
		tracker = &IPTracker{}
		shard.trackers[addr] = tracker
	}
	tracker.LastSeenNano = now.UnixNano()

	maxConn := int32(cfg.MaxConnPerExternalIP)
	maxRate := cfg.MaxConnRateExternal
	if isWhitelisted {
		maxConn = int32(cfg.MaxConnPerIP)
		maxRate = cfg.MaxConnRate
	}

	if tracker.ActiveConns >= maxConn {
		return false, "Max concurrent connections exceeded for IP"
	}

	if tracker.ConnWindow.count(now) >= maxRate {
		return false, "Connection rate limit exceeded for IP"
	}

	// Lock order is always shard -> windowMu (no other path takes them in reverse).
	l.windowMu.Lock()
	if atomic.LoadInt64(&l.globalActive) >= int64(cfg.MaxGlobalActive) {
		l.windowMu.Unlock()
		return false, "Global active connection limit exceeded"
	}
	if l.globalWindow.count(now) >= cfg.MaxGlobalConnRate {
		l.windowMu.Unlock()
		return false, "Global connection rate limit exceeded"
	}
	l.globalWindow.add(now)
	atomic.AddInt64(&l.globalActive, 1)
	l.windowMu.Unlock()

	tracker.ConnWindow.add(now)
	tracker.ActiveConns++

	return true, ""
}

// ReleaseConnection decrements active connection counts by IP string.
func (l *Limiter) ReleaseConnection(ipStr string) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return
	}
	l.ReleaseAddr(addr.Unmap())
}

// ReleaseAddr decrements active connection counts by netip.Addr (zero-alloc).
func (l *Limiter) ReleaseAddr(addr netip.Addr) {
	addr = addr.Unmap()
	shard := &l.shards[shardIndex(addr)]
	shard.mu.Lock()
	if tracker, ok := shard.trackers[addr]; ok && tracker.ActiveConns > 0 {
		tracker.ActiveConns--
		atomic.AddInt64(&l.globalActive, -1)
	}
	shard.mu.Unlock()
}

// CheckPacketRate checks packet & bandwidth rate limits during active data exchange.
func (l *Limiter) CheckPacketRate(ipStr string, bytes int, isWhitelisted bool, cfg *config.Config) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return true
	}
	return l.CheckAddrPacketRate(addr.Unmap(), bytes, isWhitelisted, cfg)
}

// CheckAddrPacketRate is the zero-allocation netip.Addr packet/bandwidth rate checker.
func (l *Limiter) CheckAddrPacketRate(addr netip.Addr, bytes int, isWhitelisted bool, cfg *config.Config) bool {
	addr = addr.Unmap()
	now := time.Now()
	nowNano := now.UnixNano()

	shard := &l.shards[shardIndex(addr)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	tracker, ok := shard.trackers[addr]
	if !ok {
		return true
	}
	tracker.LastSeenNano = nowNano

	maxMsgs := cfg.MaxMsgsPerSecExternal
	if isWhitelisted {
		maxMsgs = cfg.MaxMsgsPerSec
	}

	if tracker.MsgWindow.count(now) >= maxMsgs {
		return false
	}
	tracker.MsgWindow.add(now)

	if nowNano-tracker.LastByteReset >= int64(time.Second) {
		tracker.BytesThisSec = 0
		tracker.LastByteReset = nowNano
	}
	tracker.BytesThisSec += int64(bytes)
	if cfg.MaxBytesPerSec > 0 && tracker.BytesThisSec > cfg.MaxBytesPerSec {
		return false
	}
	return true
}

// CheckAddrBandwidth checks only bandwidth limit (used in l4_fast splice mode where chunk reads != game packets).
func (l *Limiter) CheckAddrBandwidth(addr netip.Addr, bytes int64, isWhitelisted bool, cfg *config.Config) bool {
	if isWhitelisted || cfg.MaxBytesPerSec <= 0 {
		return true
	}
	addr = addr.Unmap()
	nowNano := time.Now().UnixNano()

	shard := &l.shards[shardIndex(addr)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	tracker, ok := shard.trackers[addr]
	if !ok {
		return true
	}
	tracker.LastSeenNano = nowNano
	if nowNano-tracker.LastByteReset >= int64(time.Second) {
		tracker.BytesThisSec = 0
		tracker.LastByteReset = nowNano
	}
	tracker.BytesThisSec += bytes
	return tracker.BytesThisSec <= cfg.MaxBytesPerSec
}

// CheckAddrUDPRate enforces per-IP UDP packet & bandwidth limits inside the Go UDP proxy.
func (l *Limiter) CheckAddrUDPRate(addr netip.Addr, bytes int, isWhitelisted bool, cfg *config.Config) bool {
	if isWhitelisted {
		return true
	}
	addr = addr.Unmap()
	now := time.Now()
	nowNano := now.UnixNano()

	shard := &l.shards[shardIndex(addr)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	tracker, ok := shard.trackers[addr]
	if !ok {
		if len(shard.trackers) >= maxEntriesPerShard {
			evictIdleInShard(shard, nowNano-int64(time.Minute))
		}
		tracker = &IPTracker{}
		shard.trackers[addr] = tracker
	}
	tracker.LastSeenNano = nowNano

	maxPPS := cfg.UDPPerIPPPS
	if maxPPS > 0 {
		if tracker.MsgWindow.count(now) >= maxPPS {
			return false
		}
		tracker.MsgWindow.add(now)
	}
	if cfg.UDPPerIPBPS > 0 {
		if nowNano-tracker.LastByteReset >= int64(time.Second) {
			tracker.BytesThisSec = 0
			tracker.LastByteReset = nowNano
		}
		tracker.BytesThisSec += int64(bytes)
		if tracker.BytesThisSec > cfg.UDPPerIPBPS {
			return false
		}
	}
	return true
}

// GlobalActive returns current total active connections.
func (l *Limiter) GlobalActive() int64 {
	return atomic.LoadInt64(&l.globalActive)
}

// ActiveIPCount returns the number of tracked active IPs across all shards.
func (l *Limiter) ActiveIPCount() int {
	count := 0
	for i := range l.shards {
		shard := &l.shards[i]
		shard.mu.Lock()
		for _, t := range shard.trackers {
			if t.ActiveConns > 0 {
				count++
			}
		}
		shard.mu.Unlock()
	}
	return count
}

func evictIdleInShard(shard *limiterShard, cutoffNano int64) {
	evicted := 0
	for ip, t := range shard.trackers {
		if t.ActiveConns == 0 && t.LastSeenNano < cutoffNano {
			delete(shard.trackers, ip)
			evicted++
			if evicted >= 64 {
				return
			}
		}
	}
}

func (l *Limiter) cleanupLoop() {
	ticker := time.NewTicker(l.cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-l.stopCh:
			return
		case <-ticker.C:
			staleCutoff := time.Now().Add(-5 * time.Minute).UnixNano()
			for i := range l.shards {
				shard := &l.shards[i]
				shard.mu.Lock()
				for ip, t := range shard.trackers {
					if t.ActiveConns == 0 && t.LastSeenNano < staleCutoff {
						delete(shard.trackers, ip)
					}
				}
				shard.mu.Unlock()
			}
		}
	}
}
