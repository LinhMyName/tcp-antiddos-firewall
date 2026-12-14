package limiter

import (
	"sync"
	"sync/atomic"
	"time"

	"firewall/pkg/config"
)

// IPTracker maintains real-time statistics for a single IP address.
type IPTracker struct {
	mu            sync.Mutex
	ActiveConns   int
	LastSeen      time.Time
	ConnWindow    rateWindow
	MsgWindow     rateWindow
	BytesThisSec  int64
	LastByteReset time.Time
}

// Limiter manages Layer 2 connection tracking and rate limits.
type Limiter struct {
	mu              sync.RWMutex
	trackers        map[string]*IPTracker
	globalActive    int64
	globalWindow    rateWindow
	windowMu        sync.Mutex
	cleanupInterval time.Duration
}

// New creates a new Limiter.
func New() *Limiter {
	l := &Limiter{
		trackers:        make(map[string]*IPTracker),
		cleanupInterval: 30 * time.Second,
	}

	go l.cleanupLoop()
	return l
}

// CheckAndRecordConnection checks if a new connection from ipStr is allowed.
// If allowed, increments active connection count and records timestamps.
func (l *Limiter) CheckAndRecordConnection(ipStr string, isWhitelisted bool, cfg *config.Config) (bool, string) {
	l.windowMu.Lock()
	if l.GlobalActive() >= int64(cfg.MaxGlobalActive) {
		l.windowMu.Unlock()
		return false, "Global active connection limit exceeded"
	}
	now := time.Now()
	if l.globalWindow.count(now) >= cfg.MaxGlobalConnRate {
		l.windowMu.Unlock()
		return false, "Global connection rate limit exceeded"
	}
	l.globalWindow.add(now)
	// Reserve a global slot before admitting another connection on a different IP.
	atomic.AddInt64(&l.globalActive, 1)
	l.windowMu.Unlock()

	tracker := l.lockTracker(ipStr)
	defer tracker.mu.Unlock()
	now = time.Now()
	tracker.LastSeen = now

	maxConn := cfg.MaxConnPerExternalIP
	maxRate := cfg.MaxConnRateExternal
	if isWhitelisted {
		maxConn = cfg.MaxConnPerIP
		maxRate = cfg.MaxConnRate
	}

	if tracker.ActiveConns >= maxConn {
		atomic.AddInt64(&l.globalActive, -1)
		return false, "Max concurrent connections exceeded for IP"
	}

	if tracker.ConnWindow.count(now) >= maxRate {
		atomic.AddInt64(&l.globalActive, -1)
		return false, "Connection rate limit exceeded for IP"
	}
	tracker.ConnWindow.add(now)
	tracker.ActiveConns++

	return true, ""
}

// ReleaseConnection decrements active connection counts.
func (l *Limiter) ReleaseConnection(ipStr string) {
	l.mu.RLock()
	tracker, ok := l.trackers[ipStr]
	l.mu.RUnlock()

	if ok {
		tracker.mu.Lock()
		if tracker.ActiveConns > 0 {
			tracker.ActiveConns--
			atomic.AddInt64(&l.globalActive, -1)
		}
		tracker.mu.Unlock()
	}
}

// CheckPacketRate checks packet & bandwidth rate limits during active data exchange.
func (l *Limiter) CheckPacketRate(ipStr string, bytes int, isWhitelisted bool, cfg *config.Config) bool {
	l.mu.RLock()
	tracker, ok := l.trackers[ipStr]
	l.mu.RUnlock()
	if !ok {
		return true
	}

	tracker.mu.Lock()
	defer tracker.mu.Unlock()

	now := time.Now()

	maxMsgs := cfg.MaxMsgsPerSecExternal
	if isWhitelisted {
		maxMsgs = cfg.MaxMsgsPerSec
	}

	if tracker.MsgWindow.count(now) >= maxMsgs {
		return false
	}
	tracker.MsgWindow.add(now)

	// Bandwidth check
	if now.Sub(tracker.LastByteReset) >= time.Second {
		tracker.BytesThisSec = 0
		tracker.LastByteReset = now
	}
	tracker.BytesThisSec += int64(bytes)
	if tracker.BytesThisSec > cfg.MaxBytesPerSec {
		return false
	}

	return true
}

type rateWindow struct {
	entries []time.Time
	first   int
}

func (w *rateWindow) count(now time.Time) int {
	cutoff := now.Add(-time.Second)
	for w.first < len(w.entries) && !w.entries[w.first].After(cutoff) {
		w.first++
	}
	return len(w.entries) - w.first
}

func (w *rateWindow) add(now time.Time) {
	if w.first == len(w.entries) || (len(w.entries) == cap(w.entries) && w.first >= len(w.entries)/2) {
		w.entries = w.entries[:copy(w.entries, w.entries[w.first:])]
		w.first = 0
	}
	w.entries = append(w.entries, now)
}

// lockTracker takes the per-IP lock before cleanup can remove that tracker.
func (l *Limiter) lockTracker(ipStr string) *IPTracker {
	l.mu.RLock()
	tracker, ok := l.trackers[ipStr]
	if ok {
		tracker.mu.Lock()
		l.mu.RUnlock()
		return tracker
	}
	l.mu.RUnlock()

	l.mu.Lock()
	defer l.mu.Unlock()
	if tracker, ok = l.trackers[ipStr]; !ok {
		tracker = &IPTracker{}
		l.trackers[ipStr] = tracker
	}
	tracker.mu.Lock()
	return tracker
}

// GlobalActive returns current total active connections.
func (l *Limiter) GlobalActive() int64 {
	return atomic.LoadInt64(&l.globalActive)
}

// ActiveIPCount returns the number of tracked active IPs.
func (l *Limiter) ActiveIPCount() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	count := 0
	for _, t := range l.trackers {
		t.mu.Lock()
		if t.ActiveConns > 0 {
			count++
		}
		t.mu.Unlock()
	}
	return count
}

func (l *Limiter) cleanupLoop() {
	ticker := time.NewTicker(l.cleanupInterval)
	for range ticker.C {
		now := time.Now()
		staleCutoff := now.Add(-5 * time.Minute)

		l.mu.Lock()
		for ip, t := range l.trackers {
			t.mu.Lock()
			if t.ActiveConns == 0 && t.LastSeen.Before(staleCutoff) {
				delete(l.trackers, ip)
			}
			t.mu.Unlock()
		}
		l.mu.Unlock()
	}
}
