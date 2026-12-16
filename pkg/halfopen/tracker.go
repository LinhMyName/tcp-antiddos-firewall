package halfopen

import (
	"net/netip"
	"sync"
	"sync/atomic"

	"firewall/pkg/config"
)

const numHalfOpenShards = 64

type halfOpenShard struct {
	mu          sync.Mutex
	perIPActive map[netip.Addr]int
}

// Tracker guards against SYN and half-open connection exhaustion attacks (Layer 3)
// using 64-way sharding to eliminate global mutex contention under flood.
type Tracker struct {
	globalActive int64
	shards       [numHalfOpenShards]halfOpenShard
}

// New creates a sharded half-open connection tracker.
func New() *Tracker {
	t := &Tracker{}
	for i := range t.shards {
		t.shards[i].perIPActive = make(map[netip.Addr]int, 16)
	}
	return t
}

func halfOpenShardIdx(addr netip.Addr) uint32 {
	addr = addr.Unmap()
	var h uint32 = 2166136261
	if addr.Is4() {
		b := addr.As4()
		h = (h ^ uint32(b[0])) * 16777619
		h = (h ^ uint32(b[1])) * 16777619
		h = (h ^ uint32(b[2])) * 16777619
		h = (h ^ uint32(b[3])) * 16777619
		return h & (numHalfOpenShards - 1)
	}
	b := addr.As16()
	for i := 0; i < 16; i += 4 {
		v := uint32(b[i]) | uint32(b[i+1])<<8 | uint32(b[i+2])<<16 | uint32(b[i+3])<<24
		h = (h ^ v) * 16777619
	}
	return h & (numHalfOpenShards - 1)
}

// Acquire registers a new unverified half-open connection by IP string.
func (t *Tracker) Acquire(ipStr string, cfg *config.Config) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	return t.AcquireAddr(addr.Unmap(), cfg)
}

// AcquireAddr is the zero-allocation netip.Addr variant.
func (t *Tracker) AcquireAddr(addr netip.Addr, cfg *config.Config) bool {
	current := atomic.AddInt64(&t.globalActive, 1)
	if current > int64(cfg.MaxGlobalHalfOpen) {
		atomic.AddInt64(&t.globalActive, -1)
		return false
	}

	addr = addr.Unmap()
	shard := &t.shards[halfOpenShardIdx(addr)]
	shard.mu.Lock()
	ipCount := shard.perIPActive[addr]
	if ipCount >= cfg.MaxHalfOpenPerIP {
		shard.mu.Unlock()
		atomic.AddInt64(&t.globalActive, -1)
		return false
	}
	shard.perIPActive[addr] = ipCount + 1
	shard.mu.Unlock()
	return true
}

// Release marks the connection as verified or dropped by IP string.
func (t *Tracker) Release(ipStr string) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return
	}
	t.ReleaseAddr(addr.Unmap())
}

// ReleaseAddr is the zero-allocation netip.Addr variant.
func (t *Tracker) ReleaseAddr(addr netip.Addr) {
	atomic.AddInt64(&t.globalActive, -1)

	addr = addr.Unmap()
	shard := &t.shards[halfOpenShardIdx(addr)]
	shard.mu.Lock()
	if count, ok := shard.perIPActive[addr]; ok {
		if count <= 1 {
			delete(shard.perIPActive, addr)
		} else {
			shard.perIPActive[addr] = count - 1
		}
	}
	shard.mu.Unlock()
}

// GlobalHalfOpen returns current active half-open count.
func (t *Tracker) GlobalHalfOpen() int64 {
	return atomic.LoadInt64(&t.globalActive)
}
