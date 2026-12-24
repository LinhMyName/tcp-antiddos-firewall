package stats

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxRecentRing  = 200
	maxHistoryRing = 180
)

// AttackEvent represents an attack detection or block event.
type AttackEvent struct {
	Timestamp string `json:"timestamp"`
	TimeUnix  int64  `json:"ts"`
	IP        string `json:"ip"`
	Level     string `json:"level"`
	Signature string `json:"signature"`
	Details   string `json:"details"`
	RouteName string `json:"route_name,omitempty"`
}

// TrafficPoint represents a 1-second telemetry sample for the 180s oscilloscope chart.
type TrafficPoint struct {
	Time        string  `json:"time"`
	TimeUnix    int64   `json:"ts"`
	MbpsIn      float64 `json:"mbps_in"`
	MbpsOut     float64 `json:"mbps_out"`
	PPSIn       int64   `json:"pps_in"`
	PPSOut      int64   `json:"pps_out"`
	Blocked     int64   `json:"blocked"`
	ActiveConns int64   `json:"active_conns"`
}

// SnapshotData holds the full point-in-time telemetry snapshot for the Web Control Plane.
type SnapshotData struct {
	UptimeSec   int64            `json:"uptime_sec"`
	TotalConn   int64            `json:"total_conn"`
	BlockedConn int64            `json:"blocked_conn"`
	BytesIn     int64            `json:"bytes_in"`
	BytesOut    int64            `json:"bytes_out"`
	PacketsIn   int64            `json:"packets_in"`
	PacketsOut  int64            `json:"packets_out"`
	CurMbpsIn   float64          `json:"cur_mbps_in"`
	CurMbpsOut  float64          `json:"cur_mbps_out"`
	CurPPSIn    int64            `json:"cur_pps_in"`
	CurPPSOut   int64            `json:"cur_pps_out"`
	PeakMbpsIn  float64          `json:"peak_mbps_in"`
	PeakPPSIn   int64            `json:"peak_pps_in"`
	History     []TrafficPoint   `json:"history"`
	Events      []AttackEvent    `json:"events"`
	LayerCounts map[string]int64 `json:"layer_counts"`
}

// Collector records metrics, bandwidth time-series, and displays the periodic dashboard
// using fixed-size ring buffers (zero slice shift leaks) and atomic counters.
type Collector struct {
	mu            sync.RWMutex
	startTime     time.Time
	totalConn     int64
	totalBlocked  int64
	totalBytesIn  int64
	totalBytesOut int64
	totalPktsIn   int64
	totalPktsOut  int64

	lastBytesIn  int64
	lastBytesOut int64
	lastPktsIn   int64
	lastPktsOut  int64
	lastBlocked  int64

	curMbpsIn  float64
	curMbpsOut float64
	curPPSIn   int64
	curPPSOut  int64
	peakMbpsIn float64
	peakPPSIn  int64

	// True fixed-capacity ring buffers
	recentRing  [maxRecentRing]AttackEvent
	recentHead  int
	recentCount int

	histRing  [maxHistoryRing]TrafficPoint
	histHead  int
	histCount int

	layerCounts   map[string]int64
	logSec        int64
	logSecCount   int
	logSuppressed int64
}

// New creates a metrics Collector and initializes the 180-second telemetry buffer.
func New() *Collector {
	now := time.Now()
	c := &Collector{
		startTime:   now,
		layerCounts: make(map[string]int64, 32),
	}
	for i := 59; i >= 0; i-- {
		t := now.Add(-time.Duration(i) * time.Second)
		c.pushHistoryLocked(TrafficPoint{
			Time:     t.Format("15:04:05"),
			TimeUnix: t.Unix(),
		})
	}
	return c
}

func (c *Collector) pushHistoryLocked(pt TrafficPoint) {
	c.histRing[c.histHead] = pt
	c.histHead = (c.histHead + 1) % maxHistoryRing
	if c.histCount < maxHistoryRing {
		c.histCount++
	}
}

func (c *Collector) pushRecentLocked(ev AttackEvent) {
	c.recentRing[c.recentHead] = ev
	c.recentHead = (c.recentHead + 1) % maxRecentRing
	if c.recentCount < maxRecentRing {
		c.recentCount++
	}
}

func (c *Collector) copyHistoryLocked() []TrafficPoint {
	out := make([]TrafficPoint, c.histCount)
	start := (c.histHead - c.histCount + maxHistoryRing) % maxHistoryRing
	for i := 0; i < c.histCount; i++ {
		out[i] = c.histRing[(start+i)%maxHistoryRing]
	}
	return out
}

func (c *Collector) copyRecentLocked() []AttackEvent {
	out := make([]AttackEvent, c.recentCount)
	start := (c.recentHead - c.recentCount + maxRecentRing) % maxRecentRing
	for i := 0; i < c.recentCount; i++ {
		out[i] = c.recentRing[(start+i)%maxRecentRing]
	}
	return out
}

// IncTotalConn increments total connection counter.
func (c *Collector) IncTotalConn() {
	atomic.AddInt64(&c.totalConn, 1)
}

// IncBlocked increments blocked attempts counter.
func (c *Collector) IncBlocked() {
	atomic.AddInt64(&c.totalBlocked, 1)
}

// CountLayer counts a defense action that is not a block, such as a browser challenge shown to a visitor.
func (c *Collector) CountLayer(sig string) {
	c.mu.Lock()
	c.layerCounts[sig]++
	c.mu.Unlock()
}

// CurrentMbpsIn returns the inbound bandwidth of the last one-second sample.
func (c *Collector) CurrentMbpsIn() float64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.curMbpsIn
}

// AddTrafficIn records inbound client -> firewall bytes and packets.
func (c *Collector) AddTrafficIn(bytes int64, pkts int64) {
	atomic.AddInt64(&c.totalBytesIn, bytes)
	atomic.AddInt64(&c.totalPktsIn, pkts)
}

// AddTrafficOut records outbound firewall -> client bytes and packets.
func (c *Collector) AddTrafficOut(bytes int64, pkts int64) {
	atomic.AddInt64(&c.totalBytesOut, bytes)
	atomic.AddInt64(&c.totalPktsOut, pkts)
}

// SampleTick computes 1-second bandwidth & packet rates and appends to the 180s ring buffer.
func (c *Collector) SampleTick(activeConns int64) {
	curIn := atomic.LoadInt64(&c.totalBytesIn)
	curOut := atomic.LoadInt64(&c.totalBytesOut)
	curPktsIn := atomic.LoadInt64(&c.totalPktsIn)
	curPktsOut := atomic.LoadInt64(&c.totalPktsOut)
	curBlocked := atomic.LoadInt64(&c.totalBlocked)

	c.mu.Lock()
	defer c.mu.Unlock()

	rxB := max(int64(0), curIn-c.lastBytesIn)
	txB := max(int64(0), curOut-c.lastBytesOut)
	rxP := max(int64(0), curPktsIn-c.lastPktsIn)
	txP := max(int64(0), curPktsOut-c.lastPktsOut)
	drp := max(int64(0), curBlocked-c.lastBlocked)

	c.lastBytesIn = curIn
	c.lastBytesOut = curOut
	c.lastPktsIn = curPktsIn
	c.lastPktsOut = curPktsOut
	c.lastBlocked = curBlocked

	mbpsIn := (float64(rxB) * 8.0) / 1_000_000.0
	mbpsOut := (float64(txB) * 8.0) / 1_000_000.0

	c.curMbpsIn = mbpsIn
	c.curMbpsOut = mbpsOut
	c.curPPSIn = rxP
	c.curPPSOut = txP

	if mbpsIn > c.peakMbpsIn {
		c.peakMbpsIn = mbpsIn
	}
	if rxP > c.peakPPSIn {
		c.peakPPSIn = rxP
	}

	now := time.Now()
	c.pushHistoryLocked(TrafficPoint{
		Time:        now.Format("15:04:05"),
		TimeUnix:    now.Unix(),
		MbpsIn:      mbpsIn,
		MbpsOut:     mbpsOut,
		PPSIn:       rxP,
		PPSOut:      txP,
		Blocked:     drp,
		ActiveConns: activeConns,
	})
}

// RecordAttack logs an attack event to the recent ring buffer and rate-limited console.
func (c *Collector) RecordAttack(ip, threat, sig, reason string) {
	c.IncBlocked()

	now := time.Now()
	sec := now.Unix()

	var shouldPrint bool
	var suppressed int64

	c.mu.Lock()
	c.layerCounts[sig]++
	if sec != c.logSec {
		suppressed = c.logSuppressed
		c.logSec = sec
		c.logSecCount = 1
		c.logSuppressed = 0
		shouldPrint = true
	} else if c.logSecCount < 20 {
		c.logSecCount++
		shouldPrint = true
	} else {
		c.logSuppressed++
	}
	// Under extreme floods (> 20 drops/sec), avoid formatting timestamps for every dropped packet
	if shouldPrint || c.logSuppressed%32 == 1 {
		c.pushRecentLocked(AttackEvent{
			Timestamp: now.Format("15:04:05"),
			TimeUnix:  sec,
			IP:        ip,
			Level:     threat,
			Signature: sig,
			Details:   reason,
		})
	}
	c.mu.Unlock()

	if shouldPrint {
		if suppressed > 0 {
			fmt.Printf("[%s] [ATTACK] %s BLOCKED [%s] %s (%s) (+%d logs suppressed in last sec)\n",
				now.Format("2006-01-02 15:04:05"), ip, threat, sig, reason, suppressed)
		} else {
			fmt.Printf("[%s] [ATTACK] %s BLOCKED [%s] %s (%s)\n",
				now.Format("2006-01-02 15:04:05"), ip, threat, sig, reason)
		}
	}
}

// TotalConn returns total connections seen.
func (c *Collector) TotalConn() int64 {
	return atomic.LoadInt64(&c.totalConn)
}

// TotalBlocked returns total blocked connections.
func (c *Collector) TotalBlocked() int64 {
	return atomic.LoadInt64(&c.totalBlocked)
}

// Snapshot returns a thread-safe snapshot of all telemetry metrics for the Web Control Plane.
func (c *Collector) Snapshot() SnapshotData {
	c.mu.RLock()
	defer c.mu.RUnlock()

	layers := make(map[string]int64, len(c.layerCounts))
	for k, v := range c.layerCounts {
		layers[k] = v
	}

	return SnapshotData{
		UptimeSec:   int64(time.Since(c.startTime).Seconds()),
		TotalConn:   atomic.LoadInt64(&c.totalConn),
		BlockedConn: atomic.LoadInt64(&c.totalBlocked),
		BytesIn:     atomic.LoadInt64(&c.totalBytesIn),
		BytesOut:    atomic.LoadInt64(&c.totalBytesOut),
		PacketsIn:   atomic.LoadInt64(&c.totalPktsIn),
		PacketsOut:  atomic.LoadInt64(&c.totalPktsOut),
		CurMbpsIn:   c.curMbpsIn,
		CurMbpsOut:  c.curMbpsOut,
		CurPPSIn:    c.curPPSIn,
		CurPPSOut:   c.curPPSOut,
		PeakMbpsIn:  c.peakMbpsIn,
		PeakPPSIn:   c.peakPPSIn,
		History:     c.copyHistoryLocked(),
		Events:      c.copyRecentLocked(),
		LayerCounts: layers,
	}
}

// ClearEvents clears recent attack logs.
func (c *Collector) ClearEvents() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.recentCount
	c.recentHead = 0
	c.recentCount = 0
	return n
}

// PrintDashboard outputs the current status dashboard.
func (c *Collector) PrintDashboard(
	activeConns int64,
	maxActive int,
	blockedIPs int,
	blockedSubnets int,
	whitelistCount int,
	blacklistCount int,
	defenseMode string,
	adminRights bool,
	listenAddr string,
	upstreamAddr string,
) {
	uptime := time.Since(c.startTime).Truncate(time.Second)

	adminStr := "YES (Kernel blocking enabled)"
	if !adminRights {
		adminStr = "NO (Kernel blocking disabled - socket level only)"
	}

	fmt.Printf("\n--- FIREWALL STATS [%s MODE] ---\n", defenseMode)
	fmt.Printf("  Uptime:          %s\n", uptime)
	fmt.Printf("  Active Conn:     %d / %d\n", activeConns, maxActive)
	fmt.Printf("  Total Conn:      %d\n", c.TotalConn())
	fmt.Printf("  Total Blocked:   %d\n", c.TotalBlocked())
	fmt.Printf("  Blocked IPs:     %d\n", blockedIPs)
	fmt.Printf("  Blocked Subnets: %d\n", blockedSubnets)
	fmt.Printf("  Whitelist:       %d entries\n", whitelistCount)
	fmt.Printf("  Blacklist:       %d entries\n", blacklistCount)
	fmt.Printf("  Listen Address:  %s\n", listenAddr)
	fmt.Printf("  Game Backend:    %s\n", upstreamAddr)
	fmt.Printf("  Admin Rights:    %s\n", adminStr)

	c.mu.RLock()
	if c.recentCount > 0 {
		fmt.Println("  Recent Attacks:")
		show := min(3, c.recentCount)
		start := (c.recentHead - show + maxRecentRing) % maxRecentRing
		for i := 0; i < show; i++ {
			a := c.recentRing[(start+i)%maxRecentRing]
			fmt.Printf("    * [%s] %s: %s (%s)\n", a.Timestamp, a.IP, a.Signature, a.Details)
		}
	}
	c.mu.RUnlock()
	fmt.Println("--------------------------------")
}
