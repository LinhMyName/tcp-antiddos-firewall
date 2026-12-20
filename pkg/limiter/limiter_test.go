package limiter

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"firewall/pkg/config"
)

func TestLimiter(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.MaxConnPerExternalIP = 2
	cfg.MaxConnRateExternal = 2

	l := New()

	ip := "203.0.113.195"

	// 1st connection: allowed
	allowed1, _ := l.CheckAndRecordConnection(ip, false, cfg)
	if !allowed1 {
		t.Fatalf("first connection should be allowed")
	}

	// 2nd connection: allowed
	allowed2, _ := l.CheckAndRecordConnection(ip, false, cfg)
	if !allowed2 {
		t.Fatalf("second connection should be allowed")
	}

	// 3rd concurrent connection: rejected
	allowed3, reason := l.CheckAndRecordConnection(ip, false, cfg)
	if allowed3 {
		t.Fatalf("third connection should be rejected due to max conns, got allowed with reason: %s", reason)
	}

	// Release 1 connection
	l.ReleaseConnection(ip)

	// Now active count is 1, but rate limit in same second is 2 (already used 2).
	// So new connection in same second will hit rate limit
	allowed4, _ := l.CheckAndRecordConnection(ip, false, cfg)
	if allowed4 {
		t.Fatalf("fourth connection should be rejected due to rate limit")
	}
}

func TestGlobalWindowRecoversAfterIdle(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.MaxGlobalConnRate = 1
	l := New()
	l.globalWindow.add(time.Now().Add(-2 * time.Second))
	if ok, reason := l.CheckAndRecordConnection("192.0.2.1", false, cfg); !ok {
		t.Fatal(reason)
	}
}

func TestConcurrentGlobalActiveLimit(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.MaxGlobalActive = 1
	cfg.MaxGlobalConnRate = 256
	l := New()
	var admitted atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 128; i++ {
		wg.Go(func() {
			<-start
			if ok, _ := l.CheckAndRecordConnection(fmt.Sprintf("192.0.2.%d", i+1), false, cfg); ok {
				admitted.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if got := admitted.Load(); got != 1 || l.GlobalActive() != 1 {
		t.Fatalf("admitted %d, active %d, want 1", got, l.GlobalActive())
	}
}

func BenchmarkLimiterShardedPacketRate(b *testing.B) {
	cfg := config.DefaultConfig()
	cfg.MaxGlobalActive = 100000
	cfg.MaxGlobalConnRate = 1000000
	cfg.MaxMsgsPerSecExternal = 10000000
	cfg.MaxBytesPerSec = 1 << 40
	l := New()
	defer l.Stop()
	addr := netip.MustParseAddr("198.51.100.7")
	_, _ = l.CheckAndRecordAddr(addr, false, cfg)
	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		l.CheckAddrPacketRate(addr, 128, false, cfg)
	}
}

// A single flooding IP that keeps getting rejected per-IP must not drain the global rate budget.
func TestRejectedIPDoesNotConsumeGlobalBudget(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.MaxConnPerExternalIP = 1000
	cfg.MaxConnRateExternal = 2
	cfg.MaxGlobalConnRate = 5
	cfg.MaxGlobalActive = 1000
	l := New()
	defer l.Stop()

	for i := 0; i < 100; i++ {
		l.CheckAndRecordConnection("198.51.100.1", false, cfg)
	}
	if ok, reason := l.CheckAndRecordConnection("198.51.100.2", false, cfg); !ok {
		t.Fatalf("legit IP starved by attacker's rejected attempts: %s", reason)
	}
}
