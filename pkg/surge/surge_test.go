package surge

import (
	"testing"
	"time"

	"firewall/pkg/config"
)

func TestSurgeBaselineNotPoisonedDuringAttack(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SurgeMultiplier = 3.0
	cfg.SurgeCooldownSec = 10 * time.Second
	cfg.MaxAcceptRateAttack = 5

	s := New()
	s.mu.Lock()
	s.baselineEWMA = 10.0
	s.baselineSamples = 10
	s.mu.Unlock()

	// Simulate sudden flood of 80 connections in 1 second -> MUST trigger CRITICAL (> 5x baseline)
	for i := 0; i < 80; i++ {
		s.RecordConnection(cfg)
	}
	mode := s.CurrentMode()
	if mode != ModeCritical && mode != ModeElevated {
		t.Fatalf("expected ELEVATED/CRITICAL under sudden spike, got %s", mode)
	}

	// Simulate next second transition while still under attack: baselineEWMA MUST stay frozen at 10.0!
	s.lastSecUnix.Store(time.Now().Unix() - 1)
	s.secConns.Store(500)
	s.RecordConnection(cfg)

	s.mu.Lock()
	base := s.baselineEWMA
	s.mu.Unlock()
	if base != 10.0 {
		t.Fatalf("baselineEWMA was poisoned during attack: got %.2f, want 10.0", base)
	}
}
