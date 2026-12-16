package surge

import (
	"sync"
	"sync/atomic"
	"time"

	"firewall/pkg/config"
)

// DefenseMode indicates the overall system defense state.
type DefenseMode string

const (
	ModeNormal   DefenseMode = "NORMAL"
	ModeElevated DefenseMode = "ELEVATED"
	ModeCritical DefenseMode = "CRITICAL"
)

const (
	modeCodeNormal   int32 = 0
	modeCodeElevated int32 = 1
	modeCodeCritical int32 = 2
)

func codeToMode(c int32) DefenseMode {
	switch c {
	case modeCodeElevated:
		return ModeElevated
	case modeCodeCritical:
		return ModeCritical
	default:
		return ModeNormal
	}
}

func modeToCode(m DefenseMode) int32 {
	switch m {
	case ModeElevated:
		return modeCodeElevated
	case ModeCritical:
		return modeCodeCritical
	default:
		return modeCodeNormal
	}
}

// SurgeDetector manages adaptive throttling and surge protection (Layer 8).
// Uses atomic hot-path counters and freezes EWMA baseline during active attacks
// so prolonged floods cannot poison the baseline back to NORMAL.
type SurgeDetector struct {
	modeCode       atomic.Int32
	modeUntilNanos atomic.Int64
	secConns       atomic.Int64
	lastSecUnix    atomic.Int64

	mu              sync.Mutex
	baselineEWMA    float64
	baselineSamples int
	attackTokens    float64
	lastTokenRefill time.Time
}

// New creates a SurgeDetector.
func New() *SurgeDetector {
	now := time.Now()
	s := &SurgeDetector{
		baselineEWMA:    10.0,
		lastTokenRefill: now,
	}
	s.lastSecUnix.Store(now.Unix())
	return s
}

// RecordConnection records an arrival, updates EWMA baseline (frozen while under attack),
// and checks for both per-second and mid-second sudden bursts.
func (s *SurgeDetector) RecordConnection(cfg *config.Config) DefenseMode {
	now := time.Now()
	nowSec := now.Unix()
	nowNano := now.UnixNano()

	count := s.secConns.Add(1)
	prevSec := s.lastSecUnix.Load()

	// Fast path within the same second: only check mid-second emergency trigger
	if nowSec == prevSec {
		curCode := s.modeCode.Load()
		if curCode != modeCodeNormal && nowNano > s.modeUntilNanos.Load() {
			s.modeCode.CompareAndSwap(curCode, modeCodeNormal)
			curCode = s.modeCode.Load()
		}
		// Mid-second spike check: react immediately without waiting up to 999ms
		if curCode != modeCodeCritical && count > 25 && (count&15) == 0 {
			s.evaluateMidSecond(float64(count), nowNano, cfg)
		}
		return codeToMode(s.modeCode.Load())
	}

	// Second boundary transition (at most once per second under mutex)
	s.mu.Lock()
	defer s.mu.Unlock()

	if nowSec > s.lastSecUnix.Load() {
		finishedCount := s.secConns.Swap(1) - 1
		if finishedCount < 0 {
			finishedCount = 0
		}
		s.lastSecUnix.Store(nowSec)

		curCode := s.modeCode.Load()
		if curCode != modeCodeNormal && nowNano > s.modeUntilNanos.Load() {
			curCode = modeCodeNormal
			s.modeCode.Store(modeCodeNormal)
		}

		currentRate := float64(finishedCount)
		// Only update baseline during NORMAL operation so an ongoing flood cannot poison baselineEWMA.
		if curCode == modeCodeNormal && finishedCount > 0 {
			const alpha = 0.2
			if s.baselineSamples == 0 {
				s.baselineEWMA = currentRate
			} else {
				s.baselineEWMA = alpha*currentRate + (1.0-alpha)*s.baselineEWMA
			}
			if s.baselineSamples < 60 {
				s.baselineSamples++
			}
		}

		s.evaluateRateLocked(currentRate, nowNano, cfg)
	}

	return codeToMode(s.modeCode.Load())
}

func (s *SurgeDetector) evaluateMidSecond(currentRate float64, nowNano int64, cfg *config.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evaluateRateLocked(currentRate, nowNano, cfg)
}

func (s *SurgeDetector) evaluateRateLocked(currentRate float64, nowNano int64, cfg *config.Config) {
	base := s.baselineEWMA
	if base < 5.0 {
		base = 5.0
	}
	if currentRate >= base*cfg.SurgeMultiplier {
		target := modeCodeElevated
		if currentRate >= base*(cfg.SurgeMultiplier+2.0) {
			target = modeCodeCritical
		}
		if target >= s.modeCode.Load() {
			s.modeCode.Store(target)
		}
		until := nowNano + cfg.SurgeCooldownSec.Nanoseconds()
		if until > s.modeUntilNanos.Load() {
			s.modeUntilNanos.Store(until)
		}
	}
}

// EscalateElevated bumps the detector to at least ELEVATED mode for duration
// (used by cluster detector instead of hard-locking out all external players).
func (s *SurgeDetector) EscalateElevated(duration time.Duration) {
	if duration <= 0 {
		duration = 15 * time.Second
	}
	nowNano := time.Now().UnixNano()
	until := nowNano + duration.Nanoseconds()
	if s.modeCode.Load() == modeCodeNormal {
		s.modeCode.CompareAndSwap(modeCodeNormal, modeCodeElevated)
	}
	for {
		cur := s.modeUntilNanos.Load()
		if cur >= until {
			break
		}
		if s.modeUntilNanos.CompareAndSwap(cur, until) {
			break
		}
	}
}

// AllowExternalConnection checks if external non-whitelisted connections can be accepted in current mode.
func (s *SurgeDetector) AllowExternalConnection(cfg *config.Config) bool {
	code := s.modeCode.Load()
	if code == modeCodeNormal {
		return true
	}

	now := time.Now()
	if now.UnixNano() > s.modeUntilNanos.Load() {
		s.modeCode.CompareAndSwap(code, modeCodeNormal)
		return true
	}

	if code == modeCodeCritical {
		return false
	}

	// ModeElevated: token bucket throttled at MaxAcceptRateAttack
	s.mu.Lock()
	defer s.mu.Unlock()

	elapsed := now.Sub(s.lastTokenRefill).Seconds()
	capacity := float64(cfg.MaxAcceptRateAttack)
	if capacity < 1 {
		capacity = 1
	}
	if elapsed > 0 {
		s.attackTokens = min(capacity, s.attackTokens+elapsed*capacity)
		s.lastTokenRefill = now
	}
	if s.attackTokens >= 1 {
		s.attackTokens--
		return true
	}
	return false
}

// CurrentMode returns active defense mode (lock-free).
func (s *SurgeDetector) CurrentMode() DefenseMode {
	code := s.modeCode.Load()
	if code != modeCodeNormal && time.Now().UnixNano() > s.modeUntilNanos.Load() {
		s.modeCode.CompareAndSwap(code, modeCodeNormal)
		return ModeNormal
	}
	return codeToMode(code)
}

// SetMode manually triggers a defense mode.
func (s *SurgeDetector) SetMode(mode DefenseMode, duration time.Duration) {
	s.modeCode.Store(modeToCode(mode))
	s.modeUntilNanos.Store(time.Now().Add(duration).UnixNano())
}
