package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestGeneratedConfigIsSafeByDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.txt")
	m, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := m.Get()
	if cfg.WeakAdminPass() || len(cfg.WebAdminPass) < 20 {
		t.Errorf("generated config has a weak admin password %q", cfg.WebAdminPass)
	}
	if cfg.WebHost != "127.0.0.1" {
		t.Errorf("web_host = %q, want loopback", cfg.WebHost)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Errorf("config mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestSaveLoadRoundTripKeepsNewSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.txt")
	m, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	want := func(c *Config) {
		c.WebAdminPass = "p#ss word#1"
		c.WebAllowedIPs = "203.0.113.4,10.0.0.0/8"
		c.HTTPChallengeMode = "always"
		c.HTTPChallengeDifficulty = 18
		c.HTTPChallengeTTLSec = 90 * time.Second
		c.HTTPChallengeRPS = 0
		c.HTTPChallengeGlobalRPS = 7
		c.HTTPChallengePaths = "/login,/search"
		c.HTTPChallengeExempt = "/hook"
		c.HTTPMaxRPSPerIP = 9
		c.HTTPMaxConnPerIP = 11
		c.HTTPMaxConnRate = 12
		c.HTTPTLSCertFile = "/c.pem"
		c.HTTPTLSKeyFile = "/k.pem"
		c.AlertWebhookURL = "https://example.com/x?a=b"
		c.AlertTelegramChatID = "-100"
		c.AlertBlockedPerSec = 0
		c.AlertXDPDropPPS = 3
		c.AlertMinIntervalSec = 0
		c.GeoIPRefreshHours = 0
	}
	m.Update(want)
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	m2, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	a, b := *m.Get(), *m2.Get()
	a.GeoIPAllowedCountries, b.GeoIPAllowedCountries = nil, nil
	a.GeoIPBlockedCountries, b.GeoIPBlockedCountries = nil, nil
	type comparable struct {
		Pass, IPs, Mode, Paths, Exempt, Cert, Key, URL, Chat string
		N                                                    [8]int
		D                                                    [3]time.Duration
	}
	pick := func(c Config) comparable {
		return comparable{c.WebAdminPass, c.WebAllowedIPs, c.HTTPChallengeMode, c.HTTPChallengePaths, c.HTTPChallengeExempt,
			c.HTTPTLSCertFile, c.HTTPTLSKeyFile, c.AlertWebhookURL, c.AlertTelegramChatID,
			[8]int{c.HTTPChallengeDifficulty, c.HTTPChallengeRPS, c.HTTPChallengeGlobalRPS, c.HTTPMaxRPSPerIP, c.HTTPMaxConnPerIP, c.HTTPMaxConnRate, c.AlertBlockedPerSec, c.AlertXDPDropPPS},
			[3]time.Duration{c.HTTPChallengeTTLSec, c.AlertMinIntervalSec, c.GeoIPRefreshHours}}
	}
	if pick(a) != pick(b) {
		t.Fatalf("round trip changed settings:\nsaved  %+v\nloaded %+v", pick(a), pick(b))
	}
}

func TestShippedConfigMatchesDefaults(t *testing.T) {
	m := &Manager{path: "../../bin/config.txt"}
	m.snap.Store(&Config{})
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	c, d := m.Get(), DefaultConfig()
	if c.WebHost != d.WebHost || c.HTTPChallengeMode != d.HTTPChallengeMode || c.HTTPMaxRPSPerIP != d.HTTPMaxRPSPerIP ||
		c.HTTPMaxConnPerIP != d.HTTPMaxConnPerIP || c.HTTPMaxConnRate != d.HTTPMaxConnRate ||
		c.HTTPChallengeDifficulty != d.HTTPChallengeDifficulty || c.HTTPChallengeTTLSec != d.HTTPChallengeTTLSec ||
		c.HTTPChallengeRPS != d.HTTPChallengeRPS || c.HTTPChallengeGlobalRPS != d.HTTPChallengeGlobalRPS ||
		c.AlertBlockedPerSec != d.AlertBlockedPerSec || c.AlertXDPDropPPS != d.AlertXDPDropPPS ||
		c.AlertMinIntervalSec != d.AlertMinIntervalSec || c.GeoIPRefreshHours != d.GeoIPRefreshHours ||
		c.HTTPChallengePaths != "" || c.HTTPTLSCertFile != "" || c.AlertWebhookURL != "" || c.WebAllowedIPs != "" {
		t.Fatalf("bin/config.txt differs from DefaultConfig: %+v", c)
	}
}
