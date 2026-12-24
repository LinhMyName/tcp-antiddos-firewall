package config

import (
	"bufio"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config represents all configuration options for the Anti-DDoS Firewall.
// Treat snapshots returned by Manager.Get() as immutable.
type Config struct {
	// Network binding
	FirewallHost string
	FirewallPort int
	BackendHost  string
	BackendPort  int

	// Web Control Plane & Observability Dashboard
	WebEnabled      bool
	WebHost         string
	WebPort         int
	WebPublicDomain string
	WebAdminPass    string
	// WebAllowedIPs lists IPs/CIDRs that may reach the control plane (empty = any; loopback always may).
	WebAllowedIPs string

	// HTTP flood defense, applied to routes whose protocol is HTTP or HTTPS
	HTTPChallengeMode       string // "auto" (suspicious clients, listed paths, floods), "always", "off"
	HTTPChallengeDifficulty int    // leading zero bits a browser must find
	HTTPChallengeTTLSec     time.Duration
	HTTPChallengeRPS        int    // auto: per-IP requests/sec that trigger a challenge (0 = off)
	HTTPChallengeGlobalRPS  int    // auto: uncleared requests/sec per route that challenge everyone (0 = off)
	HTTPChallengePaths      string // comma-separated path prefixes that always need a challenge
	HTTPChallengeExempt     string // comma-separated path prefixes never challenged (webhooks, APIs)
	HTTPMaxRPSPerIP         int    // hard per-IP requests/sec limit, answered with 429 (0 = off)
	HTTPMaxConnPerIP        int
	HTTPMaxConnRate         int
	HTTPTLSCertFile         string
	HTTPTLSKeyFile          string

	// Attack notifications
	AlertWebhookURL     string // Discord, Slack, Telegram or any JSON endpoint
	AlertTelegramChatID string
	AlertBlockedPerSec  int // 0 = off
	AlertXDPDropPPS     int // 0 = off
	AlertMinIntervalSec time.Duration

	// PROXY Protocol (Real Client IP forwarding: "off", "v1", "v2")
	ProxyProtocol string

	// Defense Layer ON/OFF Toggles (Real-time switchable from Web UI & config.txt)
	LayerTCPAmpEnabled    bool
	LayerUDPShieldEnabled bool
	LayerSignatureEnabled bool
	LayerHalfOpenEnabled  bool
	LayerSlowlorisEnabled bool
	LayerSubnetEnabled    bool
	LayerSurgeEnabled     bool
	LockdownWhitelistOnly bool

	// TCP Amplification / Reflection / SYNPROXY Shield (XDP / Kernel)
	TCPAmpSynLimitPerSec  int
	TCPAmpSynAckGlobalPPS int
	TCPAmpRstGlobalPPS    int
	XDPSynProxyEnabled    bool
	XDPGeoIPEnforce       bool
	ICMPGlobalPPS         int

	// UDP Multi-Layer Shield & Reverse Proxy Tuning (XDP / Kernel / Userspace)
	UDPDropFragments     bool
	UDPBlockAmplifiers   bool
	UDPDefaultPolicy     string // "drop", "ratelimit", "pass"
	UDPGlobalPPS         int
	UDPPerIPPPS          int
	UDPPerIPBPS          int64
	UDPPortLimits        string // e.g. "27015:5000,19132:3000,1900:0"
	UDPMinPayloadBytes   int
	UDPMaxPayloadBytes   int
	UDPSessionTimeoutSec time.Duration
	UDPCookieChallenge   bool

	// Connection limits per IP (Whitelisted)
	MaxConnPerIP int
	MaxConnRate  int

	// Connection limits per IP (External / Non-whitelisted)
	MaxConnPerExternalIP  int
	MaxConnRateExternal   int
	MaxMsgsPerSecExternal int

	// Global limits
	MaxGlobalConnRate int
	MaxGlobalActive   int
	MaxBytesPerSec    int64
	MaxMsgsPerSec     int

	// Blocking & Penalties
	PenaltyThreshold      int
	AutoBlacklistOffenses int
	BlockDuration1        time.Duration
	BlockDuration2        time.Duration
	BlockDuration3        time.Duration
	BlockDuration4        time.Duration

	// SYN / Half-open flood defense
	MaxHalfOpenPerIP   int
	MaxGlobalHalfOpen  int
	HalfOpenTimeoutSec time.Duration

	// Slowloris defense
	SlowlorisTimeoutSec time.Duration
	SlowlorisMinBytes   int64
	// IdleTimeoutSec closes a proxied TCP connection after both directions are silent this long (0 = off).
	IdleTimeoutSec time.Duration

	// Distributed & Subnet detection
	SubnetBlockThreshold24 int
	SubnetBlockThreshold16 int
	ClusterDetectMinIPs    int
	ClusterDetectWindowSec time.Duration

	// Surge protection
	SurgeMultiplier     float64
	SurgeCooldownSec    time.Duration
	MaxAcceptRateAttack int

	// Kernel blocking
	KernelBlockEnabled     bool
	KernelBlockMinLevel    int
	KernelRuleCleanupHours int

	// GeoIP & International Traffic Control
	GeoIPEnabled          bool
	GeoIPDirection        string        // "both", "in", "out"
	GeoIPAllowedCountries []string      // e.g., ["VN"] or ["VN", "SG", "JP"]
	GeoIPBlockedCountries []string      // e.g., ["CN", "RU"]
	GeoIPKernelEnforce    bool          // Enforce GeoIP at OS kernel / XDP level
	GeoIPDataDir          string        // Directory for country CIDR zone files
	GeoIPRefreshHours     time.Duration // Re-download zone files older than this (0 = never)

	// Reload & Stats
	WhitelistReloadSec time.Duration
	StatsIntervalSec   time.Duration

	// File paths
	ConfigFile    string
	WhitelistFile string
	BlacklistFile string
}

// DefaultConfig returns hardened defaults for v4.2.0.
func DefaultConfig() *Config {
	return &Config{
		FirewallHost:            "0.0.0.0",
		FirewallPort:            9999,
		BackendHost:             "127.0.0.1",
		BackendPort:             14445,
		WebEnabled:              true,
		WebHost:                 "127.0.0.1",
		WebPort:                 8080,
		WebPublicDomain:         "",
		WebAdminPass:            "admin",
		ProxyProtocol:           "off",
		LayerTCPAmpEnabled:      true,
		LayerUDPShieldEnabled:   true,
		LayerSignatureEnabled:   true,
		LayerHalfOpenEnabled:    true,
		LayerSlowlorisEnabled:   true,
		LayerSubnetEnabled:      true,
		LayerSurgeEnabled:       true,
		LockdownWhitelistOnly:   false,
		TCPAmpSynLimitPerSec:    1000,
		TCPAmpSynAckGlobalPPS:   500,
		TCPAmpRstGlobalPPS:      500,
		XDPSynProxyEnabled:      true,
		XDPGeoIPEnforce:         true,
		ICMPGlobalPPS:           50,
		UDPDropFragments:        true,
		UDPBlockAmplifiers:      true,
		UDPDefaultPolicy:        "ratelimit",
		UDPGlobalPPS:            5000,
		UDPPerIPPPS:             300,
		UDPPerIPBPS:             2 * 1024 * 1024, // 2 MB/s per source IP
		UDPPortLimits:           "",
		UDPMinPayloadBytes:      1,
		UDPMaxPayloadBytes:      1472,
		UDPSessionTimeoutSec:    30 * time.Second,
		UDPCookieChallenge:      false,
		MaxConnPerIP:            200,
		MaxConnRate:             100,
		MaxConnPerExternalIP:    5,
		MaxConnRateExternal:     3,
		MaxMsgsPerSecExternal:   50,
		MaxGlobalConnRate:       500,
		MaxGlobalActive:         2000,
		MaxBytesPerSec:          10 * 1024 * 1024, // 10 MB/s
		MaxMsgsPerSec:           500,
		PenaltyThreshold:        150,
		AutoBlacklistOffenses:   3,
		BlockDuration1:          30 * time.Second,
		BlockDuration2:          120 * time.Second,
		BlockDuration3:          600 * time.Second,
		BlockDuration4:          86400 * time.Second,
		MaxHalfOpenPerIP:        10,
		MaxGlobalHalfOpen:       200,
		HalfOpenTimeoutSec:      3 * time.Second,
		SlowlorisTimeoutSec:     8 * time.Second,
		SlowlorisMinBytes:       100,
		IdleTimeoutSec:          600 * time.Second,
		SubnetBlockThreshold24:  3,
		SubnetBlockThreshold16:  2,
		ClusterDetectMinIPs:     60,
		ClusterDetectWindowSec:  5 * time.Second,
		SurgeMultiplier:         3.0,
		SurgeCooldownSec:        30 * time.Second,
		MaxAcceptRateAttack:     50,
		KernelBlockEnabled:      true,
		KernelBlockMinLevel:     3,
		KernelRuleCleanupHours:  24,
		GeoIPEnabled:            false,
		GeoIPDirection:          "both",
		GeoIPAllowedCountries:   []string{"VN"},
		GeoIPBlockedCountries:   nil,
		GeoIPKernelEnforce:      false,
		GeoIPDataDir:            "geoip",
		WhitelistReloadSec:      60 * time.Second,
		StatsIntervalSec:        5 * time.Second,
		WebAllowedIPs:           "",
		HTTPChallengeMode:       "auto",
		HTTPChallengeDifficulty: 16,
		HTTPChallengeTTLSec:     time.Hour,
		HTTPChallengeRPS:        20,
		HTTPChallengeGlobalRPS:  200,
		HTTPChallengePaths:      "",
		HTTPChallengeExempt:     "",
		HTTPMaxRPSPerIP:         50,
		HTTPMaxConnPerIP:        32,
		HTTPMaxConnRate:         20,
		HTTPTLSCertFile:         "",
		HTTPTLSKeyFile:          "",
		AlertWebhookURL:         "",
		AlertTelegramChatID:     "",
		AlertBlockedPerSec:      100,
		AlertXDPDropPPS:         2000,
		AlertMinIntervalSec:     5 * time.Minute,
		GeoIPRefreshHours:       168 * time.Hour,
		ConfigFile:              "config.txt",
		WhitelistFile:           "whitelist.txt",
		BlacklistFile:           "blacklist.txt",
	}
}

func cloneConfig(src *Config) *Config {
	cp := *src
	if src.GeoIPAllowedCountries != nil {
		cp.GeoIPAllowedCountries = append([]string(nil), src.GeoIPAllowedCountries...)
	}
	if src.GeoIPBlockedCountries != nil {
		cp.GeoIPBlockedCountries = append([]string(nil), src.GeoIPBlockedCountries...)
	}
	return &cp
}

// Manager manages dynamic config loading with lock-free atomic snapshot reads.
type Manager struct {
	mu      sync.Mutex
	snap    atomic.Pointer[Config]
	path    string
	lastMod time.Time
}

// NewManager creates a new config manager.
func NewManager(path string) (*Manager, error) {
	def := DefaultConfig()
	def.ConfigFile = path
	m := &Manager{
		path: path,
	}
	m.snap.Store(def)
	if err := m.Load(); err != nil {
		if os.IsNotExist(err) {
			// Never create a config that carries a publicly known admin password.
			m.Update(func(c *Config) { c.WebAdminPass = rand.Text() })
			if err := m.SaveDefault(path); err != nil {
				return nil, err
			}
			if err := m.Load(); err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}
	return m, nil
}

// Get returns the current active immutable configuration snapshot with zero locks and zero allocations.
func (m *Manager) Get() *Config {
	return m.snap.Load()
}

// Update applies a mutation function to a cloned config and atomically publishes it.
func (m *Manager) Update(fn func(*Config)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := cloneConfig(m.snap.Load())
	fn(next)
	m.snap.Store(next)
}

func parseBool(val string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	return v == "true" || v == "1" || v == "yes" || v == "on"
}

// stripComment removes a trailing "# comment". A '#' inside a value (such as a password) is kept.
func stripComment(line string) string {
	for i := 1; i < len(line); i++ {
		if line[i] == '#' && (line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return line
}

// NormalizeChallengeMode maps a config value to "auto", "always" or "off".
func NormalizeChallengeMode(val string) string {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "always", "on", "true", "1":
		return "always"
	case "off", "false", "0", "none":
		return "off"
	default:
		return "auto"
	}
}

func normalizeUDPPolicy(val string) string {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "drop", "block", "deny":
		return "drop"
	case "pass", "allow", "off":
		return "pass"
	default:
		return "ratelimit"
	}
}

// Load reads and parses the config file.
func (m *Manager) Load() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	info, err := os.Stat(m.path)
	if err != nil {
		return err
	}
	if info.ModTime().Equal(m.lastMod) {
		return nil
	}

	file, err := os.Open(m.path)
	if err != nil {
		return err
	}
	defer file.Close()

	newCfg := cloneConfig(m.snap.Load())
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		line = stripComment(line)
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])

		switch key {
		case "firewall_host":
			newCfg.FirewallHost = val
		case "firewall_port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 {
				newCfg.FirewallPort = p
			}
		case "backend_host":
			newCfg.BackendHost = val
		case "backend_port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 {
				newCfg.BackendPort = p
			}
		case "web_enabled":
			newCfg.WebEnabled = parseBool(val)
		case "web_host":
			if val != "" {
				newCfg.WebHost = val
			}
		case "web_port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 {
				newCfg.WebPort = p
			}
		case "web_public_domain":
			newCfg.WebPublicDomain = val
		case "web_admin_pass":
			if val != "" {
				newCfg.WebAdminPass = val
			}
		case "web_allowed_ips":
			newCfg.WebAllowedIPs = val
		case "http_challenge_mode":
			newCfg.HTTPChallengeMode = NormalizeChallengeMode(val)
		case "http_challenge_difficulty":
			if n, err := strconv.Atoi(val); err == nil && n >= 1 {
				newCfg.HTTPChallengeDifficulty = n
			}
		case "http_challenge_ttl_sec":
			if n, err := strconv.Atoi(val); err == nil && n >= 1 {
				newCfg.HTTPChallengeTTLSec = time.Duration(n) * time.Second
			}
		case "http_challenge_rps":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.HTTPChallengeRPS = n
			}
		case "http_challenge_global_rps":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.HTTPChallengeGlobalRPS = n
			}
		case "http_challenge_paths":
			newCfg.HTTPChallengePaths = val
		case "http_challenge_exempt_paths":
			newCfg.HTTPChallengeExempt = val
		case "http_max_rps_per_ip":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.HTTPMaxRPSPerIP = n
			}
		case "http_max_conn_per_ip":
			if n, err := strconv.Atoi(val); err == nil && n >= 1 {
				newCfg.HTTPMaxConnPerIP = n
			}
		case "http_max_conn_rate":
			if n, err := strconv.Atoi(val); err == nil && n >= 1 {
				newCfg.HTTPMaxConnRate = n
			}
		case "http_tls_cert_file":
			newCfg.HTTPTLSCertFile = val
		case "http_tls_key_file":
			newCfg.HTTPTLSKeyFile = val
		case "alert_webhook_url":
			newCfg.AlertWebhookURL = val
		case "alert_telegram_chat_id":
			newCfg.AlertTelegramChatID = val
		case "alert_blocked_per_sec":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.AlertBlockedPerSec = n
			}
		case "alert_xdp_drop_pps":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.AlertXDPDropPPS = n
			}
		case "alert_min_interval_sec":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.AlertMinIntervalSec = time.Duration(n) * time.Second
			}
		case "geoip_refresh_hours":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.GeoIPRefreshHours = time.Duration(n) * time.Hour
			}
		case "proxy_protocol":
			valLower := strings.ToLower(val)
			if valLower == "v1" || valLower == "1" {
				newCfg.ProxyProtocol = "v1"
			} else if valLower == "v2" || valLower == "2" {
				newCfg.ProxyProtocol = "v2"
			} else {
				newCfg.ProxyProtocol = "off"
			}
		case "layer_tcpamp_enabled":
			newCfg.LayerTCPAmpEnabled = parseBool(val)
		case "layer_udp_shield_enabled":
			newCfg.LayerUDPShieldEnabled = parseBool(val)
		case "tcpamp_syn_limit_per_sec":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.TCPAmpSynLimitPerSec = n
			}
		case "tcpamp_synack_global_pps":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.TCPAmpSynAckGlobalPPS = n
			}
		case "tcpamp_rst_global_pps":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.TCPAmpRstGlobalPPS = n
			}
		case "xdp_synproxy_enabled":
			newCfg.XDPSynProxyEnabled = parseBool(val)
		case "xdp_geoip_enforce":
			newCfg.XDPGeoIPEnforce = parseBool(val)
		case "icmp_global_pps":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.ICMPGlobalPPS = n
			}
		case "udp_drop_fragments":
			newCfg.UDPDropFragments = parseBool(val)
		case "udp_block_amplifiers":
			newCfg.UDPBlockAmplifiers = parseBool(val)
		case "udp_default_policy":
			newCfg.UDPDefaultPolicy = normalizeUDPPolicy(val)
		case "udp_global_pps":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.UDPGlobalPPS = n
			}
		case "udp_per_ip_pps":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.UDPPerIPPPS = n
			}
		case "udp_per_ip_bps":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil && n >= 0 {
				newCfg.UDPPerIPBPS = n
			}
		case "udp_port_limits":
			newCfg.UDPPortLimits = val
		case "udp_min_payload_bytes":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.UDPMinPayloadBytes = n
			}
		case "udp_max_payload_bytes":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				newCfg.UDPMaxPayloadBytes = n
			}
		case "udp_session_timeout_sec":
			if s, err := strconv.Atoi(val); err == nil && s > 0 {
				newCfg.UDPSessionTimeoutSec = time.Duration(s) * time.Second
			}
		case "udp_cookie_challenge":
			newCfg.UDPCookieChallenge = parseBool(val)
		case "layer_signature_enabled":
			newCfg.LayerSignatureEnabled = parseBool(val)
		case "layer_halfopen_enabled":
			newCfg.LayerHalfOpenEnabled = parseBool(val)
		case "layer_slowloris_enabled":
			newCfg.LayerSlowlorisEnabled = parseBool(val)
		case "layer_subnet_enabled":
			newCfg.LayerSubnetEnabled = parseBool(val)
		case "layer_surge_enabled":
			newCfg.LayerSurgeEnabled = parseBool(val)
		case "lockdown_whitelist_only":
			newCfg.LockdownWhitelistOnly = parseBool(val)
		case "max_conn_per_ip":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxConnPerIP = n
			}
		case "max_conn_rate":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxConnRate = n
			}
		case "max_conn_per_external_ip":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxConnPerExternalIP = n
			}
		case "max_conn_rate_external":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxConnRateExternal = n
			}
		case "max_msgs_per_sec_external":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxMsgsPerSecExternal = n
			}
		case "max_global_conn_rate":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxGlobalConnRate = n
			}
		case "max_global_active":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxGlobalActive = n
			}
		case "max_bytes_per_sec":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				newCfg.MaxBytesPerSec = n
			}
		case "max_msgs_per_sec":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxMsgsPerSec = n
			}
		case "penalty_threshold":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.PenaltyThreshold = n
			}
		case "auto_blacklist_offenses":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.AutoBlacklistOffenses = n
			}
		case "block_duration_1":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.BlockDuration1 = time.Duration(s) * time.Second
			}
		case "block_duration_2":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.BlockDuration2 = time.Duration(s) * time.Second
			}
		case "block_duration_3":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.BlockDuration3 = time.Duration(s) * time.Second
			}
		case "block_duration_4":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.BlockDuration4 = time.Duration(s) * time.Second
			}
		case "max_halfopen_per_ip":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxHalfOpenPerIP = n
			}
		case "max_global_halfopen":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxGlobalHalfOpen = n
			}
		case "halfopen_timeout_sec":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.HalfOpenTimeoutSec = time.Duration(s) * time.Second
			}
		case "slowloris_timeout_sec":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.SlowlorisTimeoutSec = time.Duration(s) * time.Second
			}
		case "idle_timeout_sec":
			if s, err := strconv.Atoi(val); err == nil && s >= 0 {
				newCfg.IdleTimeoutSec = time.Duration(s) * time.Second
			}
		case "slowloris_min_bytes":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				newCfg.SlowlorisMinBytes = n
			}
		case "subnet_block_threshold_24":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.SubnetBlockThreshold24 = n
			}
		case "subnet_block_threshold_16":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.SubnetBlockThreshold16 = n
			}
		case "cluster_detect_min_ips":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.ClusterDetectMinIPs = n
			}
		case "cluster_detect_window_sec":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.ClusterDetectWindowSec = time.Duration(s) * time.Second
			}
		case "surge_multiplier":
			if f, err := strconv.ParseFloat(val, 64); err == nil {
				newCfg.SurgeMultiplier = f
			}
		case "surge_cooldown_sec":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.SurgeCooldownSec = time.Duration(s) * time.Second
			}
		case "max_accept_rate_attack":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.MaxAcceptRateAttack = n
			}
		case "kernel_block_enabled":
			newCfg.KernelBlockEnabled = parseBool(val)
		case "kernel_block_min_level":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.KernelBlockMinLevel = n
			}
		case "kernel_rule_cleanup_hours":
			if n, err := strconv.Atoi(val); err == nil {
				newCfg.KernelRuleCleanupHours = n
			}
		case "whitelist_reload_sec":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.WhitelistReloadSec = time.Duration(s) * time.Second
			}
		case "stats_interval_sec":
			if s, err := strconv.Atoi(val); err == nil {
				newCfg.StatsIntervalSec = time.Duration(s) * time.Second
			}
		case "whitelist_file":
			newCfg.WhitelistFile = val
		case "blacklist_file":
			newCfg.BlacklistFile = val
		case "geoip_enabled":
			newCfg.GeoIPEnabled = parseBool(val)
		case "geoip_direction":
			newCfg.GeoIPDirection = strings.ToLower(val)
		case "geoip_allowed_countries", "allowed_countries":
			if val == "" || strings.EqualFold(val, "all") || strings.EqualFold(val, "off") {
				newCfg.GeoIPAllowedCountries = nil
			} else {
				parts := strings.Split(val, ",")
				var list []string
				for _, p := range parts {
					cc := strings.ToUpper(strings.TrimSpace(p))
					if cc != "" {
						list = append(list, cc)
					}
				}
				newCfg.GeoIPAllowedCountries = list
			}
		case "geoip_blocked_countries", "blocked_countries":
			if val == "" || strings.EqualFold(val, "none") || strings.EqualFold(val, "off") {
				newCfg.GeoIPBlockedCountries = nil
			} else {
				parts := strings.Split(val, ",")
				var list []string
				for _, p := range parts {
					cc := strings.ToUpper(strings.TrimSpace(p))
					if cc != "" {
						list = append(list, cc)
					}
				}
				newCfg.GeoIPBlockedCountries = list
			}
		case "geoip_kernel_enforce":
			newCfg.GeoIPKernelEnforce = parseBool(val)
		case "geoip_data_dir":
			if val != "" {
				newCfg.GeoIPDataDir = val
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}
	m.snap.Store(newCfg)
	m.lastMod = info.ModTime()
	return nil
}

// Save writes the current active configuration to disk.
func (m *Manager) Save() error {
	m.mu.Lock()
	cfg := m.snap.Load()
	path := m.path
	m.mu.Unlock()

	allowed := strings.Join(cfg.GeoIPAllowedCountries, ",")
	blocked := strings.Join(cfg.GeoIPBlockedCountries, ",")

	content := fmt.Sprintf(`# Anti-DDoS High-Performance Firewall v4.2.0
# Cross-Platform TCP/UDP Reverse Proxy, Lock-Free XDP Shield & Cyber Control Plane

# ============================================================
# NETWORK & BINDING CONFIGURATION (Primary Endpoint)
# ============================================================
firewall_host=%s
firewall_port=%d
backend_host=%s
backend_port=%d

# ============================================================
# WEB CONTROL PLANE & OBSERVABILITY DASHBOARD
# ============================================================
web_enabled=%v
web_host=%s
web_port=%d
web_public_domain=%s
web_admin_pass=%s
web_allowed_ips=%s

# ============================================================
# HTTP FLOOD SHIELD (chi ap dung cho route HTTP / HTTPS)
# ============================================================
http_challenge_mode=%s
http_challenge_difficulty=%d
http_challenge_ttl_sec=%d
http_challenge_rps=%d
http_challenge_global_rps=%d
http_challenge_paths=%s
http_challenge_exempt_paths=%s
http_max_rps_per_ip=%d
http_max_conn_per_ip=%d
http_max_conn_rate=%d
http_tls_cert_file=%s
http_tls_key_file=%s

# ============================================================
# ALERTS (Discord / Slack / Telegram / JSON webhook)
# ============================================================
alert_webhook_url=%s
alert_telegram_chat_id=%s
alert_blocked_per_sec=%d
alert_xdp_drop_pps=%d
alert_min_interval_sec=%d

# ============================================================
# PROXY PROTOCOL (Day IP that cua Client ve Backend Server)
# ============================================================
# off: Tat (mac dinh) | v1: Text header | v2: Binary header (TCP + UDP)
proxy_protocol=%s

# ============================================================
# DEFENSE LAYER SWITCHES (ON / OFF Real-time Toggles)
# ============================================================
layer_tcpamp_enabled=%v
layer_udp_shield_enabled=%v
layer_signature_enabled=%v
layer_halfopen_enabled=%v
layer_slowloris_enabled=%v
layer_subnet_enabled=%v
layer_surge_enabled=%v
lockdown_whitelist_only=%v

# ============================================================
# TCP AMPLIFICATION, SYN FINGERPRINT & ICMP SHIELD (XDP / Kernel)
# ============================================================
tcpamp_syn_limit_per_sec=%d
tcpamp_synack_global_pps=%d
tcpamp_rst_global_pps=%d
xdp_synproxy_enabled=%v
xdp_geoip_enforce=%v
icmp_global_pps=%d

# ============================================================
# UDP MULTI-LAYER SHIELD & REVERSE PROXY (XDP / Kernel / Go)
# ============================================================
udp_drop_fragments=%v
udp_block_amplifiers=%v
udp_default_policy=%s
udp_global_pps=%d
udp_per_ip_pps=%d
udp_per_ip_bps=%d
udp_port_limits=%s
udp_min_payload_bytes=%d
udp_max_payload_bytes=%d
udp_session_timeout_sec=%d
udp_cookie_challenge=%v

# ============================================================
# CONNECTION LIMITS (Per IP)
# ============================================================
max_conn_per_ip=%d
max_conn_rate=%d
max_conn_per_external_ip=%d
max_conn_rate_external=%d
max_msgs_per_sec_external=%d

# ============================================================
# GLOBAL LIMITS
# ============================================================
max_global_conn_rate=%d
max_global_active=%d
max_bytes_per_sec=%d
max_msgs_per_sec=%d

# ============================================================
# BLOCKING & PENALTIES
# ============================================================
penalty_threshold=%d
auto_blacklist_offenses=%d
block_duration_1=%d
block_duration_2=%d
block_duration_3=%d
block_duration_4=%d

# ============================================================
# ATTACK DETECTION
# ============================================================
max_halfopen_per_ip=%d
max_global_halfopen=%d
halfopen_timeout_sec=%d
slowloris_timeout_sec=%d
slowloris_min_bytes=%d
idle_timeout_sec=%d
subnet_block_threshold_24=%d
subnet_block_threshold_16=%d
cluster_detect_min_ips=%d
cluster_detect_window_sec=%d
surge_multiplier=%.1f
surge_cooldown_sec=%d
max_accept_rate_attack=%d

# ============================================================
# GEOIP & INTERNATIONAL FILTERING (Chan Quoc Te / Loc Quoc Gia)
# ============================================================
geoip_enabled=%v
geoip_allowed_countries=%s
geoip_blocked_countries=%s
geoip_direction=%s
geoip_kernel_enforce=%v
geoip_data_dir=%s
geoip_refresh_hours=%d

# ============================================================
# KERNEL-LEVEL BLOCKING (Linux XDP/nftables/ipset | Windows WFP/Firewall)
# ============================================================
kernel_block_enabled=%v
kernel_block_min_level=%d
kernel_rule_cleanup_hours=%d

# ============================================================
# RELOAD & STATS INTERVALS
# ============================================================
whitelist_reload_sec=%d
stats_interval_sec=%d
`,
		cfg.FirewallHost,
		cfg.FirewallPort,
		cfg.BackendHost,
		cfg.BackendPort,
		cfg.WebEnabled,
		cfg.WebHost,
		cfg.WebPort,
		cfg.WebPublicDomain,
		cfg.WebAdminPass,
		cfg.WebAllowedIPs,
		cfg.HTTPChallengeMode,
		cfg.HTTPChallengeDifficulty,
		int(cfg.HTTPChallengeTTLSec.Seconds()),
		cfg.HTTPChallengeRPS,
		cfg.HTTPChallengeGlobalRPS,
		cfg.HTTPChallengePaths,
		cfg.HTTPChallengeExempt,
		cfg.HTTPMaxRPSPerIP,
		cfg.HTTPMaxConnPerIP,
		cfg.HTTPMaxConnRate,
		cfg.HTTPTLSCertFile,
		cfg.HTTPTLSKeyFile,
		cfg.AlertWebhookURL,
		cfg.AlertTelegramChatID,
		cfg.AlertBlockedPerSec,
		cfg.AlertXDPDropPPS,
		int(cfg.AlertMinIntervalSec.Seconds()),
		cfg.ProxyProtocol,
		cfg.LayerTCPAmpEnabled,
		cfg.LayerUDPShieldEnabled,
		cfg.LayerSignatureEnabled,
		cfg.LayerHalfOpenEnabled,
		cfg.LayerSlowlorisEnabled,
		cfg.LayerSubnetEnabled,
		cfg.LayerSurgeEnabled,
		cfg.LockdownWhitelistOnly,
		cfg.TCPAmpSynLimitPerSec,
		cfg.TCPAmpSynAckGlobalPPS,
		cfg.TCPAmpRstGlobalPPS,
		cfg.XDPSynProxyEnabled,
		cfg.XDPGeoIPEnforce,
		cfg.ICMPGlobalPPS,
		cfg.UDPDropFragments,
		cfg.UDPBlockAmplifiers,
		cfg.UDPDefaultPolicy,
		cfg.UDPGlobalPPS,
		cfg.UDPPerIPPPS,
		cfg.UDPPerIPBPS,
		cfg.UDPPortLimits,
		cfg.UDPMinPayloadBytes,
		cfg.UDPMaxPayloadBytes,
		int(cfg.UDPSessionTimeoutSec.Seconds()),
		cfg.UDPCookieChallenge,
		cfg.MaxConnPerIP,
		cfg.MaxConnRate,
		cfg.MaxConnPerExternalIP,
		cfg.MaxConnRateExternal,
		cfg.MaxMsgsPerSecExternal,
		cfg.MaxGlobalConnRate,
		cfg.MaxGlobalActive,
		cfg.MaxBytesPerSec,
		cfg.MaxMsgsPerSec,
		cfg.PenaltyThreshold,
		cfg.AutoBlacklistOffenses,
		int(cfg.BlockDuration1.Seconds()),
		int(cfg.BlockDuration2.Seconds()),
		int(cfg.BlockDuration3.Seconds()),
		int(cfg.BlockDuration4.Seconds()),
		cfg.MaxHalfOpenPerIP,
		cfg.MaxGlobalHalfOpen,
		int(cfg.HalfOpenTimeoutSec.Seconds()),
		int(cfg.SlowlorisTimeoutSec.Seconds()),
		cfg.SlowlorisMinBytes,
		int(cfg.IdleTimeoutSec.Seconds()),
		cfg.SubnetBlockThreshold24,
		cfg.SubnetBlockThreshold16,
		cfg.ClusterDetectMinIPs,
		int(cfg.ClusterDetectWindowSec.Seconds()),
		cfg.SurgeMultiplier,
		int(cfg.SurgeCooldownSec.Seconds()),
		cfg.MaxAcceptRateAttack,
		cfg.GeoIPEnabled,
		allowed,
		blocked,
		cfg.GeoIPDirection,
		cfg.GeoIPKernelEnforce,
		cfg.GeoIPDataDir,
		int(cfg.GeoIPRefreshHours.Hours()),
		cfg.KernelBlockEnabled,
		cfg.KernelBlockMinLevel,
		cfg.KernelRuleCleanupHours,
		int(cfg.WhitelistReloadSec.Seconds()),
		int(cfg.StatsIntervalSec.Seconds()),
	)

	// The file holds the admin password and webhook secrets: keep it private to its owner.
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

// SaveDefault writes a clean default config file.
func (m *Manager) SaveDefault(path string) error {
	m.mu.Lock()
	m.path = path
	m.mu.Unlock()
	return m.Save()
}

// BackendAddress returns host:port for upstream connection.
func (c *Config) BackendAddress() string {
	return net.JoinHostPort(c.BackendHost, strconv.Itoa(c.BackendPort))
}

// FirewallAddress returns host:port for public listening.
func (c *Config) FirewallAddress() string {
	return net.JoinHostPort(c.FirewallHost, strconv.Itoa(c.FirewallPort))
}

// WeakAdminPass reports whether the admin password is empty or one published in this project's docs.
func (c *Config) WeakAdminPass() bool {
	switch strings.TrimSpace(c.WebAdminPass) {
	case "", "admin", "MatKhauManh123":
		return true
	}
	return false
}

// WebAddress returns host:port for the Web Control Plane.
func (c *Config) WebAddress() string {
	return net.JoinHostPort(c.WebHost, strconv.Itoa(c.WebPort))
}
