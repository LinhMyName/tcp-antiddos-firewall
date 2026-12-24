package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"firewall/pkg/config"
	"firewall/pkg/kernel"
	"firewall/pkg/proxy"
)

//go:embed static/*
var staticFS embed.FS

const (
	sessionCookieName = "fw_admin_session"
	maxJSONBodyBytes  = 256 * 1024
	maxLoginAttempts  = 10 // per client IP per minute
)

type loginAttempt struct {
	count   int
	resetAt time.Time
}

// Server is the hardened HTTP Control Plane & Observability Dashboard.
type Server struct {
	engine      *proxy.Engine
	httpSrv     *http.Server
	sessionKey  [32]byte
	loginMu     sync.Mutex
	loginLimits map[string]loginAttempt
}

// NewServer creates a new Web Control Plane server bound to the firewall engine.
func NewServer(engine *proxy.Engine) *Server {
	s := &Server{
		engine:      engine,
		loginLimits: make(map[string]loginAttempt),
	}
	_, _ = rand.Read(s.sessionKey[:])
	return s
}

// Handler builds the full hardened HTTP handler chain (CORS + Body Limit + Auth + Routes).
func (s *Server) Handler() (http.Handler, error) {
	mux := http.NewServeMux()

	// Public auth & liveness endpoints
	mux.HandleFunc("/api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("/api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("/api/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("/healthz", s.handleHealth)

	// Protected administrative REST API routes
	mux.HandleFunc("/api/overview", s.requireAdmin(s.handleOverview))
	mux.HandleFunc("/api/lookup", s.requireAdmin(s.handleLookup)) // would otherwise confirm origin IPs to anyone
	mux.HandleFunc("/metrics", s.requireAdmin(s.handleMetrics))
	mux.HandleFunc("/api/routes", s.requireAdmin(s.handleRoutes))
	mux.HandleFunc("/api/routes/ping", s.requireAdmin(s.handleRoutePing))
	mux.HandleFunc("/api/config", s.requireAdmin(s.handleConfig))
	mux.HandleFunc("/api/acl", s.requireAdmin(s.handleACL))
	mux.HandleFunc("/api/events/clear", s.requireAdmin(s.handleClearEvents))

	// Embedded static Hacker UI
	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(subFS))
	mux.Handle("/", fileServer)

	return s.securityMiddleware(mux), nil
}

// Start launches the hardened HTTP server in the background.
func (s *Server) Start(addr string) error {
	handler, err := s.Handler()
	if err != nil {
		return err
	}

	s.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}

	printAccessWarnings(s.engine.ConfigManager().Get())

	go func() {
		if err := s.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Printf("[WEB-ERROR] Control Plane failed on %s: %v\n", addr, err)
		}
	}()

	return nil
}

// Stop shuts down the HTTP server.
func (s *Server) Stop() {
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
	}
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "same-origin")

		if ok, reason := checkRemote(r.RemoteAddr, s.engine.ConfigManager().Get()); !ok {
			denyRemote(w, r, reason)
			return
		}

		origin := r.Header.Get("Origin")
		if origin != "" {
			cfg := s.engine.ConfigManager().Get()
			if isAllowedOrigin(origin, r.Host, cfg.WebPublicDomain) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Vary", "Origin")
			}
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Admin-Key, Authorization")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) computeSessionToken(pass string) string {
	mac := hmac.New(sha256.New, s.sessionKey[:])
	_, _ = mac.Write([]byte("fw-admin-v4:" + pass))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	pass := strings.TrimSpace(s.engine.ConfigManager().Get().WebAdminPass)
	if pass == "" {
		return true
	}

	// 1. X-Admin-Key header or Authorization: Bearer <pass>. Wrong keys share the login attempt budget,
	// otherwise these headers would allow unlimited password guessing.
	key := strings.TrimSpace(r.Header.Get("X-Admin-Key"))
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); key == "" && len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		key = strings.TrimSpace(auth[7:])
	}
	if key != "" && !s.loginLocked(r.RemoteAddr) {
		if subtle.ConstantTimeCompare([]byte(key), []byte(pass)) == 1 {
			return true
		}
		s.checkLoginRateLimit(r.RemoteAddr)
	}

	// 2. Check HttpOnly session cookie
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		expected := s.computeSessionToken(pass)
		if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(expected)) == 1 {
			return true
		}
	}

	return false
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
				"ok":            false,
				"auth_required": true,
				"error":         "Authentication required (provide X-Admin-Key or login via /api/auth/login)",
			})
			return
		}
		next(w, r)
	}
}

// loginLocked reports whether this client has used up its password attempts for the current minute.
func (s *Server) loginLocked(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	entry := s.loginLimits[host]
	return entry.count >= maxLoginAttempts && time.Now().Before(entry.resetAt)
}

func (s *Server) checkLoginRateLimit(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	now := time.Now()
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if len(s.loginLimits) > 1024 {
		for k, v := range s.loginLimits {
			if now.After(v.resetAt) {
				delete(s.loginLimits, k)
			}
		}
	}
	entry := s.loginLimits[host]
	if now.After(entry.resetAt) {
		entry = loginAttempt{count: 0, resetAt: now.Add(time.Minute)}
	}
	if entry.count >= maxLoginAttempts {
		return false
	}
	entry.count++
	s.loginLimits[host] = entry
	return true
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	pass := strings.TrimSpace(s.engine.ConfigManager().Get().WebAdminPass)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":            true,
		"auth_enabled":  pass != "",
		"authenticated": s.isAuthenticated(r),
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
		return
	}
	if !s.checkLoginRateLimit(r.RemoteAddr) {
		writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{"ok": false, "error": "Too many login attempts; wait 60s"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON body"})
		return
	}
	pass := strings.TrimSpace(s.engine.ConfigManager().Get().WebAdminPass)
	if pass != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Password)), []byte(pass)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"ok": false, "error": "Sai mật khẩu quản trị (web_admin_pass)"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.computeSessionToken(pass),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   86400,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "authenticated": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	cfg := s.engine.ConfigManager().Get()
	snap := s.engine.Stats().Snapshot()
	wlCount, blCount := s.engine.ACL().Counts()
	routes := s.engine.GetRoutes()

	resp := map[string]interface{}{
		"ok":        true,
		"timestamp": time.Now().Format("15:04:05"),
		"system": map[string]interface{}{
			"version":          "v4.2.0",
			"os":               runtime.GOOS,
			"arch":             runtime.GOARCH,
			"goroutines":       runtime.NumGoroutine(),
			"uptime_sec":       snap.UptimeSec,
			"defense_mode":     s.engine.SurgeMode(),
			"has_admin_rights": s.engine.Kernel().HasAdminRights(),
			"kernel_backend":   s.engine.Kernel().BackendSummary(),
			"kernel_rules":     s.engine.Kernel().ActiveRuleCount(),
			"xdp":              s.engine.Kernel().XDPStatus(),
			"geoip_summary":    s.engine.GeoIP().Summary(),
			"geoip_cidrs":      s.engine.GeoIP().AllowedCIDRCount(),
		},
		"metrics": map[string]interface{}{
			"active_conns":     s.engine.ActiveConnections(),
			"max_global_conns": cfg.MaxGlobalActive,
			"total_conns":      snap.TotalConn,
			"blocked_conns":    snap.BlockedConn,
			"bytes_in":         snap.BytesIn,
			"bytes_out":        snap.BytesOut,
			"packets_in":       snap.PacketsIn,
			"packets_out":      snap.PacketsOut,
			"cur_mbps_in":      snap.CurMbpsIn,
			"cur_mbps_out":     snap.CurMbpsOut,
			"cur_pps_in":       snap.CurPPSIn,
			"cur_pps_out":      snap.CurPPSOut,
			"peak_mbps_in":     snap.PeakMbpsIn,
			"peak_pps_in":      snap.PeakPPSIn,
			"temp_blocked_ips": s.engine.BehaviorBlockedCount(),
			"blocked_subnets":  s.engine.BlockedSubnetsCount(),
			"whitelist_count":  wlCount,
			"blacklist_count":  blCount,
		},
		"config": map[string]interface{}{
			"firewall_host":             cfg.FirewallHost,
			"firewall_port":             cfg.FirewallPort,
			"backend_host":              cfg.BackendHost,
			"backend_port":              cfg.BackendPort,
			"web_port":                  cfg.WebPort,
			"web_public_domain":         cfg.WebPublicDomain,
			"proxy_protocol":            cfg.ProxyProtocol,
			"geoip_enabled":             cfg.GeoIPEnabled,
			"geoip_direction":           cfg.GeoIPDirection,
			"geoip_allowed_countries":   strings.Join(cfg.GeoIPAllowedCountries, ","),
			"geoip_blocked_countries":   strings.Join(cfg.GeoIPBlockedCountries, ","),
			"geoip_kernel_enforce":      cfg.GeoIPKernelEnforce,
			"kernel_block_enabled":      cfg.KernelBlockEnabled,
			"layer_tcpamp_enabled":      cfg.LayerTCPAmpEnabled,
			"layer_udp_shield_enabled":  cfg.LayerUDPShieldEnabled,
			"tcpamp_syn_limit_per_sec":  cfg.TCPAmpSynLimitPerSec,
			"tcpamp_synack_global_pps":  cfg.TCPAmpSynAckGlobalPPS,
			"tcpamp_rst_global_pps":     cfg.TCPAmpRstGlobalPPS,
			"xdp_synproxy_enabled":      cfg.XDPSynProxyEnabled,
			"xdp_geoip_enforce":         cfg.XDPGeoIPEnforce,
			"icmp_global_pps":           cfg.ICMPGlobalPPS,
			"udp_drop_fragments":        cfg.UDPDropFragments,
			"udp_block_amplifiers":      cfg.UDPBlockAmplifiers,
			"udp_default_policy":        cfg.UDPDefaultPolicy,
			"udp_global_pps":            cfg.UDPGlobalPPS,
			"udp_per_ip_pps":            cfg.UDPPerIPPPS,
			"udp_per_ip_bps":            cfg.UDPPerIPBPS,
			"udp_port_limits":           cfg.UDPPortLimits,
			"udp_min_payload_bytes":     cfg.UDPMinPayloadBytes,
			"udp_max_payload_bytes":     cfg.UDPMaxPayloadBytes,
			"udp_cookie_challenge":      cfg.UDPCookieChallenge,
			"layer_signature_enabled":   cfg.LayerSignatureEnabled,
			"layer_halfopen_enabled":    cfg.LayerHalfOpenEnabled,
			"layer_slowloris_enabled":   cfg.LayerSlowlorisEnabled,
			"layer_subnet_enabled":      cfg.LayerSubnetEnabled,
			"layer_surge_enabled":       cfg.LayerSurgeEnabled,
			"lockdown_whitelist_only":   cfg.LockdownWhitelistOnly,
			"max_conn_per_external_ip":  cfg.MaxConnPerExternalIP,
			"max_conn_rate_external":    cfg.MaxConnRateExternal,
			"max_msgs_per_sec_external": cfg.MaxMsgsPerSecExternal,
			"max_global_conn_rate":      cfg.MaxGlobalConnRate,
			"max_global_active":         cfg.MaxGlobalActive,
			"http_challenge_mode":       cfg.HTTPChallengeMode,
			"http_challenge_rps":        cfg.HTTPChallengeRPS,
			"http_challenge_global_rps": cfg.HTTPChallengeGlobalRPS,
			"http_challenge_paths":      cfg.HTTPChallengePaths,
			"http_max_rps_per_ip":       cfg.HTTPMaxRPSPerIP,
		},
		"routes":       routes,
		"history":      snap.History,
		"layer_counts": snap.LayerCounts,
		"events":       snap.Events,
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":     true,
			"routes": s.engine.GetRoutes(),
		})

	case http.MethodPost:
		var req struct {
			Name           string `json:"name"`
			Domain         string `json:"domain"`
			ListenHost     string `json:"listen_host"`
			ListenPort     int    `json:"listen_port"`
			OriginIP       string `json:"origin_ip"`
			OriginPort     int    `json:"origin_port"`
			Protocol       string `json:"protocol"`
			ProxyProtocol  string `json:"proxy_protocol"`
			InspectionMode string `json:"inspection_mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON payload"})
			return
		}
		route, err := s.engine.AddRouteWithBind(
			req.Name, req.Domain, req.ListenHost, req.ListenPort,
			req.OriginIP, req.OriginPort,
			req.Protocol, req.ProxyProtocol, req.InspectionMode,
		)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "route": route})

	case http.MethodPatch:
		var req struct {
			ID             int     `json:"id"`
			Name           string  `json:"name"`
			Domain         string  `json:"domain"`
			ListenHost     *string `json:"listen_host"`
			ListenPort     int     `json:"listen_port"`
			OriginIP       string  `json:"origin_ip"`
			OriginPort     int     `json:"origin_port"`
			Protocol       string  `json:"protocol"`
			ProxyProtocol  string  `json:"proxy_protocol"`
			InspectionMode string  `json:"inspection_mode"`
			Enabled        *bool   `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON payload"})
			return
		}
		route, err := s.engine.UpdateRouteWithBind(
			req.ID, req.Name, req.Domain, req.ListenHost, req.ListenPort,
			req.OriginIP, req.OriginPort,
			req.Protocol, req.ProxyProtocol, req.InspectionMode,
			req.Enabled,
		)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "route": route})

	case http.MethodDelete:
		idStr := r.URL.Query().Get("id")
		id, _ := strconv.Atoi(idStr)
		if id <= 0 {
			var body struct {
				ID int `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			id = body.ID
		}
		if err := s.engine.DeleteRoute(id); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
	}
}

func (s *Server) handleRoutePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
		return
	}
	var req struct {
		ID int `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid route ID"})
		return
	}
	route, err := s.engine.PingOrigin(req.ID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "route": route})
}

func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
		return
	}
	var req struct {
		OriginIP   string `json:"origin_ip"`
		OriginPort int    `json:"origin_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.OriginIP) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Origin IP is required"})
		return
	}

	route, found := s.engine.LookupRoute(req.OriginIP, req.OriginPort)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{
			"ok":    false,
			"error": fmt.Sprintf("No protected firewall endpoint linked to origin %s:%d", req.OriginIP, req.OriginPort),
		})
		return
	}

	snap := s.engine.Stats().Snapshot()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"route":   route,
		"history": snap.History,
		"metrics": map[string]interface{}{
			"cur_mbps_in":  snap.CurMbpsIn,
			"cur_mbps_out": snap.CurMbpsOut,
			"cur_pps_in":   snap.CurPPSIn,
			"cur_pps_out":  snap.CurPPSOut,
		},
	})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
		return
	}

	var req map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON body"})
		return
	}

	if v, ok := req["firewall_host"].(string); ok {
		h := strings.TrimSpace(v)
		if h != "" && h != "*" && net.ParseIP(h) == nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": fmt.Sprintf("invalid firewall_host IP %q", v)})
			return
		}
	}
	if v, ok := req["udp_port_limits"].(string); ok && strings.TrimSpace(v) != "" {
		if _, err := kernel.ParseXDPLimits(v); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	}

	err := s.engine.ApplyConfigMutation(func(c *config.Config) {
		if v, ok := req["firewall_host"].(string); ok && strings.TrimSpace(v) != "" {
			h := strings.TrimSpace(v)
			if h == "*" {
				h = "0.0.0.0"
			}
			c.FirewallHost = h
		}
		if v, ok := toInt(req["firewall_port"]); ok && v >= 1 && v <= 65535 {
			c.FirewallPort = v
		}
		if v, ok := req["backend_host"].(string); ok && strings.TrimSpace(v) != "" {
			c.BackendHost = strings.TrimSpace(v)
		}
		if v, ok := toInt(req["backend_port"]); ok && v > 0 && v <= 65535 {
			c.BackendPort = v
		}
		if v, ok := req["web_public_domain"].(string); ok {
			c.WebPublicDomain = strings.TrimSpace(v)
		}
		if v, ok := req["proxy_protocol"].(string); ok {
			val := strings.ToLower(strings.TrimSpace(v))
			if val == "v1" || val == "v2" {
				c.ProxyProtocol = val
			} else {
				c.ProxyProtocol = "off"
			}
		}
		if v, ok := req["geoip_enabled"].(bool); ok {
			c.GeoIPEnabled = v
		}
		if v, ok := req["geoip_direction"].(string); ok {
			dir := strings.ToLower(strings.TrimSpace(v))
			if dir == "in" || dir == "out" || dir == "both" {
				c.GeoIPDirection = dir
			}
		}
		if v, ok := req["geoip_allowed_countries"].(string); ok {
			c.GeoIPAllowedCountries = splitCSVUpper(v)
		}
		if v, ok := req["geoip_blocked_countries"].(string); ok {
			c.GeoIPBlockedCountries = splitCSVUpper(v)
		}
		if v, ok := req["geoip_kernel_enforce"].(bool); ok {
			c.GeoIPKernelEnforce = v
		}
		if v, ok := req["kernel_block_enabled"].(bool); ok {
			c.KernelBlockEnabled = v
		}
		if v, ok := req["layer_tcpamp_enabled"].(bool); ok {
			c.LayerTCPAmpEnabled = v
		}
		if v, ok := req["layer_udp_shield_enabled"].(bool); ok {
			c.LayerUDPShieldEnabled = v
		}
		if v, ok := toInt(req["tcpamp_syn_limit_per_sec"]); ok && v >= 0 {
			c.TCPAmpSynLimitPerSec = v
		}
		if v, ok := toInt(req["tcpamp_synack_global_pps"]); ok && v >= 0 {
			c.TCPAmpSynAckGlobalPPS = v
		}
		if v, ok := toInt(req["tcpamp_rst_global_pps"]); ok && v >= 0 {
			c.TCPAmpRstGlobalPPS = v
		}
		if v, ok := req["xdp_synproxy_enabled"].(bool); ok {
			c.XDPSynProxyEnabled = v
		}
		if v, ok := req["xdp_geoip_enforce"].(bool); ok {
			c.XDPGeoIPEnforce = v
		}
		if v, ok := toInt(req["icmp_global_pps"]); ok && v >= 0 {
			c.ICMPGlobalPPS = v
		}
		if v, ok := req["udp_drop_fragments"].(bool); ok {
			c.UDPDropFragments = v
		}
		if v, ok := req["udp_block_amplifiers"].(bool); ok {
			c.UDPBlockAmplifiers = v
		}
		if v, ok := req["udp_default_policy"].(string); ok {
			p := strings.ToLower(strings.TrimSpace(v))
			if p == "drop" || p == "ratelimit" || p == "pass" {
				c.UDPDefaultPolicy = p
			}
		}
		if v, ok := toInt(req["udp_global_pps"]); ok && v >= 0 {
			c.UDPGlobalPPS = v
		}
		if v, ok := toInt(req["udp_per_ip_pps"]); ok && v >= 0 {
			c.UDPPerIPPPS = v
		}
		if v, ok := toInt(req["udp_per_ip_bps"]); ok && v >= 0 {
			c.UDPPerIPBPS = int64(v)
		}
		if v, ok := req["udp_port_limits"].(string); ok {
			c.UDPPortLimits = strings.TrimSpace(v)
		}
		if v, ok := toInt(req["udp_min_payload_bytes"]); ok && v >= 0 {
			c.UDPMinPayloadBytes = v
		}
		if v, ok := toInt(req["udp_max_payload_bytes"]); ok && v >= 0 {
			c.UDPMaxPayloadBytes = v
		}
		if v, ok := req["udp_cookie_challenge"].(bool); ok {
			c.UDPCookieChallenge = v
		}
		if v, ok := req["layer_signature_enabled"].(bool); ok {
			c.LayerSignatureEnabled = v
		}
		if v, ok := req["layer_halfopen_enabled"].(bool); ok {
			c.LayerHalfOpenEnabled = v
		}
		if v, ok := req["layer_slowloris_enabled"].(bool); ok {
			c.LayerSlowlorisEnabled = v
		}
		if v, ok := req["layer_subnet_enabled"].(bool); ok {
			c.LayerSubnetEnabled = v
		}
		if v, ok := req["layer_surge_enabled"].(bool); ok {
			c.LayerSurgeEnabled = v
		}
		if v, ok := req["lockdown_whitelist_only"].(bool); ok {
			c.LockdownWhitelistOnly = v
		}
		if v, ok := toInt(req["max_conn_per_external_ip"]); ok && v > 0 {
			c.MaxConnPerExternalIP = v
		}
		if v, ok := toInt(req["max_conn_rate_external"]); ok && v > 0 {
			c.MaxConnRateExternal = v
		}
		if v, ok := toInt(req["max_msgs_per_sec_external"]); ok && v > 0 {
			c.MaxMsgsPerSecExternal = v
		}
		if v, ok := toInt(req["max_global_conn_rate"]); ok && v > 0 {
			c.MaxGlobalConnRate = v
		}
		if v, ok := toInt(req["max_global_active"]); ok && v > 0 {
			c.MaxGlobalActive = v
		}
		if v, ok := req["http_challenge_mode"].(string); ok {
			c.HTTPChallengeMode = config.NormalizeChallengeMode(v)
		}
		if v, ok := toInt(req["http_challenge_rps"]); ok && v >= 0 {
			c.HTTPChallengeRPS = v
		}
		if v, ok := toInt(req["http_challenge_global_rps"]); ok && v >= 0 {
			c.HTTPChallengeGlobalRPS = v
		}
		if v, ok := req["http_challenge_paths"].(string); ok {
			c.HTTPChallengePaths = strings.TrimSpace(v)
		}
		if v, ok := toInt(req["http_max_rps_per_ip"]); ok && v >= 0 {
			c.HTTPMaxRPSPerIP = v
		}
	})

	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":            true,
		"geoip_summary": s.engine.GeoIP().Summary(),
	})
}

func (s *Server) handleACL(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":        true,
			"whitelist": s.engine.ACL().WhitelistEntries(),
			"blacklist": s.engine.ACL().BlacklistEntries(),
		})

	case http.MethodPost:
		var req struct {
			List   string `json:"list"`
			Action string `json:"action"`
			Target string `json:"target"`
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid JSON body"})
			return
		}
		target := strings.TrimSpace(req.Target)
		if target == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "IP or CIDR is required"})
			return
		}

		var err error
		if req.List == "whitelist" {
			if req.Action == "remove" {
				err = s.engine.ACL().RemoveWhitelist(target)
			} else {
				err = s.engine.ACL().AddWhitelist(target)
			}
			if err == nil {
				_ = s.engine.Kernel().SyncXDPWhitelist(s.engine.ACL().WhitelistEntries())
			}
		} else if req.List == "blacklist" {
			if req.Action == "remove" {
				err = s.engine.ACL().RemoveBlacklist(target)
				_ = s.engine.Kernel().UnblockIP(target)
			} else {
				var safeTarget string
				safeTarget, err = kernel.ValidateSafeBanTarget(target)
				if err == nil {
					reason := strings.TrimSpace(req.Reason)
					if reason == "" {
						reason = "Manual block via Cyber Control Plane"
					}
					err = s.engine.ACL().AddBlacklist(safeTarget, reason)
					if err == nil && s.engine.ConfigManager().Get().KernelBlockEnabled {
						_ = s.engine.Kernel().BlockIP(safeTarget, reason)
					}
				}
			}
		} else {
			err = fmt.Errorf("unknown list '%s'", req.List)
		}

		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":        true,
			"whitelist": s.engine.ACL().WhitelistEntries(),
			"blacklist": s.engine.ACL().BlacklistEntries(),
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
	}
}

func (s *Server) handleClearEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "Method not allowed"})
		return
	}
	s.engine.Stats().ClearEvents()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func splitCSVUpper(val string) []string {
	val = strings.TrimSpace(val)
	if val == "" || strings.EqualFold(val, "off") || strings.EqualFold(val, "none") {
		return nil
	}
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		cc := strings.ToUpper(strings.TrimSpace(p))
		if cc != "" {
			out = append(out, cc)
		}
	}
	return out
}

func toInt(v interface{}) (int, bool) {
	switch val := v.(type) {
	case float64:
		return int(val), true
	case int:
		return val, true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(val))
		return n, err == nil
	default:
		return 0, false
	}
}
