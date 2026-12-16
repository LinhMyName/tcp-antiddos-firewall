package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"firewall/pkg/config"
	"firewall/pkg/proxy"
)

func TestWebControlPlaneEndpoints(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.txt")
	cfgMgr, err := config.NewManager(cfgPath)
	if err != nil {
		t.Fatalf("failed to create config manager: %v", err)
	}
	cfgMgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.WhitelistFile = filepath.Join(tmpDir, "whitelist.txt")
		c.BlacklistFile = filepath.Join(tmpDir, "blacklist.txt")
		c.GeoIPDataDir = filepath.Join(tmpDir, "geoip")
	})

	engine := proxy.NewEngine(cfgMgr)
	defer engine.Stop()

	srv := NewServer(engine)

	// 1. Test GET /api/overview
	reqOv := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	recOv := httptest.NewRecorder()
	srv.handleOverview(recOv, reqOv)
	if recOv.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/overview, got %d", recOv.Code)
	}

	// 2. Test POST /api/config (Toggle GeoIP ON, Lockdown ON, Proxy Protocol v1, TCP-Amp tuning)
	cfgBody := map[string]interface{}{
		"geoip_enabled":            true,
		"geoip_allowed_countries":  "VN,SG",
		"geoip_direction":          "both",
		"proxy_protocol":           "v1",
		"lockdown_whitelist_only":  true,
		"layer_tcpamp_enabled":     true,
		"tcpamp_syn_limit_per_sec": 2500,
		"tcpamp_synack_global_pps": 300,
		"tcpamp_rst_global_pps":    250,
	}
	rawCfg, _ := json.Marshal(cfgBody)
	reqCfg := httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewReader(rawCfg))
	recCfg := httptest.NewRecorder()
	srv.handleConfig(recCfg, reqCfg)
	if recCfg.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/config, got %d: %s", recCfg.Code, recCfg.Body.String())
	}

	updated := cfgMgr.Get()
	if !updated.GeoIPEnabled || updated.ProxyProtocol != "v1" || !updated.LockdownWhitelistOnly ||
		!updated.LayerTCPAmpEnabled || updated.TCPAmpSynLimitPerSec != 2500 ||
		updated.TCPAmpSynAckGlobalPPS != 300 || updated.TCPAmpRstGlobalPPS != 250 {
		t.Fatalf("config toggles did not persist: %+v", updated)
	}

	// 3. Test POST /api/routes (Provision Origin Server -> FW Endpoint)
	routeBody := map[string]interface{}{
		"name":            "Test Game Node 2",
		"domain":          "anti.test.vn",
		"listen_port":     0, // auto-assign 20001+
		"origin_ip":       "103.142.10.25",
		"origin_port":     14445,
		"protocol":        "GAME-NRO",
		"proxy_protocol":  "v1",
		"inspection_mode": "strict_game",
	}
	rawRoute, _ := json.Marshal(routeBody)
	reqRoute := httptest.NewRequest(http.MethodPost, "/api/routes", bytes.NewReader(rawRoute))
	recRoute := httptest.NewRecorder()
	srv.handleRoutes(recRoute, reqRoute)
	if recRoute.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /api/routes, got %d: %s", recRoute.Code, recRoute.Body.String())
	}

	// 4. Test POST /api/lookup (Find endpoint by Origin IP + Port)
	lookupBody := map[string]interface{}{
		"origin_ip":   "103.142.10.25",
		"origin_port": 14445,
	}
	rawLookup, _ := json.Marshal(lookupBody)
	reqLookup := httptest.NewRequest(http.MethodPost, "/api/lookup", bytes.NewReader(rawLookup))
	recLookup := httptest.NewRecorder()
	srv.handleLookup(recLookup, reqLookup)
	if recLookup.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /api/lookup, got %d: %s", recLookup.Code, recLookup.Body.String())
	}
}

func TestWebControlPlaneAuthAndUDPConfig(t *testing.T) {
	tmpDir := t.TempDir()
	cfgMgr, err := config.NewManager(filepath.Join(tmpDir, "config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.WebAdminPass = "super-secret-v4"
		c.WhitelistFile = filepath.Join(tmpDir, "whitelist.txt")
		c.BlacklistFile = filepath.Join(tmpDir, "blacklist.txt")
		c.GeoIPDataDir = filepath.Join(tmpDir, "geoip")
	})

	engine := proxy.NewEngine(cfgMgr)
	defer engine.Stop()

	srv := NewServer(engine)
	handler, err := srv.Handler()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unauthenticated access to /api/overview MUST fail with 401
	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	recUnauth := httptest.NewRecorder()
	handler.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/overview, got %d", recUnauth.Code)
	}

	// 2. Wrong password on /api/auth/login MUST return 401
	badLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader([]byte(`{"password":"wrong"}`)))
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, badLogin)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad login, got %d", recBad.Code)
	}

	// 3. Valid X-Admin-Key allows updating UDP Shield settings
	udpCfg := map[string]interface{}{
		"layer_udp_shield_enabled": true,
		"udp_drop_fragments":       true,
		"udp_block_amplifiers":     true,
		"udp_default_policy":       "drop",
		"udp_per_ip_pps":           150,
		"udp_port_limits":          "27015:5000,19132:3000",
		"icmp_global_pps":          25,
	}
	raw, _ := json.Marshal(udpCfg)
	reqCfg := httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewReader(raw))
	reqCfg.Header.Set("X-Admin-Key", "super-secret-v4")
	recCfg := httptest.NewRecorder()
	handler.ServeHTTP(recCfg, reqCfg)
	if recCfg.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid X-Admin-Key, got %d: %s", recCfg.Code, recCfg.Body.String())
	}

	got := cfgMgr.Get()
	if !got.LayerUDPShieldEnabled || got.UDPDefaultPolicy != "drop" || got.UDPPerIPPPS != 150 ||
		got.UDPPortLimits != "27015:5000,19132:3000" || got.ICMPGlobalPPS != 25 {
		t.Fatalf("UDP shield config did not persist: %+v", got)
	}

	// 4. Valid login sets HttpOnly cookie which unlocks /api/overview
	goodLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader([]byte(`{"password":"super-secret-v4"}`)))
	recGood := httptest.NewRecorder()
	handler.ServeHTTP(recGood, goodLogin)
	if recGood.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", recGood.Code)
	}
	cookies := recGood.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie on login")
	}
	reqCookie := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	reqCookie.AddCookie(cookies[0])
	recCookie := httptest.NewRecorder()
	handler.ServeHTTP(recCookie, reqCookie)
	if recCookie.Code != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got %d", recCookie.Code)
	}
}
