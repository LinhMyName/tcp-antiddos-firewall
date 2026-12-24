package web

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"firewall/pkg/config"
	"firewall/pkg/proxy"
)

func TestControlPlaneAccessPolicy(t *testing.T) {
	const strong = "a-long-unique-password"
	for _, tc := range []struct {
		remote, pass, allow string
		want                bool
	}{
		{"127.0.0.1:1", "admin", "", true},
		{"[::1]:1", "", "203.0.113.4", true},
		{"203.0.113.9:1", "admin", "", false},
		{"203.0.113.9:1", "", "", false},
		{"203.0.113.9:1", "admin", "203.0.113.9", false},
		{"203.0.113.9:1", strong, "", true},
		{"203.0.113.9:1", strong, "203.0.113.4", false},
		{"203.0.113.9:1", strong, "203.0.113.4, 203.0.113.0/24", true},
		{"[::ffff:203.0.113.9]:1", strong, "203.0.113.9", true},
		{"203.0.113.9:1", strong, "not-an-ip", false},
	} {
		cfg := &config.Config{WebAdminPass: tc.pass, WebAllowedIPs: tc.allow}
		if got, _ := checkRemote(tc.remote, cfg); got != tc.want {
			t.Errorf("checkRemote(%s, pass=%q, allow=%q) = %v, want %v", tc.remote, tc.pass, tc.allow, got, tc.want)
		}
	}
}

func TestAllowedOriginComparesWholeHost(t *testing.T) {
	for origin, want := range map[string]bool{
		"http://fw.example:8080":          true, // same host as the request
		"http://localhost:3000":           true,
		"https://panel.example":           true,
		"http://localhost.evil.example":   false,
		"http://127.0.0.1.evil.example":   false,
		"https://panel.example.evil.test": false,
		"null":                            false,
	} {
		if got := isAllowedOrigin(origin, "fw.example:8080", "panel.example"); got != want {
			t.Errorf("isAllowedOrigin(%q) = %v, want %v", origin, got, want)
		}
	}
}

func newTestHandler(t *testing.T, pass string) http.Handler {
	t.Helper()
	dir := t.TempDir()
	mgr, err := config.NewManager(filepath.Join(dir, "config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	mgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.WebAdminPass = pass
		c.WhitelistFile = filepath.Join(dir, "whitelist.txt")
		c.BlacklistFile = filepath.Join(dir, "blacklist.txt")
		c.GeoIPDataDir = filepath.Join(dir, "geoip")
	})
	e := proxy.NewEngine(mgr)
	t.Cleanup(e.Stop)
	h, err := NewServer(e).Handler()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func get(h http.Handler, path, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHeaderAuthCannotBeBruteForced(t *testing.T) {
	const pass = "a-long-unique-password"
	h := newTestHandler(t, pass)
	for range maxLoginAttempts {
		if w := get(h, "/api/overview", "wrong"); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong key: %d", w.Code)
		}
	}
	if w := get(h, "/api/overview", pass); w.Code != http.StatusUnauthorized {
		t.Fatalf("guessing continued to work after %d failures: %d", maxLoginAttempts, w.Code)
	}
}

func TestMetricsHealthAndLookupAccess(t *testing.T) {
	const pass = "a-long-unique-password"
	h := newTestHandler(t, pass)
	for _, p := range []string{"/metrics", "/api/lookup"} {
		if w := get(h, p, ""); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without login: %d, want 401", p, w.Code)
		}
	}
	w := get(h, "/metrics", pass)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "\nfw_blocked_total 0\n") ||
		!strings.Contains(w.Body.String(), `fw_xdp_drops_total{reason="banned"} 0`) {
		t.Errorf("/metrics: %d\n%s", w.Code, w.Body)
	}
	if w := get(h, "/healthz", ""); w.Code != http.StatusServiceUnavailable { // the engine was never started
		t.Errorf("/healthz on a stopped engine: %d, want 503", w.Code)
	}
}
