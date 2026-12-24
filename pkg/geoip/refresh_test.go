package geoip

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRefreshStale(t *testing.T) {
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	old := zoneSources
	zoneSources = []string{srv.URL + "/%s"}
	defer func() { zoneSources = old }()

	dir := t.TempDir()
	zone := filepath.Join(dir, "sg.zone")
	if err := os.WriteFile(zone, []byte("103.11.200.0/22\n"), 0644); err != nil {
		t.Fatal(err)
	}
	f := New()
	f.SyncConfig(true, "in", []string{"SG"}, nil, dir)
	newIP := net.ParseIP("128.199.80.10")
	allowed := func() bool { ok, _, _ := f.CheckInbound(newIP); return ok }

	body = "103.11.200.0/22\n128.199.64.0/18\n"
	if got := f.RefreshStale(time.Hour); len(got) != 0 {
		t.Fatalf("fresh file was refreshed: %v", got)
	}
	stale := time.Now().Add(-48 * time.Hour)
	for name, bad := range map[string]string{"empty": "<html>", "truncated": "103.11.200.0/24\n", "too wide": "0.0.0.0/0\n"} {
		_ = os.Chtimes(zone, stale, stale)
		good := body
		body = bad
		if got := f.RefreshStale(time.Hour); len(got) != 0 {
			t.Errorf("%s list was accepted", name)
		}
		body = good
	}
	if got := f.RefreshStale(time.Hour); len(got) != 1 || got[0] != "SG" {
		t.Fatalf("RefreshStale = %v, want [SG]", got)
	}
	if allowed() {
		t.Fatal("new range active before SyncConfig")
	}
	if changed, _ := f.SyncConfig(true, "in", []string{"SG"}, nil, dir); !changed || !allowed() {
		t.Fatalf("new range not loaded (changed=%v)", changed)
	}
	if b, err := os.ReadFile(zone + ".bak"); err != nil || string(b) != "103.11.200.0/22\n" {
		t.Fatalf("previous list not kept: %q %v", b, err)
	}
}
