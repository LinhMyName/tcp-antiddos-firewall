package httpguard

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func solve(seed string, bits int) string {
	for n := 0; ; n++ {
		s := strconv.Itoa(n)
		if LeadingZeroBits(sha256.Sum256([]byte(seed+"."+s))) >= bits {
			return s
		}
	}
}

func TestProofOfWorkIsBoundToClientAndTime(t *testing.T) {
	g, now := New(), time.Now()
	a := ClientKey(netip.MustParseAddr("203.0.113.5"))
	b := ClientKey(netip.MustParseAddr("203.0.113.6"))
	seed := g.NewSeed(a, 10, now)
	n := solve(seed, 10)

	if !g.VerifySolution(a, seed, n, now) {
		t.Fatal("valid solution rejected")
	}
	for name, ok := range map[string]bool{
		"other client":   g.VerifySolution(b, seed, n, now),
		"expired":        g.VerifySolution(a, seed, n, now.Add(6*time.Minute)),
		"other key":      New().VerifySolution(a, seed, n, now),
		"empty solution": g.VerifySolution(a, seed, "", now),
		"garbage seed":   g.VerifySolution(a, "AAAA", n, now),
	} {
		if ok {
			t.Errorf("%s: solution must be rejected", name)
		}
	}
	bad := 0
	for bad = 0; LeadingZeroBits(sha256.Sum256([]byte(seed+"."+strconv.Itoa(bad)))) >= 10; bad++ {
	}
	if g.VerifySolution(a, seed, strconv.Itoa(bad), now) {
		t.Error("solution without enough work accepted")
	}
}

func TestClearanceExpiresAndIsBoundToClient(t *testing.T) {
	g, now := New(), time.Now()
	a := ClientKey(netip.MustParseAddr("2001:db8:1:2::1"))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: ClearanceCookie, Value: g.IssueClearance(a, time.Hour, now)})
	if !g.HasClearance(r, ClientKey(netip.MustParseAddr("2001:db8:1:2:ffff::9")), now) {
		t.Error("clearance must cover the client's IPv6 /64")
	}
	if g.HasClearance(r, ClientKey(netip.MustParseAddr("2001:db8:1:3::1")), now) {
		t.Error("clearance accepted from another network")
	}
	if g.HasClearance(r, a, now.Add(61*time.Minute)) {
		t.Error("expired clearance accepted")
	}
}

func TestAllowBurstThenLimitAndRefill(t *testing.T) {
	g, now := New(), time.Now()
	k := ClientKey(netip.MustParseAddr("203.0.113.5"))
	firstSuspicious, firstDenied := 0, 0
	for i := 1; i <= 60; i++ {
		ok, sus := g.Allow(k, 10, 4, now)
		if sus && firstSuspicious == 0 {
			firstSuspicious = i
		}
		if !ok && firstDenied == 0 {
			firstDenied = i
		}
	}
	if firstSuspicious != 21 || firstDenied != 51 {
		t.Fatalf("suspicious at %d (want 21), denied at %d (want 51)", firstSuspicious, firstDenied)
	}
	if ok, _ := g.Allow(k, 10, 4, now.Add(time.Second)); !ok {
		t.Fatal("bucket did not refill")
	}
	if ok, _ := g.Allow(ClientKey(netip.MustParseAddr("203.0.113.6")), 10, 4, now); !ok {
		t.Fatal("one client's flood must not affect another")
	}
}

func TestAllowMemoryIsBounded(t *testing.T) {
	g, now := New(), time.Now()
	for i := range 400_000 {
		g.Allow(ClientKey(netip.AddrFrom4([4]byte{byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)})), 10, 4, now)
	}
	for i := range g.shards {
		if n := len(g.shards[i].clients); n > maxPerShard {
			t.Fatalf("shard %d holds %d clients", i, n)
		}
	}
}

func TestFloodDetector(t *testing.T) {
	var d FloodDetector
	now := time.Now().Truncate(time.Second)
	starts := 0
	for i := 0; i < 50; i++ {
		if _, started := d.Record(20, now); started {
			starts++
		}
	}
	if starts != 1 || !d.Active(now) {
		t.Fatalf("starts=%d active=%v, want one transition into the attack state", starts, d.Active(now))
	}
	if active, _ := d.Record(20, now.Add(30*time.Second)); !active {
		t.Error("attack state must hold between bursts")
	}
	if d.Active(now.Add(61 * time.Second)) {
		t.Error("attack state must end after the flood stops")
	}
}

func TestMatchPathCannotBeDodged(t *testing.T) {
	for _, p := range []string{"/login", "/LOGIN", "//login", "/./login", "/a/../login", "/login/", "/login/x", `/a\..\login`} {
		if !MatchPath(CleanPath(p), "/search, /login") {
			t.Errorf("%q must match", p)
		}
	}
	for _, p := range []string{"/loginx", "/", "/api/login"} {
		if MatchPath(CleanPath(p), "/search,/login") {
			t.Errorf("%q must not match", p)
		}
	}
	if MatchPath(CleanPath("/hook/../login"), "/hook") {
		t.Error("an exempt prefix must not cover paths that escape it")
	}
	if MatchPath("/x", "") || MatchPath("/x", " , ") {
		t.Error("empty rules must match nothing")
	}
}

func TestStripClearanceKeepsOtherCookies(t *testing.T) {
	h := http.Header{"Cookie": {"a=1; " + ClearanceCookie + "=zzz; b=x=y", ClearanceCookie + "=q"}}
	StripClearance(h)
	if got := h.Values("Cookie"); len(got) != 1 || got[0] != "a=1; b=x=y" {
		t.Fatalf("Cookie = %q", got)
	}
}
