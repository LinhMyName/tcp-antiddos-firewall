package httpguard

import (
	_ "embed"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

//go:embed challenge.html
var challengeHTML string

// WriteChallenge answers a request with the proof-of-work page (or JSON for non-browser clients).
// closeConn frees the connection slot while the client works; use it only during a flood, because a browser
// loading many assets would otherwise reconnect fast enough to hit its connection rate limit.
func (g *Guard) WriteChallenge(w http.ResponseWriter, r *http.Request, key netip.Prefix, difficulty int, closeConn bool, now time.Time) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Firewall-Challenge", "required")
	h.Set("X-Content-Type-Options", "nosniff")
	if closeConn {
		h.Set("Connection", "close")
	}
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"ok":false,"error":"browser challenge required"}`))
		return
	}
	seed := g.NewSeed(key, difficulty, now) // base64url: safe inside HTML, JS strings and CSP
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+seed+"'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'")
	w.WriteHeader(http.StatusForbidden)
	_, _ = strings.NewReplacer(
		"{{SEED}}", seed,
		"{{BITS}}", strconv.Itoa(ClampDifficulty(difficulty)),
		"{{VERIFY}}", VerifyPath,
	).WriteString(w, challengeHTML)
}

// HandleVerify checks a posted solution and sets the clearance cookie. It reports whether the solution was valid.
func (g *Guard) HandleVerify(w http.ResponseWriter, r *http.Request, key netip.Prefix, ttl time.Duration, now time.Time) bool {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if !g.VerifySolution(key, r.PostFormValue("seed"), r.PostFormValue("n"), now) {
		w.WriteHeader(http.StatusForbidden)
		return false
	}
	http.SetCookie(w, &http.Cookie{
		Name:     ClearanceCookie,
		Value:    g.IssueClearance(key, ttl, now),
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})
	w.WriteHeader(http.StatusNoContent)
	return true
}

// StripClearance removes the firewall's own cookie so it is never exposed to the origin.
func StripClearance(h http.Header) {
	lines := h.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	var kept []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			if part != "" && !strings.HasPrefix(part, ClearanceCookie+"=") {
				kept = append(kept, part)
			}
		}
	}
	h.Del("Cookie")
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}
