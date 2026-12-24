// Package httpguard implements the Layer 7 HTTP flood defense: a stateless proof-of-work browser
// challenge, signed clearance cookies, and per-client request rate tracking.
package httpguard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// ClearanceCookie carries the signed proof that a client solved a challenge.
	ClearanceCookie = "fw_clearance"
	// VerifyPath receives challenge solutions. It is answered by the firewall and never reaches the origin.
	VerifyPath = "/.well-known/fw-challenge"

	MinDifficulty = 8
	MaxDifficulty = 24

	seedTTL        = 5 * time.Minute
	burstSeconds   = 5
	numShards      = 64
	maxPerShard    = 4096
	seedLen        = 8 + 8 + 1 + 16
	clearanceLen   = 8 + 16
	maxSolutionLen = 20
)

type client struct {
	hard, soft float64 // tokens left in each bucket
	last       int64
}

type shard struct {
	mu      sync.Mutex
	clients map[netip.Prefix]*client
}

// Guard issues and verifies challenges. All challenge state lives in signed values held by the client,
// so a flood of unsolved challenges costs no memory.
type Guard struct {
	secret [32]byte
	shards [numShards]shard
}

// New creates a Guard with a fresh random signing key.
func New() *Guard {
	g := &Guard{}
	_, _ = rand.Read(g.secret[:])
	for i := range g.shards {
		g.shards[i].clients = make(map[netip.Prefix]*client)
	}
	return g
}

// ClientKey groups addresses belonging to one client: a single IPv4 address, or an IPv6 /64,
// because one IPv6 host can freely rotate through its whole /64.
func ClientKey(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	n := 32
	if addr.Is6() {
		n = 64
	}
	p, _ := addr.Prefix(n)
	return p
}

func (g *Guard) sign(purpose string, key netip.Prefix, body []byte) []byte {
	mac := hmac.New(sha256.New, g.secret[:])
	_, _ = mac.Write([]byte(purpose))
	ip := key.Addr().As16()
	_, _ = mac.Write(ip[:])
	_, _ = mac.Write(body)
	return mac.Sum(nil)[:16]
}

// ClampDifficulty keeps the configured work factor within a range browsers can solve.
func ClampDifficulty(d int) int {
	return min(max(d, MinDifficulty), MaxDifficulty)
}

// NewSeed issues a challenge seed bound to the client, the current time and a difficulty.
func (g *Guard) NewSeed(key netip.Prefix, difficulty int, now time.Time) string {
	b := make([]byte, 17, seedLen)
	binary.BigEndian.PutUint64(b, uint64(now.Unix()))
	_, _ = rand.Read(b[8:16])
	b[16] = byte(ClampDifficulty(difficulty))
	return base64.RawURLEncoding.EncodeToString(append(b, g.sign("seed", key, b)...))
}

// VerifySolution checks that seed was issued to this client recently and that solution meets its difficulty.
func (g *Guard) VerifySolution(key netip.Prefix, seed, solution string, now time.Time) bool {
	if solution == "" || len(solution) > maxSolutionLen {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(seed)
	if err != nil || len(b) != seedLen || !hmac.Equal(b[17:], g.sign("seed", key, b[:17])) {
		return false
	}
	age := now.Sub(time.Unix(int64(binary.BigEndian.Uint64(b)), 0))
	if age < -time.Minute || age > seedTTL {
		return false
	}
	return LeadingZeroBits(sha256.Sum256([]byte(seed+"."+solution))) >= int(b[16])
}

// LeadingZeroBits counts the leading zero bits of a hash.
func LeadingZeroBits(h [32]byte) int {
	n := 0
	for _, b := range h {
		if b != 0 {
			return n + bits.LeadingZeros8(b)
		}
		n += 8
	}
	return n
}

// IssueClearance returns a signed cookie value valid for this client until now+ttl.
func (g *Guard) IssueClearance(key netip.Prefix, ttl time.Duration, now time.Time) string {
	b := make([]byte, 8, clearanceLen)
	binary.BigEndian.PutUint64(b, uint64(now.Add(ttl).Unix()))
	return base64.RawURLEncoding.EncodeToString(append(b, g.sign("clearance", key, b)...))
}

// HasClearance reports whether the request carries an unexpired clearance issued to this client.
func (g *Guard) HasClearance(r *http.Request, key netip.Prefix, now time.Time) bool {
	c, err := r.Cookie(ClearanceCookie)
	if err != nil {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(b) != clearanceLen || !hmac.Equal(b[8:], g.sign("clearance", key, b[:8])) {
		return false
	}
	return now.Unix() < int64(binary.BigEndian.Uint64(b))
}

// Allow charges one request to the client's token buckets (5 seconds of burst each).
// allowed is false above hardRPS; suspicious is true above softRPS. A limit <= 0 disables that bucket.
func (g *Guard) Allow(key netip.Prefix, hardRPS, softRPS int, now time.Time) (allowed, suspicious bool) {
	ip := key.Addr().As16()
	h := uint32(2166136261)
	for _, b := range ip {
		h = (h ^ uint32(b)) * 16777619
	}
	s := &g.shards[h%numShards]
	nano := now.UnixNano()

	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[key]
	if !ok {
		if len(s.clients) >= maxPerShard {
			s.evictLocked(nano)
		}
		c = &client{hard: float64(hardRPS * burstSeconds), soft: float64(softRPS * burstSeconds), last: nano}
		s.clients[key] = c
	}
	elapsed := max(0, float64(nano-c.last)/float64(time.Second))
	c.last = nano
	return take(&c.hard, hardRPS, elapsed), !take(&c.soft, softRPS, elapsed)
}

func take(tokens *float64, rps int, elapsed float64) bool {
	if rps <= 0 {
		return true
	}
	*tokens = min(float64(rps*burstSeconds), *tokens+elapsed*float64(rps))
	if *tokens < 1 {
		return false
	}
	*tokens--
	return true
}

// evictLocked makes room for one client. It looks at a small random sample instead of the whole shard,
// so a flood from many addresses cannot turn every request into a full scan.
func (s *shard) evictLocked(nano int64) {
	seen := 0
	for k, c := range s.clients {
		if stale := nano-c.last > int64(burstSeconds*time.Second); stale || len(s.clients) >= maxPerShard && seen == 15 {
			delete(s.clients, k) // a stale client's buckets are full again, so nothing is lost
		}
		if seen++; seen == 16 {
			return
		}
	}
}

// FloodDetector flags a route as under attack when requests without clearance exceed a rate.
// Challenged clients keep being counted, so the state holds for as long as the flood does,
// while visitors who already hold a clearance never contribute to it.
type FloodDetector struct {
	sec   atomic.Int64
	count atomic.Int64
	until atomic.Int64
}

const floodHold = 60 * time.Second

// Record counts one uncleared request. started is true only on the transition into the attack state.
func (d *FloodDetector) Record(threshold int, now time.Time) (active, started bool) {
	if threshold <= 0 {
		return false, false
	}
	sec := now.Unix()
	if prev := d.sec.Load(); prev != sec && d.sec.CompareAndSwap(prev, sec) {
		d.count.Store(0)
	}
	wasActive := d.Active(now)
	if d.count.Add(1) <= int64(threshold) {
		return wasActive, false
	}
	prev := d.until.Swap(now.Add(floodHold).UnixNano())
	return true, prev < now.UnixNano()
}

// Active reports whether the route is currently considered under attack.
func (d *FloodDetector) Active(now time.Time) bool {
	return now.UnixNano() < d.until.Load()
}

// CleanPath normalizes a decoded URL path so "//login", "/./LOGIN" or "/a/../login" cannot dodge a path rule.
func CleanPath(p string) string {
	return strings.ToLower(path.Clean("/" + strings.ReplaceAll(p, `\`, "/")))
}

// MatchPath reports whether a cleaned path equals, or is below, one of the comma-separated path prefixes.
func MatchPath(cleaned, rules string) bool {
	for rules != "" {
		var rule string
		rule, rules, _ = strings.Cut(rules, ",")
		if rule = strings.TrimSpace(rule); rule == "" {
			continue
		}
		rule = CleanPath(rule)
		if rule == "/" || cleaned == rule || strings.HasPrefix(cleaned, rule+"/") {
			return true
		}
	}
	return false
}
