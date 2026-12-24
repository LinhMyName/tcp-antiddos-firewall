package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"firewall/pkg/config"
	"firewall/pkg/httpguard"
)

const (
	httpWriteTimeout   = 15 * time.Second
	httpKeepAlive      = 60 * time.Second
	tlsCertCheckPeriod = time.Minute
)

// isHTTPProtocol returns true if a route is served by the HTTP-aware proxy (challenge + per-request limits).
func isHTTPProtocol(proto string) bool {
	p := strings.ToUpper(strings.TrimSpace(proto))
	return p == "HTTP" || p == "HTTPS"
}

// httpConnLimits returns cfg with the per-IP connection limits browsers need: they open ~6 parallel
// connections at once, which the game-oriented external limits would treat as an attack.
func httpConnLimits(cfg *config.Config) *config.Config {
	c := *cfg
	c.MaxConnPerExternalIP = cfg.HTTPMaxConnPerIP
	c.MaxConnRateExternal = cfg.HTTPMaxConnRate
	return &c
}

// httpClientConn is a client connection that already passed the L4 layers. It replays the bytes consumed by
// first-packet inspection and keeps traffic accounting, bandwidth caps and slow-read protection in place.
type httpClientConn struct {
	net.Conn
	engine      *Engine
	route       *route
	cfg         Route // route settings when the connection was accepted
	addr        netip.Addr
	whitelisted bool
	prefix      []byte
	lastActive  atomic.Int64
	closed      chan struct{}
	closeOnce   sync.Once
}

func (c *httpClientConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil // already counted by the caller
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.lastActive.Store(time.Now().UnixNano())
		c.engine.stats.AddTrafficIn(int64(n), 1)
		if c.route != nil {
			atomic.AddInt64(&c.route.bytesIn, int64(n))
		}
		if !c.engine.limiter.CheckAddrBandwidth(c.addr, int64(n), c.whitelisted, c.engine.cfgMgr.Get()) {
			c.engine.recordRouteDrop(c.route, c.addr, "MEDIUM", "BANDWIDTH_FLOOD", "HTTP bandwidth rate exceeded")
			return 0, errors.New("bandwidth limit exceeded")
		}
	}
	return n, err
}

func (c *httpClientConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(httpWriteTimeout))
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.lastActive.Store(time.Now().UnixNano())
		c.engine.stats.AddTrafficOut(int64(n), 1)
		if c.route != nil {
			atomic.AddInt64(&c.route.bytesOut, int64(n))
		}
	}
	return n, err
}

func (c *httpClientConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type httpConnKey struct{}

// httpFrontend is the shared HTTP server behind every HTTP/HTTPS route. The engine's own listeners
// accept and filter connections, then hand the survivors over through conns.
type httpFrontend struct {
	engine *Engine
	guard  *httpguard.Guard
	server *http.Server
	conns  chan net.Conn
	done   chan struct{}
	once   sync.Once
	proxy  *httputil.ReverseProxy
	pooled *http.Transport // reuses origin connections
	direct *http.Transport // one origin connection per request, required to carry a PROXY header

	certMu      sync.Mutex
	cert        *tls.Certificate
	certKey     string
	certChecked time.Time
}

func newHTTPFrontend(e *Engine) *httpFrontend {
	f := &httpFrontend{
		engine: e,
		guard:  httpguard.New(),
		conns:  make(chan net.Conn),
		done:   make(chan struct{}),
	}
	f.pooled = &http.Transport{
		DialContext:         f.dialOrigin,
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
	}
	f.direct = f.pooled.Clone()
	f.direct.DisableKeepAlives = true
	quiet := log.New(io.Discard, "", 0) // floods must not turn into log floods
	f.proxy = &httputil.ReverseProxy{
		Rewrite:      f.rewrite,
		Transport:    f,
		ErrorHandler: f.originError,
		ErrorLog:     quiet,
	}
	f.server = &http.Server{
		Handler:           http.HandlerFunc(f.handle),
		ReadHeaderTimeout: max(e.cfgMgr.Get().SlowlorisTimeoutSec, time.Second),
		IdleTimeout:       httpKeepAlive,
		MaxHeaderBytes:    32 * 1024,
		ErrorLog:          quiet,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if t, ok := c.(*tls.Conn); ok {
				c = t.NetConn()
			}
			return context.WithValue(ctx, httpConnKey{}, c)
		},
	}
	go func() { _ = f.server.Serve(f) }()
	return f
}

// Accept, Close and Addr implement net.Listener over the hand-off channel.
func (f *httpFrontend) Accept() (net.Conn, error) {
	select {
	case c := <-f.conns:
		return c, nil
	case <-f.done:
		return nil, net.ErrClosed
	}
}

func (f *httpFrontend) Close() error {
	f.once.Do(func() { close(f.done) })
	return nil
}

func (f *httpFrontend) Addr() net.Addr { return &net.TCPAddr{} }

func (f *httpFrontend) stop() {
	_ = f.Close()
	_ = f.server.Close()
	f.pooled.CloseIdleConnections()
}

// serve hands one filtered connection to the HTTP server and blocks until it ends, so the caller's
// limiter slot is held for the connection's whole life, upgraded WebSocket connections included.
func (f *httpFrontend) serve(c *httpClientConn, idle time.Duration) {
	c.closed = make(chan struct{})
	c.lastActive.Store(time.Now().UnixNano())
	defer c.Close()

	var conn net.Conn = c
	if strings.EqualFold(c.cfg.Protocol, "HTTPS") {
		conn = tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: f.getCertificate})
	}
	select {
	case f.conns <- conn:
	case <-f.done:
		return
	}

	var tick <-chan time.Time
	if idle > 0 {
		t := time.NewTicker(max(idle/4, 100*time.Millisecond))
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-c.closed:
			return
		case <-f.done:
			return
		case <-tick:
			if time.Now().UnixNano()-c.lastActive.Load() > int64(idle) {
				return
			}
		}
	}
}

func loadTLSCert(cfg *config.Config) (*tls.Certificate, error) {
	if cfg.HTTPTLSCertFile == "" || cfg.HTTPTLSKeyFile == "" {
		return nil, errors.New("HTTPS routes need http_tls_cert_file and http_tls_key_file in config.txt")
	}
	cert, err := tls.LoadX509KeyPair(cfg.HTTPTLSCertFile, cfg.HTTPTLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load HTTPS certificate: %w", err)
	}
	return &cert, nil
}

// getCertificate reloads the certificate when its files change (e.g. after a Let's Encrypt renewal).
func (f *httpFrontend) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.certMu.Lock()
	defer f.certMu.Unlock()
	if f.cert != nil && time.Since(f.certChecked) < tlsCertCheckPeriod {
		return f.cert, nil
	}
	f.certChecked = time.Now()
	cfg := f.engine.cfgMgr.Get()
	key := cfg.HTTPTLSCertFile + "|" + cfg.HTTPTLSKeyFile
	for _, name := range []string{cfg.HTTPTLSCertFile, cfg.HTTPTLSKeyFile} {
		if info, err := os.Stat(name); err == nil {
			key += "|" + info.ModTime().String()
		}
	}
	if f.cert != nil && key == f.certKey {
		return f.cert, nil
	}
	cert, err := loadTLSCert(cfg)
	if err != nil {
		if f.cert != nil { // keep serving the old certificate while a renewal is half written
			fmt.Printf("[HTTP] Keeping previous certificate: %v\n", err)
			return f.cert, nil
		}
		return nil, err
	}
	f.cert, f.certKey = cert, key
	return cert, nil
}

func (f *httpFrontend) handle(w http.ResponseWriter, r *http.Request) {
	c := r.Context().Value(httpConnKey{}).(*httpClientConn)
	if r.Method == http.MethodConnect || r.Method == http.MethodTrace {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !c.whitelisted && !f.admit(w, r, c) {
		return
	}
	if r.Body != nil && r.Body != http.NoBody && !c.whitelisted {
		cfg := f.engine.cfgMgr.Get()
		if cfg.LayerSlowlorisEnabled && cfg.SlowlorisTimeoutSec > 0 && cfg.SlowlorisMinBytes > 0 {
			r.Body = &slowBodyGuard{
				ReadCloser: r.Body, rc: http.NewResponseController(w), conn: c,
				window: cfg.SlowlorisTimeoutSec, minBytes: cfg.SlowlorisMinBytes,
			}
		}
	}
	f.proxy.ServeHTTP(w, r)
}

// admit applies the L7 checks to one request. It returns false after answering the request itself.
func (f *httpFrontend) admit(w http.ResponseWriter, r *http.Request, c *httpClientConn) bool {
	e, cfg, now := f.engine, f.engine.cfgMgr.Get(), time.Now()

	// A keep-alive connection outlives its accept-time checks, so bans are enforced per request as well.
	if _, blacklisted, _ := e.acl.CheckAddr(c.addr); blacklisted || cfg.LockdownWhitelistOnly {
		panic(http.ErrAbortHandler)
	}
	if blocked, _, _ := e.behavior.IsAddrBlocked(c.addr); blocked {
		panic(http.ErrAbortHandler)
	}

	key := httpguard.ClientKey(c.addr)
	allowed, suspicious := f.guard.Allow(key, cfg.HTTPMaxRPSPerIP, cfg.HTTPChallengeRPS, now)
	if !allowed {
		e.recordRouteDrop(c.route, c.addr, "MEDIUM", "HTTP_RATE_LIMIT", "HTTP request rate exceeded for IP")
		e.behavior.AddAddrPenalty(c.addr, 5, "HTTP request flood", cfg)
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusTooManyRequests)
		return false
	}
	if cfg.HTTPChallengeMode == "off" {
		return true
	}
	if r.URL.Path == httpguard.VerifyPath {
		if !f.guard.HandleVerify(w, r, key, cfg.HTTPChallengeTTLSec, now) {
			e.recordRouteDrop(c.route, c.addr, "MEDIUM", "HTTP_BAD_POW", "Invalid challenge solution")
			e.behavior.AddAddrPenalty(c.addr, 10, "Invalid challenge solution", cfg)
		}
		return false
	}
	cleaned := httpguard.CleanPath(r.URL.Path)
	if httpguard.MatchPath(cleaned, cfg.HTTPChallengeExempt) || f.guard.HasClearance(r, key, now) {
		return true
	}
	flooded := false
	if c.route != nil {
		var started bool
		flooded, started = c.route.httpFlood.Record(cfg.HTTPChallengeGlobalRPS, now)
		if started {
			fmt.Printf("[HTTP-GUARD] Route #%d is under HTTP flood: challenging every visitor without clearance\n", c.cfg.ID)
		}
	}
	if cfg.HTTPChallengeMode != "always" && !flooded && !suspicious && !httpguard.MatchPath(cleaned, cfg.HTTPChallengePaths) {
		return true
	}
	e.stats.CountLayer("HTTP_CHALLENGE")
	f.guard.WriteChallenge(w, r, key, cfg.HTTPChallengeDifficulty, flooded, now)
	return false
}

// slowBodyGuard enforces the Slowloris minimum throughput on request bodies (RUDY-style slow POST).
type slowBodyGuard struct {
	io.ReadCloser
	rc       *http.ResponseController
	conn     *httpClientConn
	window   time.Duration
	minBytes int64
	deadline time.Time
	got      int64
}

func (b *slowBodyGuard) Read(p []byte) (int, error) {
	now := time.Now()
	if b.deadline.IsZero() || b.got >= b.minBytes {
		b.deadline, b.got = now.Add(b.window), 0
		_ = b.rc.SetReadDeadline(b.deadline)
	}
	n, err := b.ReadCloser.Read(p)
	b.got += int64(n)
	if err != nil {
		if isTimeout(err) {
			e := b.conn.engine
			e.recordRouteDrop(b.conn.route, b.conn.addr, "MEDIUM", "HTTP_SLOW_BODY", "Request body below minimum throughput")
			e.behavior.AddAddrPenalty(b.conn.addr, 45, "Slow HTTP body", e.cfgMgr.Get())
		} else {
			_ = b.rc.SetReadDeadline(time.Time{})
		}
	}
	return n, err
}

func (f *httpFrontend) rewrite(pr *httputil.ProxyRequest) {
	c := pr.In.Context().Value(httpConnKey{}).(*httpClientConn)
	host, port, _ := f.engine.originFor(c.route, c.cfg)
	pr.SetURL(&url.URL{Scheme: "http", Host: net.JoinHostPort(host, strconv.Itoa(port))})
	pr.Out.Host = pr.In.Host
	pr.Out.URL.RawQuery = pr.In.URL.RawQuery
	pr.SetXForwarded() // replaces any client-supplied X-Forwarded-*
	pr.Out.Header.Set("X-Real-IP", c.addr.String())
	httpguard.StripClearance(pr.Out.Header)
}

// RoundTrip picks the transport according to the route's PROXY protocol mode.
func (f *httpFrontend) RoundTrip(r *http.Request) (*http.Response, error) {
	c := r.Context().Value(httpConnKey{}).(*httpClientConn)
	if _, _, proxyProto := f.engine.originFor(c.route, c.cfg); proxyProto != "" && proxyProto != "off" {
		return f.direct.RoundTrip(r)
	}
	return f.pooled.RoundTrip(r)
}

func (f *httpFrontend) dialOrigin(ctx context.Context, network, addr string) (net.Conn, error) {
	e := f.engine
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, network, addr)
	c, _ := ctx.Value(httpConnKey{}).(*httpClientConn)
	if c == nil {
		return conn, err
	}
	if err != nil {
		c.route.setOriginStatus("OFFLINE")
		fmt.Printf("[FIREWALL] Failed to connect to origin on %s: %v\n", addr, err)
		return nil, err
	}
	c.route.setOriginStatus("ONLINE")
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		if remote, ok := netip.AddrFromSlice(ta.IP); ok && !e.acl.IsAddrWhitelisted(remote.Unmap()) {
			if allowed, _, reason := e.geoip.CheckOutboundAddr(remote); !allowed {
				_ = conn.Close()
				e.recordRouteDrop(c.route, remote.Unmap(), "HIGH", "GEOIP_BLOCK_OUT", reason)
				return nil, errors.New("origin blocked by GeoIP policy")
			}
		}
	}
	tuneTCPConn(conn)
	if _, _, proxyProto := e.originFor(c.route, c.cfg); proxyProto != "" && proxyProto != "off" {
		_ = conn.SetWriteDeadline(time.Now().Add(httpWriteTimeout))
		if _, err := conn.Write(BuildProxyHeader(proxyProto, c, conn)); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetWriteDeadline(time.Time{})
	}
	return conn, nil
}

func (f *httpFrontend) originError(w http.ResponseWriter, _ *http.Request, _ error) {
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusBadGateway) // never reveal the origin address
}

func (r *route) setOriginStatus(status string) {
	if r == nil {
		return
	}
	r.statusMu.Lock()
	r.originStatus = status
	r.statusMu.Unlock()
}

// recordRouteDrop records a blocked event against both the route and the global counters.
func (e *Engine) recordRouteDrop(r *route, addr netip.Addr, level, sig, desc string) {
	if r != nil {
		atomic.AddInt64(&r.blockedConns, 1)
	}
	e.stats.RecordAttack(addr.String(), level, sig, desc)
}

// originFor resolves the origin address and PROXY protocol mode for a route.
func (e *Engine) originFor(r *route, rc Route) (host string, port int, proxyProto string) {
	cfg := e.cfgMgr.Get()
	host, port, proxyProto = cfg.BackendHost, cfg.BackendPort, cfg.ProxyProtocol
	if r != nil && !rc.IsPrimary {
		host, port = rc.OriginIP, rc.OriginPort
	}
	if rc.ProxyProtocol != "" && rc.ProxyProtocol != "inherit" {
		proxyProto = rc.ProxyProtocol
	}
	return host, port, proxyProto
}

// HTTPUnderAttack reports whether any HTTP route is currently in flood mode.
func (e *Engine) HTTPUnderAttack() bool {
	now := time.Now()
	e.routesMu.RLock()
	defer e.routesMu.RUnlock()
	for _, r := range e.routes {
		if r.httpFlood.Active(now) {
			return true
		}
	}
	return false
}
