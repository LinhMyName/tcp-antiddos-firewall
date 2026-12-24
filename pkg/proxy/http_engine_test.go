package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"firewall/pkg/config"
	"firewall/pkg/httpguard"
)

type httpFixture struct {
	engine *Engine
	addr   string
	client *http.Client
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// clientDialer connects from 127.0.0.9: the origin's 127.0.0.1 is whitelisted automatically and would skip every check.
var clientDialer = &net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 9)}}

func newHTTPFixture(t *testing.T, proto, proxyProto string, origin net.Addr, mutate func(*config.Config)) *httpFixture {
	t.Helper()
	dir := t.TempDir()
	wl := filepath.Join(dir, "whitelist.txt")
	if err := os.WriteFile(wl, []byte("127.0.0.1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	mgr, err := config.NewManager(filepath.Join(dir, "config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	mgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.WebEnabled = false
		c.FirewallHost = "127.0.0.1"
		c.FirewallPort = freePort(t)
		c.WhitelistFile = wl
		c.BlacklistFile = filepath.Join(dir, "blacklist.txt")
		c.HTTPChallengeDifficulty = 8
		if mutate != nil {
			mutate(c)
		}
	})
	e := NewEngine(mgr)
	t.Cleanup(e.Stop)
	port := freePort(t)
	if _, err := e.AddRouteWithBind("web", "", "127.0.0.1", port, "127.0.0.1", origin.(*net.TCPAddr).Port, proto, proxyProto, "standard"); err != nil {
		t.Fatal(err)
	}
	go func() { _ = e.Start() }()
	f := &httpFixture{engine: e, addr: fmt.Sprintf("127.0.0.1:%d", port)}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return clientDialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	t.Cleanup(tr.CloseIdleConnections)
	f.client = &http.Client{Transport: tr, Timeout: 5 * time.Second}
	for range 100 {
		if e.Running() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return f
}

func (f *httpFixture) do(t *testing.T, method, path, cookie string) (*http.Response, string) {
	t.Helper()
	r, _ := http.NewRequest(method, "http://"+f.addr+path, nil)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("X-Forwarded-For", "6.6.6.6")
	r.Header.Set("X-Real-Ip", "6.6.6.6")
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	resp, err := f.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

var seedRe = regexp.MustCompile(`seed = '([^']+)'`)

// clearance solves the challenge found in page and returns the resulting Cookie header value.
func (f *httpFixture) clearance(t *testing.T, page string) string {
	t.Helper()
	m := seedRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no seed in challenge page: %.200s", page)
	}
	n := 0
	for httpguard.LeadingZeroBits(sha256.Sum256([]byte(m[1]+"."+strconv.Itoa(n)))) < 8 {
		n++
	}
	resp, err := f.client.PostForm("http://"+f.addr+httpguard.VerifyPath, url.Values{"seed": {m[1]}, "n": {strconv.Itoa(n)}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || len(resp.Cookies()) != 1 {
		t.Fatalf("verify: status %d cookies %v", resp.StatusCode, resp.Cookies())
	}
	c := resp.Cookies()[0]
	return c.Name + "=" + c.Value
}

func echoOrigin(t *testing.T) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "host=%s uri=%s xff=%s real=%s cookie=%s body=%s", r.Host, r.RequestURI,
			r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Real-IP"), r.Header.Get("Cookie"), body)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestHTTPChallengeProtectsListedPaths(t *testing.T) {
	origin := echoOrigin(t)
	f := newHTTPFixture(t, "HTTP", "off", origin.Listener.Addr(), func(c *config.Config) {
		c.HTTPChallengePaths = "/login"
		c.HTTPChallengeExempt = "/login/webhook"
	})

	resp, body := f.do(t, "GET", "/page?a=1;b=2", "")
	if want := fmt.Sprintf("host=%s uri=/page?a=1;b=2 xff=127.0.0.9 real=127.0.0.9 cookie= body=", f.addr); resp.StatusCode != 200 || body != want {
		t.Fatalf("ordinary page: %d %q, want %q", resp.StatusCode, body, want)
	}
	if resp, _ := f.do(t, "POST", "/login/webhook", ""); resp.StatusCode != 200 {
		t.Fatalf("exempt path: %d", resp.StatusCode)
	}
	resp, page := f.do(t, "GET", "//login", "")
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Firewall-Challenge") == "" {
		t.Fatalf("protected path without clearance: %d", resp.StatusCode)
	}
	if resp, _ := f.do(t, "GET", "/login", httpguard.ClearanceCookie+"=forged"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forged clearance: %d", resp.StatusCode)
	}
	cookie := f.clearance(t, page)
	resp, body = f.do(t, "GET", "/login", "sid=7; "+cookie)
	if resp.StatusCode != 200 || !strings.Contains(body, "cookie=sid=7 ") {
		t.Fatalf("with clearance: %d %q (the firewall cookie must not reach the origin)", resp.StatusCode, body)
	}
}

func TestHTTPFloodTriggersChallengeAndRateLimit(t *testing.T) {
	origin := echoOrigin(t)
	f := newHTTPFixture(t, "HTTP", "off", origin.Listener.Addr(), func(c *config.Config) {
		c.HTTPChallengeRPS = 0
		c.HTTPChallengeGlobalRPS = 10
		c.HTTPMaxRPSPerIP = 20 // 100 requests of burst
		c.HTTPMaxConnRate = 1000
		c.PenaltyThreshold = 1 << 30
	})
	count := map[int]int{}
	var page string
	for range 130 {
		resp, body := f.do(t, "GET", "/", "")
		count[resp.StatusCode]++
		if resp.StatusCode == http.StatusForbidden {
			page = body
		}
	}
	if count[403] == 0 || count[429] == 0 || !f.engine.HTTPUnderAttack() {
		t.Fatalf("status counts %v, under attack %v", count, f.engine.HTTPUnderAttack())
	}
	if f.engine.SurgeMode() != "NORMAL" {
		t.Error("an HTTP flood must not put game routes into surge mode")
	}
	time.Sleep(300 * time.Millisecond) // refill a few tokens
	if resp, _ := f.do(t, "GET", "/", f.clearance(t, page)); resp.StatusCode != 200 {
		t.Fatalf("visitor with clearance during a flood: %d", resp.StatusCode)
	}
}

func TestHTTPProxyProtocolCarriesClientPerRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				line, _ := br.ReadString('\n')
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				line = strings.TrimSpace(line)
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(line), line)
			}()
		}
	}()
	f := newHTTPFixture(t, "HTTP", "v1", ln.Addr(), nil)
	for range 2 {
		if resp, body := f.do(t, "GET", "/", ""); resp.StatusCode != 200 || !strings.HasPrefix(body, "PROXY TCP4 127.0.0.9 127.0.0.1 ") {
			t.Fatalf("%d %q", resp.StatusCode, body)
		}
	}
}

func TestHTTPUpgradeAndIdleTimeout(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_, _ = io.Copy(conn, rw)
	}))
	defer origin.Close()
	f := newHTTPFixture(t, "HTTP", "off", origin.Listener.Addr(), func(c *config.Config) { c.IdleTimeoutSec = time.Second })
	c, err := clientDialer.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: x\r\nUser-Agent: test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	fmt.Fprint(c, "ping\n")
	if line, err := br.ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("echo %q %v", line, err)
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("idle upgraded connection was not closed: %v", err)
	}
	for range 100 {
		if f.engine.ActiveConnections() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("limiter slot leaked: %d active", f.engine.ActiveConnections())
}

func TestHTTPSlowBodyIsCut(t *testing.T) {
	origin := echoOrigin(t)
	f := newHTTPFixture(t, "HTTP", "off", origin.Listener.Addr(), func(c *config.Config) {
		c.SlowlorisTimeoutSec = time.Second
		c.SlowlorisMinBytes = 100
	})
	c, err := clientDialer.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "POST /form HTTP/1.1\r\nHost: example.test\r\nUser-Agent: test\r\nContent-Length: 1000000\r\n\r\n")
	closed := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, c); close(closed) }()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-closed:
			if n := f.engine.Stats().Snapshot().LayerCounts["HTTP_SLOW_BODY"]; n != 1 {
				t.Fatalf("HTTP_SLOW_BODY = %d, want 1", n)
			}
			return
		case <-deadline:
			t.Fatal("trickled request body was allowed to continue")
		case <-time.After(100 * time.Millisecond):
			_, _ = c.Write([]byte("x"))
		}
	}
}

func TestHTTPSRouteTerminatesTLS(t *testing.T) {
	origin := echoOrigin(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0600)

	f := newHTTPFixture(t, "HTTPS", "off", origin.Listener.Addr(), func(c *config.Config) {
		c.HTTPTLSCertFile, c.HTTPTLSKeyFile = certFile, keyFile
	})
	resp, err := f.client.Get("https://" + f.addr + "/x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || !strings.Contains(string(b), "uri=/x xff=127.0.0.9") {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	f.engine.cfgMgr.Update(func(c *config.Config) { c.HTTPTLSCertFile = "" })
	if _, err := f.engine.AddRoute("no cert", "", 0, "127.0.0.1", 80, "HTTPS", "off", "standard"); err == nil {
		t.Fatal("HTTPS route accepted without a certificate")
	}
}
