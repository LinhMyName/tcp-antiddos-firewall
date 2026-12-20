package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"

	"firewall/pkg/config"
	"firewall/pkg/signatures"
)

const (
	udpSessionShards = 64
	udpMaxPacketSize = 2048
	udpBatchSize     = 64
	a2sCacheTTL      = 3 * time.Second
)

var (
	a2sInfoPrefix = []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x54} // TSource Engine Query
	udpCookieTag  = [4]byte{0xFE, 0xED, 0xC0, 0xDE}
)

// isUDPProtocol returns true if a route protocol string designates a UDP service.
func isUDPProtocol(proto string) bool {
	p := strings.ToUpper(strings.TrimSpace(proto))
	return p == "UDP" || strings.HasPrefix(p, "UDP-") || strings.HasPrefix(p, "UDP+")
}

type udpSession struct {
	clientAddr netip.AddrPort
	listenConn *net.UDPConn
	originConn *net.UDPConn
	lastSeen   atomic.Int64
	closed     atomic.Bool
	limited    bool // holds a per-IP limiter slot that must be released exactly once
}

type udpSessionShard struct {
	mu       sync.RWMutex
	sessions map[netip.AddrPort]*udpSession
}

type udpRouteServer struct {
	engine   *Engine
	route    *route
	conns    []*net.UDPConn
	localAP  netip.AddrPort
	stopCh   chan struct{}
	stopOnce sync.Once

	shards        [udpSessionShards]udpSessionShard
	sessionCount  atomic.Int64
	cookieSecret  [32]byte
	a2sMu         sync.RWMutex
	a2sCachedResp []byte
	a2sCachedAt   time.Time
}

func newUDPRouteServer(e *Engine, r *route, conns []*net.UDPConn) *udpRouteServer {
	s := &udpRouteServer{
		engine: e,
		route:  r,
		conns:  conns,
		stopCh: make(chan struct{}),
	}
	_, _ = rand.Read(s.cookieSecret[:])
	if len(conns) > 0 {
		if ua, ok := conns[0].LocalAddr().(*net.UDPAddr); ok {
			s.localAP = ua.AddrPort()
		}
	}
	for i := range s.shards {
		s.shards[i].sessions = make(map[netip.AddrPort]*udpSession, 32)
	}
	return s
}

func (s *udpRouteServer) start() {
	for _, conn := range s.conns {
		if runtime.GOOS == "linux" && s.localAP.Addr().Is4() {
			go s.serveBatchIPv4(conn)
		} else {
			go s.serveStandard(conn)
		}
	}
	go s.reapLoop()
}

func (s *udpRouteServer) stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		for _, c := range s.conns {
			_ = c.Close()
		}
		for i := range s.shards {
			sh := &s.shards[i]
			sh.mu.Lock()
			for k, sess := range sh.sessions {
				if sess.closed.CompareAndSwap(false, true) {
					_ = sess.originConn.Close()
					s.releaseSlot(sess)
				}
				delete(sh.sessions, k)
			}
			sh.mu.Unlock()
		}
		s.sessionCount.Store(0)
	})
}

func udpShardIdx(ap netip.AddrPort) uint32 {
	addr := ap.Addr().Unmap()
	var h uint32 = 2166136261 ^ uint32(ap.Port())
	if addr.Is4() {
		b := addr.As4()
		h = (h ^ uint32(b[0])) * 16777619
		h = (h ^ uint32(b[1])) * 16777619
		h = (h ^ uint32(b[2])) * 16777619
		h = (h ^ uint32(b[3])) * 16777619
		return h & (udpSessionShards - 1)
	}
	b := addr.As16()
	for i := 0; i < 16; i += 4 {
		v := uint32(b[i]) | uint32(b[i+1])<<8 | uint32(b[i+2])<<16 | uint32(b[i+3])<<24
		h = (h ^ v) * 16777619
	}
	return h & (udpSessionShards - 1)
}

// serveBatchIPv4 uses Linux recvmmsg(2) via ipv4.PacketConn.ReadBatch to process up to 64 UDP datagrams per syscall.
func (s *udpRouteServer) serveBatchIPv4(conn *net.UDPConn) {
	pc := ipv4.NewPacketConn(conn)
	msgs := make([]ipv4.Message, udpBatchSize)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, udpMaxPacketSize)}
	}
	for {
		n, err := pc.ReadBatch(msgs, 0)
		if err != nil {
			select {
			case <-s.stopCh:
				return
			case <-s.engine.stopChan:
				return
			default:
				continue
			}
		}
		for i := 0; i < n; i++ {
			ua, ok := msgs[i].Addr.(*net.UDPAddr)
			if !ok {
				continue
			}
			ap := ua.AddrPort()
			if !ap.IsValid() {
				continue
			}
			s.handleDatagram(conn, ap, msgs[i].Buffers[0][:msgs[i].N])
		}
	}
}

func (s *udpRouteServer) serveStandard(conn *net.UDPConn) {
	buf := make([]byte, udpMaxPacketSize)
	for {
		n, ap, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-s.stopCh:
				return
			case <-s.engine.stopChan:
				return
			default:
				continue
			}
		}
		s.handleDatagram(conn, ap, buf[:n])
	}
}

// computeCookie is a keyed PRF (HMAC-SHA256, per RFC 9018 guidance) over client IP:port and time window.
// The old FNV-1a prefix hash leaked a 32-bit internal state: one observed cookie let an attacker
// brute-force it offline and forge cookies for any spoofed source.
func (s *udpRouteServer) computeCookie(ap netip.AddrPort, window int64) uint32 {
	var msg [26]byte
	ip := ap.Addr().Unmap().As16()
	copy(msg[0:16], ip[:])
	binary.BigEndian.PutUint16(msg[16:18], ap.Port())
	binary.BigEndian.PutUint64(msg[18:26], uint64(window))
	m := hmac.New(sha256.New, s.cookieSecret[:])
	_, _ = m.Write(msg[:])
	var sum [sha256.Size]byte
	return binary.BigEndian.Uint32(m.Sum(sum[:0]))
}

func (s *udpRouteServer) verifyCookie(ap netip.AddrPort, payload []byte) bool {
	if len(payload) < 8 || !bytes.Equal(payload[0:4], udpCookieTag[:]) {
		return false
	}
	got := binary.BigEndian.Uint32(payload[4:8])
	win := time.Now().Unix() / 30
	return got == s.computeCookie(ap, win) || got == s.computeCookie(ap, win-1)
}

func (s *udpRouteServer) handleDatagram(listenConn *net.UDPConn, clientAP netip.AddrPort, payload []byte) {
	e := s.engine
	r := s.route
	cfg := e.cfgMgr.Get()

	e.routesMu.RLock()
	routeCfg := r.Route
	e.routesMu.RUnlock()
	if !routeCfg.Enabled {
		atomic.AddInt64(&r.blockedConns, 1)
		e.stats.IncBlocked()
		return
	}

	clientAddr := clientAP.Addr().Unmap()
	n := len(payload)

	recordDrop := func(level, sig, desc string) {
		atomic.AddInt64(&r.blockedConns, 1)
		e.stats.RecordAttack(clientAddr.String(), level, sig, desc)
	}

	// 1. Single-lock ACL check (Whitelist fast-path + Blacklist O(1)/Trie)
	isWhitelisted, blacklisted, blReason := e.acl.CheckAddr(clientAddr)
	if !isWhitelisted {
		if cfg.LockdownWhitelistOnly {
			recordDrop("HIGH", "LOCKDOWN_DROP", "UDP dropped by Whitelist-Only Lockdown Mode")
			return
		}
		if blacklisted {
			recordDrop("HIGH", "BLACKLISTED_IP", blReason)
			return
		}
		if allowed, _, reason := e.geoip.CheckInboundAddr(clientAddr); !allowed {
			recordDrop("HIGH", "GEOIP_BLOCK_IN", reason)
			return
		}
		if cfg.LayerSubnetEnabled {
			if blocked, reason := e.detector.IsAddrSubnetBlocked(clientAddr); blocked {
				recordDrop("HIGH", "SUBNET_BLOCKED", reason)
				return
			}
		}
		if blocked, _, _ := e.behavior.IsAddrBlocked(clientAddr); blocked {
			atomic.AddInt64(&r.blockedConns, 1)
			e.stats.IncBlocked()
			return
		}
	}

	// 2. Payload length guard
	if cfg.LayerUDPShieldEnabled {
		if cfg.UDPMinPayloadBytes > 0 && n < cfg.UDPMinPayloadBytes {
			recordDrop("MEDIUM", "UDP_UNDERSIZED", "UDP payload below minimum threshold")
			return
		}
		if cfg.UDPMaxPayloadBytes > 0 && n > cfg.UDPMaxPayloadBytes {
			recordDrop("MEDIUM", "UDP_OVERSIZED", "UDP payload exceeds maximum threshold")
			return
		}
	}

	// 3. Per-IP UDP PPS + BPS limiter
	if !isWhitelisted && cfg.LayerUDPShieldEnabled {
		if !e.limiter.CheckAddrUDPRate(clientAddr, n, false, cfg) {
			recordDrop("HIGH", "UDP_RATE_EXCEEDED", "Per-IP UDP PPS/BPS rate limit exceeded")
			e.behavior.AddAddrPenalty(clientAddr, 30, "UDP flood rate exceeded", cfg)
			if cfg.LayerSubnetEnabled {
				e.detector.RecordAddrBlocked(clientAddr, cfg)
			}
			return
		}
	}

	// 4. Protocol-aware UDP payload signature inspection
	inspectL7 := cfg.LayerSignatureEnabled && routeCfg.InspectionMode != "l4_fast"
	if !isWhitelisted && inspectL7 {
		res := e.signatures.InspectUDPPayload(payload, routeCfg.Protocol)
		if res.Matched {
			recordDrop(string(res.Threat), res.Signature, res.Description)
			e.behavior.AddAddrPenalty(clientAddr, res.Penalty, res.Description, cfg)
			if cfg.LayerSubnetEnabled {
				e.detector.RecordAddrBlocked(clientAddr, cfg)
			}
			if res.Threat == signatures.ThreatCritical {
				ipStr := clientAddr.String()
				_ = e.acl.AddBlacklist(ipStr, fmt.Sprintf("%s (%s)", res.Signature, res.Description))
				if cfg.KernelBlockEnabled {
					e.kernel.BlockIPAsync(ipStr, res.Signature)
				}
			}
			return
		}
	}

	// 5. Source Engine A2S_INFO Response Cache (absorbs A2S query floods directly from RAM)
	if strings.EqualFold(routeCfg.Protocol, "UDP-A2S") && bytes.HasPrefix(payload, a2sInfoPrefix) {
		s.a2sMu.RLock()
		cached := s.a2sCachedResp
		fresh := len(cached) > 0 && time.Since(s.a2sCachedAt) < a2sCacheTTL
		s.a2sMu.RUnlock()
		if fresh {
			_, _ = listenConn.WriteToUDPAddrPort(cached, clientAP)
			e.stats.AddTrafficIn(int64(n), 1)
			e.stats.AddTrafficOut(int64(len(cached)), 1)
			atomic.AddInt64(&r.bytesIn, int64(n))
			atomic.AddInt64(&r.bytesOut, int64(len(cached)))
			return
		}
	}

	// 6. Lookup existing NAT session or establish new one
	sess := s.getSession(clientAP)
	if sess == nil {
		// Optional stateless UDP cookie challenge for unknown sessions when enabled
		if !isWhitelisted && cfg.UDPCookieChallenge {
			if !s.verifyCookie(clientAP, payload) {
				cookie := s.computeCookie(clientAP, time.Now().Unix()/30)
				var challenge [8]byte
				copy(challenge[0:4], udpCookieTag[:])
				binary.BigEndian.PutUint32(challenge[4:8], cookie)
				_, _ = listenConn.WriteToUDPAddrPort(challenge[:], clientAP)
				return
			}
			// Strip 8-byte cookie prefix if payload carries application data after cookie
			if len(payload) > 8 {
				payload = payload[8:]
				n = len(payload)
			} else {
				return
			}
		}

		maxSessions := int64(cfg.MaxGlobalActive) * 2
		if maxSessions < 4096 {
			maxSessions = 4096
		}
		if s.sessionCount.Load() >= maxSessions {
			recordDrop("HIGH", "UDP_SESSION_CAP", "Max global UDP NAT sessions reached")
			return
		}

		var err error
		sess, err = s.createSession(listenConn, clientAP, routeCfg, cfg, isWhitelisted)
		if err != nil {
			return
		}
		e.stats.IncTotalConn()
		atomic.AddInt64(&r.totalConns, 1)
	}
	sess.lastSeen.Store(time.Now().UnixNano())

	e.stats.AddTrafficIn(int64(n), 1)
	atomic.AddInt64(&r.bytesIn, int64(n))

	// Optional PROXY Protocol v2 DGRAM prefix per datagram
	proxyProto := cfg.ProxyProtocol
	if routeCfg.ProxyProtocol != "" && routeCfg.ProxyProtocol != "inherit" {
		proxyProto = routeCfg.ProxyProtocol
	}
	if proxyProto == "v2" {
		hdr := BuildProxyV2UDP(clientAP, s.localAP)
		if len(hdr) > 0 {
			combined := make([]byte, len(hdr)+n)
			copy(combined, hdr)
			copy(combined[len(hdr):], payload)
			_, _ = sess.originConn.Write(combined)
			return
		}
	}
	_, _ = sess.originConn.Write(payload)
}

func (s *udpRouteServer) getSession(ap netip.AddrPort) *udpSession {
	sh := &s.shards[udpShardIdx(ap)]
	sh.mu.RLock()
	sess := sh.sessions[ap]
	sh.mu.RUnlock()
	return sess
}

func (s *udpRouteServer) createSession(listenConn *net.UDPConn, clientAP netip.AddrPort, routeCfg Route, cfg *config.Config, isWhitelisted bool) (*udpSession, error) {
	backendHost := routeCfg.OriginIP
	backendPort := routeCfg.OriginPort
	if routeCfg.IsPrimary {
		backendHost = cfg.BackendHost
		backendPort = cfg.BackendPort
	}

	if backendAddr, err := netip.ParseAddr(backendHost); err == nil {
		if !s.engine.acl.IsAddrWhitelisted(backendAddr) {
			if allowed, _, reason := s.engine.geoip.CheckOutboundAddr(backendAddr); !allowed {
				atomic.AddInt64(&s.route.blockedConns, 1)
				s.engine.stats.RecordAttack(backendAddr.String(), "HIGH", "GEOIP_BLOCK_OUT", reason)
				return nil, fmt.Errorf("outbound blocked by GeoIP")
			}
		}
	}

	// Per-IP concurrent session cap + new-session rate + global caps, shared with TCP limits:
	// stops one host (or source-port rotation) from exhausting goroutines/sockets of the NAT table.
	clientAddr := clientAP.Addr().Unmap()
	if ok, reason := s.engine.limiter.CheckAndRecordAddr(clientAddr, isWhitelisted, cfg); !ok {
		atomic.AddInt64(&s.route.blockedConns, 1)
		s.engine.stats.RecordAttack(clientAddr.String(), "MEDIUM", "UDP_SESSION_LIMIT", reason)
		if !isWhitelisted {
			s.engine.behavior.AddAddrPenalty(clientAddr, 20, reason, cfg)
		}
		return nil, fmt.Errorf("udp session limit: %s", reason)
	}
	sess := &udpSession{clientAddr: clientAP, listenConn: listenConn, limited: true}

	originAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(backendHost, strconv.Itoa(backendPort)))
	if err != nil {
		s.releaseSlot(sess)
		return nil, err
	}
	originConn, err := net.DialUDP("udp", nil, originAddr)
	if err != nil {
		s.releaseSlot(sess)
		return nil, err
	}
	sess.originConn = originConn
	sess.lastSeen.Store(time.Now().UnixNano())

	sh := &s.shards[udpShardIdx(clientAP)]
	sh.mu.Lock()
	if existing, ok := sh.sessions[clientAP]; ok {
		sh.mu.Unlock()
		_ = originConn.Close()
		s.releaseSlot(sess)
		return existing, nil
	}
	sh.sessions[clientAP] = sess
	sh.mu.Unlock()

	s.sessionCount.Add(1)
	atomic.AddInt64(&s.route.activeConns, 1)
	go s.pumpOriginToClient(sess, strings.EqualFold(routeCfg.Protocol, "UDP-A2S"))
	return sess, nil
}

func (s *udpRouteServer) pumpOriginToClient(sess *udpSession, cacheA2S bool) {
	buf := make([]byte, udpMaxPacketSize)
	for {
		timeout := s.engine.cfgMgr.Get().UDPSessionTimeoutSec
		if timeout < 5*time.Second {
			timeout = 30 * time.Second
		}
		_ = sess.originConn.SetReadDeadline(time.Now().Add(timeout))
		n, err := sess.originConn.Read(buf)
		if err != nil {
			s.removeSession(sess)
			return
		}
		sess.lastSeen.Store(time.Now().UnixNano())
		if cacheA2S && n > 5 && buf[0] == 0xFF && buf[1] == 0xFF && buf[2] == 0xFF && buf[3] == 0xFF && buf[4] == 0x49 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			s.a2sMu.Lock()
			s.a2sCachedResp = cp
			s.a2sCachedAt = time.Now()
			s.a2sMu.Unlock()
		}
		_, _ = sess.listenConn.WriteToUDPAddrPort(buf[:n], sess.clientAddr)
		s.engine.stats.AddTrafficOut(int64(n), 1)
		atomic.AddInt64(&s.route.bytesOut, int64(n))
	}
}

func (s *udpRouteServer) removeSession(sess *udpSession) {
	if !sess.closed.CompareAndSwap(false, true) {
		return
	}
	_ = sess.originConn.Close()
	s.releaseSlot(sess)
	sh := &s.shards[udpShardIdx(sess.clientAddr)]
	sh.mu.Lock()
	if cur, ok := sh.sessions[sess.clientAddr]; ok && cur == sess {
		delete(sh.sessions, sess.clientAddr)
		s.sessionCount.Add(-1)
		atomic.AddInt64(&s.route.activeConns, -1)
	}
	sh.mu.Unlock()
}

func (s *udpRouteServer) reapLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-s.engine.stopChan:
			return
		case <-ticker.C:
			timeout := s.engine.cfgMgr.Get().UDPSessionTimeoutSec
			if timeout < 5*time.Second {
				timeout = 30 * time.Second
			}
			cutoff := time.Now().Add(-timeout).UnixNano()
			for i := range s.shards {
				sh := &s.shards[i]
				sh.mu.Lock()
				for k, sess := range sh.sessions {
					if sess.lastSeen.Load() < cutoff {
						if sess.closed.CompareAndSwap(false, true) {
							_ = sess.originConn.Close()
							s.releaseSlot(sess)
							delete(sh.sessions, k)
							s.sessionCount.Add(-1)
							atomic.AddInt64(&s.route.activeConns, -1)
						}
					}
				}
				sh.mu.Unlock()
			}
		}
	}
}

func (s *udpRouteServer) releaseSlot(sess *udpSession) {
	if sess.limited {
		sess.limited = false
		s.engine.limiter.ReleaseAddr(sess.clientAddr.Addr().Unmap())
	}
}
