package proxy

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"firewall/pkg/acl"
	"firewall/pkg/behavior"
	"firewall/pkg/config"
	"firewall/pkg/detector"
	"firewall/pkg/geoip"
	"firewall/pkg/halfopen"
	"firewall/pkg/kernel"
	"firewall/pkg/limiter"
	"firewall/pkg/signatures"
	"firewall/pkg/stats"
	"firewall/pkg/surge"
)

// Engine is the core TCP reverse proxy and anti-DDoS mitigation engine.
type Engine struct {
	cfgMgr     *config.Manager
	acl        *acl.AccessControl
	geoip      *geoip.Filter
	limiter    *limiter.Limiter
	signatures *signatures.SignatureEngine
	behavior   *behavior.Manager
	detector   *detector.Detector
	surge      *surge.SurgeDetector
	halfopen   *halfopen.Tracker
	kernel     *kernel.Blocker
	stats      *stats.Collector

	routesMu       sync.RWMutex
	routes         []*route
	running        bool
	geoSyncMu      sync.Mutex
	geoPolicy      kernelGeoPolicy
	tcpAmpMu       sync.Mutex
	tcpAmpPolicy   kernelTCPAmpPolicy
	extraTCPLimits map[uint16]uint32
	inflightConns  int64

	listener net.Listener
	stopChan chan struct{}
	stopOnce sync.Once
}

type kernelGeoPolicy struct {
	enforce   bool
	direction string
	ports     []int
	extra     []string
	synced    bool
}

type kernelTCPAmpPolicy struct {
	enabled      bool
	ports        []int
	synLimit     int
	synAckGlobal int
	rstGlobal    int
	synced       bool
}

// NewEngine constructs and wires all 9 defense layers together.
func NewEngine(cfgMgr *config.Manager) *Engine {
	cfg := cfgMgr.Get()

	statsCollector := stats.New()
	kernelBlocker := kernel.New(cfg.KernelBlockEnabled)

	accessControl := acl.New(cfg.WhitelistFile, cfg.BlacklistFile)

	behaviorMgr := behavior.New(
		func(ip, reason string) {
			if parsed := net.ParseIP(ip); parsed != nil && accessControl.IsWhitelisted(parsed) {
				return
			}
			_ = accessControl.AddBlacklist(ip, reason)
			statsCollector.RecordAttack(ip, "CRITICAL", "AUTO_BLACKLIST", reason)
		},
		func(ip string, level int) {
			if parsed := net.ParseIP(ip); parsed != nil && accessControl.IsWhitelisted(parsed) {
				return
			}
			if err := kernelBlocker.BlockIP(ip, fmt.Sprintf("Level %d repeated offender", level)); err != nil {
				fmt.Printf("[KERNEL] Ban %s failed: %v\n", ip, err)
			}
		},
	)

	det := detector.New(func(cidr, reason string) {
		if cidrOverlapsProtected(cidr, accessControl.WhitelistEntries()) {
			fmt.Printf("[DISTRIBUTED] Skipped subnet ban %s: overlaps whitelisted/origin IP\n", cidr)
			return
		}
		_ = accessControl.AddBlacklist(cidr, reason)
		_ = kernelBlocker.BlockIP(cidr, reason)
		fmt.Printf("[DISTRIBUTED] Subnet blocked: %s (%s)\n", cidr, reason)
	})

	e := &Engine{
		cfgMgr:     cfgMgr,
		acl:        accessControl,
		geoip:      geoip.New(),
		limiter:    limiter.New(),
		signatures: signatures.New(),
		behavior:   behaviorMgr,
		detector:   det,
		surge:      surge.New(),
		halfopen:   halfopen.New(),
		kernel:     kernelBlocker,
		stats:      statsCollector,
		stopChan:   make(chan struct{}),
	}

	e.initRoutes()
	e.syncGeoIP()
	e.syncTCPAmp()
	return e
}

// SetExtraXDPTCPLimits registers optional CLI per-port XDP TCP SYN rate overrides and refreshes XDP/kernel TCP-Amp state.
func (e *Engine) SetExtraXDPTCPLimits(limits map[uint16]uint32) {
	e.tcpAmpMu.Lock()
	if len(limits) > 0 {
		e.extraTCPLimits = make(map[uint16]uint32, len(limits))
		for k, v := range limits {
			e.extraTCPLimits[k] = v
		}
	} else {
		e.extraTCPLimits = nil
	}
	e.tcpAmpPolicy.synced = false
	e.tcpAmpMu.Unlock()
	e.syncTCPAmp()
}

// ProtectedTCPPorts returns the sorted, deduplicated list of listening TCP ports owned by this firewall.
func (e *Engine) ProtectedTCPPorts() []int {
	cfg := e.cfgMgr.Get()
	ports := make([]int, 0, 8)
	if cfg.FirewallPort > 0 && cfg.FirewallPort <= 65535 {
		ports = append(ports, cfg.FirewallPort)
	}
	if cfg.WebEnabled && cfg.WebPort > 0 && cfg.WebPort <= 65535 {
		ports = append(ports, cfg.WebPort)
	}
	e.routesMu.RLock()
	for _, r := range e.routes {
		if r.Enabled && r.ListenPort > 0 && r.ListenPort <= 65535 {
			ports = append(ports, r.ListenPort)
		}
	}
	e.routesMu.RUnlock()
	slices.Sort(ports)
	return slices.Compact(ports)
}

// BuildXDPTCPConfig constructs the XDP TCP-Amp / reflection defense config for all active listening ports.
func (e *Engine) BuildXDPTCPConfig() kernel.XDPTCPConfig {
	cfg := e.cfgMgr.Get()
	e.tcpAmpMu.Lock()
	extra := make(map[uint16]uint32, len(e.extraTCPLimits))
	for k, v := range e.extraTCPLimits {
		extra[k] = v
	}
	e.tcpAmpMu.Unlock()

	out := kernel.XDPTCPConfig{
		Enabled:        cfg.LayerTCPAmpEnabled || len(extra) > 0,
		DropInvalidTCP: cfg.LayerTCPAmpEnabled,
		ProtectedPorts: make(map[uint16]uint32),
		StrictSynPorts: extra,
		SafePorts:      e.kernel.SafePortsUint16(),
	}
	safeSet := make(map[uint16]struct{}, len(out.SafePorts))
	for _, sp := range out.SafePorts {
		safeSet[sp] = struct{}{}
	}
	if cfg.LayerTCPAmpEnabled {
		if cfg.TCPAmpSynAckGlobalPPS > 0 {
			out.SynAckGlobal = uint32(cfg.TCPAmpSynAckGlobalPPS)
		}
		if cfg.TCPAmpRstGlobalPPS > 0 {
			out.RstGlobal = uint32(cfg.TCPAmpRstGlobalPPS)
		}
		synLimit := uint32(0)
		if cfg.TCPAmpSynLimitPerSec > 0 {
			synLimit = uint32(cfg.TCPAmpSynLimitPerSec)
		}
		for _, port := range e.ProtectedTCPPorts() {
			if _, isSSH := safeSet[uint16(port)]; isSSH {
				continue
			}
			out.ProtectedPorts[uint16(port)] = synLimit
		}
	}
	return out
}

func (e *Engine) syncTCPAmp() {
	if e.kernel == nil {
		return
	}
	cfg := e.cfgMgr.Get()
	ports := e.ProtectedTCPPorts()

	e.tcpAmpMu.Lock()
	policy := kernelTCPAmpPolicy{
		enabled:      cfg.KernelBlockEnabled && cfg.LayerTCPAmpEnabled,
		ports:        ports,
		synLimit:     cfg.TCPAmpSynLimitPerSec,
		synAckGlobal: cfg.TCPAmpSynAckGlobalPPS,
		rstGlobal:    cfg.TCPAmpRstGlobalPPS,
	}
	prev := e.tcpAmpPolicy
	changed := !prev.synced ||
		prev.enabled != policy.enabled ||
		prev.synLimit != policy.synLimit ||
		prev.synAckGlobal != policy.synAckGlobal ||
		prev.rstGlobal != policy.rstGlobal ||
		!slices.Equal(prev.ports, policy.ports)
	e.tcpAmpMu.Unlock()

	if !changed {
		return
	}
	synced := e.kernel.SyncTCPAmpKernelRules(policy.enabled, policy.ports, policy.synLimit)
	if err := e.kernel.SyncXDPTCP(e.BuildXDPTCPConfig()); err != nil {
		fmt.Printf("[XDP-TCPAMP] Sync failed: %v\n", err)
	}
	e.tcpAmpMu.Lock()
	policy.synced = synced
	e.tcpAmpPolicy = policy
	e.tcpAmpMu.Unlock()
}

func (e *Engine) syncGeoIP() {
	if e.kernel == nil || e.geoip == nil {
		return
	}
	e.geoSyncMu.Lock()
	defer e.geoSyncMu.Unlock()
	cfg := e.cfgMgr.Get()
	e.kernel.SetEnabled(cfg.KernelBlockEnabled)
	e.kernel.SetBanTTL(time.Duration(cfg.KernelRuleCleanupHours) * time.Hour)

	changed, _ := e.geoip.SyncConfig(
		cfg.GeoIPEnabled,
		cfg.GeoIPDirection,
		cfg.GeoIPAllowedCountries,
		cfg.GeoIPBlockedCountries,
		cfg.GeoIPDataDir,
	)
	policy := kernelGeoPolicy{
		enforce: cfg.KernelBlockEnabled && cfg.GeoIPEnabled && cfg.GeoIPKernelEnforce,
	}
	if policy.enforce {
		policy.direction = cfg.GeoIPDirection
		policy.ports = e.ProtectedTCPPorts()
		policy.extra = e.acl.WhitelistEntries()
		if cfg.BackendHost != "" {
			if ip := net.ParseIP(cfg.BackendHost); ip != nil {
				policy.extra = append(policy.extra, ip.String())
			}
		}
		e.routesMu.RLock()
		for _, r := range e.routes {
			if ip := net.ParseIP(r.OriginIP); ip != nil {
				policy.extra = append(policy.extra, ip.String())
			}
		}
		e.routesMu.RUnlock()
		slices.Sort(policy.extra)
		policy.extra = slices.Compact(policy.extra)
	}
	previous := e.geoPolicy
	if !changed && previous.synced && previous.enforce == policy.enforce &&
		previous.direction == policy.direction && slices.Equal(previous.ports, policy.ports) && slices.Equal(previous.extra, policy.extra) {
		return
	}
	var allowed []string
	if policy.enforce {
		allowed = e.geoip.AllowedCIDRs()
	}
	policy.synced = e.kernel.SyncGeoIPKernelRules(policy.enforce, policy.direction, policy.ports, allowed, policy.extra)
	e.geoPolicy = policy
}

// Start launches the TCP listener(s) and background loops.
func (e *Engine) Start() error {
	raiseFileDescriptorLimit()
	cfg := e.cfgMgr.Get()

	e.routesMu.Lock()
	select {
	case <-e.stopChan:
		e.routesMu.Unlock()
		return nil
	default:
	}
	if e.running || e.listener != nil {
		e.routesMu.Unlock()
		return fmt.Errorf("firewall already running")
	}

	var primary *route
	for _, r := range e.routes {
		if r.IsPrimary {
			primary = r
			break
		}
	}
	if primary == nil {
		e.routesMu.Unlock()
		return fmt.Errorf("primary route not initialized")
	}
	primary.ListenHost = cfg.FirewallHost
	primary.ListenPort = cfg.FirewallPort
	primaryLn, err := e.bindRouteListener(primary)
	if err != nil {
		e.routesMu.Unlock()
		return fmt.Errorf("bind() failed on %s: %w", cfg.FirewallAddress(), err)
	}
	e.running = true
	e.activateRouteListener(primary, primaryLn)
	for _, r := range e.routes {
		if !r.IsPrimary && r.Enabled {
			if err := e.startRouteListener(r); err != nil {
				fmt.Printf("[WARN] %v\n", err)
			}
		}
	}
	e.routesMu.Unlock()

	e.printBanner(cfg)

	// Background loops
	go e.telemetryLoop()
	go e.statsLoop()
	go e.reloadLoop()

	<-e.stopChan
	return nil
}

func (e *Engine) dispatchClient(clientConn net.Conn, route *route) {
	cfg := e.cfgMgr.Get()
	maxInflight := int64(cfg.MaxGlobalActive) * 2
	if maxInflight < 4096 {
		maxInflight = 4096
	}
	if atomic.AddInt64(&e.inflightConns, 1) > maxInflight {
		atomic.AddInt64(&e.inflightConns, -1)
		e.stats.IncTotalConn()
		if route != nil {
			atomic.AddInt64(&route.totalConns, 1)
			atomic.AddInt64(&route.blockedConns, 1)
		}
		e.stats.IncBlocked()
		abortConn(clientConn)
		return
	}
	go func() {
		defer atomic.AddInt64(&e.inflightConns, -1)
		e.handleClientForRoute(clientConn, route)
	}()
}

// abortConn closes a rejected or malicious connection with SO_LINGER=0 (TCP RST)
// so flood attacks do not accumulate TIME_WAIT sockets on the firewall host.
func abortConn(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

// Stop cleanly shuts down the firewall and clears kernel rules if configured.
func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		e.routesMu.Lock()
		e.running = false
		close(e.stopChan)
		for _, r := range e.routes {
			e.stopRouteListener(r)
		}
		if e.listener != nil {
			_ = e.listener.Close()
			e.listener = nil
		}
		e.routesMu.Unlock()
		e.kernel.ClearAllAntiDDoSRules()
	})
}

func (e *Engine) primaryRoute() *route {
	e.routesMu.RLock()
	defer e.routesMu.RUnlock()
	for _, r := range e.routes {
		if r.IsPrimary {
			return r
		}
	}
	return nil
}

func (e *Engine) handleClient(clientConn net.Conn) {
	e.handleClientForRoute(clientConn, e.primaryRoute())
}

func (e *Engine) handleClientForRoute(clientConn net.Conn, route *route) {
	rejected := true
	defer func() {
		if rejected {
			abortConn(clientConn)
		} else {
			_ = clientConn.Close()
		}
	}()

	e.stats.IncTotalConn()
	var routeConfig Route
	if route != nil {
		e.routesMu.RLock()
		routeConfig = route.Route
		e.routesMu.RUnlock()
		atomic.AddInt64(&route.totalConns, 1)
		if !routeConfig.Enabled {
			atomic.AddInt64(&route.blockedConns, 1)
			e.stats.IncBlocked()
			return
		}
	}

	cfg := e.cfgMgr.Get()

	clientRemote := clientConn.RemoteAddr().String()
	ipStr, _, err := net.SplitHostPort(clientRemote)
	if err != nil {
		return
	}
	clientIP := net.ParseIP(ipStr)
	if clientIP == nil {
		return
	}

	recordDrop := func(level, sig, desc string) {
		if route != nil {
			atomic.AddInt64(&route.blockedConns, 1)
		}
		e.stats.RecordAttack(ipStr, level, sig, desc)
	}

	isWhitelisted := e.acl.IsWhitelisted(clientIP)
	if !isWhitelisted {
		if cfg.LockdownWhitelistOnly {
			recordDrop("HIGH", "LOCKDOWN_DROP", "Dropped by Whitelist-Only Lockdown Mode")
			return
		}
		if blacklisted, reason := e.acl.IsBlacklisted(clientIP); blacklisted {
			recordDrop("HIGH", "BLACKLISTED_IP", reason)
			return
		}
		if allowed, _, reason := e.geoip.CheckInbound(clientIP); !allowed {
			recordDrop("HIGH", "GEOIP_BLOCK_IN", reason)
			return
		}
	}

	if !isWhitelisted && cfg.LayerSubnetEnabled {
		if blocked, reason := e.detector.IsSubnetBlocked(ipStr); blocked {
			recordDrop("HIGH", "SUBNET_BLOCKED", reason)
			return
		}

		if e.detector.RecordNewConnectionForCluster(ipStr, cfg) {
			if e.detector.IsUnderClusterAttack() {
				recordDrop("HIGH", "CLUSTER_ATTACK", "Connection dropped during cluster surge")
				return
			}
		}
	}

	if !isWhitelisted {
		if blocked, remaining, reason := e.behavior.IsBlocked(ipStr); blocked {
			if route != nil {
				atomic.AddInt64(&route.blockedConns, 1)
			}
			e.stats.IncBlocked()
			_ = remaining
			_ = reason
			return
		}
	}

	mode := e.surge.RecordConnection(cfg)
	if !isWhitelisted && cfg.LayerSurgeEnabled {
		if !e.surge.AllowExternalConnection(cfg) {
			recordDrop("MEDIUM", "SURGE_THROTTLED", fmt.Sprintf("Dropped under %s mode", mode))
			return
		}
	}

	allowed, limitReason := e.limiter.CheckAndRecordConnection(ipStr, isWhitelisted, cfg)
	if !allowed {
		recordDrop("MEDIUM", "RATE_LIMIT_EXCEEDED", limitReason)
		if !isWhitelisted {
			e.behavior.AddPenalty(ipStr, 35, limitReason, cfg)
			if cfg.LayerSubnetEnabled {
				e.detector.RecordIPBlocked(ipStr, cfg)
			}
		}
		return
	}
	defer e.limiter.ReleaseConnection(ipStr)

	if route != nil {
		atomic.AddInt64(&route.activeConns, 1)
		defer atomic.AddInt64(&route.activeConns, -1)
	}

	// Server-speaks-first pass-through mode: when a route is explicitly configured as RAW-TCP + l4_fast,
	// do not block waiting for the client to transmit first (supports SSH/SMTP/MySQL/welcome-banner games).
	rawPassThrough := routeConfig.Protocol == "RAW-TCP" && routeConfig.InspectionMode == "l4_fast"
	var initialBufPtr *[2048]byte
	var initialBuf []byte
	var n int
	initBufReturned := true
	releaseInitBuf := func() {
		if !initBufReturned && initialBufPtr != nil {
			initBufReturned = true
			initialReadBuffers.Put(initialBufPtr)
		}
	}
	defer releaseInitBuf()

	if !rawPassThrough {
		if !isWhitelisted && cfg.LayerHalfOpenEnabled {
			if !e.halfopen.Acquire(ipStr, cfg) {
				recordDrop("HIGH", "HALFOPEN_FLOOD", "Max half-open connections reached")
				e.behavior.AddPenalty(ipStr, 50, "Half-open flood", cfg)
				return
			}
		}

		// Wait for first data packet within halfopen_timeout_sec
		if !isWhitelisted && cfg.LayerHalfOpenEnabled {
			_ = clientConn.SetReadDeadline(time.Now().Add(cfg.HalfOpenTimeoutSec))
		} else {
			_ = clientConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		}

		initialBufPtr = initialReadBuffers.Get().(*[2048]byte)
		initBufReturned = false
		initialBuf = initialBufPtr[:]
		var readErr error
		n, readErr = clientConn.Read(initialBuf)

		if !isWhitelisted && cfg.LayerHalfOpenEnabled {
			e.halfopen.Release(ipStr)
		}

		if readErr != nil {
			if netErr, ok := readErr.(net.Error); ok && netErr.Timeout() {
				if !isWhitelisted && cfg.LayerHalfOpenEnabled {
					recordDrop("MEDIUM", "HALFOPEN_TIMEOUT", "Client failed to send initial payload in time")
					e.behavior.AddPenalty(ipStr, 30, "Idle half-open connection", cfg)
				}
			}
			return
		}

		e.stats.AddTrafficIn(int64(n), 1)
		if route != nil {
			atomic.AddInt64(&route.bytesIn, int64(n))
		}

		inspectL7 := cfg.LayerSignatureEnabled
		if routeConfig.InspectionMode == "l4_fast" {
			inspectL7 = false
		}
		if !isWhitelisted && inspectL7 {
			result := e.signatures.InspectFirstPacket(initialBuf[:n])
			if result.Matched {
				recordDrop(string(result.Threat), result.Signature, result.Description)
				e.behavior.AddPenalty(ipStr, result.Penalty, result.Description, cfg)
				if cfg.LayerSubnetEnabled {
					e.detector.RecordIPBlocked(ipStr, cfg)
				}

				// Real-time auto-add to blacklist & kernel block
				if result.Threat == signatures.ThreatCritical || result.Threat == signatures.ThreatHigh {
					_ = e.acl.AddBlacklist(ipStr, fmt.Sprintf("%s (%s)", result.Signature, result.Description))
					if cfg.KernelBlockEnabled {
						_ = e.kernel.BlockIP(ipStr, result.Signature)
					}
				}
				return
			}
		}
	}

	// Clear initial read deadline & optimize TCP for low game latency + dead peer reaping
	_ = clientConn.SetReadDeadline(time.Time{})
	tuneTCPConn(clientConn)

	// Determine target Origin Server & Proxy Protocol for this route
	backendHost := cfg.BackendHost
	backendPort := cfg.BackendPort
	proxyProto := cfg.ProxyProtocol
	if route != nil && !routeConfig.IsPrimary {
		backendHost = routeConfig.OriginIP
		backendPort = routeConfig.OriginPort
	}
	if routeConfig.ProxyProtocol != "" && routeConfig.ProxyProtocol != "inherit" {
		proxyProto = routeConfig.ProxyProtocol
	}

	startTime := time.Now()
	if backendIP := net.ParseIP(backendHost); backendIP != nil {
		if !e.acl.IsWhitelisted(backendIP) {
			if allowed, _, reason := e.geoip.CheckOutbound(backendIP); !allowed {
				if route != nil {
					atomic.AddInt64(&route.blockedConns, 1)
				}
				e.stats.RecordAttack(backendIP.String(), "HIGH", "GEOIP_BLOCK_OUT", reason)
				return
			}
		}
	}

	backendAddr := net.JoinHostPort(backendHost, strconv.Itoa(backendPort))
	dialStart := time.Now()
	backendConn, dialErr := net.DialTimeout("tcp", backendAddr, 3*time.Second)
	if dialErr != nil {
		if route != nil {
			route.statusMu.Lock()
			route.originStatus = "OFFLINE"
			route.statusMu.Unlock()
		}
		fmt.Printf("[FIREWALL] Failed to connect to origin on %s: %v\n", backendAddr, dialErr)
		return
	}
	defer backendConn.Close()

	if route != nil {
		lat := time.Since(dialStart).Milliseconds()
		if lat == 0 {
			lat = 1
		}
		atomic.StoreInt64(&route.latencyMs, lat)
		route.statusMu.Lock()
		route.originStatus = "ONLINE"
		route.statusMu.Unlock()
	}

	// Verify resolved remote IP if BackendHost was a domain name
	if remoteTCP, ok := backendConn.RemoteAddr().(*net.TCPAddr); ok && remoteTCP.IP != nil {
		if !e.acl.IsWhitelisted(remoteTCP.IP) {
			if allowed, _, reason := e.geoip.CheckOutbound(remoteTCP.IP); !allowed {
				if route != nil {
					atomic.AddInt64(&route.blockedConns, 1)
				}
				e.stats.RecordAttack(remoteTCP.IP.String(), "HIGH", "GEOIP_BLOCK_OUT", reason)
				return
			}
		}
	}

	tuneTCPConn(backendConn)

	// PROXY Protocol Header injection + initial handshake payload in one writev when enabled
	var proxyHeader []byte
	if proxyProto != "" && proxyProto != "off" {
		proxyHeader = BuildProxyHeader(proxyProto, clientConn, backendConn)
	}

	var writeInitErr error
	if len(proxyHeader) > 0 && n > 0 {
		bufs := net.Buffers{proxyHeader, initialBuf[:n]}
		_, writeInitErr = bufs.WriteTo(backendConn)
	} else if len(proxyHeader) > 0 {
		_, writeInitErr = backendConn.Write(proxyHeader)
	} else if n > 0 {
		_, writeInitErr = backendConn.Write(initialBuf[:n])
	}
	releaseInitBuf()
	if writeInitErr != nil {
		return
	}
	// Passed all admission & L7 checks — close cleanly on session end instead of RST abort.
	rejected = false

	useZeroCopy := routeConfig.InspectionMode == "l4_fast"
	var ingressBytes int64
	var ingress sync.WaitGroup
	ingress.Go(func() {
		if useZeroCopy {
			ingressBytes = relayFast(backendConn, clientConn, func(n int64) {
				e.stats.AddTrafficIn(n, 1)
				if route != nil {
					atomic.AddInt64(&route.bytesIn, n)
				}
			})
			return
		}
		ingressBytes = relay(backendConn, clientConn, func(n int) bool {
			e.stats.AddTrafficIn(int64(n), 1)
			if route != nil {
				atomic.AddInt64(&route.bytesIn, int64(n))
			}
			if isWhitelisted || e.limiter.CheckPacketRate(ipStr, n, false, cfg) {
				return true
			}
			recordDrop("MEDIUM", "PACKET_FLOOD", "Packet/bandwidth rate exceeded")
			return false
		})
	})
	if useZeroCopy {
		// l4_fast uses Linux kernel zero-copy splice(2) in both directions for peak Gbps throughput.
		relayFast(clientConn, backendConn, func(n int64) {
			e.stats.AddTrafficOut(n, 1)
			if route != nil {
				atomic.AddInt64(&route.bytesOut, n)
			}
		})
	} else {
		// Standard/strict_game keeps per-read telemetry live every second for low-bandwidth game traffic.
		relay(clientConn, backendConn, func(n int) bool {
			e.stats.AddTrafficOut(int64(n), 1)
			if route != nil {
				atomic.AddInt64(&route.bytesOut, int64(n))
			}
			return true
		})
	}
	ingress.Wait()

	if !isWhitelisted && cfg.LayerSlowlorisEnabled {
		e.behavior.RecordShortLivedConnection(ipStr, time.Since(startTime), int64(n)+ingressBytes, cfg)
	}
}

var (
	initialReadBuffers = sync.Pool{New: func() any { return new([2048]byte) }}
	relayBuffers       = sync.Pool{New: func() any { return new([32 * 1024]byte) }}
)

// relayFast transfers TCP streams using io.CopyN, which invokes Linux kernel zero-copy splice(2)
// via net.TCPConn.ReadFrom while still reporting live bandwidth counters.
func relayFast(dst, src net.Conn, onBytes func(int64)) int64 {
	var total int64
	const chunk = 64 * 1024
	for {
		n, err := io.CopyN(dst, src, chunk)
		if n > 0 {
			total += n
			if onBytes != nil {
				onBytes(n)
			}
		}
		if errors.Is(err, io.EOF) {
			if conn, ok := dst.(interface{ CloseWrite() error }); ok && conn.CloseWrite() == nil {
				return total
			}
			break
		}
		if err != nil {
			break
		}
	}
	_ = src.Close()
	_ = dst.Close()
	return total
}

func relay(dst, src net.Conn, accept func(int) bool) int64 {
	buf := relayBuffers.Get().(*[32 * 1024]byte)
	defer relayBuffers.Put(buf)
	var total int64
	for {
		n, err := src.Read(buf[:])
		if n > 0 {
			total += int64(n)
			if !accept(n) {
				break
			}
			if written, writeErr := dst.Write(buf[:n]); writeErr != nil || written != n {
				break
			}
		}
		if errors.Is(err, io.EOF) {
			if conn, ok := dst.(interface{ CloseWrite() error }); ok && conn.CloseWrite() == nil {
				return total
			}
			break
		}
		if err != nil {
			break
		}
	}
	// If failed direction, also unblock peer and release session.
	_ = src.Close()
	_ = dst.Close()
	return total
}

// cidrOverlapsProtected returns true if the candidate ban CIDR contains any protected/whitelisted IP or subnet.
func cidrOverlapsProtected(cidr string, entries []string) bool {
	_, banNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if ip := net.ParseIP(entry); ip != nil {
			if banNet.Contains(ip) {
				return true
			}
			continue
		}
		if wlIP, wlNet, err := net.ParseCIDR(entry); err == nil {
			if banNet.Contains(wlIP) || wlNet.Contains(banNet.IP) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) telemetryLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopChan:
			return
		case <-ticker.C:
			e.stats.SampleTick(e.limiter.GlobalActive())
		}
	}
}

func (e *Engine) statsLoop() {
	ticker := time.NewTicker(e.cfgMgr.Get().StatsIntervalSec)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopChan:
			return
		case <-ticker.C:
			cfg := e.cfgMgr.Get()
			wlCount, blCount := e.acl.Counts()
			e.stats.PrintDashboard(
				e.limiter.GlobalActive(),
				cfg.MaxGlobalActive,
				e.behavior.BlockedIPsCount(),
				e.detector.ActiveBlockedSubnetCount(),
				wlCount,
				blCount,
				string(e.surge.CurrentMode()),
				e.kernel.HasAdminRights(),
				cfg.FirewallAddress(),
				cfg.BackendAddress(),
			)
		}
	}
}

func (e *Engine) reloadLoop() {
	ticker := time.NewTicker(e.cfgMgr.Get().WhitelistReloadSec)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopChan:
			return
		case <-ticker.C:
			if changedW, countW, err := e.acl.ReloadWhitelistIfModified(); err == nil && changedW {
				fmt.Printf("[WHITELIST] Dynamic reload complete. Total entries: %d\n", countW)
			}
			if changedB, countB, err := e.acl.ReloadBlacklistIfModified(); err == nil && changedB {
				fmt.Printf("[BLACKLIST] Dynamic reload complete. Total entries: %d\n", countB)
			}
			_ = e.cfgMgr.Load()
			e.syncGeoIP()
			e.syncTCPAmp()
		}
	}
}

// ApplyConfigMutation updates the active configuration, persists it to config.txt, and hot-syncs GeoIP/Kernel/Routes.
func (e *Engine) ApplyConfigMutation(fn func(*config.Config)) error {
	prevCfg := e.cfgMgr.Get()
	e.cfgMgr.Update(fn)
	cfg := e.cfgMgr.Get()

	// Keep Primary Route #1 synced with config.txt (including live hot-rebind if FirewallHost/FirewallPort changed)
	e.routesMu.Lock()
	var bindErr error
	for _, r := range e.routes {
		if r.IsPrimary {
			prevRoute := r.Route
			bindChanged := r.ListenHost != cfg.FirewallHost || r.ListenPort != cfg.FirewallPort
			r.OriginIP = cfg.BackendHost
			r.OriginPort = cfg.BackendPort
			r.ListenHost = cfg.FirewallHost
			r.ListenPort = cfg.FirewallPort
			if cfg.WebPublicDomain != "" {
				r.Domain = cfg.WebPublicDomain
			}
			if bindChanged && (e.running || e.listener != nil) && r.Enabled {
				replacement, err := e.bindRouteListener(r)
				if err != nil {
					r.Route = prevRoute
					bindErr = err
				} else {
					e.stopRouteListener(r)
					e.activateRouteListener(r, replacement)
				}
			}
		}
	}
	if bindErr != nil {
		e.routesMu.Unlock()
		e.cfgMgr.Update(func(c *config.Config) {
			c.FirewallHost = prevCfg.FirewallHost
			c.FirewallPort = prevCfg.FirewallPort
		})
		return bindErr
	}
	_ = e.saveRoutesLocked()
	e.routesMu.Unlock()

	e.syncGeoIP()
	e.syncTCPAmp()
	return e.cfgMgr.Save()
}

// ConfigManager returns the underlying config manager.
func (e *Engine) ConfigManager() *config.Manager { return e.cfgMgr }

// Stats returns the telemetry collector.
func (e *Engine) Stats() *stats.Collector { return e.stats }

// ACL returns the whitelist/blacklist access controller.
func (e *Engine) ACL() *acl.AccessControl { return e.acl }

// GeoIP returns the GeoIP filter.
func (e *Engine) GeoIP() *geoip.Filter { return e.geoip }

// Kernel returns the OS kernel blocker.
func (e *Engine) Kernel() *kernel.Blocker { return e.kernel }

// ActiveConnections returns the current number of active TCP connections.
func (e *Engine) ActiveConnections() int64 { return e.limiter.GlobalActive() }

// BehaviorBlockedCount returns the number of temporarily blocked IPs in the behavior engine.
func (e *Engine) BehaviorBlockedCount() int { return e.behavior.BlockedIPsCount() }

// BlockedSubnetsCount returns the number of blocked /24 and /16 subnets.
func (e *Engine) BlockedSubnetsCount() int { return e.detector.ActiveBlockedSubnetCount() }

// SurgeMode returns the current surge defense mode ("NORMAL", "ELEVATED", "EMERGENCY").
func (e *Engine) SurgeMode() string { return string(e.surge.CurrentMode()) }

func (e *Engine) printBanner(cfg *config.Config) {
	fmt.Println("============================================================")
	fmt.Println("  ANTI-DDOS HIGH-PERFORMANCE TCP FIREWALL v3.9.0")
	fmt.Println("  XDP TCP-Amp Shield + 10-Layer Defense + GeoIP + Web Control Plane")
	fmt.Println("============================================================")
	fmt.Printf("  Primary Endpoint: %s -> %s\n", cfg.FirewallAddress(), cfg.BackendAddress())
	if cfg.WebEnabled {
		fmt.Printf("  Web Dashboard:    http://%s (Cyber Control Plane)\n", cfg.WebAddress())
	}
	if e.kernel.HasAdminRights() {
		fmt.Println("  Admin Rights:     YES (Kernel-level OS blocking ENABLED)")
	} else {
		fmt.Println("  Admin Rights:     NO (Kernel blocking disabled - socket level only)")
	}
	fmt.Printf("  Defense Mode:     %s\n", e.surge.CurrentMode())
	fmt.Printf("  GeoIP Filter:     %s\n", e.geoip.Summary())
	fmt.Printf("  Proxy Protocol:   %s\n", cfg.ProxyProtocol)
	fmt.Printf("  Protected Routes: %d active endpoint(s)\n", len(e.GetRoutes()))
	fmt.Println("============================================================")
	fmt.Println("[FIREWALL] Proxy engine listening for connections...")
}
