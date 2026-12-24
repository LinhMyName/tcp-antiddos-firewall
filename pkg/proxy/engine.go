package proxy

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"firewall/pkg/acl"
	"firewall/pkg/alert"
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

// Engine is the core TCP/UDP reverse proxy and anti-DDoS mitigation engine.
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
	http           *httpFrontend

	listener net.Listener
	stopChan chan struct{}
	stopOnce sync.Once
}

type kernelGeoPolicy struct {
	enforce    bool
	xdpEnforce bool
	direction  string
	ports      []int
	extra      []string
	synced     bool
}

type kernelTCPAmpPolicy struct {
	enabled            bool
	udpEnabled         bool
	udpDropFragments   bool
	udpBlockAmplifiers bool
	udpDefaultPolicy   string
	udpGlobalPPS       int
	udpPerIPPPS        int
	udpPerIPBPS        int64
	udpPortLimits      string
	udpMinPayload      int
	udpMaxPayload      int
	xdpSynProxy        bool
	icmpGlobalPPS      int
	ports              []int
	udpPorts           []int
	synLimit           int
	synAckGlobal       int
	rstGlobal          int
	synced             bool
}

// NewEngine constructs and wires all defense layers together.
func NewEngine(cfgMgr *config.Manager) *Engine {
	cfg := cfgMgr.Get()

	statsCollector := stats.New()
	kernelBlocker := kernel.New(cfg.KernelBlockEnabled)

	accessControl := acl.New(cfg.WhitelistFile, cfg.BlacklistFile)

	behaviorMgr := behavior.New(
		func(ip, reason string) {
			if addr, err := netip.ParseAddr(ip); err == nil && accessControl.IsAddrWhitelisted(addr) {
				return
			}
			_ = accessControl.AddBlacklist(ip, reason)
			statsCollector.RecordAttack(ip, "CRITICAL", "AUTO_BLACKLIST", reason)
		},
		func(ip string, level int) {
			if addr, err := netip.ParseAddr(ip); err == nil && accessControl.IsAddrWhitelisted(addr) {
				return
			}
			kernelBlocker.BlockIPAsync(ip, fmt.Sprintf("Level %d repeated offender", level))
		},
	)

	det := detector.New(func(cidr, reason string) {
		if cidrOverlapsProtected(cidr, accessControl.WhitelistEntries()) {
			fmt.Printf("[DISTRIBUTED] Skipped subnet ban %s: overlaps whitelisted/origin IP\n", cidr)
			return
		}
		_ = accessControl.AddBlacklist(cidr, reason)
		kernelBlocker.BlockIPAsync(cidr, reason)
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

	e.http = newHTTPFrontend(e)

	e.initRoutes()
	e.syncGeoIP()
	e.syncTCPAmp()
	return e
}

// SetExtraXDPTCPLimits registers optional CLI per-port XDP TCP SYN rate overrides and refreshes XDP/kernel state.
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
		if r.Enabled && !isUDPProtocol(r.Protocol) && r.ListenPort > 0 && r.ListenPort <= 65535 {
			ports = append(ports, r.ListenPort)
		}
	}
	e.routesMu.RUnlock()
	slices.Sort(ports)
	return slices.Compact(ports)
}

// ProtectedUDPPorts returns the sorted, deduplicated list of listening UDP ports owned by this firewall.
func (e *Engine) ProtectedUDPPorts() []int {
	cfg := e.cfgMgr.Get()
	ports := make([]int, 0, 8)
	e.routesMu.RLock()
	for _, r := range e.routes {
		if r.Enabled && isUDPProtocol(r.Protocol) && r.ListenPort > 0 && r.ListenPort <= 65535 {
			ports = append(ports, r.ListenPort)
		}
	}
	e.routesMu.RUnlock()
	if cfg.UDPPortLimits != "" {
		if parsed, err := kernel.ParseXDPLimits(cfg.UDPPortLimits); err == nil {
			for p, pps := range parsed {
				if pps > 0 {
					ports = append(ports, int(p))
				}
			}
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}

// BuildXDPTCPConfig constructs the unified XDP TCP-Amp, SYN Fingerprint, UDP Multi-Layer, and ICMP config.
func (e *Engine) BuildXDPTCPConfig() kernel.XDPTCPConfig {
	cfg := e.cfgMgr.Get()
	e.tcpAmpMu.Lock()
	extra := make(map[uint16]uint32, len(e.extraTCPLimits))
	for k, v := range e.extraTCPLimits {
		extra[k] = v
	}
	e.tcpAmpMu.Unlock()

	perIPSyn := uint32(0)
	if cfg.MaxConnRateExternal > 0 {
		perIPSyn = uint32(max(25, cfg.MaxConnRateExternal*5))
	}

	out := kernel.XDPTCPConfig{
		Enabled:              cfg.LayerTCPAmpEnabled || len(extra) > 0,
		DropInvalidTCP:       cfg.LayerTCPAmpEnabled,
		StrictSynFingerprint: cfg.LayerTCPAmpEnabled && cfg.XDPSynProxyEnabled,
		PerIPSynPPS:          perIPSyn,
		ProtectedPorts:       make(map[uint16]uint32),
		StrictSynPorts:       extra,
		SafePorts:            e.kernel.SafePortsUint16(),
		UDP: kernel.XDPUDPConfig{
			Enabled:         cfg.LayerUDPShieldEnabled,
			DropFragments:   cfg.UDPDropFragments,
			BlockAmplifiers: cfg.UDPBlockAmplifiers,
			DefaultPolicy:   cfg.UDPDefaultPolicy,
			GlobalPPS:       uint32(max(0, cfg.UDPGlobalPPS)),
			PerIPPPS:        uint32(max(0, cfg.UDPPerIPPPS)),
			PerIPBPS:        uint32(min(max(int64(0), cfg.UDPPerIPBPS), int64(4294967295))),
			MinPayloadBytes: uint16(min(max(0, cfg.UDPMinPayloadBytes), 65535)),
			MaxPayloadBytes: uint16(min(max(0, cfg.UDPMaxPayloadBytes), 65535)),
			ICMPGlobalPPS:   uint32(max(0, cfg.ICMPGlobalPPS)),
			PortPolicies:    make(map[uint16]kernel.XDPUDPPortPolicy),
		},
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

	// Merge configured UDP port limits from config.txt + active UDP routes
	if cfg.UDPPortLimits != "" {
		if parsed, err := kernel.ParseXDPLimits(cfg.UDPPortLimits); err == nil {
			for port, pps := range parsed {
				if pps == 0 {
					out.UDP.PortPolicies[port] = kernel.XDPUDPPortPolicy{DropAll: true}
				} else {
					out.UDP.PortPolicies[port] = kernel.XDPUDPPortPolicy{
						PPS:       pps,
						Protected: true,
						PerIPPPS:  out.UDP.PerIPPPS,
						PerIPBPS:  out.UDP.PerIPBPS,
					}
				}
			}
		}
	}
	e.routesMu.RLock()
	for _, r := range e.routes {
		if r.Enabled && isUDPProtocol(r.Protocol) && r.ListenPort > 0 && r.ListenPort <= 65535 {
			p := uint16(r.ListenPort)
			existing, ok := out.UDP.PortPolicies[p]
			if !ok {
				existing = kernel.XDPUDPPortPolicy{
					Protected: true,
					PerIPPPS:  out.UDP.PerIPPPS,
					PerIPBPS:  out.UDP.PerIPBPS,
				}
			} else {
				existing.Protected = true
			}
			out.UDP.PortPolicies[p] = existing
		}
	}
	e.routesMu.RUnlock()

	return out
}

func (e *Engine) syncTCPAmp() {
	if e.kernel == nil {
		return
	}
	cfg := e.cfgMgr.Get()
	tcpPorts := e.ProtectedTCPPorts()
	udpPorts := e.ProtectedUDPPorts()

	e.tcpAmpMu.Lock()
	policy := kernelTCPAmpPolicy{
		enabled:            cfg.KernelBlockEnabled && cfg.LayerTCPAmpEnabled,
		udpEnabled:         cfg.KernelBlockEnabled && cfg.LayerUDPShieldEnabled,
		udpDropFragments:   cfg.UDPDropFragments,
		udpBlockAmplifiers: cfg.UDPBlockAmplifiers,
		udpDefaultPolicy:   cfg.UDPDefaultPolicy,
		udpGlobalPPS:       cfg.UDPGlobalPPS,
		udpPerIPPPS:        cfg.UDPPerIPPPS,
		udpPerIPBPS:        cfg.UDPPerIPBPS,
		udpPortLimits:      cfg.UDPPortLimits,
		udpMinPayload:      cfg.UDPMinPayloadBytes,
		udpMaxPayload:      cfg.UDPMaxPayloadBytes,
		xdpSynProxy:        cfg.XDPSynProxyEnabled,
		icmpGlobalPPS:      cfg.ICMPGlobalPPS,
		ports:              tcpPorts,
		udpPorts:           udpPorts,
		synLimit:           cfg.TCPAmpSynLimitPerSec,
		synAckGlobal:       cfg.TCPAmpSynAckGlobalPPS,
		rstGlobal:          cfg.TCPAmpRstGlobalPPS,
	}
	prev := e.tcpAmpPolicy
	changed := !prev.synced ||
		prev.enabled != policy.enabled ||
		prev.udpEnabled != policy.udpEnabled ||
		prev.udpDropFragments != policy.udpDropFragments ||
		prev.udpBlockAmplifiers != policy.udpBlockAmplifiers ||
		prev.udpDefaultPolicy != policy.udpDefaultPolicy ||
		prev.udpGlobalPPS != policy.udpGlobalPPS ||
		prev.udpPerIPPPS != policy.udpPerIPPPS ||
		prev.udpPerIPBPS != policy.udpPerIPBPS ||
		prev.udpPortLimits != policy.udpPortLimits ||
		prev.udpMinPayload != policy.udpMinPayload ||
		prev.udpMaxPayload != policy.udpMaxPayload ||
		prev.xdpSynProxy != policy.xdpSynProxy ||
		prev.icmpGlobalPPS != policy.icmpGlobalPPS ||
		prev.synLimit != policy.synLimit ||
		prev.synAckGlobal != policy.synAckGlobal ||
		prev.rstGlobal != policy.rstGlobal ||
		!slices.Equal(prev.ports, policy.ports) ||
		!slices.Equal(prev.udpPorts, policy.udpPorts)
	e.tcpAmpMu.Unlock()

	if !changed {
		return
	}
	synced := e.kernel.SyncTCPAmpKernelRules(policy.enabled, policy.ports, policy.synLimit)
	_ = e.kernel.SyncUDPShieldKernelRules(
		policy.udpEnabled,
		policy.udpDropFragments,
		policy.udpBlockAmplifiers,
		policy.udpDefaultPolicy,
		policy.udpPorts,
		policy.udpPerIPPPS,
	)
	if err := e.kernel.SyncXDPTCP(e.BuildXDPTCPConfig()); err != nil {
		fmt.Printf("[XDP-SHIELD] Sync failed: %v\n", err)
	}
	e.tcpAmpMu.Lock()
	policy.synced = synced
	e.tcpAmpPolicy = policy
	e.tcpAmpMu.Unlock()
}

// SyncXDPPostAttach refreshes XDP whitelist & GeoIP maps immediately after XDP attaches at startup.
func (e *Engine) SyncXDPPostAttach() {
	if e.kernel == nil {
		return
	}
	_ = e.kernel.SyncXDPWhitelist(e.acl.WhitelistEntries())
	e.geoSyncMu.Lock()
	e.geoPolicy.synced = false
	e.geoSyncMu.Unlock()
	e.syncGeoIP()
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

	wlEntries := e.acl.WhitelistEntries()
	_ = e.kernel.SyncXDPWhitelist(wlEntries)

	allPorts := append(e.ProtectedTCPPorts(), e.ProtectedUDPPorts()...)
	slices.Sort(allPorts)
	allPorts = slices.Compact(allPorts)

	policy := kernelGeoPolicy{
		enforce:    cfg.KernelBlockEnabled && cfg.GeoIPEnabled && cfg.GeoIPKernelEnforce,
		xdpEnforce: cfg.GeoIPEnabled && cfg.GeoIPKernelEnforce && cfg.XDPGeoIPEnforce,
	}
	if policy.enforce || policy.xdpEnforce {
		policy.direction = cfg.GeoIPDirection
		policy.ports = allPorts
		policy.extra = append([]string(nil), wlEntries...)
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
	if !changed && previous.synced && previous.enforce == policy.enforce && previous.xdpEnforce == policy.xdpEnforce &&
		previous.direction == policy.direction && slices.Equal(previous.ports, policy.ports) && slices.Equal(previous.extra, policy.extra) {
		return
	}
	var allowed, blocked []string
	if policy.enforce || policy.xdpEnforce {
		allowed = e.geoip.AllowedCIDRs()
		blocked = e.geoip.BlockedCIDRs()
	}
	policy.synced = e.kernel.SyncGeoIPKernelRules(policy.enforce, policy.direction, policy.ports, allowed, policy.extra)
	if err := e.kernel.SyncXDPGeoIP(policy.xdpEnforce && (policy.direction == "in" || policy.direction == "both" || policy.direction == ""), allowed, blocked, policy.extra); err != nil {
		fmt.Printf("[XDP-GEOIP] Sync failed: %v\n", err)
	}
	e.geoPolicy = policy
}

// Start launches the TCP & UDP listener(s) and background loops.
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
	primaryBinding, err := e.bindRouteEndpoint(primary)
	if err != nil {
		e.routesMu.Unlock()
		return fmt.Errorf("bind() failed on %s: %w", cfg.FirewallAddress(), err)
	}
	e.running = true
	e.activateRouteBinding(primary, primaryBinding)
	for _, r := range e.routes {
		if !r.IsPrimary && r.Enabled {
			if err := e.startRouteListener(r); err != nil {
				fmt.Printf("[WARN] %v\n", err)
			}
		}
	}
	e.routesMu.Unlock()

	e.printBanner(cfg)

	go e.telemetryLoop()
	go e.statsLoop()
	go e.reloadLoop()
	go e.geoRefreshLoop()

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
		if e.http != nil {
			e.http.stop()
		}
		if e.acl != nil {
			e.acl.Stop()
		}
		if e.limiter != nil {
			e.limiter.Stop()
		}
		if e.behavior != nil {
			e.behavior.Stop()
		}
		if e.detector != nil {
			e.detector.Stop()
		}
		if e.kernel != nil {
			e.kernel.ClearAllAntiDDoSRules()
		}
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

func extractRemoteAddr(conn net.Conn) (netip.Addr, bool) {
	if tc, ok := conn.RemoteAddr().(*net.TCPAddr); ok && tc.IP != nil {
		if addr, ok := netip.AddrFromSlice(tc.IP); ok {
			return addr.Unmap(), true
		}
	}
	if conn.RemoteAddr() != nil {
		host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		if err == nil {
			if addr, err := netip.ParseAddr(host); err == nil {
				return addr.Unmap(), true
			}
		}
	}
	return netip.Addr{}, false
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

	clientAddr, ok := extractRemoteAddr(clientConn)
	if !ok {
		return
	}

	var ipStrCache string
	getIPStr := func() string {
		if ipStrCache == "" {
			ipStrCache = clientAddr.String()
		}
		return ipStrCache
	}

	recordDrop := func(level, sig, desc string) {
		if route != nil {
			atomic.AddInt64(&route.blockedConns, 1)
		}
		e.stats.RecordAttack(getIPStr(), level, sig, desc)
	}

	// Single-lock zero-alloc ACL lookup (Whitelist fast-path + Blacklist O(1)/Trie)
	isWhitelisted, blacklisted, blReason := e.acl.CheckAddr(clientAddr)
	if !isWhitelisted {
		if cfg.LockdownWhitelistOnly {
			recordDrop("HIGH", "LOCKDOWN_DROP", "Dropped by Whitelist-Only Lockdown Mode")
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
	}

	isHTTP := isHTTPProtocol(routeConfig.Protocol)
	if !isWhitelisted && cfg.LayerSubnetEnabled {
		if blocked, reason := e.detector.IsAddrSubnetBlocked(clientAddr); blocked {
			recordDrop("HIGH", "SUBNET_BLOCKED", reason)
			return
		}

		// Cluster burst detection: elevate Surge adaptive throttling instead of blind 100% lockout.
		// HTTP routes skip it: many visitors at once is normal there, and they have their own flood detector.
		if !isHTTP && e.detector.RecordAddrForCluster(clientAddr, cfg) {
			e.surge.EscalateElevated(cfg.SurgeCooldownSec)
		}
	}

	if !isWhitelisted {
		if blocked, _, _ := e.behavior.IsAddrBlocked(clientAddr); blocked {
			if route != nil {
				atomic.AddInt64(&route.blockedConns, 1)
			}
			e.stats.IncBlocked()
			return
		}
	}

	// HTTP routes answer a surge with a browser challenge instead of dropping every new visitor,
	// and must not push the game routes that share this detector into lockdown.
	limitCfg := cfg
	if isHTTP {
		limitCfg = httpConnLimits(cfg)
	} else {
		mode := e.surge.RecordConnection(cfg)
		if !isWhitelisted && cfg.LayerSurgeEnabled && !e.surge.AllowExternalConnection(cfg) {
			recordDrop("MEDIUM", "SURGE_THROTTLED", fmt.Sprintf("Dropped under %s mode", mode))
			return
		}
	}

	allowed, limitReason := e.limiter.CheckAndRecordAddr(clientAddr, isWhitelisted, limitCfg)
	if !allowed {
		recordDrop("MEDIUM", "RATE_LIMIT_EXCEEDED", limitReason)
		if !isWhitelisted {
			e.behavior.AddAddrPenalty(clientAddr, 35, limitReason, cfg)
			if cfg.LayerSubnetEnabled {
				e.detector.RecordAddrBlocked(clientAddr, cfg)
			}
		}
		return
	}
	defer e.limiter.ReleaseAddr(clientAddr)

	if route != nil {
		atomic.AddInt64(&route.activeConns, 1)
		defer atomic.AddInt64(&route.activeConns, -1)
	}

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
			if !e.halfopen.AcquireAddr(clientAddr, cfg) {
				recordDrop("HIGH", "HALFOPEN_FLOOD", "Max half-open connections reached")
				e.behavior.AddAddrPenalty(clientAddr, 50, "Half-open flood", cfg)
				return
			}
		}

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
			e.halfopen.ReleaseAddr(clientAddr)
		}

		if readErr != nil {
			if netErr, ok := readErr.(net.Error); ok && netErr.Timeout() {
				if !isWhitelisted && cfg.LayerHalfOpenEnabled {
					recordDrop("MEDIUM", "HALFOPEN_TIMEOUT", "Client failed to send initial payload in time")
					e.behavior.AddAddrPenalty(clientAddr, 30, "Idle half-open connection", cfg)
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
			result := e.signatures.InspectFirstPacketWithProfile(initialBuf[:n], routeConfig.Protocol)
			if result.Matched {
				recordDrop(string(result.Threat), result.Signature, result.Description)
				e.behavior.AddAddrPenalty(clientAddr, result.Penalty, result.Description, cfg)
				if cfg.LayerSubnetEnabled {
					e.detector.RecordAddrBlocked(clientAddr, cfg)
				}

				if result.Threat == signatures.ThreatCritical || result.Threat == signatures.ThreatHigh {
					ipStr := getIPStr()
					_ = e.acl.AddBlacklist(ipStr, fmt.Sprintf("%s (%s)", result.Signature, result.Description))
					if cfg.KernelBlockEnabled {
						e.kernel.BlockIPAsync(ipStr, result.Signature)
					}
				}
				return
			}
		}
	}

	_ = clientConn.SetReadDeadline(time.Time{})
	tuneTCPConn(clientConn)

	if isHTTP {
		rejected = false
		e.http.serve(&httpClientConn{
			Conn:        clientConn,
			engine:      e,
			route:       route,
			cfg:         routeConfig,
			addr:        clientAddr,
			whitelisted: isWhitelisted,
			prefix:      append([]byte(nil), initialBuf[:n]...),
		}, cfg.IdleTimeoutSec)
		return
	}

	backendHost, backendPort, proxyProto := e.originFor(route, routeConfig)

	startTime := time.Now()
	if backendAddrParsed, err := netip.ParseAddr(backendHost); err == nil {
		if !e.acl.IsAddrWhitelisted(backendAddrParsed) {
			if allowed, _, reason := e.geoip.CheckOutboundAddr(backendAddrParsed); !allowed {
				if route != nil {
					atomic.AddInt64(&route.blockedConns, 1)
				}
				e.stats.RecordAttack(backendAddrParsed.String(), "HIGH", "GEOIP_BLOCK_OUT", reason)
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

	if remoteTCP, ok := backendConn.RemoteAddr().(*net.TCPAddr); ok && remoteTCP.IP != nil {
		if remoteAddr, ok := netip.AddrFromSlice(remoteTCP.IP); ok {
			remoteAddr = remoteAddr.Unmap()
			if !e.acl.IsAddrWhitelisted(remoteAddr) {
				if allowed, _, reason := e.geoip.CheckOutboundAddr(remoteAddr); !allowed {
					if route != nil {
						atomic.AddInt64(&route.blockedConns, 1)
					}
					e.stats.RecordAttack(remoteAddr.String(), "HIGH", "GEOIP_BLOCK_OUT", reason)
					return
				}
			}
		}
	}

	tuneTCPConn(backendConn)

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
	rejected = false

	useZeroCopy := routeConfig.InspectionMode == "l4_fast"
	slowlorisWin := time.Duration(0)
	slowlorisMin := int64(0)
	if !isWhitelisted && cfg.LayerSlowlorisEnabled && cfg.SlowlorisTimeoutSec > 0 && cfg.SlowlorisMinBytes > 0 && routeConfig.Protocol != "RAW-TCP" {
		slowlorisWin = cfg.SlowlorisTimeoutSec
		slowlorisMin = cfg.SlowlorisMinBytes
	}

	idle := newIdleGuard(cfg.IdleTimeoutSec)
	var ingressBytes int64
	var slowlorisViolated atomic.Bool
	var ingress sync.WaitGroup
	ingress.Go(func() {
		if useZeroCopy {
			ingressBytes = relayFast(backendConn, clientConn, func(chunkBytes int64) bool {
				e.stats.AddTrafficIn(chunkBytes, 1)
				if route != nil {
					atomic.AddInt64(&route.bytesIn, chunkBytes)
				}
				if !isWhitelisted && !e.limiter.CheckAddrBandwidth(clientAddr, chunkBytes, false, cfg) {
					recordDrop("MEDIUM", "BANDWIDTH_FLOOD", "l4_fast bandwidth rate exceeded")
					return false
				}
				return true
			}, idle)
			return
		}
		ingressBytes = relayWithPolicy(backendConn, clientConn, func(chunkBytes int) bool {
			e.stats.AddTrafficIn(int64(chunkBytes), 1)
			if route != nil {
				atomic.AddInt64(&route.bytesIn, int64(chunkBytes))
			}
			if isWhitelisted || e.limiter.CheckAddrPacketRate(clientAddr, chunkBytes, false, cfg) {
				return true
			}
			recordDrop("MEDIUM", "PACKET_FLOOD", "Packet/bandwidth rate exceeded")
			return false
		}, slowlorisWin, slowlorisMin, int64(n), func() {
			slowlorisViolated.Store(true)
			recordDrop("MEDIUM", "SLOWLORIS_STALL", "Client failed slowloris minimum throughput window")
			e.behavior.AddAddrPenalty(clientAddr, 45, "Slowloris trickle/stall detected", cfg)
		}, idle)
	})

	if useZeroCopy {
		relayFast(clientConn, backendConn, func(chunkBytes int64) bool {
			e.stats.AddTrafficOut(chunkBytes, 1)
			if route != nil {
				atomic.AddInt64(&route.bytesOut, chunkBytes)
			}
			return true
		}, idle)
	} else {
		// Apply write deadline on client socket to thwart TCP Zero-Window Slow-Read attacks
		relayWithPolicy(clientConn, backendConn, func(chunkBytes int) bool {
			e.stats.AddTrafficOut(int64(chunkBytes), 1)
			if route != nil {
				atomic.AddInt64(&route.bytesOut, int64(chunkBytes))
			}
			return true
		}, 0, 0, 0, nil, idle)
	}
	ingress.Wait()

	if !isWhitelisted && cfg.LayerSlowlorisEnabled && !slowlorisViolated.Load() {
		e.behavior.RecordAddrShortLived(clientAddr, time.Since(startTime), int64(n)+ingressBytes, cfg)
	}
}

var (
	initialReadBuffers = sync.Pool{New: func() any { return new([2048]byte) }}
	relayBuffers       = sync.Pool{New: func() any { return new([32 * 1024]byte) }}
)

// relayFast transfers TCP streams using io.CopyN (Linux zero-copy splice(2)) with live telemetry & bandwidth cap.
func relayFast(dst, src net.Conn, onBytes func(int64) bool, idle *idleGuard) int64 {
	var total int64
	const chunk = 64 * 1024
	for {
		if idle != nil {
			_ = src.SetReadDeadline(time.Now().Add(idle.timeout))
		}
		n, err := io.CopyN(dst, src, chunk)
		if n > 0 {
			total += n
			idle.touch()
			if onBytes != nil && !onBytes(n) {
				break
			}
		}
		if idle != nil && isTimeout(err) && idle.recentlyActive() {
			continue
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
	return relayWithPolicy(dst, src, accept, 0, 0, 0, nil, nil)
}

// idleGuard is shared by both relay directions: the connection is idle only when neither side moved data.
type idleGuard struct {
	timeout time.Duration
	last    atomic.Int64
}

func newIdleGuard(timeout time.Duration) *idleGuard {
	if timeout <= 0 {
		return nil
	}
	g := &idleGuard{timeout: timeout}
	g.touch()
	return g
}

func (g *idleGuard) touch() {
	if g != nil {
		g.last.Store(time.Now().UnixNano())
	}
}

func (g *idleGuard) recentlyActive() bool {
	return time.Now().UnixNano()-g.last.Load() < int64(g.timeout)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func relayWithPolicy(
	dst, src net.Conn,
	accept func(int) bool,
	slowWindow time.Duration,
	slowMinBytes int64,
	initialBytes int64,
	onSlowloris func(),
	idle *idleGuard,
) int64 {
	buf := relayBuffers.Get().(*[32 * 1024]byte)
	defer relayBuffers.Put(buf)

	var total int64
	windowBytes := initialBytes
	windowChecked := slowWindow <= 0 || slowMinBytes <= 0 || initialBytes >= slowMinBytes
	var windowDeadline time.Time
	if !windowChecked {
		windowDeadline = time.Now().Add(slowWindow)
	}

	const writeTimeout = 15 * time.Second

	for {
		if !windowChecked || idle != nil {
			deadline := time.Time{}
			if !windowChecked {
				deadline = windowDeadline
			}
			if idle != nil {
				if d := time.Now().Add(idle.timeout); deadline.IsZero() || d.Before(deadline) {
					deadline = d
				}
			}
			_ = src.SetReadDeadline(deadline)
		}
		n, err := src.Read(buf[:])
		if n > 0 {
			idle.touch()
			total += int64(n)
			if !windowChecked {
				windowBytes += int64(n)
				if windowBytes >= slowMinBytes {
					windowChecked = true
					_ = src.SetReadDeadline(time.Time{})
				}
			}
			if !accept(n) {
				break
			}
			_ = dst.SetWriteDeadline(time.Now().Add(writeTimeout))
			written, writeErr := dst.Write(buf[:n])
			if writeErr != nil || written != n {
				break
			}
		}
		if errors.Is(err, io.EOF) {
			if conn, ok := dst.(interface{ CloseWrite() error }); ok && conn.CloseWrite() == nil {
				return total
			}
			break
		}
		if idle != nil && isTimeout(err) && (windowChecked || time.Now().Before(windowDeadline)) {
			if idle.recentlyActive() {
				continue // this side is quiet but the other direction is still moving data
			}
			break
		}
		if err != nil {
			if !windowChecked {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() && windowBytes < slowMinBytes {
					if onSlowloris != nil {
						onSlowloris()
					}
				}
			}
			break
		}
	}
	_ = src.Close()
	_ = dst.Close()
	return total
}

// cidrOverlapsProtected returns true if the candidate ban CIDR contains any protected/whitelisted IP or subnet.
func cidrOverlapsProtected(cidr string, entries []string) bool {
	banPrefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	banPrefix = banPrefix.Masked()
	for _, entry := range entries {
		if addr, err := netip.ParseAddr(entry); err == nil {
			if banPrefix.Contains(addr.Unmap()) {
				return true
			}
			continue
		}
		if wlPrefix, err := netip.ParsePrefix(entry); err == nil {
			wlPrefix = wlPrefix.Masked()
			if banPrefix.Overlaps(wlPrefix) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) telemetryLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	notifier := alert.New(e.stopChan)
	const xdpEvery = 5 // reading XDP counters takes the kernel lock, so sample them less often
	var lastXDP uint64
	var sample alert.Sample
	lastBlocked := e.stats.TotalBlocked()

	for tick := 1; ; tick++ {
		select {
		case <-e.stopChan:
			return
		case now := <-ticker.C:
			e.stats.SampleTick(e.limiter.GlobalActive())

			blocked := e.stats.TotalBlocked()
			sample.BlockedPerSec, lastBlocked = blocked-lastBlocked, blocked
			sample.Mode = e.SurgeMode()
			sample.HTTPFlood = e.HTTPUnderAttack()
			sample.ActiveConns = e.limiter.GlobalActive()
			sample.MbpsIn = e.stats.CurrentMbpsIn()
			if tick%xdpEvery == 0 {
				total := e.kernel.XDPStatus().TotalDropped()
				if total >= lastXDP && tick > xdpEvery {
					sample.XDPDropPPS = int64(total-lastXDP) / xdpEvery
				}
				lastXDP = total
			}
			notifier.Observe(sample, e.cfgMgr.Get(), now)
		}
	}
}

// geoRefreshLoop keeps downloaded country ranges current; allocations move between countries over time.
func (e *Engine) geoRefreshLoop() {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-e.stopChan:
			return
		case <-timer.C:
			if maxAge := e.cfgMgr.Get().GeoIPRefreshHours; maxAge > 0 {
				if updated := e.geoip.RefreshStale(maxAge); len(updated) > 0 {
					e.syncGeoIP()
				}
			}
			timer.Reset(6 * time.Hour)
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
				replacement, err := e.bindRouteEndpoint(r)
				if err != nil {
					r.Route = prevRoute
					bindErr = err
				} else {
					e.stopRouteListener(r)
					e.activateRouteBinding(r, replacement)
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

func (e *Engine) ConfigManager() *config.Manager { return e.cfgMgr }
func (e *Engine) Stats() *stats.Collector        { return e.stats }
func (e *Engine) ACL() *acl.AccessControl        { return e.acl }
func (e *Engine) GeoIP() *geoip.Filter           { return e.geoip }
func (e *Engine) Kernel() *kernel.Blocker        { return e.kernel }
func (e *Engine) ActiveConnections() int64       { return e.limiter.GlobalActive() }
func (e *Engine) BehaviorBlockedCount() int      { return e.behavior.BlockedIPsCount() }
func (e *Engine) BlockedSubnetsCount() int       { return e.detector.ActiveBlockedSubnetCount() }
func (e *Engine) SurgeMode() string              { return string(e.surge.CurrentMode()) }

// Running reports whether the proxy is accepting traffic (used by the /healthz endpoint).
func (e *Engine) Running() bool {
	e.routesMu.RLock()
	defer e.routesMu.RUnlock()
	return e.running
}

func (e *Engine) printBanner(cfg *config.Config) {
	fmt.Println("============================================================")
	fmt.Println("  ANTI-DDOS HIGH-PERFORMANCE TCP/UDP FIREWALL v4.2.0")
	fmt.Println("  Lock-Free XDP + Multi-Layer UDP Shield + Netlink/WFP + Web Control")
	fmt.Println("============================================================")
	fmt.Printf("  Primary Endpoint: %s -> %s\n", cfg.FirewallAddress(), cfg.BackendAddress())
	if cfg.WebEnabled {
		fmt.Printf("  Web Dashboard:    http://%s (Cyber Control Plane)\n", cfg.WebAddress())
	}
	fmt.Printf("  Kernel Backend:   %s\n", e.kernel.BackendSummary())
	fmt.Printf("  Defense Mode:     %s\n", e.surge.CurrentMode())
	fmt.Printf("  UDP Shield:       enabled=%v policy=%s fragDrop=%v ampBlock=%v perIP=%d/s\n",
		cfg.LayerUDPShieldEnabled, cfg.UDPDefaultPolicy, cfg.UDPDropFragments, cfg.UDPBlockAmplifiers, cfg.UDPPerIPPPS)
	fmt.Printf("  GeoIP Filter:     %s\n", e.geoip.Summary())
	fmt.Printf("  Proxy Protocol:   %s\n", cfg.ProxyProtocol)
	fmt.Printf("  Protected Routes: %d active endpoint(s)\n", len(e.GetRoutes()))
	fmt.Println("============================================================")
	fmt.Println("[FIREWALL] Proxy engine listening for TCP/UDP traffic...")
}
