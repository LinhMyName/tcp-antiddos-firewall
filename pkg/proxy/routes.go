package proxy

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"firewall/pkg/config"
	"firewall/pkg/httpguard"
)

func (e *Engine) routesFilePath() string {
	cfg := e.cfgMgr.Get()
	if cfg.ConfigFile != "" {
		dir := filepath.Dir(cfg.ConfigFile)
		if dir != "" && dir != "." {
			return filepath.Join(dir, "routes.json")
		}
	}
	return "routes.json"
}

// Route is a snapshot of a route's configuration and telemetry.
type Route struct {
	ID             int    `json:"id"`
	Name           string `json:"name"`
	Domain         string `json:"domain"`
	ListenHost     string `json:"listen_host"` // Custom bind IP (empty = inherit firewall_host)
	ListenPort     int    `json:"listen_port"` // Any TCP/UDP port 1..65535
	OriginIP       string `json:"origin_ip"`
	OriginPort     int    `json:"origin_port"`
	Protocol       string `json:"protocol"`        // TCP: "TCP", "TCP+SYN", "GAME-NRO", "RAW-TCP" | L7: "HTTP", "HTTPS" | UDP: "UDP", "UDP-GAME", "UDP-RAKNET", "UDP-A2S", "UDP-QUIC"
	ProxyProtocol  string `json:"proxy_protocol"`  // "inherit", "off", "v1", "v2"
	InspectionMode string `json:"inspection_mode"` // "standard", "strict_game", "l4_fast"
	Enabled        bool   `json:"enabled"`
	IsPrimary      bool   `json:"is_primary"`
	CreatedAt      string `json:"created_at"`

	ActiveConns   int64  `json:"active_conns"`
	TotalConns    int64  `json:"total_conns"`
	BlockedConns  int64  `json:"blocked_conns"`
	BytesIn       int64  `json:"bytes_in"`
	BytesOut      int64  `json:"bytes_out"`
	LastLatencyMs int64  `json:"last_latency_ms"`
	OriginStatus  string `json:"origin_status"`
	Endpoint      string `json:"endpoint"`
}

type route struct {
	Route

	activeConns    int64
	totalConns     int64
	blockedConns   int64
	bytesIn        int64
	bytesOut       int64
	latencyMs      int64
	statusMu       sync.RWMutex
	originStatus   string
	listener       net.Listener
	extraListeners []net.Listener
	udpServer      *udpRouteServer
	stopListener   chan struct{}
	httpFlood      httpguard.FloodDetector
}

func effectiveBindHost(listenHost, fallback string) string {
	h := strings.TrimSpace(listenHost)
	if h == "" {
		h = strings.TrimSpace(fallback)
	}
	if h == "" {
		return "0.0.0.0"
	}
	return h
}

func isWildcardBindHost(host string) bool {
	h := strings.TrimSpace(host)
	return h == "" || h == "0.0.0.0" || h == "::" || h == "*"
}

func bindConflicts(hostA string, portA int, hostB string, portB int) bool {
	if portA <= 0 || portB <= 0 || portA != portB {
		return false
	}
	if isWildcardBindHost(hostA) || isWildcardBindHost(hostB) {
		return true
	}
	ipA, ipB := net.ParseIP(hostA), net.ParseIP(hostB)
	if ipA != nil && ipB != nil {
		return ipA.Equal(ipB)
	}
	return strings.EqualFold(strings.TrimSpace(hostA), strings.TrimSpace(hostB))
}

func bindConflictsProto(hostA string, portA int, protoA string, hostB string, portB int, protoB string) bool {
	if isUDPProtocol(protoA) != isUDPProtocol(protoB) {
		return false
	}
	return bindConflicts(hostA, portA, hostB, portB)
}

func validateBindHost(host string) (string, error) {
	h := strings.TrimSpace(host)
	if h == "" || h == "*" {
		return "", nil
	}
	if net.ParseIP(h) == nil {
		return "", fmt.Errorf("invalid bind IP address %q (use 0.0.0.0, ::, or a specific IP)", host)
	}
	return h, nil
}

// Snapshot returns a clean copy of the route with atomic counters populated for JSON output.
func (r *route) Snapshot(defaultHost string) Route {
	r.statusMu.RLock()
	st := r.originStatus
	r.statusMu.RUnlock()
	if st == "" {
		st = "ONLINE"
	}
	dom := strings.TrimSpace(r.Domain)
	if dom == "" {
		if lh := strings.TrimSpace(r.ListenHost); lh != "" && !isWildcardBindHost(lh) {
			dom = lh
		} else {
			dom = defaultHost
		}
	}
	if dom == "" || dom == "0.0.0.0" || dom == "::" {
		dom = "127.0.0.1"
	}

	view := r.Route
	view.Domain = dom
	view.ActiveConns = atomic.LoadInt64(&r.activeConns)
	view.TotalConns = atomic.LoadInt64(&r.totalConns)
	view.BlockedConns = atomic.LoadInt64(&r.blockedConns)
	view.BytesIn = atomic.LoadInt64(&r.bytesIn)
	view.BytesOut = atomic.LoadInt64(&r.bytesOut)
	view.LastLatencyMs = atomic.LoadInt64(&r.latencyMs)
	view.OriginStatus = st
	view.Endpoint = net.JoinHostPort(dom, strconv.Itoa(r.ListenPort))
	return view
}

func (e *Engine) initRoutes() {
	e.routesMu.Lock()
	defer e.routesMu.Unlock()

	cfg := e.cfgMgr.Get()
	defaultDom := cfg.WebPublicDomain
	if defaultDom == "" {
		defaultDom = cfg.FirewallHost
		if defaultDom == "0.0.0.0" || defaultDom == "" || defaultDom == "::" {
			defaultDom = "fw.edge-node.vn"
		}
	}

	var saved []Route
	if data, err := os.ReadFile(e.routesFilePath()); err == nil {
		_ = json.Unmarshal(data, &saved)
	}

	e.routes = make([]*route, 0)
	primaryFound := false

	for i := range saved {
		sr := &saved[i]
		r := &route{Route: Route{
			ID:             sr.ID,
			Name:           sr.Name,
			Domain:         sr.Domain,
			ListenHost:     sr.ListenHost,
			ListenPort:     sr.ListenPort,
			OriginIP:       sr.OriginIP,
			OriginPort:     sr.OriginPort,
			Protocol:       sr.Protocol,
			ProxyProtocol:  sr.ProxyProtocol,
			InspectionMode: sr.InspectionMode,
			Enabled:        sr.Enabled,
			IsPrimary:      sr.IsPrimary,
			CreatedAt:      sr.CreatedAt,
		}, originStatus: "ONLINE",
		}
		if r.ID == 1 || r.IsPrimary {
			r.ID = 1
			r.IsPrimary = true
			r.ListenHost = cfg.FirewallHost
			r.ListenPort = cfg.FirewallPort
			r.OriginIP = cfg.BackendHost
			r.OriginPort = cfg.BackendPort
			primaryFound = true
		}
		e.routes = append(e.routes, r)
	}

	if !primaryFound {
		primary := &route{Route: Route{
			ID:             1,
			Name:           "Primary Game Core #1",
			Domain:         defaultDom,
			ListenHost:     cfg.FirewallHost,
			ListenPort:     cfg.FirewallPort,
			OriginIP:       cfg.BackendHost,
			OriginPort:     cfg.BackendPort,
			Protocol:       "TCP+SYN",
			ProxyProtocol:  "inherit",
			InspectionMode: "strict_game",
			Enabled:        true,
			IsPrimary:      true,
			CreatedAt:      time.Now().Format("2006-01-02 15:04:05"),
		}, originStatus: "ONLINE",
		}
		e.routes = append([]*route{primary}, e.routes...)
	}

	_ = e.saveRoutesLocked()
}

func (e *Engine) saveRoutesLocked() error {
	cfg := e.cfgMgr.Get()
	defaultDom := cfg.WebPublicDomain
	if defaultDom == "" {
		defaultDom = cfg.FirewallHost
	}
	snapshots := make([]Route, 0, len(e.routes))
	for _, r := range e.routes {
		snapshots = append(snapshots, r.Snapshot(defaultDom))
	}
	data, err := json.MarshalIndent(snapshots, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(e.routesFilePath(), data, 0644)
}

func (e *Engine) allocateNextPortLocked(preferred int, bindHost, proto string) int {
	cfg := e.cfgMgr.Get()
	if preferred >= 1 && preferred <= 65535 {
		return preferred
	}
	for p := 20001; p <= 65000; p++ {
		conflict := false
		if !isUDPProtocol(proto) && cfg.WebEnabled && bindConflicts(bindHost, p, cfg.WebHost, cfg.WebPort) {
			conflict = true
		}
		if !conflict {
			for _, r := range e.routes {
				if bindConflictsProto(bindHost, p, proto, effectiveBindHost(r.ListenHost, cfg.FirewallHost), r.ListenPort, r.Protocol) {
					conflict = true
					break
				}
			}
		}
		if !conflict {
			return p
		}
	}
	return 20001
}

type routeBinding struct {
	tcpListeners []net.Listener
	udpConns     []*net.UDPConn
}

func (b *routeBinding) closeAll() {
	for _, ln := range b.tcpListeners {
		_ = ln.Close()
	}
	for _, uc := range b.udpConns {
		_ = uc.Close()
	}
}

func (r *route) isBound() bool {
	return r.listener != nil || r.udpServer != nil
}

// startRouteListener starts the TCP or UDP listener(s) for a route.
func (e *Engine) startRouteListener(r *route) error {
	if !r.Enabled || r.isBound() {
		return nil
	}
	binding, err := e.bindRouteEndpoint(r)
	if err != nil {
		return err
	}
	e.activateRouteBinding(r, binding)
	return nil
}

func (e *Engine) bindRouteEndpoint(r *route) (*routeBinding, error) {
	cfg := e.cfgMgr.Get()
	bindHost := effectiveBindHost(r.ListenHost, cfg.FirewallHost)
	addr := net.JoinHostPort(bindHost, strconv.Itoa(r.ListenPort))

	if isUDPProtocol(r.Protocol) {
		conns, err := listenUDPMulti(addr)
		if err != nil {
			if r.ListenPort < 1024 {
				return nil, fmt.Errorf("failed to bind UDP route #%d on privileged port %s (run as root or grant cap_net_bind_service): %w", r.ID, addr, err)
			}
			return nil, fmt.Errorf("failed to bind UDP route #%d on %s: %w", r.ID, addr, err)
		}
		return &routeBinding{udpConns: conns}, nil
	}

	if r.Protocol == "HTTPS" {
		if _, err := loadTLSCert(cfg); err != nil {
			return nil, fmt.Errorf("route #%d: %w", r.ID, err)
		}
	}
	deferSec := int(cfg.HalfOpenTimeoutSec.Seconds())
	if !cfg.LayerHalfOpenEnabled || deferSec < 0 || (r.Protocol == "RAW-TCP" && r.InspectionMode == "l4_fast") {
		deferSec = 0
	}
	lns, err := listenTCPMulti(addr, deferSec)
	if err != nil {
		if r.ListenPort < 1024 {
			return nil, fmt.Errorf("failed to bind route #%d on privileged port %s (run as root or grant cap_net_bind_service): %w", r.ID, addr, err)
		}
		return nil, fmt.Errorf("failed to bind route #%d on %s: %w", r.ID, addr, err)
	}
	return &routeBinding{tcpListeners: lns}, nil
}

func (e *Engine) activateRouteBinding(r *route, b *routeBinding) {
	if len(b.udpConns) > 0 {
		srv := newUDPRouteServer(e, r, b.udpConns)
		r.udpServer = srv
		srv.start()
		fmt.Printf("[ROUTE-UDP] Active Endpoint #%d (%s | %s) listening on %s (%d socket(s)) -> Origin %s:%d\n",
			r.ID, r.Name, r.Protocol, b.udpConns[0].LocalAddr(), len(b.udpConns), r.OriginIP, r.OriginPort)
		return
	}

	if len(b.tcpListeners) == 0 {
		return
	}
	r.listener = b.tcpListeners[0]
	if len(b.tcpListeners) > 1 {
		r.extraListeners = b.tcpListeners[1:]
	} else {
		r.extraListeners = nil
	}
	if r.IsPrimary {
		e.listener = r.listener
	}
	r.stopListener = make(chan struct{})
	stopCh := r.stopListener

	for _, ln := range b.tcpListeners {
		go func(route *route, listener net.Listener, stop <-chan struct{}) {
			for {
				conn, err := listener.Accept()
				if err != nil {
					select {
					case <-stop:
						return
					case <-e.stopChan:
						return
					default:
						time.Sleep(25 * time.Millisecond)
						continue
					}
				}
				e.dispatchClient(conn, route)
			}
		}(r, ln, stopCh)
	}

	fmt.Printf("[ROUTE] Active Endpoint #%d (%s | %s) listening on %s (%d acceptor(s)) -> Origin %s:%d\n",
		r.ID, r.Name, r.Protocol, r.listener.Addr(), len(b.tcpListeners), r.OriginIP, r.OriginPort)
}

func (e *Engine) stopRouteListener(r *route) {
	if r.udpServer != nil {
		r.udpServer.stop()
		r.udpServer = nil
	}
	if r.stopListener != nil {
		close(r.stopListener)
		r.stopListener = nil
	}
	if r.listener != nil {
		if r.IsPrimary && e.listener == r.listener {
			e.listener = nil
		}
		_ = r.listener.Close()
		r.listener = nil
	}
	for _, ln := range r.extraListeners {
		_ = ln.Close()
	}
	r.extraListeners = nil
}

// GetRoutes returns snapshots of all configured routes.
func (e *Engine) GetRoutes() []Route {
	e.routesMu.RLock()
	defer e.routesMu.RUnlock()

	cfg := e.cfgMgr.Get()
	defaultDom := cfg.WebPublicDomain
	if defaultDom == "" {
		defaultDom = cfg.FirewallHost
	}

	out := make([]Route, 0, len(e.routes))
	for _, r := range e.routes {
		out = append(out, r.Snapshot(defaultDom))
	}
	return out
}

// AddRoute provisions a new Firewall Endpoint inheriting the default firewall_host bind IP.
func (e *Engine) AddRoute(name, domain string, listenPort int, originIP string, originPort int, protocol, proxyProto, inspectionMode string) (Route, error) {
	return e.AddRouteWithBind(name, domain, "", listenPort, originIP, originPort, protocol, proxyProto, inspectionMode)
}

// AddRouteWithBind provisions a new Firewall Endpoint bound to any custom IP and any TCP/UDP port (1..65535).
func (e *Engine) AddRouteWithBind(name, domain, listenHost string, listenPort int, originIP string, originPort int, protocol, proxyProto, inspectionMode string) (Route, error) {
	originIP = strings.TrimSpace(originIP)
	if originIP == "" || originPort <= 0 || originPort > 65535 {
		return Route{}, fmt.Errorf("invalid origin server IP or port (must be 1..65535)")
	}
	if listenPort < 0 || listenPort > 65535 {
		return Route{}, fmt.Errorf("invalid listen port %d (must be 0 for auto or 1..65535)", listenPort)
	}
	cleanHost, err := validateBindHost(listenHost)
	if err != nil {
		return Route{}, err
	}

	if strings.TrimSpace(protocol) == "" {
		protocol = "TCP+SYN"
	}
	protoNorm := strings.ToUpper(strings.TrimSpace(protocol))
	if protoNorm == "HTTPS" {
		if _, err := loadTLSCert(e.cfgMgr.Get()); err != nil {
			return Route{}, err
		}
	}

	e.routesMu.Lock()
	defer e.routesMu.Unlock()

	cfg := e.cfgMgr.Get()
	effHost := effectiveBindHost(cleanHost, cfg.FirewallHost)

	if listenPort > 0 {
		if !isUDPProtocol(protoNorm) && cfg.WebEnabled && bindConflicts(effHost, listenPort, cfg.WebHost, cfg.WebPort) {
			return Route{}, fmt.Errorf("listen %s:%d conflicts with Web Control Plane on %s:%d", effHost, listenPort, cfg.WebHost, cfg.WebPort)
		}
		for _, existing := range e.routes {
			exHost := effectiveBindHost(existing.ListenHost, cfg.FirewallHost)
			if bindConflictsProto(effHost, listenPort, protoNorm, exHost, existing.ListenPort, existing.Protocol) {
				return Route{}, fmt.Errorf("firewall bind %s:%d (%s) conflicts with route '%s' (%s:%d)", effHost, listenPort, protoNorm, existing.Name, exHost, existing.ListenPort)
			}
		}
	}

	finalPort := e.allocateNextPortLocked(listenPort, effHost, protoNorm)
	maxID := 0
	for _, r := range e.routes {
		if r.ID > maxID {
			maxID = r.ID
		}
	}

	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("Protected Node #%d", maxID+1)
	}
	if strings.TrimSpace(domain) == "" {
		if cleanHost != "" && !isWildcardBindHost(cleanHost) {
			domain = cleanHost
		} else if cfg.WebPublicDomain != "" {
			domain = cfg.WebPublicDomain
		} else if cfg.FirewallHost != "" && !isWildcardBindHost(cfg.FirewallHost) {
			domain = cfg.FirewallHost
		} else {
			domain = "fw.edge-node.vn"
		}
	}
	if proxyProto == "" {
		proxyProto = "inherit"
	}
	if inspectionMode == "" {
		inspectionMode = "strict_game"
	}

	newRoute := &route{Route: Route{
		ID:             maxID + 1,
		Name:           strings.TrimSpace(name),
		Domain:         strings.TrimSpace(domain),
		ListenHost:     cleanHost,
		ListenPort:     finalPort,
		OriginIP:       originIP,
		OriginPort:     originPort,
		Protocol:       protoNorm,
		ProxyProtocol:  strings.ToLower(strings.TrimSpace(proxyProto)),
		InspectionMode: strings.ToLower(strings.TrimSpace(inspectionMode)),
		Enabled:        true,
		IsPrimary:      false,
		CreatedAt:      time.Now().Format("2006-01-02 15:04:05"),
	}, originStatus: "ONLINE",
	}

	if e.running {
		if err := e.startRouteListener(newRoute); err != nil {
			return Route{}, err
		}
	}
	if parsedIP := net.ParseIP(originIP); parsedIP != nil {
		_ = e.acl.AddWhitelist(parsedIP.String())
	}

	e.routes = append(e.routes, newRoute)
	_ = e.saveRoutesLocked()
	snap := newRoute.Snapshot(domain)
	routeID := newRoute.ID

	go func() {
		e.syncGeoIP()
		e.syncTCPAmp()
		_, _ = e.PingOrigin(routeID)
	}()
	return snap, nil
}

// UpdateRoute modifies an existing route while keeping its current ListenHost.
func (e *Engine) UpdateRoute(id int, name, domain string, listenPort int, originIP string, originPort int, protocol, proxyProto, inspectionMode string, enabled *bool) (Route, error) {
	return e.UpdateRouteWithBind(id, name, domain, nil, listenPort, originIP, originPort, protocol, proxyProto, inspectionMode, enabled)
}

// UpdateRouteWithBind modifies ANY route (including Primary Route #1) with custom ListenHost and ListenPort (1..65535),
// performing safe zero-downtime hot-rebind with automatic rollback if the new IP:port fails to bind.
func (e *Engine) UpdateRouteWithBind(id int, name, domain string, listenHost *string, listenPort int, originIP string, originPort int, protocol, proxyProto, inspectionMode string, enabled *bool) (Route, error) {
	if listenPort < 0 || listenPort > 65535 {
		return Route{}, fmt.Errorf("invalid listen port %d (must be 1..65535)", listenPort)
	}
	var newBindHost string
	var hasNewBindHost bool
	if listenHost != nil {
		cleanHost, err := validateBindHost(*listenHost)
		if err != nil {
			return Route{}, err
		}
		newBindHost = cleanHost
		hasNewBindHost = true
	}

	e.routesMu.Lock()
	defer e.routesMu.Unlock()

	var target *route
	for _, r := range e.routes {
		if r.ID == id {
			target = r
			break
		}
	}
	if target == nil {
		return Route{}, fmt.Errorf("route #%d not found", id)
	}

	cfg := e.cfgMgr.Get()
	previous := target.Route
	bindChanged := false

	desiredHost := target.ListenHost
	if hasNewBindHost && newBindHost != target.ListenHost {
		desiredHost = newBindHost
		bindChanged = true
	}
	desiredPort := target.ListenPort
	if listenPort > 0 && listenPort != target.ListenPort {
		desiredPort = listenPort
		bindChanged = true
	}
	desiredProto := target.Protocol
	if strings.TrimSpace(protocol) != "" {
		desiredProto = strings.ToUpper(strings.TrimSpace(protocol))
		if desiredProto == "HTTPS" && target.Protocol != "HTTPS" {
			if _, err := loadTLSCert(cfg); err != nil {
				return Route{}, err
			}
		}
		if isUDPProtocol(desiredProto) != isUDPProtocol(target.Protocol) {
			bindChanged = true
		}
	}

	if bindChanged {
		effDesiredHost := effectiveBindHost(desiredHost, cfg.FirewallHost)
		if !isUDPProtocol(desiredProto) && cfg.WebEnabled && bindConflicts(effDesiredHost, desiredPort, cfg.WebHost, cfg.WebPort) {
			return Route{}, fmt.Errorf("listen %s:%d conflicts with Web Control Plane on %s:%d", effDesiredHost, desiredPort, cfg.WebHost, cfg.WebPort)
		}
		for _, other := range e.routes {
			if other.ID == id {
				continue
			}
			exHost := effectiveBindHost(other.ListenHost, cfg.FirewallHost)
			if bindConflictsProto(effDesiredHost, desiredPort, desiredProto, exHost, other.ListenPort, other.Protocol) {
				return Route{}, fmt.Errorf("bind %s:%d is already in use by %s (%s:%d)", effDesiredHost, desiredPort, other.Name, exHost, other.ListenPort)
			}
		}
		target.ListenHost = desiredHost
		target.ListenPort = desiredPort
	}

	if strings.TrimSpace(name) != "" {
		target.Name = strings.TrimSpace(name)
	}
	if strings.TrimSpace(domain) != "" {
		target.Domain = strings.TrimSpace(domain)
	}
	if strings.TrimSpace(originIP) != "" {
		target.OriginIP = strings.TrimSpace(originIP)
	}
	if originPort > 0 && originPort <= 65535 {
		target.OriginPort = originPort
	}
	if strings.TrimSpace(protocol) != "" {
		target.Protocol = desiredProto
	}
	if strings.TrimSpace(proxyProto) != "" {
		target.ProxyProtocol = strings.ToLower(strings.TrimSpace(proxyProto))
	}
	if strings.TrimSpace(inspectionMode) != "" {
		target.InspectionMode = strings.ToLower(strings.TrimSpace(inspectionMode))
	}
	if enabled != nil {
		target.Enabled = *enabled
	}

	if e.running || e.listener != nil {
		var replacement *routeBinding
		if target.Enabled && (bindChanged || !target.isBound()) {
			var err error
			replacement, err = e.bindRouteEndpoint(target)
			if err != nil {
				target.Route = previous
				return Route{}, err
			}
		}
		if !target.Enabled || bindChanged {
			e.stopRouteListener(target)
		}
		if replacement != nil {
			e.activateRouteBinding(target, replacement)
		}
	}

	if target.IsPrimary {
		e.cfgMgr.Update(func(c *config.Config) {
			if target.ListenHost != "" {
				c.FirewallHost = target.ListenHost
			} else if hasNewBindHost {
				c.FirewallHost = "0.0.0.0"
			}
			c.FirewallPort = target.ListenPort
			c.BackendHost = target.OriginIP
			c.BackendPort = target.OriginPort
			if target.ProxyProtocol != "" && target.ProxyProtocol != "inherit" {
				c.ProxyProtocol = target.ProxyProtocol
			}
		})
		_ = e.cfgMgr.Save()
	}

	if strings.TrimSpace(originIP) != "" {
		if parsedIP := net.ParseIP(target.OriginIP); parsedIP != nil {
			_ = e.acl.AddWhitelist(parsedIP.String())
		}
	}

	_ = e.saveRoutesLocked()
	snap := target.Snapshot(target.Domain)
	go func() {
		e.syncGeoIP()
		e.syncTCPAmp()
	}()
	return snap, nil
}

// DeleteRoute stops and removes a secondary route.
func (e *Engine) DeleteRoute(id int) error {
	e.routesMu.Lock()
	defer e.routesMu.Unlock()

	idx := -1
	for i, r := range e.routes {
		if r.ID == id {
			if r.IsPrimary {
				return fmt.Errorf("cannot delete Primary Route #1 (edit its Bind IP/Port or Origin instead)")
			}
			idx = i
			e.stopRouteListener(r)
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("route #%d not found", id)
	}

	e.routes = append(e.routes[:idx], e.routes[idx+1:]...)
	err := e.saveRoutesLocked()
	go func() {
		e.syncGeoIP()
		e.syncTCPAmp()
	}()
	return err
}

// PingOrigin checks connectivity and latency (in ms) to a route's Origin Server.
func (e *Engine) PingOrigin(id int) (Route, error) {
	e.routesMu.RLock()
	var target *route
	for _, r := range e.routes {
		if r.ID == id {
			target = r
			break
		}
	}
	if target == nil {
		e.routesMu.RUnlock()
		return Route{}, fmt.Errorf("route #%d not found", id)
	}

	addr := net.JoinHostPort(target.OriginIP, strconv.Itoa(target.OriginPort))
	isUDP := isUDPProtocol(target.Protocol)
	e.routesMu.RUnlock()

	start := time.Now()
	var err error
	if isUDP {
		var conn net.Conn
		conn, err = net.DialTimeout("udp", addr, 1500*time.Millisecond)
		if conn != nil {
			_ = conn.Close()
		}
	} else {
		var conn net.Conn
		conn, err = net.DialTimeout("tcp", addr, 2500*time.Millisecond)
		if conn != nil {
			_ = conn.Close()
		}
	}
	elapsed := time.Since(start).Milliseconds()
	if elapsed == 0 && err == nil {
		elapsed = 1
	}

	e.routesMu.RLock()
	defer e.routesMu.RUnlock()
	if addr == net.JoinHostPort(target.OriginIP, strconv.Itoa(target.OriginPort)) {
		target.statusMu.Lock()
		if err != nil {
			target.originStatus = "OFFLINE"
			atomic.StoreInt64(&target.latencyMs, -1)
		} else {
			target.originStatus = "ONLINE"
			atomic.StoreInt64(&target.latencyMs, elapsed)
		}
		target.statusMu.Unlock()
	}
	return target.Snapshot(target.Domain), nil
}

// LookupRoute finds a protected route by Origin IP and optional Origin Port (used by Public Lookup panel).
func (e *Engine) LookupRoute(originIP string, originPort int) (Route, bool) {
	originIP = strings.TrimSpace(originIP)
	e.routesMu.RLock()
	defer e.routesMu.RUnlock()

	for _, r := range e.routes {
		if strings.EqualFold(r.OriginIP, originIP) {
			if originPort <= 0 || r.OriginPort == originPort {
				return r.Snapshot(r.Domain), true
			}
		}
	}
	return Route{}, false
}
