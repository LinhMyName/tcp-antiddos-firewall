package web

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
)

// handleHealth is a minimal liveness probe for keepalived / DNS failover scripts. It exposes no configuration.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if !s.engine.Running() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"ok": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

// handleMetrics exposes telemetry in the Prometheus text format (authenticate with "Authorization: Bearer <web_admin_pass>").
func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder
	metric := func(name, kind, help string, value any) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n%s %v\n", name, help, name, kind, name, value)
	}
	bool01 := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}

	snap := s.engine.Stats().Snapshot()
	mode := map[string]int{"ELEVATED": 1, "CRITICAL": 2}[s.engine.SurgeMode()]
	metric("fw_uptime_seconds", "gauge", "Seconds since start.", snap.UptimeSec)
	metric("fw_defense_mode", "gauge", "0 normal, 1 elevated, 2 critical.", mode)
	metric("fw_http_flood_active", "gauge", "1 while an HTTP route is under flood.", bool01(s.engine.HTTPUnderAttack()))
	metric("fw_active_connections", "gauge", "Open client connections.", s.engine.ActiveConnections())
	metric("fw_connections_total", "counter", "Connections seen.", snap.TotalConn)
	metric("fw_blocked_total", "counter", "Blocked connections, packets and requests.", snap.BlockedConn)
	metric("fw_bytes_in_total", "counter", "Bytes received from clients.", snap.BytesIn)
	metric("fw_bytes_out_total", "counter", "Bytes sent to clients.", snap.BytesOut)
	metric("fw_blocked_ips", "gauge", "Temporarily blocked IPs.", s.engine.BehaviorBlockedCount())
	metric("fw_blocked_subnets", "gauge", "Blocked subnets.", s.engine.BlockedSubnetsCount())

	// Signature names are constants defined in this program, so they are safe as label values.
	b.WriteString("# HELP fw_layer_hits_total Hits per defense signature.\n# TYPE fw_layer_hits_total counter\n")
	for _, sig := range slices.Sorted(maps.Keys(snap.LayerCounts)) {
		fmt.Fprintf(&b, "fw_layer_hits_total{signature=%q} %d\n", sig, snap.LayerCounts[sig])
	}

	xdp := s.engine.Kernel().XDPStatus()
	metric("fw_xdp_active", "gauge", "1 when XDP is attached.", bool01(xdp.Active))
	metric("fw_xdp_native", "gauge", "1 when XDP runs in native (driver) mode.", bool01(xdp.Active && xdp.Mode == "native"))
	b.WriteString("# HELP fw_xdp_drops_total Packets dropped by XDP per reason.\n# TYPE fw_xdp_drops_total counter\n")
	raw, _ := json.Marshal(xdp)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		if v, ok := fields[k].(float64); ok {
			fmt.Fprintf(&b, "fw_xdp_drops_total{reason=%q} %.0f\n", k, v)
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
}
