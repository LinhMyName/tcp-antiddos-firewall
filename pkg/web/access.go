package web

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"firewall/pkg/config"
)

// parseAllowedIPs splits a comma-separated list of IPs/CIDRs, returning entries it could not parse separately.
func parseAllowedIPs(list string) (prefixes []netip.Prefix, invalid []string) {
	for _, item := range strings.Split(list, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			prefixes = append(prefixes, p.Masked())
		} else if a, err := netip.ParseAddr(item); err == nil {
			a = a.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
		} else {
			invalid = append(invalid, item)
		}
	}
	return prefixes, invalid
}

// checkRemote decides whether a client address may use the control plane at all. Loopback always may
// (SSH tunnel). Everyone else must be on web_allowed_ips when it is set, and no remote client is accepted
// while the admin password is empty or a published default.
func checkRemote(remoteAddr string, cfg *config.Config) (ok bool, reason string) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false, "Địa chỉ không hợp lệ"
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() {
		return true, ""
	}
	if cfg.WeakAdminPass() {
		return false, "Truy cập từ xa bị khóa vì web_admin_pass vẫn là mặc định. Hãy đổi web_admin_pass trong config.txt, hoặc truy cập qua SSH tunnel."
	}
	if strings.TrimSpace(cfg.WebAllowedIPs) == "" {
		return true, ""
	}
	prefixes, _ := parseAllowedIPs(cfg.WebAllowedIPs) // a list with only invalid entries admits nobody
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true, ""
		}
	}
	return false, "Địa chỉ IP này không được phép truy cập trang quản trị."
}

func denyRemote(w http.ResponseWriter, r *http.Request, reason string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{"ok": false, "error": reason})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, reason, http.StatusForbidden)
}

// printAccessWarnings tells the operator at startup how exposed the control plane is.
func printAccessWarnings(cfg *config.Config) {
	if _, invalid := parseAllowedIPs(cfg.WebAllowedIPs); len(invalid) > 0 {
		fmt.Printf("[WEB-WARN] Ignoring invalid web_allowed_ips entries: %s\n", strings.Join(invalid, ", "))
	}
	if ip := net.ParseIP(cfg.WebHost); ip != nil && ip.IsLoopback() {
		return
	}
	if cfg.WeakAdminPass() {
		fmt.Println("[WEB-WARN] web_admin_pass is still the default: remote access to the control plane is blocked until it is changed.")
	} else if strings.TrimSpace(cfg.WebAllowedIPs) == "" {
		fmt.Println("[WEB-WARN] The control plane is reachable from any IP. Set web_allowed_ips, or web_host=127.0.0.1 with an SSH tunnel.")
	}
}

func isAllowedOrigin(origin, reqHost, publicDomain string) bool {
	u, err := url.Parse(strings.ToLower(strings.TrimSpace(origin)))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	if u.Host == strings.ToLower(strings.TrimSpace(reqHost)) {
		return true
	}
	// Compare whole hostnames: a prefix match would also accept "http://localhost.attacker.example".
	host := u.Hostname()
	if dom := strings.ToLower(strings.TrimSpace(publicDomain)); dom != "" && host == dom {
		return true
	}
	return host == "localhost" || host == "127.0.0.1"
}
