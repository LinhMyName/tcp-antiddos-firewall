package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"firewall/pkg/config"
	"firewall/pkg/kernel"
	"firewall/pkg/proxy"
	"firewall/pkg/web"
)

func main() {
	configPath := flag.String("config", "config.txt", "Path to configuration file")
	listenAddr := flag.String("listen", "", "Override listen address (host:port, e.g. 0.0.0.0:9999)")
	backendAddr := flag.String("backend", "", "Override backend game server address (host:port, e.g. 192.168.1.50:14445)")
	webAddr := flag.String("web", "", "Override Web Control Plane address (host:port, e.g. 127.0.0.1:8080, or 'off')")
	whitelistPath := flag.String("whitelist", "", "Path to whitelist file (default: whitelist.txt)")
	blacklistPath := flag.String("blacklist", "", "Path to blacklist file (default: blacklist.txt)")
	proxyProto := flag.String("proxy-protocol", "", "Override proxy protocol mode to send client IP (off, v1, v2)")
	geoipFlag := flag.String("geoip", "", "Enable/disable GeoIP international blocker (true/false)")
	countriesFlag := flag.String("countries", "", "Allowed ISO country codes separated by comma (e.g. VN or VN,SG,JP)")
	geoipDirFlag := flag.String("geoip-dir", "", "GeoIP filtering direction: both, in, out")
	xdpInterface := flag.String("xdp-interface", "", "Linux Ethernet interface for XDP ingress filtering (e.g. eth0, ens3, or 'auto')")
	xdpGeneric := flag.Bool("xdp-generic", false, "Use generic XDP when the NIC driver does not support native XDP")
	xdpUDP := flag.String("xdp-udp-limits", "", "UDP port:packets_per_second pairs (0 drops all UDP on that port)")
	xdpTCPSyn := flag.String("xdp-tcp-syn-limits", "", "Optional TCP port:syn_pps overrides for XDP SYN flood limiting (0 drops all SYN on that port)")
	flag.Parse()

	limits, err := kernel.ParseXDPLimits(*xdpUDP)
	var tcpSynLimits map[uint16]uint32
	if err == nil {
		tcpSynLimits, err = kernel.ParseXDPLimits(*xdpTCPSyn)
	}
	if err == nil && *xdpInterface == "" && (len(limits) > 0 || len(tcpSynLimits) > 0 || *xdpGeneric) {
		err = fmt.Errorf("-xdp-interface is required with XDP options")
	}
	if err != nil {
		fmt.Printf("[FATAL] %v\n", err)
		os.Exit(1)
	}

	// 1. Load configuration
	cfgMgr, err := config.NewManager(*configPath)
	if err != nil {
		fmt.Printf("[FATAL] Failed to initialize configuration: %v\n", err)
		os.Exit(1)
	}

	// Apply CLI overrides if provided
	cfgMgr.Update(func(cfg *config.Config) {
		if *listenAddr != "" {
			host, portStr, err := net.SplitHostPort(*listenAddr)
			if err == nil {
				cfg.FirewallHost = host
				if p, err := strconv.Atoi(portStr); err == nil {
					cfg.FirewallPort = p
				}
			}
		}

		if *backendAddr != "" {
			host, portStr, err := net.SplitHostPort(*backendAddr)
			if err == nil {
				cfg.BackendHost = host
				if p, err := strconv.Atoi(portStr); err == nil {
					cfg.BackendPort = p
				}
			}
		}

		if *webAddr != "" {
			if strings.EqualFold(*webAddr, "off") || strings.EqualFold(*webAddr, "false") {
				cfg.WebEnabled = false
			} else {
				cfg.WebEnabled = true
				host, portStr, err := net.SplitHostPort(*webAddr)
				if err == nil {
					if host != "" {
						cfg.WebHost = host
					}
					if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
						cfg.WebPort = p
					}
				} else if p, err := strconv.Atoi(*webAddr); err == nil && p > 0 {
					cfg.WebPort = p
				}
			}
		}

		if *whitelistPath != "" {
			cfg.WhitelistFile = *whitelistPath
		}
		if *blacklistPath != "" {
			cfg.BlacklistFile = *blacklistPath
		}
		if *proxyProto != "" {
			cfg.ProxyProtocol = *proxyProto
		}
		if *geoipFlag != "" {
			v := strings.ToLower(strings.TrimSpace(*geoipFlag))
			cfg.GeoIPEnabled = (v == "true" || v == "1" || v == "yes" || v == "on")
		}
		if *countriesFlag != "" {
			var list []string
			for _, p := range strings.Split(*countriesFlag, ",") {
				cc := strings.ToUpper(strings.TrimSpace(p))
				if cc != "" {
					list = append(list, cc)
				}
			}
			cfg.GeoIPAllowedCountries = list
			cfg.GeoIPEnabled = true
		}
		if *geoipDirFlag != "" {
			cfg.GeoIPDirection = strings.ToLower(strings.TrimSpace(*geoipDirFlag))
		}
	})

	// 2. Initialize Proxy Engine & Web Control Plane
	engine := proxy.NewEngine(cfgMgr)
	if len(tcpSynLimits) > 0 {
		engine.SetExtraXDPTCPLimits(tcpSynLimits)
	}
	if *xdpInterface != "" {
		ifaceName := strings.TrimSpace(*xdpInterface)
		if strings.EqualFold(ifaceName, "auto") {
			detected, detErr := kernel.DetectDefaultXDPInterface()
			if detErr != nil {
				fmt.Printf("[WARN] XDP auto-detect failed, running without XDP: %v\n", detErr)
				ifaceName = ""
			} else {
				ifaceName = detected
				fmt.Printf("[XDP] Auto-detected default Ethernet interface: %s\n", ifaceName)
			}
		}
		if ifaceName != "" {
			tcpCfg := engine.BuildXDPTCPConfig()
			if err := engine.Kernel().StartXDP(ifaceName, *xdpGeneric, limits, tcpCfg); err != nil {
				fmt.Printf("[WARN] XDP inactive on %s, UDP/TCP-Amp XDP filters unavailable: %v\n", ifaceName, err)
			} else {
				engine.SyncXDPPostAttach()
				mode := engine.Kernel().XDPStatus().Mode
				if mode == "generic" {
					fmt.Println("[WARN] XDP is running in generic mode: packets are filtered after the kernel has allocated them, so the maximum drop rate is far lower than native mode. Check the NIC driver or VPS type for native XDP support.")
				}
				fmt.Printf("[XDP] Active on %s in %s mode (%d UDP port(s), %d TCP-Amp protected port(s), UDP shield=%v policy=%s, global SYN-ACK cap=%d/s)\n",
					ifaceName, mode, len(limits)+len(tcpCfg.UDP.PortPolicies), len(tcpCfg.ProtectedPorts)+len(tcpCfg.StrictSynPorts),
					tcpCfg.UDP.Enabled, tcpCfg.UDP.DefaultPolicy, tcpCfg.SynAckGlobal)
			}
		}
	}
	webSrv := web.NewServer(engine)

	cfg := cfgMgr.Get()
	if cfg.WebEnabled {
		if err := webSrv.Start(cfg.WebAddress()); err != nil {
			fmt.Printf("[WARN] Failed to start Web Control Plane on %s: %v\n", cfg.WebAddress(), err)
		}
	}

	// 3. Setup Graceful Shutdown Hook
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigChan
		fmt.Println("\n[FIREWALL] Shutting down cleanly... Releasing resources.")
		webSrv.Stop()
		engine.Stop()
	}()

	err = engine.Start()
	if err != nil {
		webSrv.Stop()
		fmt.Printf("[FATAL] Firewall engine error: %v\n", err)
		os.Exit(1)
	}
	engine.Stop()
}
