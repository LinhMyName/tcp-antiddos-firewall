package proxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"firewall/pkg/config"
	"firewall/pkg/kernel"
)

func TestStopConcurrent(t *testing.T) {
	e := &Engine{stopChan: make(chan struct{}), kernel: kernel.New(false)}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 32; i++ {
		wg.Go(func() {
			<-start
			e.Stop()
		})
	}
	close(start)
	wg.Wait()
}

func TestRouteRebindFailureKeepsListener(t *testing.T) {
	cfg, err := config.NewManager(filepath.Join(t.TempDir(), "config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	old, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg.Update(func(c *config.Config) { c.FirewallHost = "127.0.0.1" })
	r := &route{Route: Route{ID: 2, Name: "old", ListenPort: old.Addr().(*net.TCPAddr).Port, Enabled: true}, listener: old}
	e := &Engine{cfgMgr: cfg, listener: primary, routes: []*route{r}}
	_, err = e.UpdateRoute(r.ID, "new", "", occupied.Addr().(*net.TCPAddr).Port, "", 0, "", "", "", nil)
	if err == nil || r.Name != "old" || r.listener != old {
		t.Fatalf("failed edit changed route: name=%q listener=%v err=%v", r.Name, r.listener, err)
	}
	client, err := net.DialTimeout("tcp", old.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("old listener stopped: %v", err)
	}
	_ = client.Close()
}

func TestRelayHardErrorClosesPeer(t *testing.T) {
	input, inputPeer := net.Pipe()
	output, outputPeer := net.Pipe()
	defer inputPeer.Close()
	defer outputPeer.Close()
	_ = input.SetReadDeadline(time.Now())
	relay(output, input, func(int) bool { return true })
	_ = outputPeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := outputPeer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("peer remained open after read error: %v", err)
	}
}

func TestProxyEngineEndToEnd(t *testing.T) {
	// 1. Start mock game backend server
	backendListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start backend mock: %v", err)
	}
	defer backendListener.Close()

	backendAddr := backendListener.Addr().(*net.TCPAddr)

	go func() {
		for {
			conn, err := backendListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					c.Write([]byte("ECHO: " + line))
				}
			}(conn)
		}
	}()

	// 2. Prepare firewall config
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.txt")
	wlFile := filepath.Join(tmpDir, "whitelist.txt")
	blFile := filepath.Join(tmpDir, "blacklist.txt")

	_ = os.WriteFile(wlFile, []byte("127.0.0.1\n"), 0644)
	_ = os.WriteFile(blFile, []byte(""), 0644)

	// Pick random free port for firewall
	testLn, _ := net.Listen("tcp", "127.0.0.1:0")
	fwPort := testLn.Addr().(*net.TCPAddr).Port
	testLn.Close()

	cfgContent := fmt.Sprintf(`
firewall_host=127.0.0.1
firewall_port=%d
backend_host=127.0.0.1
backend_port=%d
whitelist_file=%s
blacklist_file=%s
kernel_block_enabled=false
`, fwPort, backendAddr.Port, strings.ReplaceAll(wlFile, `\`, `/`), strings.ReplaceAll(blFile, `\`, `/`))

	_ = os.WriteFile(cfgFile, []byte(cfgContent), 0644)

	cfgMgr, err := config.NewManager(cfgFile)
	if err != nil {
		t.Fatalf("failed to load cfg: %v", err)
	}

	engine := NewEngine(cfgMgr)
	go func() {
		_ = engine.Start()
	}()
	defer engine.Stop()

	// Wait for engine to bind
	time.Sleep(100 * time.Millisecond)

	fwAddr := fmt.Sprintf("127.0.0.1:%d", fwPort)

	// Test 1: Clean client connection
	t.Run("Clean Client Connection", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", fwAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("failed to connect to firewall: %v", err)
		}
		defer conn.Close()

		msg := "PLAYER_LOGIN_DATA\n"
		_, err = conn.Write([]byte(msg))
		if err != nil {
			t.Fatalf("write failed: %v", err)
		}

		reader := bufio.NewReader(conn)
		reply, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read failed: %v", err)
		}

		expected := "ECHO: " + msg
		if reply != expected {
			t.Fatalf("expected '%s', got '%s'", expected, reply)
		}
	})

	// Test 2: Attack signature blocked (SOCKS5 proxy attempt)
	t.Run("Attack SOCKS5 Signature Dropped", func(t *testing.T) {
		// First temporarily remove 127.0.0.1 from whitelist to test signature blocking
		_ = os.WriteFile(wlFile, []byte("10.99.99.99\n"), 0644)
		_ = engine.acl.ReloadWhitelist()

		conn, err := net.DialTimeout("tcp", fwAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		defer conn.Close()

		// Send SOCKS5 handshake (0x05 0x01 0x00)
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})

		// Read should fail because firewall drops and closes connection
		buf := make([]byte, 128)
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, err = conn.Read(buf)
		if err == nil {
			t.Fatalf("expected connection to be closed by firewall on SOCKS5 payload")
		}

		// Restore whitelist
		_ = os.WriteFile(wlFile, []byte("127.0.0.1\n"), 0644)
		_ = engine.acl.ReloadWhitelist()
	})
}

func TestProxyProtocolEndToEnd(t *testing.T) {
	receivedHeaderChan := make(chan string, 1)

	backendListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start backend mock: %v", err)
	}
	defer backendListener.Close()

	backendAddr := backendListener.Addr().(*net.TCPAddr)

	go func() {
		conn, err := backendListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		line, _ := reader.ReadString('\n')
		receivedHeaderChan <- line
	}()

	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.txt")
	wlFile := filepath.Join(tmpDir, "whitelist.txt")
	blFile := filepath.Join(tmpDir, "blacklist.txt")

	_ = os.WriteFile(wlFile, []byte("127.0.0.1\n"), 0644)
	_ = os.WriteFile(blFile, []byte(""), 0644)

	testLn, _ := net.Listen("tcp", "127.0.0.1:0")
	fwPort := testLn.Addr().(*net.TCPAddr).Port
	testLn.Close()

	cfgContent := fmt.Sprintf(`
firewall_host=127.0.0.1
firewall_port=%d
backend_host=127.0.0.1
backend_port=%d
proxy_protocol=v1
whitelist_file=%s
blacklist_file=%s
kernel_block_enabled=false
`, fwPort, backendAddr.Port, strings.ReplaceAll(wlFile, `\`, `/`), strings.ReplaceAll(blFile, `\`, `/`))

	_ = os.WriteFile(cfgFile, []byte(cfgContent), 0644)

	cfgMgr, err := config.NewManager(cfgFile)
	if err != nil {
		t.Fatalf("failed to load cfg: %v", err)
	}

	engine := NewEngine(cfgMgr)
	go func() {
		_ = engine.Start()
	}()
	defer engine.Stop()

	time.Sleep(100 * time.Millisecond)

	fwAddr := fmt.Sprintf("127.0.0.1:%d", fwPort)
	conn, err := net.DialTimeout("tcp", fwAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to firewall: %v", err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("GAME_PACKET_HELLO\n"))

	select {
	case line := <-receivedHeaderChan:
		if !strings.HasPrefix(line, "PROXY TCP4 127.0.0.1") {
			t.Fatalf("unexpected proxy header received at backend: %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for PROXY header at backend")
	}
}

func TestProxyProtocolV2EndToEnd(t *testing.T) {
	type parsedV2 struct {
		srcIP   string
		payload string
		err     error
	}
	resChan := make(chan parsedV2, 1)

	backendListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start backend mock: %v", err)
	}
	defer backendListener.Close()
	backendAddr := backendListener.Addr().(*net.TCPAddr)

	go func() {
		conn, err := backendListener.Accept()
		if err != nil {
			resChan <- parsedV2{err: err}
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		hdr := make([]byte, 16)
		if _, err := io.ReadFull(r, hdr); err != nil {
			resChan <- parsedV2{err: err}
			return
		}
		if !bytes.Equal(hdr[:12], v2Signature) || hdr[12] != 0x21 || hdr[13] != 0x11 {
			resChan <- parsedV2{err: fmt.Errorf("invalid v2 header: %x", hdr)}
			return
		}
		addrLen := int(binary.BigEndian.Uint16(hdr[14:16]))
		addrBuf := make([]byte, addrLen)
		if _, err := io.ReadFull(r, addrBuf); err != nil {
			resChan <- parsedV2{err: err}
			return
		}
		payload, err := r.ReadString('\n')
		resChan <- parsedV2{
			srcIP:   net.IP(addrBuf[0:4]).String(),
			payload: payload,
			err:     err,
		}
	}()

	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.txt")
	wlFile := filepath.Join(tmpDir, "whitelist.txt")
	blFile := filepath.Join(tmpDir, "blacklist.txt")
	_ = os.WriteFile(wlFile, []byte("127.0.0.1\n"), 0644)
	_ = os.WriteFile(blFile, []byte(""), 0644)

	testLn, _ := net.Listen("tcp", "127.0.0.1:0")
	fwPort := testLn.Addr().(*net.TCPAddr).Port
	testLn.Close()

	cfgContent := fmt.Sprintf(`
firewall_host=127.0.0.1
firewall_port=%d
backend_host=127.0.0.1
backend_port=%d
proxy_protocol=v2
whitelist_file=%s
blacklist_file=%s
kernel_block_enabled=false
`, fwPort, backendAddr.Port, strings.ReplaceAll(wlFile, `\`, `/`), strings.ReplaceAll(blFile, `\`, `/`))
	_ = os.WriteFile(cfgFile, []byte(cfgContent), 0644)

	cfgMgr, err := config.NewManager(cfgFile)
	if err != nil {
		t.Fatalf("failed to load cfg: %v", err)
	}
	engine := NewEngine(cfgMgr)
	go func() { _ = engine.Start() }()
	defer engine.Stop()
	time.Sleep(100 * time.Millisecond)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwPort), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to firewall: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GAME_V2_HELLO\n"))

	select {
	case res := <-resChan:
		if res.err != nil {
			t.Fatalf("backend v2 parse failed: %v", res.err)
		}
		if res.srcIP != "127.0.0.1" || res.payload != "GAME_V2_HELLO\n" {
			t.Fatalf("unexpected v2 result: srcIP=%q payload=%q", res.srcIP, res.payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for PROXY v2 header at backend")
	}
}

func TestGeoIPOutboundBlockingInEngine(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.txt")
	wlFile := filepath.Join(tmpDir, "whitelist.txt")
	blFile := filepath.Join(tmpDir, "blacklist.txt")
	geoDir := filepath.Join(tmpDir, "geoip")

	_ = os.WriteFile(wlFile, []byte("127.0.0.1\n"), 0644)
	_ = os.WriteFile(blFile, []byte(""), 0644)

	testLn, _ := net.Listen("tcp", "127.0.0.1:0")
	fwPort := testLn.Addr().(*net.TCPAddr).Port
	testLn.Close()

	// Point backend_host to an international IP (8.8.8.8) while allowing ONLY Vietnam (VN)
	cfgContent := fmt.Sprintf(`
firewall_host=127.0.0.1
firewall_port=%d
backend_host=8.8.8.8
backend_port=53
geoip_enabled=true
geoip_allowed_countries=VN
geoip_direction=both
geoip_data_dir=%s
whitelist_file=%s
blacklist_file=%s
kernel_block_enabled=false
`, fwPort, strings.ReplaceAll(geoDir, `\`, `/`), strings.ReplaceAll(wlFile, `\`, `/`), strings.ReplaceAll(blFile, `\`, `/`))

	_ = os.WriteFile(cfgFile, []byte(cfgContent), 0644)

	cfgMgr, err := config.NewManager(cfgFile)
	if err != nil {
		t.Fatalf("failed to load cfg: %v", err)
	}

	engine := NewEngine(cfgMgr)
	go func() {
		_ = engine.Start()
	}()
	defer engine.Stop()

	time.Sleep(100 * time.Millisecond)

	fwAddr := fmt.Sprintf("127.0.0.1:%d", fwPort)
	conn, err := net.DialTimeout("tcp", fwAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to firewall: %v", err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("GAME_LOGIN_TEST\n"))

	// Outbound to 8.8.8.8 should be immediately blocked by GeoIP Outbound check
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, readErr := conn.Read(buf)
	if readErr == nil {
		t.Fatalf("expected connection to be closed due to GeoIP outbound block to 8.8.8.8")
	}
	if engine.stats.TotalBlocked() == 0 {
		t.Fatalf("expected TotalBlocked > 0 after GeoIP outbound block")
	}
}

func TestBuildXDPTCPConfigProtectsListeningPorts(t *testing.T) {
	tmpDir := t.TempDir()
	cfgMgr, err := config.NewManager(filepath.Join(tmpDir, "config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.FirewallPort = 9999
		c.WebEnabled = true
		c.WebPort = 8080
		c.LayerTCPAmpEnabled = true
		c.TCPAmpSynLimitPerSec = 1200
		c.TCPAmpSynAckGlobalPPS = 400
		c.TCPAmpRstGlobalPPS = 300
		c.WhitelistFile = filepath.Join(tmpDir, "whitelist.txt")
		c.BlacklistFile = filepath.Join(tmpDir, "blacklist.txt")
	})

	e := NewEngine(cfgMgr)
	defer e.Stop()

	if _, err := e.AddRoute("Extra Node", "", 20001, "127.0.0.1", 14446, "TCP+SYN", "off", "l4_fast"); err != nil {
		t.Fatalf("add route: %v", err)
	}
	e.SetExtraXDPTCPLimits(map[uint16]uint32{9999: 500})

	xdpCfg := e.BuildXDPTCPConfig()
	if !xdpCfg.Enabled || !xdpCfg.DropInvalidTCP {
		t.Fatalf("expected XDP TCP-Amp enabled: %+v", xdpCfg)
	}
	if xdpCfg.SynAckGlobal != 400 || xdpCfg.RstGlobal != 300 {
		t.Fatalf("unexpected global limits: %+v", xdpCfg)
	}
	for _, port := range []uint16{8080, 9999, 20001} {
		if got, ok := xdpCfg.ProtectedPorts[port]; !ok || got != 1200 {
			t.Fatalf("protected port %d = (%d, %v), want (1200, true)", port, got, ok)
		}
	}
	if got := xdpCfg.StrictSynPorts[9999]; got != 500 {
		t.Fatalf("strict syn override for 9999 = %d, want 500", got)
	}
}

func TestCustomBindIPAndCustomPorts(t *testing.T) {
	tmpDir := t.TempDir()
	cfgMgr, err := config.NewManager(filepath.Join(tmpDir, "config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.WebEnabled = false
		c.FirewallHost = "127.0.0.1"
		c.FirewallPort = 9999
		c.WhitelistFile = filepath.Join(tmpDir, "whitelist.txt")
		c.BlacklistFile = filepath.Join(tmpDir, "blacklist.txt")
	})

	e := NewEngine(cfgMgr)
	defer e.Stop()

	// Allow low custom ports 1, 2, 80 and same port 80 on distinct bind IPs
	r1, err := e.AddRouteWithBind("Port 1", "", "127.0.0.1", 1, "127.0.0.1", 14445, "TCP+SYN", "v2", "l4_fast")
	if err != nil || r1.ListenPort != 1 || r1.ListenHost != "127.0.0.1" {
		t.Fatalf("expected custom port 1 accepted: route=%+v err=%v", r1, err)
	}
	r2, err := e.AddRouteWithBind("Port 2", "", "127.0.0.1", 2, "127.0.0.1", 14445, "TCP+SYN", "v2", "l4_fast")
	if err != nil || r2.ListenPort != 2 {
		t.Fatalf("expected custom port 2 accepted: route=%+v err=%v", r2, err)
	}
	r80a, err := e.AddRouteWithBind("HTTP A", "", "127.0.0.1", 80, "127.0.0.1", 8081, "RAW-TCP", "v1", "l4_fast")
	if err != nil || r80a.ListenPort != 80 {
		t.Fatalf("expected custom port 80 on 127.0.0.1: route=%+v err=%v", r80a, err)
	}
	r80b, err := e.AddRouteWithBind("HTTP B", "", "127.0.0.2", 80, "127.0.0.1", 8082, "RAW-TCP", "v2", "l4_fast")
	if err != nil || r80b.ListenPort != 80 || r80b.ListenHost != "127.0.0.2" {
		t.Fatalf("expected same port 80 on distinct bind IP 127.0.0.2: route=%+v err=%v", r80b, err)
	}
	// Wildcard 0.0.0.0:80 must conflict with 127.0.0.1:80
	if _, err := e.AddRouteWithBind("Wildcard 80", "", "0.0.0.0", 80, "127.0.0.1", 8083, "RAW-TCP", "off", "l4_fast"); err == nil {
		t.Fatalf("expected wildcard 0.0.0.0:80 to conflict with 127.0.0.1:80")
	}

	// Primary Route #1 must NOT be locked — allow custom port & bind host change
	newHost := "127.0.0.1"
	updatedPrimary, err := e.UpdateRouteWithBind(1, "", "", &newHost, 443, "", 0, "", "", "", nil)
	if err != nil || updatedPrimary.ListenPort != 443 || cfgMgr.Get().FirewallPort != 443 {
		t.Fatalf("expected primary route #1 custom port 443 update: route=%+v cfgPort=%d err=%v", updatedPrimary, cfgMgr.Get().FirewallPort, err)
	}
}

func TestCIDROverlapsProtected(t *testing.T) {
	wl := []string{"127.0.0.1", "113.160.10.5", "10.0.0.0/8"}
	if !cidrOverlapsProtected("113.160.10.0/24", wl) {
		t.Fatal("expected /24 containing whitelisted IP 113.160.10.5 to be detected as overlapping")
	}
	if !cidrOverlapsProtected("10.20.30.0/24", wl) {
		t.Fatal("expected /24 inside whitelisted 10.0.0.0/8 to be detected as overlapping")
	}
	if cidrOverlapsProtected("198.51.100.0/24", wl) {
		t.Fatal("expected unrelated attacker /24 not to overlap whitelist")
	}
}

func TestRawTCPServerSpeaksFirstWithProxyV2(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	backendPort := backendLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 28)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if !bytes.Equal(hdr[:12], v2Signature) || hdr[13] != 0x11 {
					return
				}
				// Server speaks first (welcome banner) immediately after parsing PROXY v2 header!
				_, _ = c.Write([]byte("WELCOME_FROM_SERVER\n"))
			}(conn)
		}
	}()

	tmpDir := t.TempDir()
	cfgMgr, err := config.NewManager(filepath.Join(tmpDir, "config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	freeLn, _ := net.Listen("tcp", "127.0.0.1:0")
	primaryPort := freeLn.Addr().(*net.TCPAddr).Port
	freeLn.Close()
	freeLn2, _ := net.Listen("tcp", "127.0.0.1:0")
	rawPort := freeLn2.Addr().(*net.TCPAddr).Port
	freeLn2.Close()

	cfgMgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.WebEnabled = false
		c.FirewallHost = "127.0.0.1"
		c.FirewallPort = primaryPort
		c.WhitelistFile = filepath.Join(tmpDir, "whitelist.txt")
		c.BlacklistFile = filepath.Join(tmpDir, "blacklist.txt")
	})
	e := NewEngine(cfgMgr)
	if _, err := e.AddRouteWithBind("RawBanner", "", "127.0.0.1", rawPort, "127.0.0.1", backendPort, "RAW-TCP", "v2", "l4_fast"); err != nil {
		t.Fatal(err)
	}
	go func() { _ = e.Start() }()
	defer e.Stop()
	time.Sleep(100 * time.Millisecond)

	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rawPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "WELCOME_FROM_SERVER\n" {
		t.Fatalf("expected server-speaks-first banner, got %q err=%v", line, err)
	}
}
