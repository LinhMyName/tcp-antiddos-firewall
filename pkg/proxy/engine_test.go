package proxy

import (
	"bufio"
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
