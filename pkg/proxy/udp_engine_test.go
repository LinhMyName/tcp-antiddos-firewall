package proxy

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"firewall/pkg/config"
)

func TestUDPProxyEndToEndAndA2SCache(t *testing.T) {
	// 1. Start mock UDP game backend (handles regular echo + A2S_INFO query)
	originAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	originConn, err := net.ListenUDP("udp", originAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer originConn.Close()
	originPort := originConn.LocalAddr().(*net.UDPAddr).Port

	var a2sHits atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := originConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 5 && bytes.Equal(buf[:5], a2sInfoPrefix) {
				a2sHits.Add(1)
				resp := append([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0x49, 0x11}, []byte("GAME_SERVER_INFO")...)
				_, _ = originConn.WriteToUDP(resp, raddr)
				continue
			}
			_, _ = originConn.WriteToUDP(append([]byte("UDP_ECHO:"), buf[:n]...), raddr)
		}
	}()

	tmpDir := t.TempDir()
	cfgMgr, err := config.NewManager(filepath.Join(tmpDir, "config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	// Reserve free TCP primary port & free UDP port
	tmpTCP, _ := net.Listen("tcp", "127.0.0.1:0")
	tcpPort := tmpTCP.Addr().(*net.TCPAddr).Port
	tmpTCP.Close()
	tmpUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	udpPort := tmpUDP.LocalAddr().(*net.UDPAddr).Port
	tmpUDP.Close()

	wlFile := filepath.Join(tmpDir, "whitelist.txt")
	blFile := filepath.Join(tmpDir, "blacklist.txt")
	_ = os.WriteFile(wlFile, []byte("10.99.99.99\n"), 0644) // Do not rely on 127.0.0.1 extra entries, note localhost is auto-whitelisted by ACL
	_ = os.WriteFile(blFile, []byte(""), 0644)

	cfgMgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.WebEnabled = false
		c.FirewallHost = "127.0.0.1"
		c.FirewallPort = tcpPort
		c.WhitelistFile = wlFile
		c.BlacklistFile = blFile
	})

	e := NewEngine(cfgMgr)
	// Verify TCP and UDP can coexist on the same port without conflict!
	if _, err := e.AddRouteWithBind("UDP A2S Node", "", "127.0.0.1", udpPort, "127.0.0.1", originPort, "UDP-A2S", "off", "strict_game"); err != nil {
		t.Fatalf("add UDP route: %v", err)
	}
	if _, err := e.AddRouteWithBind("TCP Coexist Same Port", "", "127.0.0.1", udpPort, "127.0.0.1", originPort, "TCP+SYN", "off", "l4_fast"); err != nil {
		t.Fatalf("expected TCP route on same port as UDP route to succeed: %v", err)
	}

	go func() { _ = e.Start() }()
	defer e.Stop()
	time.Sleep(120 * time.Millisecond)

	// Send normal UDP packet through proxy
	fwAddr, _ := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
	client, err := net.DialUDP("udp", nil, fwAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	_, err = client.Write([]byte("HELLO_UDP"))
	if err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 256)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := client.Read(reply)
	if err != nil || string(reply[:n]) != "UDP_ECHO:HELLO_UDP" {
		t.Fatalf("expected UDP_ECHO:HELLO_UDP, got %q err=%v", string(reply[:n]), err)
	}

	// Send 2 A2S_INFO queries: 1st reaches origin & populates cache; 2nd served from RAM cache!
	a2sQuery := append([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0x54}, []byte("Source Engine Query\x00")...)
	_, _ = client.Write(a2sQuery)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client.Read(reply)
	if err != nil || !bytes.Contains(reply[:n], []byte("GAME_SERVER_INFO")) {
		t.Fatalf("1st A2S query failed: %q err=%v", string(reply[:n]), err)
	}
	time.Sleep(30 * time.Millisecond)
	_, _ = client.Write(a2sQuery)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client.Read(reply)
	if err != nil || !bytes.Contains(reply[:n], []byte("GAME_SERVER_INFO")) {
		t.Fatalf("2nd cached A2S query failed: %q err=%v", string(reply[:n]), err)
	}
	if hits := a2sHits.Load(); hits != 1 {
		t.Fatalf("expected A2S cache to absorb 2nd query (origin hits=1), got hits=%d", hits)
	}
}

func TestUDPProxyProtocolV2DGRAM(t *testing.T) {
	received := make(chan []byte, 1)
	originConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer originConn.Close()
	originPort := originConn.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 2048)
		n, _, err := originConn.ReadFromUDP(buf)
		if err == nil {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			received <- cp
		}
	}()

	tmpDir := t.TempDir()
	cfgMgr, _ := config.NewManager(filepath.Join(tmpDir, "config.txt"))
	tmpTCP, _ := net.Listen("tcp", "127.0.0.1:0")
	tcpPort := tmpTCP.Addr().(*net.TCPAddr).Port
	tmpTCP.Close()
	tmpUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	udpPort := tmpUDP.LocalAddr().(*net.UDPAddr).Port
	tmpUDP.Close()

	cfgMgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.WebEnabled = false
		c.FirewallHost = "127.0.0.1"
		c.FirewallPort = tcpPort
		c.WhitelistFile = filepath.Join(tmpDir, "wl.txt")
		c.BlacklistFile = filepath.Join(tmpDir, "bl.txt")
	})

	e := NewEngine(cfgMgr)
	if _, err := e.AddRouteWithBind("UDP V2", "", "127.0.0.1", udpPort, "127.0.0.1", originPort, "UDP-GAME", "v2", "l4_fast"); err != nil {
		t.Fatal(err)
	}
	go func() { _ = e.Start() }()
	defer e.Stop()
	time.Sleep(120 * time.Millisecond)

	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("PAYLOAD_V2"))

	select {
	case pkt := <-received:
		if len(pkt) != 28+len("PAYLOAD_V2") {
			t.Fatalf("unexpected v2 UDP length: %d", len(pkt))
		}
		if !bytes.Equal(pkt[:12], v2Signature) || pkt[12] != 0x21 || pkt[13] != 0x12 {
			t.Fatalf("invalid PROXY v2 DGRAM header: %x", pkt[:16])
		}
		if binary.BigEndian.Uint16(pkt[14:16]) != 12 || string(pkt[28:]) != "PAYLOAD_V2" {
			t.Fatalf("unexpected payload after v2 header: %q", string(pkt[28:]))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PROXY v2 UDP datagram")
	}
}

func TestSlowlorisWindowEnforcement(t *testing.T) {
	input, inputPeer := net.Pipe()
	output, outputPeer := net.Pipe()
	defer inputPeer.Close()
	defer outputPeer.Close()

	go func() {
		// Drain backend side
		buf := make([]byte, 64)
		for {
			if _, err := outputPeer.Read(buf); err != nil {
				return
			}
		}
	}()

	go func() {
		// Send only 5 bytes and stall (classic Slowloris trickle below 100-byte minimum)
		_, _ = inputPeer.Write([]byte("hello"))
		time.Sleep(600 * time.Millisecond)
	}()

	var tripped atomic.Bool
	relayWithPolicy(output, input, func(int) bool { return true }, 180*time.Millisecond, 100, 0, func() {
		tripped.Store(true)
	}, nil)
	if !tripped.Load() {
		t.Fatalf("expected Slowloris enforcement callback to fire on stalled trickle connection")
	}
}

func TestUDPSessionPerIPCapAndRelease(t *testing.T) {
	origin, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	tmpDir := t.TempDir()
	cfgMgr, err := config.NewManager(filepath.Join(tmpDir, "config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.Update(func(c *config.Config) {
		c.KernelBlockEnabled = false
		c.WebEnabled = false
		c.WhitelistFile = filepath.Join(tmpDir, "w.txt")
		c.BlacklistFile = filepath.Join(tmpDir, "b.txt")
		c.MaxConnPerExternalIP = 2
		c.MaxConnRateExternal = 100
	})
	e := NewEngine(cfgMgr)
	defer e.Stop()
	r := &route{Route: Route{Enabled: true, OriginIP: "127.0.0.1", OriginPort: origin.LocalAddr().(*net.UDPAddr).Port}}
	s := newUDPRouteServer(e, r, nil)
	defer s.stop()
	cfg := cfgMgr.Get()

	var sessions []*udpSession
	for port := uint16(40000); port < 40002; port++ {
		sess, err := s.createSession(nil, netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), port), r.Route, cfg, false)
		if err != nil {
			t.Fatalf("session %d should be allowed: %v", port, err)
		}
		sessions = append(sessions, sess)
	}
	if _, err := s.createSession(nil, netip.MustParseAddrPort("203.0.113.7:40002"), r.Route, cfg, false); err == nil {
		t.Fatal("3rd concurrent session from same IP should be rejected")
	}
	s.removeSession(sessions[0])
	s.removeSession(sessions[0]) // double remove must not double-release the slot
	if _, err := s.createSession(nil, netip.MustParseAddrPort("203.0.113.7:40003"), r.Route, cfg, false); err != nil {
		t.Fatalf("slot should be free after session removal: %v", err)
	}
	if _, err := s.createSession(nil, netip.MustParseAddrPort("203.0.113.7:40004"), r.Route, cfg, false); err == nil {
		t.Fatal("cap must still hold after a double remove")
	}
}

func TestIdleTimeoutClosesOnlyWhenBothSidesSilent(t *testing.T) {
	// Fully silent: relay must give up after ~timeout.
	src, peer := net.Pipe()
	dst, sink := net.Pipe()
	defer peer.Close()
	defer sink.Close()
	start := time.Now()
	relayWithPolicy(dst, src, func(int) bool { return true }, 0, 0, 0, nil, newIdleGuard(150*time.Millisecond))
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("silent connection not closed by idle timeout (took %v)", el)
	}

	// This side silent, other direction active: must stay open while activity continues.
	src2, peer2 := net.Pipe()
	dst2, sink2 := net.Pipe()
	defer peer2.Close()
	defer sink2.Close()
	g := newIdleGuard(150 * time.Millisecond)
	stop := time.After(500 * time.Millisecond)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(40 * time.Millisecond):
				g.touch()
			}
		}
	}()
	start = time.Now()
	relayWithPolicy(dst2, src2, func(int) bool { return true }, 0, 0, 0, nil, g)
	if el := time.Since(start); el < 500*time.Millisecond {
		t.Fatalf("connection closed after %v although the other direction was active", el)
	}
}
