package kernel

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// Run with FIREWALL_TEST_XDP=1 and BPF privileges on a Linux test host.
func TestXDPPackets(t *testing.T) {
	if os.Getenv("FIREWALL_TEST_XDP") != "1" {
		t.Skip("requires a Linux kernel with BPF privileges")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	const port = 27015
	const blockedPort = 1900
	objects, err := loadXDP(map[uint16]uint32{port: 1, blockedPort: 0})
	if err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			t.Fatalf("XDP verifier: %-30v", verifier)
		}
		t.Fatalf("load program: %+v", err)
	}
	defer objects.Close()
	program := objects.Programs["firewall_xdp"]
	const drop, pass = 1, 2
	action := func(frame []byte) uint32 {
		t.Helper()
		result, _, err := program.Test(frame)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	requireAction := func(name string, frame []byte, want uint32) {
		t.Helper()
		if got := action(frame); got != want {
			t.Errorf("%s: action = %d, want %d", name, got, want)
		}
	}
	v4 := netip.MustParseAddr("192.0.2.10")
	v6 := netip.MustParseAddr("2001:db8::10")
	requireAction("unconfigured UDP", udpTestFrame(v4, 9999), pass)
	requireAction("explicit UDP block", udpTestFrame(v4, blockedPort), drop)
	tcp := udpTestFrame(v4, port)
	tcp[23] = 6
	requireAction("TCP on the same port", tcp, pass)
	bad := udpTestFrame(v4, port)
	binary.BigEndian.PutUint16(bad[38:40], 7)
	requireAction("invalid UDP length", bad, drop)

	requireAction("first UDP datagram", udpTestFrame(v4, port), pass)
	rateDrops := 0
	for i := 0; i < 16; i++ {
		if action(udpTestFrame(v6, port)) == drop {
			rateDrops++
		}
	}
	if rateDrops == 0 {
		t.Error("shared UDP budget did not drop any subsequent IPv6 datagram")
	}

	filter := &linuxXDP{objects: objects}
	for _, entry := range []struct {
		target string
		ip     netip.Addr
	}{
		{"192.0.2.10", v4},
		{"192.0.2.0/24", v4},
		{"2001:db8::10", v6},
		{"2001:db8::/64", v6},
	} {
		if err := updateXDPBan(filter, entry.target, true); err != nil {
			t.Fatal(err)
		}
		frame := udpTestFrame(entry.ip, 9999)
		requireAction("ban "+entry.target, frame, drop)
		if err := updateXDPBan(filter, entry.target, false); err != nil {
			t.Fatal(err)
		}
		requireAction("unban "+entry.target, frame, pass)
	}
	status, err := filter.status()
	if err != nil || status.Banned != 4 || status.InvalidUDP != 1 || status.UDPRateLimited != uint64(rateDrops+1) {
		t.Fatalf("unexpected drop counters: %+v, %v", status, err)
	}
}

func TestXDPTCPAmpDefense(t *testing.T) {
	if os.Getenv("FIREWALL_TEST_XDP") != "1" {
		t.Skip("requires a Linux kernel with BPF privileges")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	const fwPort = 9999
	const randomPort = 45000
	const sshPort = 22
	tcpCfg := XDPTCPConfig{
		Enabled:        true,
		DropInvalidTCP: true,
		SynAckGlobal:   1,
		RstGlobal:      1,
		ProtectedPorts: map[uint16]uint32{fwPort: 1},
		SafePorts:      []uint16{sshPort},
	}
	objects, err := loadXDP(nil, tcpCfg)
	if err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			t.Fatalf("XDP verifier: %-30v", verifier)
		}
		t.Fatalf("load program: %+v", err)
	}
	defer objects.Close()
	program := objects.Programs["firewall_xdp"]
	const drop, pass = 1, 2
	action := func(frame []byte) uint32 {
		t.Helper()
		result, _, err := program.Test(frame)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	requireAction := func(name string, frame []byte, want uint32) {
		t.Helper()
		if got := action(frame); got != want {
			t.Errorf("%s: action = %d, want %d", name, got, want)
		}
	}

	v4 := netip.MustParseAddr("198.51.100.25")
	v6 := netip.MustParseAddr("2001:db8::25")

	// 1. Unsolicited SYN+ACK to protected listening port (quanhihi/tcpamp vector) -> 100% DROP on IPv4 & IPv6
	requireAction("IPv4 SYN+ACK to protected port", tcpTestFrame(v4, fwPort, 0x12, 5), drop)
	requireAction("IPv6 SYN+ACK to protected port", tcpTestFrame(v6, fwPort, 0x12, 5), drop)

	// 2. Malformed TCP flags -> DROP
	requireAction("NULL flags", tcpTestFrame(v4, fwPort, 0x00, 5), drop)
	requireAction("SYN+FIN", tcpTestFrame(v4, fwPort, 0x03, 5), drop)
	requireAction("SYN+RST", tcpTestFrame(v4, fwPort, 0x06, 5), drop)
	requireAction("XMAS", tcpTestFrame(v4, fwPort, 0x29, 5), drop)
	requireAction("FIN without ACK", tcpTestFrame(v6, fwPort, 0x01, 5), drop)
	requireAction("invalid doff < 5", tcpTestFrame(v4, fwPort, 0x02, 4), drop)

	// 3. Legitimate established TCP packets (ACK, PSH+ACK, FIN+ACK) -> PASS
	requireAction("legitimate ACK", tcpTestFrame(v4, fwPort, 0x10, 5), pass)
	requireAction("legitimate PSH+ACK", tcpTestFrame(v4, fwPort, 0x18, 5), pass)
	requireAction("legitimate FIN+ACK", tcpTestFrame(v6, fwPort, 0x11, 5), pass)

	// 4. Protected port SYN rate limit (budget 1/sec)
	requireAction("first SYN to protected port", tcpTestFrame(v4, fwPort, 0x02, 5), pass)
	synDrops := 0
	for i := 0; i < 8; i++ {
		if action(tcpTestFrame(v4, fwPort, 0x02, 5)) == drop {
			synDrops++
		}
	}
	if synDrops == 0 {
		t.Error("protected port SYN rate limit did not drop flood")
	}

	// 5. Global SYN+ACK rate limit on random/ephemeral port (tcpamp aimed at non-listening port)
	requireAction("first SYN+ACK to ephemeral port", tcpTestFrame(v4, randomPort, 0x12, 5), pass)
	globalSynAckDrops := 0
	for i := 0; i < 8; i++ {
		if action(tcpTestFrame(v4, randomPort, 0x12, 5)) == drop {
			globalSynAckDrops++
		}
	}
	if globalSynAckDrops == 0 {
		t.Error("global SYN+ACK rate limit did not drop flood")
	}

	// 6. Global RST flood limit
	requireAction("first RST", tcpTestFrame(v4, randomPort, 0x04, 5), pass)
	rstDrops := 0
	for i := 0; i < 8; i++ {
		if action(tcpTestFrame(v4, randomPort, 0x04, 5)) == drop {
			rstDrops++
		}
	}
	if rstDrops == 0 {
		t.Error("global RST rate limit did not drop flood")
	}

	filter := &linuxXDP{objects: objects}

	// 7. Safe management port (SSH) MUST bypass XDP IP bans to prevent Linux VPS lockout
	if err := updateXDPBan(filter, v4.String(), true); err != nil {
		t.Fatal(err)
	}
	requireAction("banned IP blocked on protected port", tcpTestFrame(v4, fwPort, 0x10, 5), drop)
	requireAction("banned IP still allowed on SSH safe port", tcpTestFrame(v4, sshPort, 0x02, 5), pass)
	if err := updateXDPBan(filter, v4.String(), false); err != nil {
		t.Fatal(err)
	}

	status, err := filter.status()
	if err != nil {
		t.Fatalf("status error: %v", err)
	}
	if status.Banned != 1 ||
		status.InvalidTCP != 6 ||
		status.TCPSynAckDropped != uint64(2+globalSynAckDrops) ||
		status.TCPSynRateLimited != uint64(synDrops) ||
		status.TCPRstRateLimited != uint64(rstDrops) {
		t.Fatalf("unexpected TCP-Amp drop counters: %+v", status)
	}
}

func udpTestFrame(source netip.Addr, port uint16) []byte {
	const eth, udp = 14, 8
	frame := make([]byte, 64)
	ip := frame[eth:]
	var header int
	if source.Is4() {
		header = 20
		binary.BigEndian.PutUint16(frame[12:], 0x0800)
		ip[0], ip[9] = 0x45, 17
		binary.BigEndian.PutUint16(ip[2:], uint16(header+udp))
		copy(ip[12:16], source.AsSlice())
	} else {
		header = 40
		binary.BigEndian.PutUint16(frame[12:], 0x86dd)
		ip[0], ip[6] = 0x60, 17
		binary.BigEndian.PutUint16(ip[4:], udp)
		copy(ip[8:24], source.AsSlice())
	}
	datagram := ip[header:]
	binary.BigEndian.PutUint16(datagram[0:], 50000)
	binary.BigEndian.PutUint16(datagram[2:], port)
	binary.BigEndian.PutUint16(datagram[4:], udp)
	return frame
}

func tcpTestFrame(source netip.Addr, dstPort uint16, flags byte, doffWords byte) []byte {
	const eth, tcpLen = 14, 20
	frame := make([]byte, 80)
	ip := frame[eth:]
	var header int
	if source.Is4() {
		header = 20
		binary.BigEndian.PutUint16(frame[12:], 0x0800)
		ip[0], ip[9] = 0x45, 6
		binary.BigEndian.PutUint16(ip[2:], uint16(header+tcpLen))
		copy(ip[12:16], source.AsSlice())
	} else {
		header = 40
		binary.BigEndian.PutUint16(frame[12:], 0x86dd)
		ip[0], ip[6] = 0x60, 6
		binary.BigEndian.PutUint16(ip[4:], tcpLen)
		copy(ip[8:24], source.AsSlice())
	}
	seg := ip[header:]
	binary.BigEndian.PutUint16(seg[0:], 80)
	binary.BigEndian.PutUint16(seg[2:], dstPort)
	seg[12] = doffWords << 4
	seg[13] = flags
	return frame
}

func TestXDPAttach(t *testing.T) {
	device := os.Getenv("FIREWALL_TEST_XDP_INTERFACE")
	if os.Getenv("FIREWALL_TEST_XDP") != "1" || device == "" {
		t.Skip("requires an explicit test NIC and BPF privileges")
	}
	for _, generic := range []bool{false, true} {
		b := New(false)
		if err := b.StartXDP(device, generic, map[uint16]uint32{27015: 5000}); err != nil {
			t.Fatalf("attach with generic=%v: %v", generic, err)
		}
		status := b.XDPStatus()
		other, err := attachXDP(device, generic, nil, XDPTCPConfig{})
		if err == nil {
			_ = other.Close()
			b.ClearAllAntiDDoSRules()
			t.Fatal("a second program replaced the existing XDP attachment")
		}
		b.ClearAllAntiDDoSRules()
		if !status.Active || status.Interface != device || (status.Mode == "generic") != generic || b.XDPStatus().Active {
			t.Fatalf("unexpected attachment status with generic=%v: %+v", generic, status)
		}
	}
}

func TestXDPConcurrentUDPBudget(t *testing.T) {
	if os.Getenv("FIREWALL_TEST_XDP") != "1" {
		t.Skip("requires a Linux kernel with BPF privileges")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	const port = 27015
	objects, err := loadXDP(map[uint16]uint32{port: 1000000})
	if err != nil {
		t.Fatal(err)
	}
	defer objects.Close()
	filter := &linuxXDP{objects: objects}
	program := objects.Programs["firewall_xdp"]
	frame := udpTestFrame(netip.MustParseAddr("192.0.2.10"), port)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			<-start
			if action, _, err := program.Benchmark(frame, 10000, nil); err != nil || action != 2 {
				t.Errorf("valid UDP below budget: action=%d err=%v", action, err)
			}
		})
	}
	close(start)
	wg.Wait()
	status, err := filter.status()
	if err != nil || status.UDPRateLimited != 0 || status.InvalidUDP != 0 {
		t.Fatalf("drops below UDP budget: %+v, %v", status, err)
	}
}
