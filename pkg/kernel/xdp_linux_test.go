package kernel

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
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
		other, err := attachXDP(device, generic, nil)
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
