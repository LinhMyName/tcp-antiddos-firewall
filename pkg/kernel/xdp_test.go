package kernel

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
)

func TestParseXDPLimits(t *testing.T) {
	limits, err := ParseXDPLimits("27015:5000, 19132:2000, 1900:0")
	block, found := limits[1900]
	if err != nil || len(limits) != 3 || limits[27015] != 5000 || limits[19132] != 2000 || !found || block != 0 {
		t.Fatalf("limits = %v, err = %v", limits, err)
	}
	for _, input := range []string{"0:500", "65536:1", "53:-1", "53:1,53:2", "53", "53:1,"} {
		if _, err := ParseXDPLimits(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestNormalizeBanTarget(t *testing.T) {
	for input, want := range map[string]string{
		"192.0.2.10/32":         "192.0.2.10",
		"192.0.2.10/24":         "192.0.2.0/24",
		"::ffff:192.0.2.10/120": "192.0.2.0/24",
		"2001:db8::1/128":       "2001:db8::1",
	} {
		if got, err := normalizeBanTarget(input); got != want || err != nil {
			t.Errorf("%s: got %q, %v, want %q", input, got, err, want)
		}
	}
}

func TestXDPObjectSpec(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("bpf", "xdp_bpfel.o"))
	if err != nil {
		t.Fatalf("read bpf object: %v", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse XDP ELF/BTF spec: %v", err)
	}
	if _, ok := spec.Programs["firewall_xdp"]; !ok {
		t.Fatalf("missing firewall_xdp program in BPF spec")
	}
	wantMaps := map[string]struct {
		keySize   uint32
		valueSize uint32
		mapType   ebpf.MapType
	}{
		"fw_banned_ips":     {keySize: 20, valueSize: 1, mapType: ebpf.LRUHash},
		"fw_banned_nets":    {keySize: 24, valueSize: 1, mapType: ebpf.LPMTrie},
		"fw_whitelist_ips":  {keySize: 20, valueSize: 1, mapType: ebpf.Hash},
		"fw_whitelist_nets": {keySize: 24, valueSize: 1, mapType: ebpf.LPMTrie},
		"fw_geoip_allow":    {keySize: 24, valueSize: 1, mapType: ebpf.LPMTrie},
		"fw_geoip_block":    {keySize: 24, valueSize: 1, mapType: ebpf.LPMTrie},
		"fw_safe_ports":     {keySize: 2, valueSize: 1, mapType: ebpf.Hash},
		"fw_udp_amp_sports": {keySize: 4, valueSize: 1, mapType: ebpf.Array},
		"fw_udp_ports":      {keySize: 4, valueSize: 24, mapType: ebpf.Array},
		"fw_udp_port_state": {keySize: 2, valueSize: 16, mapType: ebpf.LRUCPUHash},
		"fw_udp_ip_state":   {keySize: 20, valueSize: 24, mapType: ebpf.LRUHash},
		"fw_tcp_ports":      {keySize: 4, valueSize: 12, mapType: ebpf.Array},
		"fw_tcp_port_state": {keySize: 2, valueSize: 16, mapType: ebpf.LRUCPUHash},
		"fw_tcp_ip_syn_state": {keySize: 20, valueSize: 16, mapType: ebpf.LRUHash},
		"fw_global_cfg":     {keySize: 4, valueSize: 72, mapType: ebpf.Array},
		"fw_global_state":   {keySize: 4, valueSize: 80, mapType: ebpf.PerCPUArray},
		"fw_xdp_drops":      {keySize: 4, valueSize: 8, mapType: ebpf.PerCPUArray},
	}
	for name, want := range wantMaps {
		m, ok := spec.Maps[name]
		if !ok {
			t.Fatalf("missing BPF map %q", name)
		}
		if m.Type != want.mapType {
			t.Fatalf("map %s type = %v, want %v", name, m.Type, want.mapType)
		}
		if m.KeySize != want.keySize || m.ValueSize != want.valueSize {
			t.Fatalf("map %s sizes = (%d, %d), want (%d, %d)", name, m.KeySize, m.ValueSize, want.keySize, want.valueSize)
		}
	}
	if got := spec.Maps["fw_xdp_drops"].MaxEntries; got != 14 {
		t.Fatalf("fw_xdp_drops max_entries = %d, want 14", got)
	}
}

func TestValidateSafeBanTarget(t *testing.T) {
	for _, bad := range []string{
		"0.0.0.0/0",
		"::/0",
		"127.0.0.1",
		"127.0.0.0/8",
		"::1",
		"169.254.1.1",
		"203.0.0.0/8",
		"203.0.0.0/15",
		"2001:db8::/32",
	} {
		if _, err := ValidateSafeBanTarget(bad); err == nil {
			t.Errorf("expected dangerous ban target %q to be rejected", bad)
		}
	}
	for _, okTarget := range []string{
		"198.51.100.10",
		"198.51.100.0/24",
		"198.51.0.0/16",
		"2001:db8::1",
		"2001:db8:abcd::/48",
	} {
		if _, err := ValidateSafeBanTarget(okTarget); err != nil {
			t.Errorf("expected valid ban target %q to be accepted, got %v", okTarget, err)
		}
	}
}
