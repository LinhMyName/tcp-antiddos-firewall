package kernel

import "testing"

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
