package cli

import (
	"testing"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
)

func TestParseUDPForward(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want configv2.UDPForward
	}{
		{"9000:127.0.0.1:9001", configv2.UDPForward{ListenPort: 9000, Target: "127.0.0.1:9001"}},
		{"9000:127.0.0.1:9001:ipv4", configv2.UDPForward{ListenPort: 9000, Target: "127.0.0.1:9001", Family: "ipv4"}},
		{"9002:127.0.0.1:9003:ipv6", configv2.UDPForward{ListenPort: 9002, Target: "127.0.0.1:9003", Family: "ipv6"}},
	} {
		got, err := parseUDPForward(tc.raw)
		if err != nil {
			t.Errorf("parseUDPForward(%q): %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseUDPForward(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}
	for _, bad := range []string{
		"", "9000", "9000:127.0.0.1", "0:127.0.0.1:9001", "70000:127.0.0.1:9001",
		"9000:10.0.0.5:9001", "9000:localhost:9001", "9000:127.0.0.1:0",
		"9000:127.0.0.1:9001:ipv5", "a:127.0.0.1:9001", "9000:127.0.0.1:9001:ipv4:extra",
	} {
		if _, err := parseUDPForward(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestValidateUDPForwardsRejectsDuplicates(t *testing.T) {
	list := []configv2.UDPForward{
		{ListenPort: 9000, Target: "127.0.0.1:9001"},
		{ListenPort: 9000, Target: "127.0.0.1:9002"},
	}
	if err := validateUDPForwards(list); err == nil {
		t.Fatal("accepted duplicate listen_port")
	}
	list[1].Family = configv2.UDPFamilyIPv6
	if err := validateUDPForwards(list); err != nil {
		t.Fatalf("distinct family on same port rejected: %v", err)
	}
}

func TestUDPForwardFlagRepeatable(t *testing.T) {
	var f udpForwardFlag
	if err := f.Set("9000:127.0.0.1:9001"); err != nil {
		t.Fatal(err)
	}
	if err := f.Set("9001:127.0.0.1:9002:ipv6"); err != nil {
		t.Fatal(err)
	}
	if len(f) != 2 || f[0].ListenPort != 9000 || f[1].Family != "ipv6" {
		t.Fatalf("flag collected %+v", f)
	}
	if err := f.Set("9000:10.0.0.1:9001"); err == nil {
		t.Fatal("flag accepted a remote target")
	}
}
