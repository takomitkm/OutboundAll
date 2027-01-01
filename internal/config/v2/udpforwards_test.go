package v2

import (
	"testing"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
)

// The canonical schema and adapter view must both carry node.udp_forwards so
// persisted configs and the node runtime agree on the feature.
func TestAdapterUDPForwardsRoundTrip(t *testing.T) {
	c := Defaults()
	if len(c.UDPForwards) != 0 {
		t.Fatalf("defaults configured %d forwards, want 0", len(c.UDPForwards))
	}
	want := []UDPForward{
		{ListenPort: 9000, Target: "127.0.0.1:9001"},
		{ListenPort: 9002, Target: "127.0.0.1:9003", Family: configv2.UDPFamilyIPv6},
	}
	c.UDPForwards = want
	canon := c.ToCanonical()
	if len(canon.Node.UDPForwards) != 2 || canon.Node.UDPForwards[0] != want[0] || canon.Node.UDPForwards[1] != want[1] {
		t.Fatalf("ToCanonical lost mappings: %+v", canon.Node.UDPForwards)
	}
	back := FromCanonical(canon)
	if len(back.UDPForwards) != 2 || back.UDPForwards[0] != want[0] || back.UDPForwards[1] != want[1] {
		t.Fatalf("FromCanonical lost mappings: %+v", back.UDPForwards)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("adapter validate: %v", err)
	}
	// The two views must not alias the same backing array.
	back.UDPForwards[0].ListenPort = 12345
	if c.UDPForwards[0].ListenPort != 9000 {
		t.Fatal("adapter and canonical views share a backing array")
	}
}

func TestAdapterUDPForwardsRejectsBadTarget(t *testing.T) {
	c := Defaults()
	c.UDPForwards = []UDPForward{{ListenPort: 9000, Target: "10.0.0.5:9001"}}
	if err := c.Validate(); err == nil {
		t.Fatal("accepted a remote target")
	}
}
