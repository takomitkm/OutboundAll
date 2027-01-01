package configv2

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// baseUDPConfig returns a production-default config that already validates, so
// each case below isolates one udp_forwards rule.
func baseUDPConfig(t *testing.T) *Config {
	t.Helper()
	c := Defaults(t.TempDir())
	c.Node.Tailnet.ControlURL = "https://headscale.example.invalid"
	if err := c.Validate(); err != nil {
		t.Fatalf("baseline config must validate: %v", err)
	}
	return c
}

// Absent/empty configuration is the default and must keep validating: the UDP
// feature is off and existing configs are unaffected.
func TestUDPForwardsOffByDefault(t *testing.T) {
	c := baseUDPConfig(t)
	if len(c.Node.UDPForwards) != 0 {
		t.Fatalf("defaults configured %d udp forwards, want 0", len(c.Node.UDPForwards))
	}
	c.Node.UDPForwards = []UDPForward{}
	if err := c.Validate(); err != nil {
		t.Fatalf("empty list must validate: %v", err)
	}
}

func TestUDPForwardsAccepted(t *testing.T) {
	for _, fwd := range []UDPForward{
		{ListenPort: 9000, Target: "127.0.0.1:9001"},
		{ListenPort: 9000, Target: "127.0.0.1:9001", Family: UDPFamilyIPv4},
		{ListenPort: 9000, Target: "127.0.0.1:9001", Family: UDPFamilyIPv6},
		{ListenPort: 65535, Target: "127.0.0.1:1"},
	} {
		c := baseUDPConfig(t)
		c.Node.UDPForwards = []UDPForward{fwd}
		if err := c.Validate(); err != nil {
			t.Errorf("rejected %+v: %v", fwd, err)
		}
	}
}

func TestUDPForwardsRejected(t *testing.T) {
	cases := []struct {
		name  string
		fwd   UDPForward
		match string
	}{
		{"zeroPort", UDPForward{ListenPort: 0, Target: "127.0.0.1:9001"}, "listen_port"},
		{"negativePort", UDPForward{ListenPort: -1, Target: "127.0.0.1:9001"}, "listen_port"},
		{"hugePort", UDPForward{ListenPort: 65536, Target: "127.0.0.1:9001"}, "listen_port"},
		{"emptyTarget", UDPForward{ListenPort: 9000, Target: ""}, "target"},
		{"remoteTarget", UDPForward{ListenPort: 9000, Target: "10.200.0.9:9001"}, "target"},
		{"lanTarget", UDPForward{ListenPort: 9000, Target: "192.168.1.5:9001"}, "target"},
		{"wildcardTarget", UDPForward{ListenPort: 9000, Target: "0.0.0.0:9001"}, "target"},
		{"namedTarget", UDPForward{ListenPort: 9000, Target: "localhost:9001"}, "target"},
		{"v6Target", UDPForward{ListenPort: 9000, Target: "[::1]:9001"}, "target"},
		{"zeroTargetPort", UDPForward{ListenPort: 9000, Target: "127.0.0.1:0"}, "port"},
		{"nonNumericTarget", UDPForward{ListenPort: 9000, Target: "127.0.0.1:http"}, "target"},
		{"badFamily", UDPForward{ListenPort: 9000, Target: "127.0.0.1:9001", Family: "any"}, "family"},
		{"badFamilySpelling", UDPForward{ListenPort: 9000, Target: "127.0.0.1:9001", Family: "IPv6"}, "family"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseUDPConfig(t)
			c.Node.UDPForwards = []UDPForward{tc.fwd}
			err := c.Validate()
			if err == nil {
				t.Fatalf("accepted %+v", tc.fwd)
			}
			if !errors.Is(err, ErrUDPForwardPolicy) && !strings.Contains(err.Error(), tc.match) {
				t.Fatalf("error %q does not mention %q", err, tc.match)
			}
		})
	}
}

// Two mappings may not bind the same port in the same family. Different
// families on one port are distinct listeners and stay legal, as is two
// mappings sharing one target.
func TestUDPForwardsDuplicates(t *testing.T) {
	c := baseUDPConfig(t)
	c.Node.UDPForwards = []UDPForward{
		{ListenPort: 9000, Target: "127.0.0.1:9001"},
		{ListenPort: 9000, Target: "127.0.0.1:9002"},
	}
	err := c.Validate()
	if err == nil || !errors.Is(err, ErrUDPForwardPolicy) {
		t.Fatalf("duplicate listen_port accepted: %v", err)
	}

	c = baseUDPConfig(t)
	c.Node.UDPForwards = []UDPForward{
		{ListenPort: 9000, Target: "127.0.0.1:9001"},
		{ListenPort: 9000, Target: "127.0.0.1:9001", Family: UDPFamilyIPv6},
		{ListenPort: 9001, Target: "127.0.0.1:9001"}, // shared target is fan-in, not a conflict
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("distinct listeners rejected: %v", err)
	}
}

// The mapping count is bounded so a config typo cannot create an unbounded
// number of tailnet listeners.
func TestUDPForwardsCountBounded(t *testing.T) {
	c := baseUDPConfig(t)
	for i := 0; i <= maxUDPForwards; i++ {
		c.Node.UDPForwards = append(c.Node.UDPForwards,
			UDPForward{ListenPort: 10000 + i, Target: "127.0.0.1:9001"})
	}
	if err := c.Validate(); err == nil {
		t.Fatalf("accepted %d mappings, bound is %d", len(c.Node.UDPForwards), maxUDPForwards)
	}
}

// The UDP listen port may equal the tailnet TCP port: they are different
// protocols, and refusing that would reject a legitimate configuration.
func TestUDPPortMayMatchTailnetTCPPort(t *testing.T) {
	c := baseUDPConfig(t)
	c.Node.Tailnet.ListenAddr = ":2222"
	c.Node.UDPForwards = []UDPForward{{ListenPort: 2222, Target: "127.0.0.1:9001"}}
	if err := c.Validate(); err != nil {
		t.Fatalf("port reuse across protocols rejected: %v", err)
	}
}

// Save/Load keeps the mappings, so the feature survives install and configure.
func TestUDPForwardsPersistenceRoundTrip(t *testing.T) {
	c := baseUDPConfig(t)
	c.Node.UDPForwards = []UDPForward{
		{ListenPort: 9000, Target: "127.0.0.1:9001"},
		{ListenPort: 9002, Target: "127.0.0.1:9003", Family: UDPFamilyIPv6},
	}
	path := filepath.Join(t.TempDir(), "config-v2.json")
	if err := Save(path, c); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(got.Node.UDPForwards) != 2 {
		t.Fatalf("round trip lost mappings: %+v", got.Node.UDPForwards)
	}
	if got.Node.UDPForwards[0] != c.Node.UDPForwards[0] || got.Node.UDPForwards[1] != c.Node.UDPForwards[1] {
		t.Fatalf("round trip changed mappings: %+v", got.Node.UDPForwards)
	}
}

// A malformed document must be refused, not partially accepted.
func TestUDPForwardsMalformedDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	body := `{"config_version":2,"data_dir":"` + filepath.Join(t.TempDir(), "d") +
		`","node":{"mode":"persistent","tailnet":{"control_url":"https://hs.example.invalid"},` +
		`"sshd":{"listen":"127.0.0.1:19022"},"udp_forwards":[{"listen_port":"nine","target":"127.0.0.1:9001"}]}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("accepted a non-numeric listen_port")
	}
}
