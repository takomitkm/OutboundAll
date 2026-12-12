package cli

import (
	"path/filepath"
	"strings"
	"testing"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
)

// newInstalledConfig writes a valid v2 config to a temp data dir and returns
// the dir + path. It simulates an existing installation.
func newInstalledConfig(t *testing.T) (dir, cfgPath string) {
	t.Helper()
	dir = t.TempDir()
	cfg := configv2.Defaults(dir)
	cfg.Node.Mode = "temporary"
	cfg.Node.Tailnet.ControlURL = "https://headscale.example.invalid"
	cfg.Node.Tailnet.Hostname = "A-node"
	cfg.Node.Tailnet.ListenAddr = ":2222"
	cfg.Node.SSHD.Listen = "127.0.0.1:19022"
	cfg.Node.Transport.NodeIdentity = "A-node"
	cfg.Node.Transport.RequirePathDecision = false
	cfgPath = filepath.Join(dir, "config-v2.json")
	if err := configv2.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	return dir, cfgPath
}

func TestConfigurePreservesIdentityAndSetsRelay(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	// Record identity-critical material that must survive reconfiguration.
	before, err := configv2.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyBefore := before.Node.SSHD.HostKey
	stateDirBefore := before.Node.Tailnet.StateDir

	if err := runV2NodeConfigure([]string{
		"--data-dir", dir, "--peer-relay-port", "40000",
		"--peer-relay-static-endpoint", "203.0.113.5:40000",
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	after, err := configv2.Load(cfgPath)
	if err != nil {
		t.Fatalf("config became invalid: %v", err)
	}
	if after.Node.Tailnet.PeerRelayPort != 40000 {
		t.Fatalf("relay port = %d, want 40000", after.Node.Tailnet.PeerRelayPort)
	}
	if len(after.Node.Tailnet.PeerRelayStaticEndpoints) != 1 {
		t.Fatalf("static endpoints = %v", after.Node.Tailnet.PeerRelayStaticEndpoints)
	}
	// Identity material must be untouched.
	if after.Node.SSHD.HostKey != hostKeyBefore || after.Node.Tailnet.StateDir != stateDirBefore {
		t.Fatalf("configure changed identity material")
	}
	if after.Node.Name != before.Node.Name || after.Node.Tailnet.ControlURL != before.Node.Tailnet.ControlURL {
		t.Fatalf("configure changed unrelated settings")
	}
}

func TestConfigureCanDisableRelay(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	if err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", "40000"}); err != nil {
		t.Fatal(err)
	}
	if err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", "0"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := configv2.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Node.Tailnet.PeerRelayPort != 0 {
		t.Fatalf("relay not disabled: %d", cfg.Node.Tailnet.PeerRelayPort)
	}
}

func TestConfigureRejectsInvalidEndpoint(t *testing.T) {
	dir, _ := newInstalledConfig(t)
	err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-static-endpoint", "not-an-endpoint"})
	if err == nil || !strings.Contains(err.Error(), "peer-relay-static-endpoint") {
		t.Fatalf("invalid endpoint accepted or wrong error: %v", err)
	}
}

func TestConfigureRequiresAnOption(t *testing.T) {
	dir, _ := newInstalledConfig(t)
	if err := runV2NodeConfigure([]string{"--data-dir", dir}); err == nil {
		t.Fatal("configure accepted a no-op invocation")
	}
}

func TestConfigureMissingConfigFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", "40000"}); err == nil {
		t.Fatal("configure succeeded without an installed config")
	}
}
