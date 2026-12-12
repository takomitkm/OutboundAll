package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func resetHooks(t *testing.T) {
	t.Helper()
	configureTestHooks = configureHooks{}
	t.Cleanup(func() { configureTestHooks = configureHooks{} })
}

func TestConfigurePreservesIdentityAndSetsRelay(t *testing.T) {
	resetHooks(t)
	dir, cfgPath := newInstalledConfig(t)
	before, err := configv2.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := runV2NodeConfigure([]string{
		"--data-dir", dir, "--peer-relay-port", "40000",
		"--peer-relay-static-endpoint", "203.0.113.5:40000",
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	after, err := configv2.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if after.Node.Tailnet.PeerRelayPort != 40000 {
		t.Fatalf("relay port = %d", after.Node.Tailnet.PeerRelayPort)
	}
	if len(after.Node.Tailnet.PeerRelayStaticEndpoints) != 1 {
		t.Fatalf("endpoints = %v", after.Node.Tailnet.PeerRelayStaticEndpoints)
	}
	if after.Node.SSHD.HostKey != before.Node.SSHD.HostKey || after.Node.Tailnet.StateDir != before.Node.Tailnet.StateDir {
		t.Fatal("configure changed identity material")
	}
	if after.Node.Name != before.Node.Name || after.Node.Tailnet.ControlURL != before.Node.Tailnet.ControlURL {
		t.Fatal("configure changed unrelated settings")
	}
}

func TestConfigureCanDisableRelay(t *testing.T) {
	resetHooks(t)
	dir, cfgPath := newInstalledConfig(t)
	for _, port := range []string{"40000", "0"} {
		if err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", port}); err != nil {
			t.Fatal(err)
		}
	}
	cfg, _ := configv2.Load(cfgPath)
	if cfg.Node.Tailnet.PeerRelayPort != 0 {
		t.Fatalf("relay not disabled: %d", cfg.Node.Tailnet.PeerRelayPort)
	}
}

func TestConfigureRejectsInvalidEndpoint(t *testing.T) {
	resetHooks(t)
	dir, _ := newInstalledConfig(t)
	err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-static-endpoint", "not-an-endpoint"})
	if err == nil || !strings.Contains(err.Error(), "peer-relay-static-endpoint") {
		t.Fatalf("invalid endpoint accepted or wrong error: %v", err)
	}
}

func TestConfigureRequiresAnOption(t *testing.T) {
	resetHooks(t)
	dir, _ := newInstalledConfig(t)
	if err := runV2NodeConfigure([]string{"--data-dir", dir}); err == nil {
		t.Fatal("no-op configure accepted")
	}
}

func TestConfigureRestartOnly(t *testing.T) {
	resetHooks(t)
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	stops, starts, waits := 0, 0, 0
	configureTestHooks.nodeRunning = func(string) bool { return true }
	configureTestHooks.ackStop = func(string, time.Duration) error { stops++; return nil }
	configureTestHooks.waitNotReady = func(string, time.Duration) error { return nil }
	configureTestHooks.start = func(string, string) error { starts++; return nil }
	configureTestHooks.waitReady = func(string, time.Duration) error { waits++; return nil }
	if err := runV2NodeConfigure([]string{"--data-dir", dir, "--restart-only"}); err != nil {
		t.Fatalf("restart-only: %v", err)
	}
	if stops != 1 || starts != 1 || waits != 1 {
		t.Fatalf("restart-only hooks: stops=%d starts=%d waits=%d", stops, starts, waits)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(before) != string(after) {
		t.Fatal("restart-only changed config bytes")
	}
}

func TestConfigureRestartOnlyRejectsConfigChange(t *testing.T) {
	resetHooks(t)
	dir, _ := newInstalledConfig(t)
	if err := runV2NodeConfigure([]string{"--data-dir", dir, "--restart-only", "--peer-relay-port", "40000"}); err == nil {
		t.Fatal("restart-only accepted a config change")
	}
}

func TestConfigureRestartStopAckFailure(t *testing.T) {
	resetHooks(t)
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	starts := 0
	configureTestHooks.nodeRunning = func(string) bool { return true } // old Node stays alive
	configureTestHooks.ackStop = func(string, time.Duration) error { return errors.New("stop denied") }
	configureTestHooks.start = func(string, string) error { starts++; return nil }
	err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", "40000", "--restart"})
	// The live Node was never stopped, so rollback restores the config without
	// spawning a duplicate process.
	if err == nil || !strings.Contains(err.Error(), "stop denied") {
		t.Fatalf("stop ack failure not reported: %v", err)
	}
	if starts != 0 {
		t.Fatalf("rollback attempted to start over a live Node (%d starts)", starts)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(before) != string(after) {
		t.Fatal("config not restored after stop failure")
	}
}

func TestConfigureRestartStopTimeout(t *testing.T) {
	resetHooks(t)
	dir, _ := newInstalledConfig(t)
	configureTestHooks.nodeRunning = func(string) bool { return true }
	configureTestHooks.ackStop = func(string, time.Duration) error { return nil }
	configureTestHooks.waitNotReady = func(string, time.Duration) error { return errors.New("old Node did not exit within 1ms") }
	err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", "40000", "--restart"})
	if err == nil || !strings.Contains(err.Error(), "did not exit") {
		t.Fatalf("stop timeout not reported: %v", err)
	}
}

func TestConfigureRestartStartFailureRollsBack(t *testing.T) {
	resetHooks(t)
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	running := true
	configureTestHooks.nodeRunning = func(string) bool { return running }
	configureTestHooks.ackStop = func(string, time.Duration) error { running = false; return nil }
	configureTestHooks.waitNotReady = func(string, time.Duration) error { return nil }
	configureTestHooks.start = func(string, string) error { running = true; return errors.New("spawn failed") }
	configureTestHooks.waitReady = func(string, time.Duration) error { running = false; return nil }
	err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", "40000", "--restart"})
	if err == nil || !strings.Contains(err.Error(), "spawn failed") {
		t.Fatalf("spawn failure not reported: %v", err)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(before) != string(after) {
		t.Fatal("config not restored byte-for-byte after spawn failure")
	}
}

func TestConfigureRestartReadyTimeoutRollsBackAndRestoresACL(t *testing.T) {
	resetHooks(t)
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	starts, hardened := 0, 0
	configureTestHooks.nodeRunning = func(string) bool { return false }
	configureTestHooks.start = func(string, string) error { starts++; return nil }
	configureTestHooks.waitReady = func(string, time.Duration) error {
		if starts == 1 {
			return errors.New("new Node not ready")
		}
		return nil
	}
	configureTestHooks.writeAtomic = func(path string, data []byte) error {
		return os.WriteFile(path, data, 0o600)
	}
	configureTestHooks.harden = func(string) error { hardened++; return nil }
	// Not running: config change with --restart goes through start+ready path.
	err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", "40000", "--restart"})
	if err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("readiness timeout not reported: %v", err)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(before) != string(after) {
		t.Fatal("config not restored after readiness timeout")
	}
	if hardened == 0 {
		t.Fatal("rollback did not reapply file permissions/ACL helper")
	}
}

func TestConfigureRollbackFailureReportsBothErrors(t *testing.T) {
	resetHooks(t)
	dir, _ := newInstalledConfig(t)
	configureTestHooks.nodeRunning = func(string) bool { return false }
	configureTestHooks.start = func(string, string) error { return errors.New("spawn failed") }
	configureTestHooks.writeAtomic = func(string, []byte) error { return errors.New("disk full") }
	err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", "40000", "--restart"})
	if err == nil || !strings.Contains(err.Error(), "spawn failed") || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("both errors not reported: %v", err)
	}
}

func TestConfigureMissingConfigFailsClosed(t *testing.T) {
	resetHooks(t)
	dir := t.TempDir()
	if err := runV2NodeConfigure([]string{"--data-dir", dir, "--peer-relay-port", "40000"}); err == nil {
		t.Fatal("configure succeeded without an installed config")
	}
}
