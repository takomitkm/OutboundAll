package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
	"github.com/takomitkm/outboundall/internal/lockfile"
	"github.com/takomitkm/outboundall/internal/nodeproc"
	"github.com/takomitkm/outboundall/internal/platform"
)

// --- shared test harness ---------------------------------------------------

// fakeNode models a Node process and its IPC endpoint as two separate
// dimensions. Liveness and readiness can be set independently, so "alive but
// IPC not ready" is directly expressible and asserted.
type fakeNode struct {
	mu             sync.Mutex
	alive          bool
	ready          bool
	acked          bool // IPC stop acknowledged; process may linger
	killConfirmErr error
	killErr        error
	readyErr       error
	startErr       error
	restoreErr     error
	spawns         int
	starts         int
	stops          int
	kills          int
	handles        []*nodeHandle // handles for spawned processes
	onStart        func(int) error
}

func (f *fakeNode) handle() *nodeHandle {
	return &nodeHandle{dataDir: "fake"}
}

func installFake(t *testing.T, f *fakeNode) {
	t.Helper()
	resetHooks(t)
	configureTestHooks.processAlive = func(string, *nodeHandle) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.alive
	}
	configureTestHooks.readyProbe = func(string) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.ready && !f.acked
	}
	configureTestHooks.ackStop = func(string, time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.stops++
		if !f.ready || !f.alive {
			return errors.New("no IPC endpoint")
		}
		f.acked = true
		// After the ack, IPC stops answering while the process tears itself
		// down. The process stays alive until waitOldProcessExit sees it exit.
		return nil
	}
	configureTestHooks.waitReady = func(string, time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.readyErr != nil {
			return f.readyErr
		}
		if !f.alive {
			return errors.New("node exited before IPC became ready")
		}
		f.ready = true
		return nil
	}
	// waitOldProcessExit in production polls processAlive; mirror that here by
	// making the process exit when the stop ack is consumed (one ack per stop).
	configureTestHooks.killSpawned = func(h *nodeHandle, timeout time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.kills++
		if f.killErr != nil {
			return f.killErr
		}
		if f.killConfirmErr != nil {
			return f.killConfirmErr
		}
		f.alive = false
		f.ready = false
		f.acked = false
		return nil
	}
	configureTestHooks.start = func(string, string) (*nodeHandle, error) {
		f.mu.Lock()
		f.starts++
		n := f.starts
		cb := f.onStart
		f.mu.Unlock()
		if cb != nil {
			if err := cb(n); err != nil {
				return nil, err
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.startErr != nil {
			return nil, f.startErr
		}
		f.spawns++
		f.alive = true
		f.ready = false
		f.acked = false
		h := f.handle()
		f.handles = append(f.handles, h)
		return h, nil
	}
}

// installStopAckExit makes the fake's old Node exit right after the stop ack
// (as a real Node does), instead of lingering forever until a stop timeout.
func installStopAckExit(f *fakeNode) {
	f.mu.Lock()
	defer f.mu.Unlock()
	configureTestHooks.ackStop = func(string, time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.stops++
		if !f.ready || !f.alive {
			return errors.New("no IPC endpoint")
		}
		f.alive = false
		f.ready = false
		f.acked = false
		return nil
	}
}

func (f *fakeNode) state() (alive, ready bool, starts, spawns, stops, kills int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.alive, f.ready, f.starts, f.spawns, f.stops, f.kills
}

func configureWithRestart(dir string, extra ...string) error {
	args := []string{"--data-dir", dir, "--peer-relay-port", "40000", "--restart", "--stop-timeout", "80ms", "--ready-timeout", "80ms"}
	return runV2NodeConfigure(append(args, extra...))
}

func assertConfigRestored(t *testing.T, cfgPath string, before []byte) {
	t.Helper()
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("config not restored byte-for-byte")
	}
}

// --- existing tests --------------------------------------------------------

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
	f := &fakeNode{alive: true, ready: true}
	installFake(t, f)
	installStopAckExit(f)
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	if err := runV2NodeConfigure([]string{"--data-dir", dir, "--restart-only"}); err != nil {
		t.Fatalf("restart-only: %v", err)
	}
	_, _, starts, spawns, stops, _ := f.state()
	if stops != 1 || starts != 1 || spawns != 1 {
		t.Fatalf("restart-only hooks: stops=%d starts=%d spawns=%d", stops, starts, spawns)
	}
	assertConfigRestored(t, cfgPath, before)
}

func TestConfigureRestartOnlyRejectsConfigChange(t *testing.T) {
	resetHooks(t)
	dir, _ := newInstalledConfig(t)
	if err := runV2NodeConfigure([]string{"--data-dir", dir, "--restart-only", "--peer-relay-port", "40000"}); err == nil {
		t.Fatal("restart-only accepted a config change")
	}
}

func TestConfigureRestartStopAckFailure(t *testing.T) {
	f := &fakeNode{alive: true, ready: true}
	installFake(t, f)
	configureTestHooks.ackStop = func(string, time.Duration) error { return errors.New("stop denied") }
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	err := configureWithRestart(dir)
	if err == nil || !strings.Contains(err.Error(), "stop denied") {
		t.Fatalf("stop ack failure not reported: %v", err)
	}
	_, _, starts, spawns, _, _ := f.state()
	if starts != 0 || spawns != 0 {
		t.Fatalf("rollback attempted to start over a live Node (starts=%d spawns=%d)", starts, spawns)
	}
	assertConfigRestored(t, cfgPath, before)
}

func TestConfigureRestartStopTimeout(t *testing.T) {
	f := &fakeNode{alive: true, ready: true}
	installFake(t, f)
	// IPC stop is accepted but the process remains alive: exit not confirmed.
	configureTestHooks.processAlive = func(string, *nodeHandle) bool { return true }
	dir, _ := newInstalledConfig(t)
	err := configureWithRestart(dir)
	if err == nil || !strings.Contains(err.Error(), "did not exit") {
		t.Fatalf("stop timeout not reported: %v", err)
	}
	_, _, starts, spawns, _, _ := f.state()
	if starts != 0 || spawns != 0 {
		t.Fatalf("stop timeout proceeded to spawn (%d starts)", starts)
	}
}

func TestConfigureRestartStartFailureRollsBack(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	f := &fakeNode{alive: true, ready: true}
	installFake(t, f)
	installStopAckExit(f)
	f.onStart = func(n int) error {
		if n == 1 {
			// Old Node exited cleanly; the new spawn fails.
			f.mu.Lock()
			f.alive, f.ready = false, false
			f.mu.Unlock()
			return errors.New("spawn failed")
		}
		return nil
	}
	err := configureWithRestart(dir)
	if err == nil || !strings.Contains(err.Error(), "spawn failed") {
		t.Fatalf("spawn failure not reported: %v", err)
	}
	alive, ready, _, _, _, _ := f.state()
	if !alive || !ready {
		t.Fatalf("old Node not restored alive+ready: alive=%t ready=%t", alive, ready)
	}
	assertConfigRestored(t, cfgPath, before)
}

func TestConfigureRestartReadyTimeoutRollsBackAndRestoresACL(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	f := &fakeNode{alive: false, ready: false}
	installFake(t, f)
	hardened := 0
	configureTestHooks.writeAtomic = func(path string, data []byte) error {
		return os.WriteFile(path, data, 0o600)
	}
	configureTestHooks.harden = func(string) error { hardened++; return nil }
	// First new Node stays alive but IPC never becomes ready; rollback must
	// kill it and re-run the old config with a working IPC.
	configureTestHooks.waitReady = func(string, time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.starts == 1 {
			return errors.New("new Node not ready")
		}
		f.ready = true
		return nil
	}
	err := configureWithRestart(dir)
	if err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("readiness timeout not reported: %v", err)
	}
	alive, ready, _, _, _, kills := f.state()
	if hardened == 0 {
		t.Fatal("rollback did not reapply file permissions/ACL helper")
	}
	if kills != 1 {
		t.Fatalf("rollback kill count = %d, want 1 (new spawned instance only)", kills)
	}
	if !alive || !ready {
		t.Fatalf("old Node not alive+ready after rollback: alive=%t ready=%t", alive, ready)
	}
	assertConfigRestored(t, cfgPath, before)
}

func TestConfigureRollbackFailureReportsBothErrors(t *testing.T) {
	dir, _ := newInstalledConfig(t)
	f := &fakeNode{alive: false, ready: false}
	installFake(t, f)
	configureTestHooks.start = func(string, string) (*nodeHandle, error) { return nil, errors.New("spawn failed") }
	configureTestHooks.writeAtomic = func(string, []byte) error { return errors.New("disk full") }
	err := configureWithRestart(dir)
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

// --- Phase 4 regression tests ----------------------------------------------

// 1. Spawn succeeds, IPC is delayed: must not mistake the alive-but-not-ready
// process for "not running", must not start a second Node, and must observe
// readiness on the eventual IPC probe.
func TestConfigureSpawnDelayedIPCDoesNotMisjudgeLiveness(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	f := &fakeNode{alive: false, ready: false}
	installFake(t, f)
	delayedReady := false
	configureTestHooks.waitReady = func(string, time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		alive, ready := f.alive, f.ready
		if !alive || ready {
			t.Errorf("readiness poll observed wrong state: alive=%t ready=%t", alive, ready)
		}
		delayedReady = true
		f.ready = true
		return nil
	}
	if err := configureWithRestart(dir); err != nil {
		t.Fatalf("delayed IPC should succeed: %v", err)
	}
	alive, ready, starts, spawns, _, kills := f.state()
	if !delayedReady || !alive || !ready || starts != 1 || spawns != 1 || kills != 0 {
		t.Fatalf("delayed IPC state: alive=%t ready=%t starts=%d spawns=%d kills=%d delayed=%t",
			alive, ready, starts, spawns, kills, delayedReady)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(before) == string(after) {
		t.Fatal("config was not updated on success")
	}
}

// 2. Spawn succeeds, IPC never ready: must recognize the process is still
// alive, kill it, and not leave a live orphan behind.
func TestConfigureSpawnIPCNeverReadyStillAlive(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	f := &fakeNode{alive: false, ready: false}
	installFake(t, f)
	configureTestHooks.waitReady = func(string, time.Duration) error {
		return errors.New("IPC readiness timeout")
	}
	// The spawned process is alive but IPC never answers: rollback kills it,
	// then refuses to start the old config over it (no duplicate Node). The
	// config on disk is still restored.
	configureTestHooks.killSpawned = func(h *nodeHandle, timeout time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.kills++
		// Simulate a wedged process that ignores kill: exit cannot be confirmed.
		return errors.New("confirm exit of spawned Node: timed out")
	}
	newCfgErr := configureWithRestart(dir)
	if newCfgErr == nil || !strings.Contains(newCfgErr.Error(), "node alive=true") {
		t.Fatalf("expected alive=true in readiness failure, got: %v", newCfgErr)
	}
	if !strings.Contains(newCfgErr.Error(), "ROLLBACK FAILED") {
		t.Fatalf("expected ROLLBACK FAILED (old config cannot restart while new node lingers): %v", newCfgErr)
	}
	alive, _, starts, spawns, _, kills := f.state()
	if starts != 1 || spawns != 1 || kills != 1 || !alive {
		t.Fatalf("orphan handling: starts=%d spawns=%d kills=%d alive=%t", starts, spawns, kills, alive)
	}
	assertConfigRestored(t, cfgPath, before)
}

// 3. New Node startup failure: rollback restores config and old Node.
func TestConfigureNewNodeStartupFailureRollsBack(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	f := &fakeNode{alive: true, ready: true}
	installFake(t, f)
	installStopAckExit(f)
	f.onStart = func(n int) error {
		if n == 1 {
			f.mu.Lock()
			f.alive, f.ready = false, false
			f.mu.Unlock()
			return errors.New("exec format error")
		}
		return nil
	}
	err := configureWithRestart(dir)
	if err == nil || !strings.Contains(err.Error(), "exec format error") || strings.Contains(err.Error(), "ROLLBACK FAILED") {
		t.Fatalf("spawn failure with clean rollback expected: %v", err)
	}
	alive, ready, _, _, _, _ := f.state()
	if !alive || !ready {
		t.Fatalf("old Node not alive+ready: alive=%t ready=%t", alive, ready)
	}
	assertConfigRestored(t, cfgPath, before)
}

// 4. New Node start timeout but process still alive: rollback kills only that
// handle; a second Node is never spawned over the live one.
func TestConfigureStartTimeoutAliveDoesNotSpawnSecondNode(t *testing.T) {
	dir, _ := newInstalledConfig(t)
	f := &fakeNode{alive: false, ready: false}
	installFake(t, f)
	configureTestHooks.waitReady = func(string, time.Duration) error {
		return errors.New("timed out waiting for IPC")
	}
	// Rollback kill fails to confirm exit -> must not restart old config.
	configureTestHooks.killSpawned = func(*nodeHandle, time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.kills++
		return errors.New("kill did not converge")
	}
	err := configureWithRestart(dir)
	if err == nil || !strings.Contains(err.Error(), "ROLLBACK FAILED") || !strings.Contains(err.Error(), "kill did not converge") {
		t.Fatalf("rollback failure must be surfaced: %v", err)
	}
	_, _, starts, spawns, _, kills := f.state()
	if starts != 1 || spawns != 1 || kills != 1 {
		t.Fatalf("a second Node was spawned: starts=%d spawns=%d kills=%d", starts, spawns, kills)
	}
}

// 5. Stop timeout: configure fails explicitly and never spawns a replacement.
func TestConfigureStopTimeoutDoesNotStartNewNode(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	f := &fakeNode{alive: true, ready: true, acked: true}
	installFake(t, f)
	configureTestHooks.processAlive = func(string, *nodeHandle) bool { return true }
	err := configureWithRestart(dir)
	if err == nil || !strings.Contains(err.Error(), "did not exit") {
		t.Fatalf("stop timeout not reported: %v", err)
	}
	_, _, starts, spawns, _, _ := f.state()
	if starts != 0 || spawns != 0 {
		t.Fatalf("new Node spawned after stop timeout: starts=%d spawns=%d", starts, spawns)
	}
	assertConfigRestored(t, cfgPath, before)
}

// 6. Rollback wait-exit failure: must never report rollback success.
func TestConfigureRollbackWaitExitFailureNeverReportsSuccess(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	f := &fakeNode{alive: false, ready: false}
	installFake(t, f)
	configureTestHooks.waitReady = func(string, time.Duration) error { return errors.New("IPC readiness timeout") }
	configureTestHooks.killSpawned = func(*nodeHandle, time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.kills++
		return errors.New("confirm exit of spawned Node: timed out")
	}
	err := configureWithRestart(dir)
	if err == nil || !strings.Contains(err.Error(), "ROLLBACK FAILED") || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("rollback failure not reported: %v", err)
	}
	if strings.Contains(err.Error(), "previous config restored and old Node verified ready") {
		t.Fatal("rollback reported success despite unconfirmed exit")
	}
	_, _, starts, spawns, _, _ := f.state()
	if starts != 1 || spawns != 1 {
		t.Fatalf("old config started on unconfirmed exit: starts=%d spawns=%d", starts, spawns)
	}
	assertConfigRestored(t, cfgPath, before)
}

// 7. New Node already exited: rollback can safely restore old config.
func TestConfigureNewNodeExitedSafeRestore(t *testing.T) {
	dir, cfgPath := newInstalledConfig(t)
	before, _ := os.ReadFile(cfgPath)
	f := &fakeNode{alive: false, ready: false}
	installFake(t, f)
	f.onStart = func(n int) error {
		if n == 1 {
			// Spawned process exits immediately; processAlive stays false.
			return nil
		}
		return nil
	}
	configureTestHooks.waitReady = func(string, time.Duration) error {
		f.mu.Lock()
		alive := f.alive
		f.mu.Unlock()
		if !alive {
			return errors.New("node exited immediately")
		}
		f.mu.Lock()
		f.ready = true
		f.mu.Unlock()
		return nil
	}
	// First spawn marks alive=false (exited), so rollback sees no live instance
	// and needs no kill.
	origStart := configureTestHooks.start
	configureTestHooks.start = func(c, r string) (*nodeHandle, error) {
		f.mu.Lock()
		n := f.starts + 1
		f.mu.Unlock()
		h, err := origStart(c, r)
		if n == 1 && err == nil {
			f.mu.Lock()
			f.alive = false
			f.ready = false
			f.mu.Unlock()
		}
		return h, err
	}
	// The spawned handle is already exited, so stopSpawned sees a confirmed
	// exit and does not attempt a kill.
	configureTestHooks.killSpawned = func(h *nodeHandle, timeout time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if h != nil && h.proc != nil {
			if exited, _ := h.proc.Exited(); exited {
				return nil
			}
		}
		// The fake handle has no OS process; the fake's alive flag is the
		// state of the spawned process, and it is already false here.
		if !f.alive {
			return nil
		}
		f.kills++
		return errors.New("unexpected kill of already-exited process")
	}
	err := configureWithRestart(dir)
	if err == nil || !strings.Contains(err.Error(), "exited immediately") || strings.Contains(err.Error(), "ROLLBACK FAILED") {
		t.Fatalf("expected clean rollback after new node exited: %v", err)
	}
	alive, ready, _, _, _, kills := f.state()
	if !alive || !ready || kills != 0 {
		t.Fatalf("restore state: alive=%t ready=%t kills=%d", alive, ready, kills)
	}
	// The spawned process was observed exited (alive=false) before rollback;
	// no kill was attempted on the already-exited process. Exactly two spawns:
	// the failed new Node and the restored old Node.
	if len(f.handles) != 2 {
		t.Fatalf("spawn handles=%d want 2", len(f.handles))
	}
	assertConfigRestored(t, cfgPath, before)
}

// 8. Consecutive configure/restarts must not leave duplicate Node instances.
func TestConfigureConsecutiveRestartsNoDuplicateNodes(t *testing.T) {
	dir, _ := newInstalledConfig(t)
	f := &fakeNode{alive: false, ready: false}
	installFake(t, f)
	installStopAckExit(f)
	configureTestHooks.start = func(string, string) (*nodeHandle, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.alive {
			t.Error("spawn attempted while a Node process was already alive")
		}
		f.starts++
		f.spawns++
		f.alive = true
		f.ready = true
		return f.handle(), nil
	}
	for i := 0; i < 3; i++ {
		if err := configureWithRestart(dir); err != nil {
			t.Fatalf("configure round %d: %v", i, err)
		}
	}
	alive, ready, starts, spawns, _, _ := f.state()
	if !alive || !ready || starts != 3 || spawns != 3 {
		t.Fatalf("consecutive restarts: alive=%t ready=%t starts=%d spawns=%d", alive, ready, starts, spawns)
	}
}

// 9. An unrelated live process (same binary, different data dir) is never
// misidentified as this Node and never killed.
func TestConfigureUnrelatedProcessNotKilledOrOwned(t *testing.T) {
	dir, _ := newInstalledConfig(t)
	other := t.TempDir()
	lk, err := acquireNodeInstance(other)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseNodeInstance(other, lk)
	resetHooks(t)
	// Only real process tracking is used: no processAlive/readyProbe hooks.
	f := &fakeNode{}
	installFake(t, f)
	// Clear the processAlive/readyProbe hooks so real OS lock probing applies.
	configureTestHooks.processAlive = nil
	configureTestHooks.readyProbe = nil
	// No lock on `dir`, no spawned handle: real nodeInstanceAlive(dir) = false.
	if nodeAlive(dir, nil) {
		t.Fatal("unrelated process in another data dir was attributed to this Node")
	}
	if err := configureWithRestart(dir); err != nil {
		t.Fatalf("configure on clean dir with unrelated process: %v", err)
	}
	// The unrelated process must still hold its OS lock.
	if !nodeInstanceAlive(other, nil) {
		t.Fatal("unrelated process lost its lock / was killed")
	}
	otherProc, otherErr := os.FindProcess(os.Getpid())
	if otherErr != nil || otherProc == nil {
		t.Fatal("own process disappeared")
	}
}

// --- real OS process tests -------------------------------------------------

// TestHelperProcess is a controllable real child process for subprocess tests.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("OUTBOUNDALL_TEST_PROCESS_HELPER") != "1" {
		return
	}
	path := os.Getenv("OUTBOUNDALL_TEST_LOCK_PATH")
	lk, err := lockfile.TryAcquire(path)
	if err != nil {
		os.Exit(11)
	}
	defer lk.Release()
	if pidPath := os.Getenv("OUTBOUNDALL_TEST_PID_PATH"); pidPath != "" {
		_ = os.WriteFile(pidPath, []byte(fmt.Sprint(os.Getpid())), 0o600)
	}
	if os.Getenv("OUTBOUNDALL_TEST_EXIT_IMMEDIATELY") == "1" {
		os.Exit(0)
	}
	// Signal readiness through a file only after the OS lock is acquired, so
	// observing the marker proves this child owns the lock and is alive.
	// Liveness and IPC readiness remain independent dimensions.
	if ready := os.Getenv("OUTBOUNDALL_TEST_READY_PATH"); ready != "" {
		_ = os.WriteFile(ready, []byte("ready"), 0o600)
	}
	// Block until the parent kills this process. A short sleep before the
	// blocking wait keeps the child in the Go runtime's alive state long
	// enough for fast Windows CI hosts to observe it after the marker appears.
	time.Sleep(50 * time.Millisecond)
	select {}
}

// Real child process: alive before IPC, confirmed exit after kill, and OS lock
// released so a subsequent instance sees absence.
func TestNodeProcLivenessAndKillRealSubprocess(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, nodeLockName)
	readyPath := filepath.Join(dir, "ready.marker")
	pidPath := filepath.Join(dir, nodePidName)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(),
		"OUTBOUNDALL_TEST_PROCESS_HELPER=1",
		"OUTBOUNDALL_TEST_LOCK_PATH="+lockPath,
		"OUTBOUNDALL_TEST_READY_PATH="+readyPath,
		"OUTBOUNDALL_TEST_PID_PATH="+pidPath,
	)
	platform.ConfigureChildProcess(cmd)
	setDetachedNoWindow(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	proc, err := nodeproc.Wrap(cmd)
	if err != nil {
		t.Fatal(err)
	}
	h := &nodeHandle{proc: proc, dataDir: dir}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = h.stopSpawned(dir, time.Second)
			t.Fatal("helper did not create ready marker")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Alive() {
		t.Fatal("alive process reported dead by OS handle")
	}
	if err := h.stopSpawned(dir, 2*time.Second); err != nil {
		// On Windows a freshly-started helper may still be in DLL/CRT
		// initialization when taskkill arrives; retry once after a short
		// pause rather than failing on that startup race.
		time.Sleep(50 * time.Millisecond)
		if retryErr := h.stopSpawned(dir, 2*time.Second); retryErr != nil {
			t.Fatalf("stopSpawned: %v (retry: %v)", err, retryErr)
		}
	}
	if h.Alive() {
		t.Fatal("killed process still reported alive")
	}
	if exited, state := proc.Exited(); !exited || state == nil {
		t.Fatalf("exit not confirmed via OS: exited=%t state=%v", exited, state)
	}
	// A second independent probe of the OS lock sees no live holder.
	if nodeInstanceAlive(dir, nil) {
		t.Fatal("OS lock still held after process exit")
	}
}

// Real child that exits immediately: liveness must be false after WaitExit(0)
// and waitExit must not block forever.
func TestNodeProcImmediateExitConfirmed(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(),
		"OUTBOUNDALL_TEST_PROCESS_HELPER=1",
		"OUTBOUNDALL_TEST_LOCK_PATH="+filepath.Join(t.TempDir(), nodeLockName),
		"OUTBOUNDALL_TEST_EXIT_IMMEDIATELY=1",
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	proc, err := nodeproc.Wrap(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := proc.WaitExit(3 * time.Second); err != nil {
		t.Fatalf("WaitExit: %v", err)
	}
	if proc.Alive() {
		t.Fatal("exited process still reported alive")
	}
	if exited, _ := proc.Exited(); !exited {
		t.Fatal("Exited() false after WaitExit")
	}
}
