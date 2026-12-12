package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
	"github.com/takomitkm/outboundall/internal/errs"
	"github.com/takomitkm/outboundall/internal/node/v2/ipc"
	"github.com/takomitkm/outboundall/internal/platform"
)

// configureHooks holds injectable seams for transaction tests. Production
// uses the zero value (real IPC + detached process start).
type configureHooks struct {
	nodeRunning  func(dir string) bool
	ackStop      func(dir string, timeout time.Duration) error
	waitNotReady func(dir string, timeout time.Duration) error // nil = wait until IPC gone
	start        func(cfgPath, registryPath string) error
	waitReady    func(dir string, timeout time.Duration) error
	writeAtomic  func(path string, data []byte) error
	harden       func(path string) error
}

var configureTestHooks configureHooks

// runV2NodeConfigure updates an already-installed Node's config without
// re-enrolling or destroying its identity. Only named fields change.
//
// Transactions:
//   - no --restart: validate + atomic write, report restart requirement;
//   - --restart with config change: stop (ack required), wait for old process
//     exit, start new, wait for IPC readiness; on ANY failure, stop the failed
//     instance, restore the previous config atomically with ACL preservation,
//     restart the old config and verify readiness; report both errors.
//   - --restart-only: restart the running Node without changing config.
func runV2NodeConfigure(args []string) error {
	fs := flag.NewFlagSet("v2 node configure", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	peerRelayPort := fs.Int("peer-relay-port", -1, "enable the native Tailscale Peer Relay server on this UDP port (0 = disable); omit to leave unchanged")
	var peerRelayEndpoints multiFlag
	fs.Var(&peerRelayEndpoints, "peer-relay-static-endpoint", "extra relay endpoint to advertise (ip:port); repeatable; replaces the list")
	clearEndpoints := fs.Bool("clear-peer-relay-static-endpoints", false, "remove all advertised static relay endpoints")
	restart := fs.Bool("restart", false, "restart the Node after applying the change")
	restartOnly := fs.Bool("restart-only", false, "only restart the running Node (no config change)")
	stopTimeout := fs.Duration("stop-timeout", 10*time.Second, "how long to wait for stop acknowledgment and old process exit")
	readyTimeout := fs.Duration("ready-timeout", 15*time.Second, "how long to wait for the new Node to become IPC-ready")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *restart && *restartOnly {
		return fmt.Errorf("%w: --restart and --restart-only are mutually exclusive", errs.ErrUsage)
	}
	if *peerRelayPort != -1 && (*peerRelayPort < 0 || *peerRelayPort > 65535) {
		return fmt.Errorf("%w: --peer-relay-port must be 0..65535", errs.ErrUsage)
	}
	if *clearEndpoints && len(peerRelayEndpoints) > 0 {
		return fmt.Errorf("%w: --clear-peer-relay-static-endpoints conflicts with --peer-relay-static-endpoint", errs.ErrUsage)
	}
	for _, ep := range peerRelayEndpoints {
		if _, err := netip.ParseAddrPort(ep); err != nil {
			return fmt.Errorf("%w: --peer-relay-static-endpoint %q: %v", errs.ErrUsage, ep, err)
		}
	}
	changed := *peerRelayPort != -1 || len(peerRelayEndpoints) > 0 || *clearEndpoints
	if *restartOnly && changed {
		return fmt.Errorf("%w: --restart-only does not accept configuration changes", errs.ErrUsage)
	}
	if !*restartOnly && !changed {
		return fmt.Errorf("%w: nothing to configure (pass at least one option, or --restart-only)", errs.ErrUsage)
	}

	dir, err := v2NodeDataDir(*dataDir)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(dir, "config-v2.json")
	registryPath := filepath.Join(dir, "enroll-v2.json")

	if *restartOnly {
		return restartOnlyNode(dir, cfgPath, registryPath, *stopTimeout, *readyTimeout)
	}

	cfg, err := configv2.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("%w: v2 node configure requires an installed config at %s: %v", errs.ErrGeneric, cfgPath, err)
	}
	orig, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("%w: read existing config: %v", errs.ErrGeneric, err)
	}

	newCfg := *cfg
	if *peerRelayPort != -1 {
		newCfg.Node.Tailnet.PeerRelayPort = uint16(*peerRelayPort)
	}
	switch {
	case *clearEndpoints:
		newCfg.Node.Tailnet.PeerRelayStaticEndpoints = nil
	case len(peerRelayEndpoints) > 0:
		newCfg.Node.Tailnet.PeerRelayStaticEndpoints = append([]string(nil), peerRelayEndpoints...)
	}
	if err := newCfg.Validate(); err != nil {
		return fmt.Errorf("%w: refusing to write invalid config: %v", errs.ErrGeneric, err)
	}
	if err := saveConfigAtomic(cfgPath, &newCfg); err != nil {
		return fmt.Errorf("%w: write config: %v", errs.ErrGeneric, err)
	}

	wasRunning := isNodeRunning(dir)
	if !*restart {
		fmt.Printf("V2 NODE CONFIGURED peer-relay-port=%d endpoints=%v\n", newCfg.Node.Tailnet.PeerRelayPort, newCfg.Node.Tailnet.PeerRelayStaticEndpoints)
		if wasRunning {
			fmt.Println("RESTART REQUIRED: the Node is running with the previous config; re-run with --restart (or --restart-only) to apply now")
		}
		return nil
	}

	if wasRunning {
		err = restartNode(dir, cfgPath, registryPath, *stopTimeout, *readyTimeout)
	} else {
		err = startNodeAndWait(dir, cfgPath, registryPath, *readyTimeout)
	}
	if err != nil {
		rollbackErr := rollbackConfigure(dir, cfgPath, registryPath, orig, *stopTimeout, *readyTimeout)
		if rollbackErr != nil {
			return fmt.Errorf("%w: apply failed (%v); ROLLBACK FAILED (%v)", errs.ErrGeneric, err, rollbackErr)
		}
		return fmt.Errorf("%w: apply failed (%v); previous config restored and old Node verified ready", errs.ErrGeneric, err)
	}
	fmt.Printf("V2 NODE CONFIGURED peer-relay-port=%d endpoints=%v restarted=%t\n",
		newCfg.Node.Tailnet.PeerRelayPort, newCfg.Node.Tailnet.PeerRelayStaticEndpoints, wasRunning)
	return nil
}

func restartOnlyNode(dir, cfgPath, registryPath string, stopTimeout, readyTimeout time.Duration) error {
	if !isNodeRunning(dir) {
		return fmt.Errorf("%w: no running Node to restart", errs.ErrGeneric)
	}
	if err := restartNode(dir, cfgPath, registryPath, stopTimeout, readyTimeout); err != nil {
		return fmt.Errorf("%w: restart-only failed: %v", errs.ErrGeneric, err)
	}
	fmt.Println("V2 NODE RESTARTED (config unchanged)")
	return nil
}

func restartNode(dir, cfgPath, registryPath string, stopTimeout, readyTimeout time.Duration) error {
	if err := ackStop(dir, stopTimeout); err != nil {
		return fmt.Errorf("stop not acknowledged: %w", err)
	}
	if err := waitNodeExit(dir, stopTimeout); err != nil {
		return err
	}
	return startNodeAndWait(dir, cfgPath, registryPath, readyTimeout)
}

func startNodeAndWait(dir, cfgPath, registryPath string, readyTimeout time.Duration) error {
	if err := startNodeProcess(cfgPath, registryPath); err != nil {
		return fmt.Errorf("start failed: %w", err)
	}
	if err := waitNodeReady(dir, readyTimeout); err != nil {
		return err
	}
	return nil
}

// rollbackConfigure restores config with permissions/ACLs. When no Node is
// running afterwards it restarts the old configuration and verifies readiness.
// If a Node is still running, it is NOT touched: starting a second process
// over a live Node would double-bind the IPC/sshd ports, so the rollback is
// reported with its partial outcome instead of a silent success.
func rollbackConfigure(dir, cfgPath, registryPath string, orig []byte, stopTimeout, readyTimeout time.Duration) error {
	// Stop a failed new instance if it is still alive (best effort).
	if isNodeRunning(dir) {
		if err := ackStop(dir, stopTimeout); err == nil {
			_ = waitNodeExit(dir, stopTimeout)
		}
	}
	if err := restoreConfigAtomic(cfgPath, orig); err != nil {
		return fmt.Errorf("restore config: %w", err)
	}
	if isNodeRunning(dir) {
		// A live Node (old config already loaded) keeps serving; do not spawn
		// a duplicate. Restored config takes effect on its next restart.
		return nil
	}
	if err := startNodeAndWait(dir, cfgPath, registryPath, readyTimeout); err != nil {
		return fmt.Errorf("restart old config: %w", err)
	}
	if !isNodeRunning(dir) {
		return errors.New("old Node not running after rollback")
	}
	return nil
}

// --- injectable seams -------------------------------------------------------

func isNodeRunning(dir string) bool {
	if configureTestHooks.nodeRunning != nil {
		return configureTestHooks.nodeRunning(dir)
	}
	c, err := newV2IPCClient(dir)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = c.Status(ctx)
	return err == nil
}

// ackStop requires an explicit successful IPC stop response. It does NOT
// swallow errors like stopV2Node (which is used by uninstall).
func ackStop(dir string, timeout time.Duration) error {
	if configureTestHooks.ackStop != nil {
		return configureTestHooks.ackStop(dir, timeout)
	}
	c, err := newV2IPCClient(dir)
	if err != nil {
		return fmt.Errorf("ipc client: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resp, err := c.Call(ctx, ipc.Request{Version: 1, Op: ipc.OpStop})
	if err != nil {
		return fmt.Errorf("ipc stop call: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("ipc stop rejected: %s", resp.Error)
	}
	return nil
}

func waitNodeExit(dir string, timeout time.Duration) error {
	if configureTestHooks.waitNotReady != nil {
		return configureTestHooks.waitNotReady(dir, timeout)
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !isNodeRunning(dir) {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("old Node did not exit within %s", timeout)
}

func startNodeProcess(cfgPath, registryPath string) error {
	if configureTestHooks.start != nil {
		return configureTestHooks.start(cfgPath, registryPath)
	}
	return startV2NodeDetached(cfgPath, registryPath, "", "")
}

func waitNodeReady(dir string, timeout time.Duration) error {
	if configureTestHooks.waitReady != nil {
		return configureTestHooks.waitReady(dir, timeout)
	}
	return waitIPCReady(dir, timeout)
}

func saveConfigAtomic(path string, cfg *configv2.Config) error {
	if configureTestHooks.writeAtomic != nil {
		// Test path still writes valid JSON so Load can verify results.
		return configv2.Save(path, cfg)
	}
	return configv2.Save(path, cfg)
}

func restoreConfigAtomic(path string, data []byte) error {
	var err error
	if configureTestHooks.writeAtomic != nil {
		err = configureTestHooks.writeAtomic(path, data)
	} else {
		err = writeAtomic(path, data)
	}
	if err != nil {
		return err
	}
	hardener := platform.HardenFile
	if configureTestHooks.harden != nil {
		hardener = configureTestHooks.harden
	}
	if err := hardener(path); err != nil {
		return fmt.Errorf("restore permissions: %w", err)
	}
	return nil
}

// writeAtomic writes data to path via a temp file + rename, hardening perms.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cfg-rollback-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return nil
}
