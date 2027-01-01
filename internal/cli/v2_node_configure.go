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
// uses the zero value (real OS process tracking + real IPC + detached spawn).
// Process liveness and IPC readiness are deliberately separate seams so a
// test can express "process alive, IPC not ready" — the exact state IPC-only
// code got wrong.
type configureHooks struct {
	processAlive func(dir string, h *nodeHandle) bool // OS process liveness (never IPC)
	readyProbe   func(dir string) bool                // instantaneous IPC readiness (never liveness)
	ackStop      func(dir string, timeout time.Duration) error
	killSpawned  func(h *nodeHandle, timeout time.Duration) error // kill only a spawned handle + confirm exit
	start        func(cfgPath, registryPath string) (*nodeHandle, error)
	waitReady    func(dir string, timeout time.Duration) error // block until IPC ready
	writeAtomic  func(path string, data []byte) error
	harden       func(path string) error
}

var configureTestHooks configureHooks

// nodeAlive reports real OS process liveness for a data dir, independent of
// IPC readiness. h is the handle of a Node spawned by this CLI (nil when no
// spawn happened in this transaction); the OS instance lock covers Nodes
// started by other processes.
func nodeAlive(dir string, h *nodeHandle) bool {
	if configureTestHooks.processAlive != nil {
		return configureTestHooks.processAlive(dir, h)
	}
	return nodeInstanceAlive(dir, h)
}

// nodeReady reports whether the Node IPC endpoint answers right now. It says
// NOTHING about process liveness: a booting Node is alive and not ready, and a
// wedged Node may be neither.
func nodeReady(dir string) bool {
	if configureTestHooks.readyProbe != nil {
		return configureTestHooks.readyProbe(dir)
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

// stopSpawnedNode terminates only the handle created by this transaction and
// waits for a confirmed OS exit. In production it never touches another
// instance or another user's process.
func stopSpawnedNode(h *nodeHandle, dir string, timeout time.Duration) error {
	if configureTestHooks.killSpawned != nil {
		return configureTestHooks.killSpawned(h, timeout)
	}
	if h == nil {
		return errors.New("no spawned Node handle to stop")
	}
	return h.stopSpawned(dir, timeout)
}

// stopRunningOldNode stops the old Node through IPC, then waits for its real
// process exit. A Node that is alive but not IPC-ready cannot be acknowledged
// and cannot be replaced; an alive Node whose exit is not confirmed is an
// error, never a silent success.
func stopRunningOldNode(dir string, stopTimeout, readyTimeout time.Duration) error {
	if !nodeReady(dir) {
		if !nodeAlive(dir, nil) {
			return nil // no live process to stop
		}
		// Alive but IPC silent: it may still be binding ports. Give readiness a
		// bounded chance, then refuse to spawn over it.
		if err := waitNodeReady(dir, readyTimeout); err != nil {
			return fmt.Errorf("old Node process is alive but IPC is not ready: %w", err)
		}
	}
	if err := ackStop(dir, stopTimeout); err != nil {
		return fmt.Errorf("stop not acknowledged: %w", err)
	}
	// After the IPC stop ack, the Node process stops answering IPC while it
	// tears itself down: readiness can flip to false BEFORE the OS process
	// exits. Exit must be judged from liveness alone, never from IPC.
	return waitOldProcessExit(dir, stopTimeout)
}

// waitOldProcessExit polls OS process liveness until the old Node has actually
// exited, or the timeout expires. It never uses IPC as an exit signal: a
// stopped-answering-but-alive process keeps liveness true.
func waitOldProcessExit(dir string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if !nodeAlive(dir, nil) {
			return nil
		}
		remain := time.Until(deadline)
		if remain <= 0 {
			return fmt.Errorf("old Node did not exit within %s", timeout)
		}
		time.Sleep(min(50*time.Millisecond, remain))
	}
}

// runV2NodeConfigure updates an already-installed Node's config without
// re-enrolling or destroying its identity. Only named fields change.
//
// Transactions:
//   - no --restart: validate + atomic write, report restart requirement;
//   - --restart with config change: stop (ack required), wait for old process
//     exit, start new, wait for IPC readiness; on ANY failure, terminate only
//     the process spawned by this transaction and confirm its exit, restore
//     the previous config atomically with ACL preservation, restart the old
//     config and verify readiness; report both errors.
//   - --restart-only: restart the running Node without changing config.
func runV2NodeConfigure(args []string) error {
	fs := flag.NewFlagSet("v2 node configure", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	peerRelayPort := fs.Int("peer-relay-port", -1, "enable the native Tailscale Peer Relay server on this UDP port (0 = disable); omit to leave unchanged")
	var peerRelayEndpoints multiFlag
	fs.Var(&peerRelayEndpoints, "peer-relay-static-endpoint", "extra relay endpoint to advertise (ip:port); repeatable; replaces the list")
	clearEndpoints := fs.Bool("clear-peer-relay-static-endpoints", false, "remove all advertised static relay endpoints")
	var udpForwards udpForwardFlag
	fs.Var(&udpForwards, "udp-forward", "explicit tailnet-to-loopback UDP mapping <listen_port>:127.0.0.1:<target_port>[:ipv4|ipv6]; repeatable; replaces the list")
	clearUDPForwards := fs.Bool("clear-udp-forwards", false, "remove all configured UDP forwarding mappings")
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
	if *clearUDPForwards && len(udpForwards) > 0 {
		return fmt.Errorf("%w: --clear-udp-forwards conflicts with --udp-forward", errs.ErrUsage)
	}
	for _, ep := range peerRelayEndpoints {
		if _, err := netip.ParseAddrPort(ep); err != nil {
			return fmt.Errorf("%w: --peer-relay-static-endpoint %q: %v", errs.ErrUsage, ep, err)
		}
	}
	if err := validateUDPForwards(udpForwards); err != nil {
		return fmt.Errorf("%w: --udp-forward: %v", errs.ErrUsage, err)
	}
	changed := *peerRelayPort != -1 || len(peerRelayEndpoints) > 0 || *clearEndpoints ||
		len(udpForwards) > 0 || *clearUDPForwards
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
	switch {
	case *clearUDPForwards:
		newCfg.Node.UDPForwards = nil
	case len(udpForwards) > 0:
		// Fresh slice: newCfg is a shallow copy of cfg, so never mutate the
		// original backing array before the atomic write succeeds.
		newCfg.Node.UDPForwards = append([]configv2.UDPForward(nil), udpForwards...)
	}
	if err := newCfg.Validate(); err != nil {
		return fmt.Errorf("%w: refusing to write invalid config: %v", errs.ErrGeneric, err)
	}
	if err := saveConfigAtomic(cfgPath, &newCfg); err != nil {
		return fmt.Errorf("%w: write config: %v", errs.ErrGeneric, err)
	}

	wasRunning := nodeAlive(dir, nil)
	if !*restart {
		fmt.Printf("V2 NODE CONFIGURED peer-relay-port=%d endpoints=%v udp-forwards=%v\n",
			newCfg.Node.Tailnet.PeerRelayPort, newCfg.Node.Tailnet.PeerRelayStaticEndpoints, newCfg.Node.UDPForwards)
		if wasRunning {
			fmt.Println("RESTART REQUIRED: the Node is running with the previous config; re-run with --restart (or --restart-only) to apply now")
		}
		return nil
	}

	var spawned *nodeHandle
	if wasRunning {
		err = restartNode(dir, cfgPath, registryPath, *stopTimeout, *readyTimeout, &spawned)
	} else {
		err = startNodeAndWait(dir, cfgPath, registryPath, *readyTimeout, &spawned)
	}
	if err != nil {
		rollbackErr := rollbackConfigure(dir, cfgPath, registryPath, orig, spawned, *stopTimeout, *readyTimeout)
		if rollbackErr != nil {
			return fmt.Errorf("%w: apply failed (%v); ROLLBACK FAILED (%v)", errs.ErrGeneric, err, rollbackErr)
		}
		return fmt.Errorf("%w: apply failed (%v); previous config restored and old Node verified ready", errs.ErrGeneric, err)
	}
	fmt.Printf("V2 NODE CONFIGURED peer-relay-port=%d endpoints=%v udp-forwards=%v restarted=%t\n",
		newCfg.Node.Tailnet.PeerRelayPort, newCfg.Node.Tailnet.PeerRelayStaticEndpoints, newCfg.Node.UDPForwards, wasRunning)
	return nil
}

func restartOnlyNode(dir, cfgPath, registryPath string, stopTimeout, readyTimeout time.Duration) error {
	var spawned *nodeHandle
	if !nodeAlive(dir, nil) {
		return fmt.Errorf("%w: no running Node to restart", errs.ErrGeneric)
	}
	if err := restartNode(dir, cfgPath, registryPath, stopTimeout, readyTimeout, &spawned); err != nil {
		// --restart-only does not change config; still clean up a failed spawn
		// so no orphan process is left behind.
		if spawned != nil {
			if rbErr := stopSpawnedNode(spawned, dir, stopTimeout); rbErr != nil {
				return fmt.Errorf("%w; orphan cleanup failed: %v", err, rbErr)
			}
		}
		return fmt.Errorf("%w: restart-only failed: %v", errs.ErrGeneric, err)
	}
	fmt.Println("V2 NODE RESTARTED (config unchanged)")
	return nil
}

func restartNode(dir, cfgPath, registryPath string, stopTimeout, readyTimeout time.Duration, spawned **nodeHandle) error {
	if err := stopRunningOldNode(dir, stopTimeout, readyTimeout); err != nil {
		return err
	}
	return startNodeAndWait(dir, cfgPath, registryPath, readyTimeout, spawned)
}

func startNodeAndWait(dir, cfgPath, registryPath string, readyTimeout time.Duration, spawned **nodeHandle) error {
	// No second instance may exist before spawning: check OS liveness, not IPC.
	if nodeAlive(dir, nil) {
		return errors.New("a live Node process already owns this data directory; refusing to spawn a duplicate")
	}
	h, err := startNodeProcess(cfgPath, registryPath)
	if err != nil {
		return fmt.Errorf("start failed: %w", err)
	}
	if h == nil {
		return errors.New("start failed: no process handle returned")
	}
	*spawned = h
	// The process may have already exited before IPC became ready: distinguish
	// "alive but not ready" from "exited" in the error message.
	if err := waitNodeReady(dir, readyTimeout); err != nil {
		return fmt.Errorf("IPC readiness failed (node alive=%t, pid=%d): %w", nodeAlive(dir, h), h.Pid(), err)
	}
	return nil
}

// rollbackConfigure restores config with permissions/ACLs. It only kills the
// process handle created by this transaction, and MUST confirm its exit before
// starting the old configuration. Any unconfirmed exit is a rollback failure:
// no second Node is launched over an unknown-liveness process, and no success
// is reported. Config restoration is always attempted (the config on disk is
// independent of a live process's loaded state).
func rollbackConfigure(dir, cfgPath, registryPath string, orig []byte, spawned *nodeHandle, stopTimeout, readyTimeout time.Duration) error {
	var problems []error
	if spawned != nil {
		if err := stopSpawnedNode(spawned, dir, stopTimeout); err != nil {
			problems = append(problems, fmt.Errorf("failed to terminate/confirm exit of the spawned Node (pid=%d): %w", spawned.Pid(), err))
		}
	}
	if err := restoreConfigAtomic(cfgPath, orig); err != nil {
		problems = append(problems, fmt.Errorf("restore config: %w", err))
		return fmt.Errorf("ROLLBACK FAILED: %w", errors.Join(problems...))
	}
	// No other live Node may own this data dir before we start the old config.
	// This includes Nodes started by other processes, whose liveness is
	// observed via the OS instance lock. If nothing was spawned by this
	// transaction and a ready old Node is still running, restoring the config
	// on disk is a complete rollback (it takes effect on its next restart).
	if nodeAlive(dir, nil) {
		if spawned == nil && len(problems) == 0 && nodeReady(dir) {
			return nil
		}
		problems = append(problems, errors.New("a live Node process still owns this data directory; refusing to spawn a duplicate"))
		return fmt.Errorf("ROLLBACK FAILED: %w", errors.Join(problems...))
	}
	if err := startNodeAndWait(dir, cfgPath, registryPath, readyTimeout, &spawned); err != nil {
		problems = append(problems, fmt.Errorf("restart old config: %w", err))
		return fmt.Errorf("ROLLBACK FAILED: %w", errors.Join(problems...))
	}
	// Both process liveness and IPC readiness must hold for a successful
	// rollback; never report success from an IPC-only observation.
	if !nodeAlive(dir, spawned) {
		problems = append(problems, errors.New("old Node process not alive after rollback"))
	}
	if !nodeReady(dir) {
		problems = append(problems, errors.New("old Node IPC not ready after rollback"))
	}
	if len(problems) > 0 {
		return fmt.Errorf("ROLLBACK FAILED: %w", errors.Join(problems...))
	}
	return nil
}

// --- injectable seams -------------------------------------------------------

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

func waitNodeReady(dir string, timeout time.Duration) error {
	if configureTestHooks.waitReady != nil {
		return configureTestHooks.waitReady(dir, timeout)
	}
	return waitIPCReady(dir, timeout)
}

func saveConfigAtomic(path string, cfg *configv2.Config) error {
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
