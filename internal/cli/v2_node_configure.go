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
)

// runV2NodeConfigure updates an already-installed Node's config without
// re-enrolling or destroying its identity. It only touches the fields named on
// the command line; everything else (tsnet state dir, SSH host key, allowlist,
// PQ policy, enrollment state) is preserved byte-for-byte.
//
// The new config is validated and written atomically. If --restart is set and
// the Node is running, it is restarted to apply the change; a restart failure
// restores the previous config and reports it. Without --restart the caller is
// told explicitly that a restart is required.
func runV2NodeConfigure(args []string) error {
	fs := flag.NewFlagSet("v2 node configure", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	peerRelayPort := fs.Int("peer-relay-port", -1, "enable the native Tailscale Peer Relay server on this UDP port (0 = disable); omit to leave unchanged")
	var peerRelayEndpoints multiFlag
	fs.Var(&peerRelayEndpoints, "peer-relay-static-endpoint", "extra relay endpoint to advertise (ip:port); repeatable; replaces the list")
	clearEndpoints := fs.Bool("clear-peer-relay-static-endpoints", false, "remove all advertised static relay endpoints")
	restart := fs.Bool("restart", false, "restart the Node to apply the change (default: leave running, config takes effect next start)")
	if err := fs.Parse(args); err != nil {
		return err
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
	if !changed {
		return fmt.Errorf("%w: nothing to configure (pass at least one option)", errs.ErrUsage)
	}

	dir, err := v2NodeDataDir(*dataDir)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(dir, "config-v2.json")
	cfg, err := configv2.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("%w: v2 node configure requires an installed config at %s: %v", errs.ErrGeneric, cfgPath, err)
	}

	// Apply the requested fields only. Everything else is left as loaded.
	if *peerRelayPort != -1 {
		cfg.Node.Tailnet.PeerRelayPort = uint16(*peerRelayPort)
	}
	switch {
	case *clearEndpoints:
		cfg.Node.Tailnet.PeerRelayStaticEndpoints = nil
	case len(peerRelayEndpoints) > 0:
		cfg.Node.Tailnet.PeerRelayStaticEndpoints = append([]string(nil), peerRelayEndpoints...)
	}

	// Validate before touching the original file.
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("%w: refusing to write invalid config: %v", errs.ErrGeneric, err)
	}

	// Keep a byte-exact copy of the original so we can roll back.
	orig, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("%w: read existing config: %v", errs.ErrGeneric, err)
	}

	if err := configv2.Save(cfgPath, cfg); err != nil {
		return fmt.Errorf("%w: write config: %v", errs.ErrGeneric, err)
	}

	wasRunning := nodeRunning(dir)
	if !*restart {
		fmt.Printf("V2 NODE CONFIGURED peer-relay-port=%d endpoints=%v\n", cfg.Node.Tailnet.PeerRelayPort, cfg.Node.Tailnet.PeerRelayStaticEndpoints)
		if wasRunning {
			fmt.Println("RESTART REQUIRED: the Node is running with the previous config; re-run with --restart to apply now")
		}
		return nil
	}

	if wasRunning {
		if err := restartV2Node(dir, cfgPath); err != nil {
			// Restore the previous config so the Node can come back on it.
			if rerr := writeAtomic(cfgPath, orig); rerr != nil {
				return fmt.Errorf("%w: restart failed (%v) and rollback failed (%v)", errs.ErrGeneric, err, rerr)
			}
			// Best effort: bring the old config back up.
			_ = startV2NodeDetached(cfgPath, filepath.Join(dir, "enroll-v2.json"), "", "")
			return fmt.Errorf("%w: restart failed, previous config restored: %v", errs.ErrGeneric, err)
		}
	} else {
		if err := startV2NodeDetached(cfgPath, filepath.Join(dir, "enroll-v2.json"), "", ""); err != nil {
			if rerr := writeAtomic(cfgPath, orig); rerr != nil {
				return fmt.Errorf("%w: start failed (%v) and rollback failed (%v)", errs.ErrGeneric, err, rerr)
			}
			return fmt.Errorf("%w: start failed, previous config restored: %v", errs.ErrGeneric, err)
		}
		if err := waitIPCReady(dir, 15*time.Second); err != nil {
			return err
		}
	}
	fmt.Printf("V2 NODE CONFIGURED peer-relay-port=%d endpoints=%v restarted=true\n", cfg.Node.Tailnet.PeerRelayPort, cfg.Node.Tailnet.PeerRelayStaticEndpoints)
	return nil
}

// nodeRunning reports whether a Node IPC endpoint answers a status call.
func nodeRunning(dir string) bool {
	c, err := newV2IPCClient(dir)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = c.Status(ctx)
	return err == nil
}

// restartV2Node stops the running Node and starts it again on cfgPath.
func restartV2Node(dir, cfgPath string) error {
	if err := stopV2Node(dir); err != nil {
		return err
	}
	// Wait for the IPC endpoint to disappear so the new instance can bind.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !nodeRunning(dir) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := startV2NodeDetached(cfgPath, filepath.Join(dir, "enroll-v2.json"), "", ""); err != nil {
		return err
	}
	return waitIPCReady(dir, 15*time.Second)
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

var _ = errors.Is
