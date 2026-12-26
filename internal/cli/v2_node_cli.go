package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
	"github.com/takomitkm/outboundall/internal/errs"
	installerv2 "github.com/takomitkm/outboundall/internal/installer/v2"
	"github.com/takomitkm/outboundall/internal/node/v2/ipc"
	"github.com/takomitkm/outboundall/internal/platform"
)

func v2NodeDataDir(path string) (string, error) {
	if path != "" {
		return path, nil
	}
	if cfgPath := os.Getenv("OUTBOUNDALL_V2_CONFIG"); cfgPath != "" {
		cfg, err := configv2.Load(cfgPath)
		if err != nil {
			return "", err
		}
		return cfg.DataDir, nil
	}
	return platform.DataDir("node"), nil
}

func newV2IPCClient(dataDir string) (*ipc.Client, error) {
	return ipc.NewClient(dataDir)
}

func runV2NodeStatus(args []string) error {
	fs := flag.NewFlagSet("v2 node status", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir, err := v2NodeDataDir(*dataDir)
	if err != nil {
		return err
	}
	client, err := newV2IPCClient(dir)
	if err != nil {
		return err
	}
	st, err := client.Status(context.Background())
	if err != nil {
		return fmt.Errorf("%w: cannot read running Node status: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("NODE             = %s (%s)\n", st.NodeName, st.NodeID)
	fmt.Printf("WINDOWS-USER     = %s\n", st.WindowsUser)
	fmt.Printf("RUNTIME          = %s\n", st.RuntimeState)
	fmt.Printf("SSHD             = %s ready=%t\n", st.SSHDListen, st.SSHDReady)
	fmt.Printf("TAILNET          = ready=%t ips=%v\n", st.TailnetReady, st.TailnetIPs)
	fmt.Printf("BRIDGE-LISTENER  = %s\n", st.BridgeListener)
	fmt.Printf("SESSIONS         = active=%d users=%d\n", st.ActiveSessions, st.ActiveUsers)
	fmt.Printf("PQ-WIREGUARD     = require=%t evidence=%q\n", st.RequirePQWireGuard, st.PQWireGuardEvidence)
	fmt.Printf("SSH-KEX          = %s\n", st.PQSSHKEX)
	fmt.Printf("POLICY-SYNC      = %s\n", valueOr(st.LastPolicySync, "never"))
	fmt.Printf("LAST-ERROR       = %s\n", valueOr(st.LastError, "none"))
	printPeerRelay(st)
	return nil
}

// printPeerRelay renders the relay-server state and per-peer paths. The path
// values come from Tailscale runtime diagnostics, not from ping success.
func printPeerRelay(st ipc.NodeStatus) {
	state := "disabled"
	if st.PeerRelayConfigured != 0 {
		if st.PeerRelayRunning {
			state = "running"
		} else {
			state = "configured (server not bound)"
		}
	}
	fmt.Printf("PEER-RELAY       = %s port=%d sessions=%d\n", state, st.PeerRelayConfigured, st.PeerRelaySessions)
	if len(st.PeerPaths) == 0 {
		fmt.Println("PEER-PATHS       = (none observed)")
		return
	}
	fmt.Println("PEER-PATHS:")
	for _, p := range st.PeerPaths {
		via := p.Via
		if p.Path == "peer-relay" {
			via = p.Relay
		}
		fmt.Printf("  %-32s path=%-10s via=%s\n", p.Peer, p.Path, valueOr(via, "-"))
	}
}

func runV2NodeLogs(args []string) error {
	fs := flag.NewFlagSet("v2 node logs", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	n := fs.Int("n", 50, "number of tail lines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir, err := v2NodeDataDir(*dataDir)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "logs", "node.log")
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", errs.ErrGeneric, path, err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if *n > 0 && len(lines) > *n {
		lines = lines[len(lines)-*n:]
	}
	for _, l := range lines {
		fmt.Println(l)
	}
	return nil
}

func runV2NodeStop(args []string) error {
	fs := flag.NewFlagSet("v2 node stop", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir, err := v2NodeDataDir(*dataDir)
	if err != nil {
		return err
	}
	client, err := newV2IPCClient(dir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.Call(ctx, ipc.Request{Version: 1, Op: ipc.OpStop})
	if err != nil {
		return fmt.Errorf("%w: stop via IPC: %v", errs.ErrGeneric, err)
	}
	if !resp.OK {
		return fmt.Errorf("%w: stop rejected: %s", errs.ErrGeneric, resp.Error)
	}
	fmt.Println("V2 NODE STOP ACCEPTED")
	return nil
}

func runV2NodeStart(args []string) error {
	fs := flag.NewFlagSet("v2 node start", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	timeout := fs.Duration("timeout", 10*time.Second, "wait for IPC to become ready")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir, err := v2NodeDataDir(*dataDir)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(dir, "config-v2.json")
	if _, err := os.Stat(cfgPath); err != nil {
		return fmt.Errorf("%w: v2 node start requires a config at %s; run `v2 node install` first", errs.ErrGeneric, cfgPath)
	}
	registryPath := filepath.Join(dir, "enroll-v2.json")
	if _, err := startV2NodeDetached(cfgPath, registryPath, "", ""); err != nil {
		return err
	}
	// Wait for the IPC endpoint to become available.
	if err := waitIPCReady(dir, *timeout); err != nil {
		return err
	}
	fmt.Println("V2 NODE STARTED detached (user-level; requires logon)")
	return nil
}

func runV2NodeUninstall(args []string) error {
	fs := flag.NewFlagSet("v2 node uninstall", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	reset := fs.Bool("reset", false, "also delete tsnet state and host key (default: keep identity for reinstall)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir, err := v2NodeDataDir(*dataDir)
	if err != nil {
		return err
	}
	// First stop any running instance via IPC.
	if err := stopV2Node(dir); err != nil {
		return err
	}
	// Delete the current user's Node files. Never touch other users' dirs.
	if err := installerv2.RemoveNodeFiles(dir, *reset); err != nil {
		return fmt.Errorf("%w: remove data dir: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("V2 NODE UNINSTALLED data-dir=%s reset=%t\n", dir, *reset)
	return nil
}

// formatNodeStatus renders exactly the status fields from the production task
// book. It has no access to secrets, by construction.
func formatNodeStatus(st ipc.NodeStatus) string {
	var b strings.Builder
	fields := []struct{ label, value string }{
		{"NODE", fmt.Sprintf("%s (%s)", st.NodeName, st.NodeID)},
		{"WINDOWS-USER", st.WindowsUser},
		{"RUNTIME", st.RuntimeState},
		{"SSHD", fmt.Sprintf("%s ready=%t", st.SSHDListen, st.SSHDReady)},
		{"TAILNET", fmt.Sprintf("ready=%t ips=%v", st.TailnetReady, st.TailnetIPs)},
		{"BRIDGE-LISTENER", st.BridgeListener},
		{"SESSIONS", fmt.Sprintf("active=%d users=%d", st.ActiveSessions, st.ActiveUsers)},
		{"PQ-WIREGUARD", fmt.Sprintf("require=%t evidence=%q", st.RequirePQWireGuard, st.PQWireGuardEvidence)},
		{"SSH-KEX", st.PQSSHKEX},
		{"POLICY-SYNC", valueOr(st.LastPolicySync, "never")},
		{"LAST-ERROR", valueOr(st.LastError, "none")},
	}
	for _, f := range fields {
		fmt.Fprintf(&b, "%-16s = %s\n", f.label, f.value)
	}
	relayState := "disabled"
	if st.PeerRelayConfigured != 0 {
		if st.PeerRelayRunning {
			relayState = "running"
		} else {
			relayState = "configured (server not bound)"
		}
	}
	fmt.Fprintf(&b, "%-16s = %s port=%d sessions=%d\n", "PEER-RELAY", relayState, st.PeerRelayConfigured, st.PeerRelaySessions)
	if len(st.PeerPaths) > 0 {
		b.WriteString("PEER-PATHS:\n")
		for _, p := range st.PeerPaths {
			via := p.Via
			if p.Path == "peer-relay" {
				via = p.Relay
			}
			fmt.Fprintf(&b, "  %-32s path=%-10s via=%s\n", p.Peer, p.Path, valueOr(via, "-"))
		}
	}
	return b.String()
}

func valueOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

var _ = filepath.Join

// waitIPCReady polls the Node IPC endpoint until it answers or times out.
func waitIPCReady(dataDir string, timeout time.Duration) error {
	c, err := newV2IPCClient(dataDir)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := c.Status(ctx)
		cancel()
		if err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("%w: v2 node did not become ready within %s", errs.ErrGeneric, timeout)
}

func stopV2Node(dataDir string) error {
	c, err := newV2IPCClient(dataDir)
	if err != nil {
		// No running instance is not an error for uninstall.
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Call(ctx, ipc.Request{Version: 1, Op: ipc.OpStop})
	if err == nil && resp.OK {
		return nil
	}
	return nil
}
