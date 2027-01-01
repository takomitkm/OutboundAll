package cli

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
	"github.com/takomitkm/outboundall/internal/errs"
	installer "github.com/takomitkm/outboundall/internal/installer/v2"
	"github.com/takomitkm/outboundall/internal/nodeproc"
	"github.com/takomitkm/outboundall/internal/platform"
)

// multiFlag collects a repeatable string flag value.
type multiFlag []string

func (m *multiFlag) String() string { return fmt.Sprint([]string(*m)) }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func runV2NodeInstall(args []string) error {
	fs := flag.NewFlagSet("v2 node install", flag.ContinueOnError)
	token := fs.String("token", "", "one-time enrollment token")
	dataDir := fs.String("data-dir", "", "user-level v2 data directory")
	dryRun := fs.Bool("dry-run", false, "print plan only; do not write files")
	reuse := fs.Bool("reuse", true, "reuse existing tsnet state and host key")
	controlURL := fs.String("control-url", "", "HTTPS Control API base URL for automatic enrollment")
	tailnetControlURL := fs.String("tailnet-control-url", "", "tsnet/Headscale HTTPS control URL written into the Node config")
	sshdPath := fs.String("sshd", "", "portable OpenSSH sshd path (system sshd may lack PQ KEX)")
	enroll := fs.Bool("enroll", false, "exchange the one-time token for a short-lived PreAuthKey before installing")
	peerRelayPort := fs.Int("peer-relay-port", 0, "enable the native Tailscale Peer Relay server on this UDP port (0 = disabled)")
	var peerRelayEndpoints multiFlag
	fs.Var(&peerRelayEndpoints, "peer-relay-static-endpoint", "extra relay endpoint to advertise (ip:port); repeatable")
	var udpForwards udpForwardFlag
	fs.Var(&udpForwards, "udp-forward", "explicit tailnet-to-loopback UDP mapping <listen_port>:127.0.0.1:<target_port>[:ipv4|ipv6]; repeatable; off by default")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := validateUDPForwards(udpForwards); err != nil {
		return fmt.Errorf("%w: --udp-forward: %v", errs.ErrUsage, err)
	}
	if *peerRelayPort < 0 || *peerRelayPort > 65535 {
		return fmt.Errorf("%w: --peer-relay-port must be 0..65535", errs.ErrUsage)
	}
	for _, ep := range peerRelayEndpoints {
		if _, err := netip.ParseAddrPort(ep); err != nil {
			return fmt.Errorf("%w: --peer-relay-static-endpoint %q: %v", errs.ErrUsage, ep, err)
		}
	}
	if *token == "" {
		return fmt.Errorf("%w: --token is required", errs.ErrUsage)
	}
	if *dataDir == "" {
		*dataDir = platform.DataDir("node")
	}
	if *tailnetControlURL == "" {
		return fmt.Errorf("%w: --tailnet-control-url is required", errs.ErrUsage)
	}
	build := installer.BuildPlan
	if *dryRun {
		// A dry-run is a preview: it must not reserve the port or create dirs.
		build = installer.BuildPlanPreview
	}
	plan, err := build(*dataDir, *token, *reuse)
	if err != nil {
		return err
	}
	plan.TailnetControlURL = *tailnetControlURL
	plan.SSHDExe = *sshdPath
	plan.PeerRelayPort = uint16(*peerRelayPort)
	plan.PeerRelayStaticEndpoints = append([]string(nil), peerRelayEndpoints...)
	plan.UDPForwards = append([]configv2.UDPForward(nil), udpForwards...)
	if *enroll || *controlURL != "" {
		if *controlURL == "" {
			return fmt.Errorf("%w: --control-url is required with --enroll", errs.ErrUsage)
		}
		if *dryRun {
			fmt.Printf("PLAN enroll=control-url=%s token-hash-only=true\n", *controlURL)
		} else if err := runInstallWithEnrollment(installDeps{
			enroll: &HTTPEnroller{},
			apply:  func(string) error { return nil },
		}, *controlURL, *token, os.Getenv("USERNAME"), *dataDir, plan.Port); err != nil {
			return fmt.Errorf("%w: enrollment failed: %v", errs.ErrGeneric, err)
		}
		// The key is in the in-memory map; the plan carries only the env NAME
		// so the detached start can pass it to tsnet without persisting it.
		plan.AuthKeyEnv = installer.TailnetAuthKeyEnv
		defer delete(enrollmentKeys, *dataDir) // single-run key, never reused
	}
	if *dryRun {
		fmt.Printf("PLAN data-dir=%s port=%d node=%s reuse-state=%t autostart=%t\n",
			plan.DataDir, plan.Port, plan.NodeName, plan.ReuseState, plan.Autostart)
		fmt.Printf("PEER-RELAY port=%d static-endpoints=%v\n", plan.PeerRelayPort, plan.PeerRelayStaticEndpoints)
		fmt.Printf("AUTOSTART=%s\n", plan.Command)
		return nil
	}
	res, err := installer.ApplyWithOptions(plan, installer.ApplyOptions{
		Verify: func() error {
			start := func(cfgPath, registryPath, authKeyEnv, preAuthKey string) (*nodeHandle, error) {
				return startV2NodeDetachedWithSSHD(cfgPath, registryPath, authKeyEnv, preAuthKey, plan.SSHDExe)
			}
			if err := launchDetachedNode(start, filepath.Join(plan.DataDir, "config-v2.json"), filepath.Join(plan.DataDir, "enroll-v2.json"), plan.AuthKeyEnv, preAuthKey(plan)); err != nil {
				return err
			}
			return waitIPCReady(plan.DataDir, 15*time.Second)
		},
	})
	if err != nil {
		_ = stopV2Node(plan.DataDir)
		_ = installer.Rollback(plan)
		return fmt.Errorf("%w: apply failed and was rolled back: %v", errs.ErrGeneric, err)
	}
	if res.Ready {
		fmt.Printf("OutboundAll v2 installed successfully.\nNODE = %s\nSSHD-LOCAL = 127.0.0.1:%d\nAUTOSTART = ENABLED\nSTATUS = READY\n", plan.NodeName, plan.Port)
		return nil
	}
	return fmt.Errorf("%w: installer did not reach READY", errs.ErrGeneric)
}

// startV2NodeDetached starts the Node in the background with no console
// window. It uses the current user's data dir and does not require admin.
func startV2NodeDetached(cfgPath, registryPath string, authKeyEnv, preAuthKey string) (*nodeHandle, error) {
	return startV2NodeDetachedWithSSHD(cfgPath, registryPath, authKeyEnv, preAuthKey, "")
}

func startV2NodeDetachedWithSSHD(cfgPath, registryPath, authKeyEnv, preAuthKey, sshdPath string) (*nodeHandle, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{"v2", "node", "run", "--config", cfgPath, "--registry", registryPath}
	if sshdPath != "" {
		args = append(args, "--sshd", sshdPath)
	}
	cmd := exec.Command(exe, args...)
	// The one-time enrollment key reaches tsnet only through the child's
	// environment. It is never placed in argv, config, logs, or the plan.
	if authKeyEnv != "" && preAuthKey != "" {
		cmd.Env = append(os.Environ(), authKeyEnv+"="+preAuthKey)
	}
	platform.ConfigureChildProcess(cmd)
	setDetachedNoWindow(cmd)
	logPath := filepath.Join(filepath.Dir(cfgPath), "logs", "node.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		f.Close()
		return nil, err
	}
	// Track the OS process identity immediately, before IPC could be ready.
	// Detached: do not wait synchronously here; the handle's reaper goroutine
	// reclaims the child for the life of this CLI process.
	proc, err := nodeproc.Wrap(cmd)
	if ferr := f.Close(); err == nil && ferr != nil {
		err = ferr
	}
	if err != nil {
		return nil, err
	}
	return &nodeHandle{proc: proc, dataDir: filepath.Dir(cfgPath)}, nil
}

var _ = context.Background

// preAuthKey returns the in-memory enrollment key for this run. The plan
// carries only the env var NAME; the raw key comes from the Control API
// enrollment step and is passed around in memory.
func preAuthKey(plan installer.Plan) string {
	return enrollmentKeyForPlan(plan)
}

// enrollmentKeys holds in-memory enrollment keys keyed by data dir for the
// duration of a single install run. Keys are never serialized.
var enrollmentKeys = map[string]string{}

func enrollmentKeyForPlan(plan installer.Plan) string {
	return enrollmentKeys[plan.DataDir]
}
