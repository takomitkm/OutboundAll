package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/takomitkm/outboundall/internal/errs"
	installer "github.com/takomitkm/outboundall/internal/installer/v2"
	"github.com/takomitkm/outboundall/internal/platform"
)

func runV2NodeInstall(args []string) error {
	fs := flag.NewFlagSet("v2 node install", flag.ContinueOnError)
	token := fs.String("token", "", "one-time enrollment token")
	dataDir := fs.String("data-dir", "", "user-level v2 data directory")
	dryRun := fs.Bool("dry-run", false, "print plan only; do not write files")
	reuse := fs.Bool("reuse", true, "reuse existing tsnet state and host key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		return fmt.Errorf("%w: --token is required", errs.ErrUsage)
	}
	if *dataDir == "" {
		*dataDir = platform.DataDir("node")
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
	if *dryRun {
		fmt.Printf("PLAN data-dir=%s port=%d node=%s reuse-state=%t autostart=%t\n",
			plan.DataDir, plan.Port, plan.NodeName, plan.ReuseState, plan.Autostart)
		fmt.Printf("AUTOSTART=%s\n", plan.Command)
		return nil
	}
	res, err := installer.ApplyWithOptions(plan, installer.ApplyOptions{
		Verify: func() error {
			if err := startV2NodeDetached(filepath.Join(plan.DataDir, "config-v2.json"), filepath.Join(plan.DataDir, "authorize-v3.json")); err != nil {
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
func startV2NodeDetached(cfgPath, registryPath string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "v2", "node", "run", "--config", cfgPath, "--registry", registryPath)
	platform.ConfigureChildProcess(cmd)
	setDetachedNoWindow(cmd)
	logPath := filepath.Join(filepath.Dir(cfgPath), "logs", "node.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		f.Close()
		return err
	}
	// Detached: do not Wait here. The process owns its own lifecycle and is
	// reattached by autostart after logon.
	return f.Close()
}

var _ = context.Background
