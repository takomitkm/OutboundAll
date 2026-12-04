package cli

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	controllerv2 "github.com/takomitkm/outboundall/internal/controller/v2"
	"github.com/takomitkm/outboundall/internal/errs"
)

func TestV2UsageAndUnknownRole(t *testing.T) {
	if err := runV2Impl([]string{}); err != nil {
		t.Fatalf("empty v2 args should print usage: %v", err)
	}
	if err := runV2Impl([]string{"bogus"}); !errors.Is(err, errs.ErrUsage) {
		t.Fatalf("unknown role err=%v", err)
	}
	if err := runV2Controller([]string{"nope"}); !errors.Is(err, errs.ErrUsage) {
		t.Fatalf("unknown controller subcommand err=%v", err)
	}
	if err := runV2ControllerShell(nil); !errors.Is(err, errs.ErrUsage) {
		t.Fatalf("shell without machine err=%v", err)
	}
	if err := runV2ControllerExec(nil); !errors.Is(err, errs.ErrUsage) {
		t.Fatalf("exec without args err=%v", err)
	}
}

// TestV2ControllerStatusEmptyRegistry drives the real CLI path with a real
// local ssh when it is PQ-capable; the empty registry means no network probe.
func TestV2ControllerStatusEmptyRegistry(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not found")
	}
	t.Setenv("OUTBOUNDALL_DATA_DIR", t.TempDir())
	if err := os.MkdirAll(platformDataDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	reg := map[string]any{"config_version": 2, "machines": map[string]any{}}
	raw, _ := json.Marshal(reg)
	if err := os.WriteFile(filepath.Join(platformDataDir(), "machines-v2.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// If the local ssh lacks PQ KEX, status is expected to fail closed.
	if _, err := controllerv2.PreflightClientFull(sshPath); err != nil {
		t.Skipf("local ssh not PQ-capable: %v", err)
	}
	if err := runV2ControllerStatus([]string{"--ssh", sshPath}); err != nil {
		t.Fatalf("status on empty registry: %v", err)
	}
}

func platformDataDir() string {
	return filepath.Join(os.Getenv("OUTBOUNDALL_DATA_DIR"))
}
