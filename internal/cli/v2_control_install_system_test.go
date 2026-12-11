package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/takomitkm/outboundall/internal/errs"
)

func controlSystemInstallFixture(t *testing.T) (dir, binary, cert, key, apiKey string) {
	t.Helper()
	dir = t.TempDir()
	binary = filepath.Join(dir, "outboundall-source")
	cert = filepath.Join(dir, "cert.pem")
	key = filepath.Join(dir, "key.pem")
	apiKey = filepath.Join(dir, "api.key")
	for p, body := range map[string]string{
		binary: "binary", cert: "cert", key: "key", apiKey: "hskey-test-api-key",
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(binary, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, binary, cert, key, apiKey
}

// The system install is root-only, so the CLI must refuse a non-root operator
// before writing anything. On Windows the platform is refused first.
func TestControlInstallSystemCLIRefusesWithoutRoot(t *testing.T) {
	dir, binary, cert, key, apiKey := controlSystemInstallFixture(t)
	base := filepath.Join(dir, "etc-outboundall")
	err := runV2ControlInstallSystem([]string{
		"--base-dir", base,
		"--bin-path", filepath.Join(dir, "bin", "outboundall"),
		"--state-dir", filepath.Join(dir, "state"),
		"--unit-dir", filepath.Join(dir, "systemd"),
		"--listen", "127.0.0.1:18444", "--headscale-url", "https://127.0.0.1:18082",
		"--tls-cert", cert, "--tls-key", key, "--api-key-file", apiKey,
		"--binary", binary, "--no-start",
	})
	want := "root"
	if runtime.GOOS != "linux" {
		want = "Linux"
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("system install without root accepted: %v", err)
	}
	if _, err := os.Stat(base); !os.IsNotExist(err) {
		t.Fatal("base dir created despite the refusal")
	}
}

func TestControlInstallSystemCLIRejectsPublicListen(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the platform refusal happens before listen validation off Linux")
	}
	dir, binary, cert, key, apiKey := controlSystemInstallFixture(t)
	err := runV2ControlInstallSystem([]string{
		"--base-dir", filepath.Join(dir, "etc-outboundall"),
		"--bin-path", filepath.Join(dir, "bin", "outboundall"),
		"--state-dir", filepath.Join(dir, "state"),
		"--unit-dir", filepath.Join(dir, "systemd"),
		"--listen", "0.0.0.0:18444", "--headscale-url", "https://127.0.0.1:18082",
		"--tls-cert", cert, "--tls-key", key, "--api-key-file", apiKey,
		"--binary", binary, "--no-start",
	})
	if err == nil || !strings.Contains(err.Error(), "all interfaces") {
		t.Fatalf("public listen accepted: %v", err)
	}
}

func TestControlInstallSystemCLIRequiresFlags(t *testing.T) {
	err := runV2ControlInstallSystem([]string{"--listen", "127.0.0.1:18444"})
	if err == nil || !strings.Contains(err.Error(), errs.ErrUsage.Error()) {
		t.Fatalf("missing flags accepted: %v", err)
	}
}
