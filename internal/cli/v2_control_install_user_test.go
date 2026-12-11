package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func controlInstallFixture(t *testing.T) (dir, binary, cert, key, apiKey string) {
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

func TestControlInstallUserCLINoStart(t *testing.T) {
	dir, binary, cert, key, apiKey := controlInstallFixture(t)
	base := filepath.Join(dir, "control")
	unitDir := filepath.Join(dir, "systemd-user")
	if err := runV2ControlInstallUser([]string{
		"--base-dir", base, "--unit-dir", unitDir,
		"--listen", "127.0.0.1:18444", "--headscale-url", "https://127.0.0.1:18082",
		"--tls-cert", cert, "--tls-key", key, "--api-key-file", apiKey,
		"--binary", binary, "--no-start",
	}); err != nil {
		t.Fatalf("install-user failed: %v", err)
	}
	bin := filepath.Join(base, "bin", "outboundall")
	if data, err := os.ReadFile(bin); err != nil || string(data) != "binary" {
		t.Fatalf("installed binary: %q err=%v", data, err)
	}
	env, err := os.ReadFile(filepath.Join(base, "control.env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(env), "OUTBOUNDALL_HEADSCALE_API_KEY=hskey-test-api-key") {
		t.Fatalf("env missing API key: %s", env)
	}
	unit, err := os.ReadFile(filepath.Join(unitDir, "outboundall-control.service"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), "ExecStart="+bin) {
		t.Fatalf("unit missing binary: %s", unit)
	}
	if strings.Contains(string(unit), "hskey-test-api-key") {
		t.Fatal("unit leaked API key")
	}
}

func TestControlInstallUserCLIRejectsInsecureSecretFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission semantics only")
	}
	dir, binary, cert, key, apiKey := controlInstallFixture(t)
	if err := os.Chmod(apiKey, 0o644); err != nil {
		t.Fatal(err)
	}
	err := runV2ControlInstallUser([]string{
		"--base-dir", filepath.Join(dir, "control"), "--unit-dir", filepath.Join(dir, "unit"),
		"--listen", "127.0.0.1:18444", "--headscale-url", "https://127.0.0.1:18082",
		"--tls-cert", cert, "--tls-key", key, "--api-key-file", apiKey,
		"--binary", binary, "--no-start",
	})
	if err == nil || !strings.Contains(err.Error(), "too open") {
		t.Fatalf("insecure API key file accepted: %v", err)
	}
}

func TestControlInstallUserCLIRejectsPublicListen(t *testing.T) {
	dir, binary, cert, key, apiKey := controlInstallFixture(t)
	err := runV2ControlInstallUser([]string{
		"--base-dir", filepath.Join(dir, "control"), "--unit-dir", filepath.Join(dir, "unit"),
		"--listen", "0.0.0.0:18444", "--headscale-url", "https://127.0.0.1:18082",
		"--tls-cert", cert, "--tls-key", key, "--api-key-file", apiKey,
		"--binary", binary, "--no-start",
	})
	if err == nil || !strings.Contains(err.Error(), "all interfaces") {
		t.Fatalf("public listen accepted: %v", err)
	}
}
