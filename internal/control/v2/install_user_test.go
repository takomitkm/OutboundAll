package control

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func userInstallFixture(t *testing.T) (UserInstallConfig, map[string]string, *[]string) {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "source-outboundall")
	if err := os.WriteFile(binary, []byte("fake-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	ca := filepath.Join(dir, "ca.pem")
	for _, p := range []string{cert, key, ca} {
		if err := os.WriteFile(p, []byte("test"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := UserInstallConfig{
		BinarySource: binary,
		BaseDir:      filepath.Join(dir, "control"),
		UnitDir:      filepath.Join(dir, "systemd-user"),
		Listen:       "127.0.0.1:18444",
		HeadscaleURL: "https://127.0.0.1:18082",
		TLSCert:      cert, TLSKey: key,
		APIKeyEnv:     "OUTBOUNDALL_HEADSCALE_API_KEY",
		AdminTokenEnv: "OUTBOUNDALL_ADMIN_TOKEN",
		PolicyKeyEnv:  "OUTBOUNDALL_POLICY_KEY",
		SSLCAFile:     ca,
		Systemctl:     "systemctl-test",
	}
	secrets := map[string]string{
		"OUTBOUNDALL_HEADSCALE_API_KEY": "api-secret-value",
		"OUTBOUNDALL_ADMIN_TOKEN":       "admin-secret-value",
		"OUTBOUNDALL_POLICY_KEY":        "policy-secret-value",
	}
	var calls []string
	return cfg, secrets, &calls
}

func TestInstallUserControlWritesFilesAndStarts(t *testing.T) {
	cfg, secrets, calls := userInstallFixture(t)
	run := func(name string, args ...string) error {
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		return nil
	}
	res, err := InstallUserControl(cfg, secrets, run)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := res.BinaryPath, filepath.Join(cfg.BaseDir, "bin", "outboundall"); got != want {
		t.Fatalf("binary=%s want %s", got, want)
	}
	if data, err := os.ReadFile(res.BinaryPath); err != nil || string(data) != "fake-binary" {
		t.Fatalf("installed binary: %q err=%v", data, err)
	}
	env, err := os.ReadFile(res.EnvFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"OUTBOUNDALL_HEADSCALE_API_KEY=api-secret-value",
		"OUTBOUNDALL_ADMIN_TOKEN=admin-secret-value",
		"OUTBOUNDALL_POLICY_KEY=policy-secret-value",
		"SSL_CERT_FILE=" + cfg.SSLCAFile,
	} {
		if !strings.Contains(string(env), want) {
			t.Errorf("env missing %q:\n%s", want, env)
		}
	}
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{
			res.EnvFile: 0o600, res.UnitPath: 0o644,
		} {
			st, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != want {
				t.Errorf("%s mode=%o want %o", p, st.Mode().Perm(), want)
			}
		}
	}
	unit, err := os.ReadFile(res.UnitPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ExecStart=" + res.BinaryPath + " v2 control serve",
		"EnvironmentFile=" + res.EnvFile,
		"--admin-token-env OUTBOUNDALL_ADMIN_TOKEN",
		"WantedBy=default.target",
	} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("unit missing %q:\n%s", want, unit)
		}
	}
	for _, secret := range []string{"api-secret-value", "admin-secret-value", "policy-secret-value"} {
		if strings.Contains(string(unit), secret) {
			t.Fatalf("unit leaked secret %q", secret)
		}
		for _, call := range *calls {
			if strings.Contains(call, secret) {
				t.Fatalf("systemctl argv leaked secret %q", secret)
			}
		}
	}
	if len(*calls) != 3 || !strings.Contains((*calls)[0], "daemon-reload") ||
		!strings.Contains((*calls)[1], "enable") || !strings.Contains((*calls)[2], "restart") {
		t.Fatalf("systemctl calls=%v", *calls)
	}
}

func TestInstallUserControlNoStart(t *testing.T) {
	cfg, secrets, calls := userInstallFixture(t)
	cfg.NoStart = true
	res, err := InstallUserControl(cfg, secrets, func(string, ...string) error {
		t.Fatal("systemctl called with --no-start")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 {
		t.Fatalf("unexpected calls: %v", *calls)
	}
	if _, err := os.Stat(res.UnitPath); err != nil {
		t.Fatal(err)
	}
}

func TestInstallUserControlRejectsUnsafeConfig(t *testing.T) {
	base, secrets, _ := userInstallFixture(t)
	tests := []struct {
		name string
		mut  func(*UserInstallConfig, map[string]string)
	}{
		{"public-listen", func(c *UserInstallConfig, _ map[string]string) { c.Listen = "0.0.0.0:18444" }},
		{"http-headscale", func(c *UserInstallConfig, _ map[string]string) { c.HeadscaleURL = "http://127.0.0.1:18082" }},
		{"missing-cert", func(c *UserInstallConfig, _ map[string]string) { c.TLSCert = "/no/such/cert" }},
		{"empty-api-key", func(_ *UserInstallConfig, s map[string]string) { s["OUTBOUNDALL_HEADSCALE_API_KEY"] = "" }},
		{"newline-secret", func(_ *UserInstallConfig, s map[string]string) { s["OUTBOUNDALL_HEADSCALE_API_KEY"] = "a\nb" }},
		{"missing-base", func(c *UserInstallConfig, _ map[string]string) { c.BaseDir = "" }},
	}
	for _, tc := range tests {
		cfg := base
		sec := map[string]string{}
		for k, v := range secrets {
			sec[k] = v
		}
		tc.mut(&cfg, sec)
		if _, err := InstallUserControl(cfg, sec, func(string, ...string) error { return nil }); err == nil {
			t.Errorf("%s: unsafe config accepted", tc.name)
		}
	}
}

func TestInstallUserControlSystemctlFailure(t *testing.T) {
	cfg, secrets, _ := userInstallFixture(t)
	wantErr := errors.New("systemctl unavailable")
	_, err := InstallUserControl(cfg, secrets, func(string, ...string) error { return wantErr })
	if err == nil || !strings.Contains(err.Error(), "systemctl unavailable") {
		t.Fatalf("systemctl failure not propagated: %v", err)
	}
}
