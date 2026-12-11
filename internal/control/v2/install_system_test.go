package control

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func systemInstallFixture(t *testing.T) (SystemInstallConfig, map[string]string, *[]string, *[]string) {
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
	cfg := SystemInstallConfig{
		BinarySource: binary,
		BaseDir:      filepath.Join(dir, "etc-outboundall"),
		BinPath:      filepath.Join(dir, "bin", "outboundall"),
		StateDir:     filepath.Join(dir, "state"),
		UnitDir:      filepath.Join(dir, "systemd"),
		Listen:       "127.0.0.1:18444",
		HeadscaleURL: "https://127.0.0.1:18082",
		TLSCert:      cert, TLSKey: key, SSLCAFile: ca,
		APIKeyEnv:     "OUTBOUNDALL_HEADSCALE_API_KEY",
		AdminTokenEnv: "OUTBOUNDALL_ADMIN_TOKEN",
		ServiceUser:   "outboundall",
		ServiceGroup:  "outboundall",
		AllowNonRoot:  true,
		Systemctl:     "systemctl-test",
		Groupadd:      "groupadd-test",
		Useradd:       "useradd-test",
	}
	secrets := map[string]string{
		"OUTBOUNDALL_HEADSCALE_API_KEY": "api-secret-value",
		"OUTBOUNDALL_ADMIN_TOKEN":       "admin-secret-value",
	}
	var runCalls []string
	var chowns []string
	cfg.Run = func(name string, args ...string) error {
		runCalls = append(runCalls, name+" "+strings.Join(args, " "))
		return nil
	}
	cfg.Chown = func(path string, uid, gid int) error {
		chowns = append(chowns, path)
		return nil
	}
	return cfg, secrets, &runCalls, &chowns
}

func existingServiceIdentity(cfg *SystemInstallConfig) {
	cfg.LookupUser = func(string) (int, int, bool) { return 1234, 5678, true }
	cfg.LookupGroup = func(string) (int, bool) { return 5678, true }
}

func TestInstallSystemControlWritesSystemDeployment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd system units are Linux-only")
	}
	cfg, secrets, runCalls, chowns := systemInstallFixture(t)
	existingServiceIdentity(&cfg)
	res, err := InstallSystemControl(cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := res.BinaryPath, cfg.BinPath; got != want {
		t.Fatalf("binary=%s want %s", got, want)
	}
	if got, want := res.StorePath, filepath.Join(cfg.StateDir, "control.json"); got != want {
		t.Fatalf("store=%s want %s", got, want)
	}
	if data, err := os.ReadFile(cfg.BinPath); err != nil || string(data) != "fake-binary" {
		t.Fatalf("installed binary: %q err=%v", data, err)
	}
	if st, err := os.Stat(cfg.BinPath); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("binary mode: %v err=%v", st.Mode().Perm(), err)
	}
	env, err := os.ReadFile(res.EnvFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"OUTBOUNDALL_HEADSCALE_API_KEY=api-secret-value",
		"OUTBOUNDALL_ADMIN_TOKEN=admin-secret-value",
		"SSL_CERT_FILE=" + cfg.SSLCAFile,
	} {
		if !strings.Contains(string(env), want) {
			t.Errorf("env missing %q:\n%s", want, env)
		}
	}
	if st, err := os.Stat(res.EnvFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("env mode: %v err=%v", st.Mode().Perm(), err)
	}
	unit, err := os.ReadFile(res.UnitPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"User=" + cfg.ServiceUser,
		"Group=" + cfg.ServiceGroup,
		"EnvironmentFile=" + res.EnvFile,
		"ExecStart=" + cfg.BinPath + " v2 control serve",
		"--tls-cert " + res.TLSCertPath,
		"--tls-key " + res.TLSKeyPath,
		"ProtectSystem=strict",
		"ReadWritePaths=" + cfg.StateDir,
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("unit missing %q:\n%s", want, unit)
		}
	}
	for _, secret := range []string{"api-secret-value", "admin-secret-value"} {
		if strings.Contains(string(unit), secret) {
			t.Errorf("unit leaked %q", secret)
		}
	}
	if st, err := os.Stat(res.UnitPath); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("unit mode: %v err=%v", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(res.TLSCertPath); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("tls cert mode: %v err=%v", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(res.TLSKeyPath); err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("tls key mode: %v err=%v", st.Mode().Perm(), err)
	}
	var keyChowned, stateChowned bool
	for _, p := range *chowns {
		if p == cfg.StateDir {
			stateChowned = true
		}
		// the TLS key is chowned as the temp file before the rename, so the
		// destination never appears with the wrong owner
		if filepath.Dir(p) == cfg.BaseDir && strings.HasPrefix(filepath.Base(p), ".outboundall-") {
			keyChowned = true
		}
	}
	if !keyChowned || !stateChowned {
		t.Fatalf("chown calls=%v want state dir and TLS key", *chowns)
	}
	wantCalls := []string{
		"systemctl-test daemon-reload",
		"systemctl-test enable outboundall-control.service",
		"systemctl-test restart outboundall-control.service",
	}
	if strings.Join(*runCalls, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("systemctl calls:\n%s\nwant:\n%s", strings.Join(*runCalls, "\n"), strings.Join(wantCalls, "\n"))
	}
}

func TestInstallSystemControlCreatesMissingServiceUser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd system units are Linux-only")
	}
	cfg, secrets, runCalls, _ := systemInstallFixture(t)
	userLookups := 0
	cfg.LookupUser = func(string) (int, int, bool) {
		userLookups++
		if userLookups == 1 {
			return 0, 0, false
		}
		return 2345, 3456, true
	}
	groupLookups := 0
	cfg.LookupGroup = func(string) (int, bool) {
		groupLookups++
		if groupLookups == 1 {
			return 0, false
		}
		return 3456, true
	}
	res, err := InstallSystemControl(cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if !res.CreatedUser {
		t.Fatal("CreatedUser=false after useradd path")
	}
	joined := strings.Join(*runCalls, "\n")
	for _, want := range []string{
		"groupadd-test --system " + cfg.ServiceGroup,
		"useradd-test --system --gid " + cfg.ServiceGroup + " --home-dir " + cfg.StateDir + " --no-create-home --shell /usr/sbin/nologin " + cfg.ServiceUser,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("run calls missing %q:\n%s", want, joined)
		}
	}
}

func TestInstallSystemControlCreatesMissingGroupForExistingUser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd system units are Linux-only")
	}
	cfg, secrets, runCalls, _ := systemInstallFixture(t)
	cfg.LookupUser = func(string) (int, int, bool) { return 2345, 3456, true }
	groupLookups := 0
	cfg.LookupGroup = func(string) (int, bool) {
		groupLookups++
		if groupLookups == 1 {
			return 0, false
		}
		return 4567, true
	}
	res, err := InstallSystemControl(cfg, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if res.CreatedUser {
		t.Fatal("CreatedUser=true without a useradd call")
	}
	joined := strings.Join(*runCalls, "\n")
	if !strings.Contains(joined, "groupadd-test --system "+cfg.ServiceGroup) {
		t.Fatalf("missing groupadd call:\n%s", joined)
	}
	if strings.Contains(joined, "useradd-test") {
		t.Fatalf("useradd ran for an existing user:\n%s", joined)
	}
}

func TestInstallSystemControlAbortsWhenUserCreationFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd system units are Linux-only")
	}
	cfg, secrets, _, _ := systemInstallFixture(t)
	cfg.LookupUser = func(string) (int, int, bool) { return 0, 0, false }
	cfg.LookupGroup = func(string) (int, bool) { return 3456, true }
	cfg.Run = func(name string, args ...string) error {
		return errSystemHarness("useradd failed")
	}
	if _, err := InstallSystemControl(cfg, secrets); err == nil {
		t.Fatal("install succeeded after useradd failure")
	}
	if _, err := os.Stat(filepath.Join(cfg.UnitDir, "outboundall-control.service")); !os.IsNotExist(err) {
		t.Fatal("unit written after user-creation failure")
	}
}

func TestInstallSystemControlRequiresRootBeforeWrites(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX euid semantics only")
	}
	if os.Geteuid() == 0 {
		t.Skip("test must run as non-root")
	}
	cfg, secrets, runCalls, _ := systemInstallFixture(t)
	cfg.AllowNonRoot = false
	if _, err := InstallSystemControl(cfg, secrets); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("non-root install accepted: %v", err)
	}
	if len(*runCalls) != 0 {
		t.Fatalf("systemctl ran before root refusal: %v", *runCalls)
	}
	if _, err := os.Stat(cfg.BinPath); !os.IsNotExist(err) {
		t.Fatal("binary written before root refusal")
	}
}

func TestInstallSystemControlRejectsInsecureInputs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd system units are Linux-only")
	}
	cases := []struct {
		name    string
		mutate  func(SystemInstallConfig, map[string]string) (SystemInstallConfig, map[string]string)
		wantMsg string
	}{
		{"public listen", func(c SystemInstallConfig, s map[string]string) (SystemInstallConfig, map[string]string) {
			c.Listen = "0.0.0.0:18444"
			return c, s
		}, "all interfaces"},
		{"http headscale", func(c SystemInstallConfig, s map[string]string) (SystemInstallConfig, map[string]string) {
			c.HeadscaleURL = "http://127.0.0.1:18082"
			return c, s
		}, "HTTPS"},
		{"newline secret", func(c SystemInstallConfig, s map[string]string) (SystemInstallConfig, map[string]string) {
			s["OUTBOUNDALL_HEADSCALE_API_KEY"] = "api\nsecret"
			return c, s
		}, "newline"},
		{"missing base dir", func(c SystemInstallConfig, s map[string]string) (SystemInstallConfig, map[string]string) {
			c.BaseDir = ""
			return c, s
		}, "base dir"},
		{"relative unit dir", func(c SystemInstallConfig, s map[string]string) (SystemInstallConfig, map[string]string) {
			c.UnitDir = "systemd"
			return c, s
		}, "absolute"},
		{"missing tls key", func(c SystemInstallConfig, s map[string]string) (SystemInstallConfig, map[string]string) {
			c.TLSKey = filepath.Join(filepath.Dir(c.TLSKey), "absent.pem")
			return c, s
		}, "TLS"},
	}
	for _, tc := range cases {
		cfg, secrets, _, _ := systemInstallFixture(t)
		existingServiceIdentity(&cfg)
		cfg, secrets = tc.mutate(cfg, secrets)
		if _, err := InstallSystemControl(cfg, secrets); err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.wantMsg, err)
		}
	}
}

func TestInstallSystemControlRefusesNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux is the supported platform")
	}
	cfg, secrets, _, _ := systemInstallFixture(t)
	existingServiceIdentity(&cfg)
	if _, err := InstallSystemControl(cfg, secrets); err == nil || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("non-Linux system install accepted: %v", err)
	}
}

type errSystemHarness string

func (e errSystemHarness) Error() string { return string(e) }
