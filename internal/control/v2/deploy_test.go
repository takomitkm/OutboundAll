package control

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateListenAddressTailnetOnly(t *testing.T) {
	ok := []string{
		"127.0.0.1:18443",
		"100.64.0.10:18443",
		"[fd7a:115c:a1e0::10]:18443",
	}
	for _, a := range ok {
		if err := ValidateListenAddress(a, nil); err != nil {
			t.Errorf("%s rejected: %v", a, err)
		}
	}
	bad := []string{
		"0.0.0.0:18443",
		"[::]:18443",
		":18443",
		"192.168.1.10:18443",
		"8.8.8.8:18443",
		"nohostport",
	}
	for _, a := range bad {
		err := ValidateListenAddress(a, nil)
		if err == nil {
			t.Errorf("%s accepted", a)
			continue
		}
		if (a == "0.0.0.0:18443" || a == "[::]:18443") && !strings.Contains(err.Error(), "all interfaces") {
			t.Errorf("%s rejected by the wrong rule: %v", a, err)
		}
	}
	if err := ValidateListenAddress("10.1.2.3:18443", []string{"10.1.0.0/16"}); err != nil {
		t.Errorf("custom tailnet CIDR rejected: %v", err)
	}
}

func TestBuildSystemdUnitIsHardenedAndSecretFree(t *testing.T) {
	cfg := ControlDeployConfig{
		Binary:       "/usr/local/bin/outboundall",
		User:         "outboundall",
		Group:        "outboundall",
		Listen:       "100.64.0.10:18443",
		Store:        "/var/lib/outboundall/control.json",
		HeadscaleURL: "https://headscale.example.com",
		TLSCert:      "/etc/outboundall/tls/cert.pem",
		TLSKey:       "/etc/outboundall/tls/key.pem",
		EnvFile:      "/etc/outboundall/control.env",
		APIKeyEnv:    "OUTBOUNDALL_HEADSCALE_API_KEY",
	}
	unit, err := BuildSystemdUnit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ExecStart=/usr/local/bin/outboundall v2 control serve",
		"--listen 100.64.0.10:18443",
		"--store /var/lib/outboundall/control.json",
		"--api-key-env OUTBOUNDALL_HEADSCALE_API_KEY",
		"EnvironmentFile=/etc/outboundall/control.env",
		"User=outboundall",
		"Group=outboundall",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"PrivateTmp=true",
		"UMask=0077",
		"Restart=on-failure",
		"ReadWritePaths=/var/lib/outboundall",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit missing %q", want)
		}
	}
	if strings.Contains(unit, "hskey") || strings.Contains(unit, "API_KEY=") {
		t.Fatalf("unit contains secret material:\n%s", unit)
	}
	if !strings.HasSuffix(unit, "\n") {
		t.Fatal("unit does not end with a newline")
	}
}

func TestBuildSystemdUnitRejectsBadConfig(t *testing.T) {
	good := ControlDeployConfig{
		Binary: "/usr/local/bin/outboundall", User: "outboundall", Group: "outboundall",
		Listen: "100.64.0.10:18443", Store: "/var/lib/outboundall/control.json",
		HeadscaleURL: "https://headscale.example.com",
		TLSCert:      "/etc/outboundall/cert.pem", TLSKey: "/etc/outboundall/key.pem",
		EnvFile: "/etc/outboundall/control.env", APIKeyEnv: "OUTBOUNDALL_HEADSCALE_API_KEY",
	}
	for _, tc := range []struct {
		name string
		mut  func(c ControlDeployConfig) ControlDeployConfig
		want string
	}{
		{"public-listen", func(c ControlDeployConfig) ControlDeployConfig { c.Listen = "0.0.0.0:18443"; return c }, "tailnet"},
		{"plain-http-headscale", func(c ControlDeployConfig) ControlDeployConfig { c.HeadscaleURL = "http://hs"; return c }, "HTTPS"},
		{"no-tls", func(c ControlDeployConfig) ControlDeployConfig { c.TLSCert = ""; return c }, "TLS"},
		{"no-envfile", func(c ControlDeployConfig) ControlDeployConfig { c.EnvFile = ""; return c }, "env file"},
		{"no-apikeyenv", func(c ControlDeployConfig) ControlDeployConfig { c.APIKeyEnv = ""; return c }, "api-key-env"},
		{"no-user", func(c ControlDeployConfig) ControlDeployConfig { c.User = ""; return c }, "user"},
	} {
		c := tc.mut(good)
		_, err := BuildSystemdUnit(c)
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

// The generated unit for the canonical 102 config must match the checked-in
// golden file exactly: it is the artifact an operator installs with
// 'install -m 0600 ... /etc/systemd/system/'.
func TestBuildSystemdUnitMatchesGolden(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "outboundall-control.service"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := BuildSystemdUnit(ControlDeployConfig{
		Binary: "/usr/local/bin/outboundall", User: "outboundall", Group: "outboundall",
		Listen: "100.64.0.10:18443", Store: "/var/lib/outboundall/control.json",
		HeadscaleURL: "https://headscale.example.com",
		TLSCert:      "/etc/outboundall/tls/cert.pem", TLSKey: "/etc/outboundall/tls/key.pem",
		EnvFile: "/etc/outboundall/control.env", APIKeyEnv: "OUTBOUNDALL_HEADSCALE_API_KEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("unit drifted from golden:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// When an admin token env is configured, the unit must pass it through so the
// admin surface is authenticated; the value itself never appears.
func TestBuildSystemdUnitCarriesAdminTokenEnvName(t *testing.T) {
	cfg := ControlDeployConfig{
		Binary: "/usr/local/bin/outboundall", User: "outboundall", Group: "outboundall",
		Listen: "100.64.0.10:18443", Store: "/var/lib/outboundall/control.json",
		HeadscaleURL: "https://headscale.example.com",
		TLSCert:      "/etc/outboundall/tls/cert.pem", TLSKey: "/etc/outboundall/tls/key.pem",
		EnvFile: "/etc/outboundall/control.env", APIKeyEnv: "OUTBOUNDALL_HEADSCALE_API_KEY",
		AdminTokenEnv: "OUTBOUNDALL_ADMIN_TOKEN",
	}
	unit, err := BuildSystemdUnit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, "--admin-token-env OUTBOUNDALL_ADMIN_TOKEN") {
		t.Fatalf("unit missing admin token env:\n%s", unit)
	}
	if strings.Contains(unit, "OUTBOUNDALL_ADMIN_TOKEN=") {
		t.Fatal("unit contains an admin token value")
	}
}

// The user-level unit is for hosts where the operator has no root (the
// product's own no-admin philosophy): no User=/Group=, no ProtectSystem
// (unprivileged), WantedBy=default.target, same ExecStart contract.
func TestBuildUserSystemdUnit(t *testing.T) {
	cfg := ControlDeployConfig{
		Binary: "/home/user/outboundall/bin/outboundall", User: "", Group: "",
		Listen: "127.0.0.1:18443", Store: "/home/user/.local/share/outboundall/control.json",
		HeadscaleURL: "https://127.0.0.1:18082",
		TLSCert:      "/home/user/.config/outboundall/cert.pem", TLSKey: "/home/user/.config/outboundall/key.pem",
		EnvFile:   "/home/user/.config/outboundall/control.env",
		APIKeyEnv: "OUTBOUNDALL_HEADSCALE_API_KEY", AdminTokenEnv: "OUTBOUNDALL_ADMIN_TOKEN",
	}
	unit, err := BuildUserSystemdUnit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ExecStart=" + cfg.Binary + " v2 control serve",
		"--admin-token-env OUTBOUNDALL_ADMIN_TOKEN",
		"EnvironmentFile=" + cfg.EnvFile,
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"UMask=0077",
		"Restart=on-failure",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("user unit missing %q", want)
		}
	}
	for _, bad := range []string{"User=", "Group=", "ProtectSystem", "hskey", "OUTBOUNDALL_ADMIN_TOKEN="} {
		if strings.Contains(unit, bad) {
			t.Errorf("user unit contains %q", bad)
		}
	}
	if _, err := BuildUserSystemdUnit(ControlDeployConfig{}); err == nil {
		t.Fatal("empty user-unit config accepted")
	}
}
