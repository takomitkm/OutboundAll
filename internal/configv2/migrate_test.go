package configv2

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1Config builds a minimal valid v1 node config with one ssh channel.
func v1Config(t *testing.T, path string) string {
	t.Helper()
	cfg := map[string]any{
		"config_version": 1,
		"node": map[string]any{
			"name": "win11-node",
			"mode": "persistent",
			"sshd": map[string]any{"listen": "127.0.0.1:19022"},
			"channels": []any{
				map[string]any{
					"name": "ssh", "local": "127.0.0.1:19022",
					"remote": "127.0.0.1:13441", "enabled": true,
				},
			},
			"relay": map[string]any{
				"address": "10.101.54.192", "port": 18322, "user": "user",
			},
		},
		"supervisor": map[string]any{
			"boot_wait_max_seconds": 600,
			"retry": map[string]any{
				"base_seconds": 5, "max_seconds": 60,
				"fails_to_hourly": 10, "hourly_seconds": 3600,
			},
			"keepalive":               map[string]any{"interval_seconds": 15, "count_max": 3},
			"connect_timeout_seconds": 10,
		},
	}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// End-to-end migration round-trip per the plan §3 must-have test:
// v1 fixture -> PlanV1ToV2 -> MigrateV1ToV2 -> canonical Load/Validate/Save/Load.
func TestMigrateV1ToV2RoundTrip(t *testing.T) {
	dir := t.TempDir()
	v1Path := filepath.Join(dir, "config.json")
	v2Path := filepath.Join(dir, "config-v2.json")
	secret := v1Config(t, v1Path) // keep secret text to assert it is NOT copied
	if !strings.Contains(secret, `"relay"`) {
		t.Fatalf("fixture sanity: v1 must contain relay block, got: %s", secret)
	}

	res, err := MigrateV1ToV2(v1Path, v2Path, filepath.Join(dir, "data"), 2222, "https://hs.example.invalid",
		func(r *MigrationResult) bool { return true })
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if res.TailnetPort != ":2222" {
		t.Fatalf("tailnet port=%q", res.TailnetPort)
	}

	// v1 original still exists (never destroyed).
	if _, err := os.Stat(v1Path); err != nil {
		t.Fatal("v1 config destroyed")
	}
	// backup exists.
	if _, err := os.Stat(v1Path + ".v1-backup"); err != nil {
		t.Fatal("v1 backup missing")
	}

	// canonical loader accepts the migrated file.
	c, err := Load(v2Path)
	if err != nil {
		t.Fatalf("load v2: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("validate v2: %v", err)
	}
	if c.Node.Tailnet.ListenAddr != ":2222" {
		t.Fatalf("tailnet listen=%q", c.Node.Tailnet.ListenAddr)
	}
	if !strings.HasPrefix(c.Node.SSHD.Listen, "127.0.0.1:") {
		t.Fatalf("sshd listen=%q", c.Node.SSHD.Listen)
	}

	// no relay secret leaked into the v2 file.
	raw2, err := os.ReadFile(v2Path)
	if err != nil {
		t.Fatal(err)
	}
	// Only real secrets/relay artifacts must be absent; paths like
	// authorized_keys are legitimate config (a file location, not a key).
	for _, bad := range []string{"10.101.54.192", "tunnel.key", "BEGIN OPENSSH PRIVATE KEY", "hskey-auth-"} {
		if strings.Contains(string(raw2), bad) {
			t.Fatalf("v2 config leaks %q", bad)
		}
	}

	// save -> load again is stable.
	if err := Save(v2Path, c); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(v2Path)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Node.Tailnet.ListenAddr != c.Node.Tailnet.ListenAddr {
		t.Fatal("roundtrip unstable")
	}
}

func TestPlanV1ToV2(t *testing.T) {
	dir := t.TempDir()
	v1Path := filepath.Join(dir, "config.json")
	v1Config(t, v1Path)
	p, err := PlanV1ToV2(v1Path, filepath.Join(dir, "data"), 2222)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if p.TailnetListen != ":2222" {
		t.Fatalf("plan tailnet=%q", p.TailnetListen)
	}
}

func TestMigrateDeclinedDoesNotWrite(t *testing.T) {
	dir := t.TempDir()
	v1Path := filepath.Join(dir, "config.json")
	v2Path := filepath.Join(dir, "config-v2.json")
	v1Config(t, v1Path)
	_, err := MigrateV1ToV2(v1Path, v2Path, filepath.Join(dir, "data"), 2222, "https://hs.example.invalid",
		func(r *MigrationResult) bool { return false })
	if err != ErrMigrationDeclined {
		t.Fatalf("err=%v want ErrMigrationDeclined", err)
	}
	if _, statErr := os.Stat(v2Path); !os.IsNotExist(statErr) {
		t.Fatal("v2 written despite decline")
	}
}
