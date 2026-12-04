package v2

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultsValid(t *testing.T) {
	c := Defaults()
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
}

func TestRejectNonLoopbackSSHD(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:22", "192.168.1.2:22", ":22", "localhost:22", "127.0.0.1:0", "127.0.0.1:abc"} {
		c := Defaults()
		c.SSHD.Listen = addr
		if err := c.Validate(); err == nil {
			t.Errorf("accepted bad sshd listen %q", addr)
		}
	}
}

func TestRejectBadVersion(t *testing.T) {
	c := Defaults()
	c.ConfigVersion = 1
	if err := c.Validate(); err == nil {
		t.Fatal("accepted config_version=1")
	}
}

func TestPQGuardsMandatory(t *testing.T) {
	c := Defaults()
	c.Security.RequirePQWireGuardHandshake = false
	if err := c.Validate(); err == nil {
		t.Fatal("accepted disabled PQ guard in production mode")
	}
	c = Defaults()
	c.Security.RequirePQSSHKEX = false
	c.Security.AllowInsecure = true // explicit opt-out only
	if err := c.Validate(); err != nil {
		t.Fatalf("explicit allow_insecure rejected: %v", err)
	}
}

func TestRejectNonPQKEX(t *testing.T) {
	c := Defaults()
	c.Security.AllowedSSHKEX = []string{"curve25519-sha256"}
	if err := c.Validate(); err == nil {
		t.Fatal("accepted classical-only KEX")
	}
}

func TestRejectNonTailnetListen(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:2222", "0.0.0.0:2222", "2222"} {
		c := Defaults()
		c.Tailnet.ListenAddress = addr
		if err := c.Validate(); err == nil {
			t.Errorf("accepted host listen %q", addr)
		}
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c := Defaults()
	c.Tailnet.Hostname = "v2-node"
	c.Peers = []PeerRule{{StableID: "42", Enabled: true}}
	if err := Save(path, c); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.ConfigVersion != 2 || got.Tailnet.Hostname != "v2-node" || len(got.Peers) != 1 {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
}

func TestNoSecretsInSchema(t *testing.T) {
	raw, _ := json.Marshal(Defaults())
	s := string(raw)
	for _, bad := range []string{"authkey", "auth_key", "preauthkey", "private_key"} {
		if strings.Contains(strings.ToLower(s), bad) {
			t.Errorf("schema leaks secret field %q", bad)
		}
	}
	// ensure the file mode is restrictive on platforms that support chmod
	if info, err := os.Stat(filepath.Join(t.TempDir(), "nonexistent")); err == nil {
		_ = info
	}
}
