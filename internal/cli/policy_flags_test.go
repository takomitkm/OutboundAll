package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPolicyPublicKey(t *testing.T) {
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "policy.pub")
	if err := os.WriteFile(good, []byte(hex.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadPolicyPublicKey(good)
	if err != nil || len(got) != ed25519.PublicKeySize {
		t.Fatalf("good key rejected: %v", err)
	}
	bad := filepath.Join(dir, "bad.pub")
	if err := os.WriteFile(bad, []byte("not-a-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPolicyPublicKey(bad); err == nil || !strings.Contains(err.Error(), "policy key") {
		t.Fatalf("bad key accepted: %v", err)
	}
}

// A configured but invalid/empty Control policy key env refuses to start.
func TestControlServeRejectsBadPolicyKeyEnv(t *testing.T) {
	os.Setenv("OUTBOUNDALL_TEST_API_KEY", "dummy")
	os.Unsetenv("OUTBOUNDALL_TEST_POLICY_KEY")
	err := runV2ControlServe([]string{
		"--listen", "127.0.0.1:18443",
		"--store", "/tmp/does-not-matter/control.json",
		"--headscale-url", "https://hs.example.com",
		"--api-key-env", "OUTBOUNDALL_TEST_API_KEY",
		"--tls-cert", "/tmp/none.pem",
		"--tls-key", "/tmp/none.key",
		"--policy-key-env", "OUTBOUNDALL_TEST_POLICY_KEY",
	})
	if err == nil || !strings.Contains(err.Error(), "policy key") {
		t.Fatalf("empty policy key env accepted: %v", err)
	}
}
