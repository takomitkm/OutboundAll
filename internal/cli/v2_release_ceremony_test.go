package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	installer "github.com/takomitkm/outboundall/internal/installer/v2"
)

func TestReleaseCeremonyCLIRequiresFlags(t *testing.T) {
	base := []string{"--url", "https://example.com/install.ps1"}
	if err := runV2ReleaseCeremony(base); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("missing flags accepted: %v", err)
	}
	// A ceremony with no --trusted-signer would sign under an implicit trust
	// set. The guard must reject it before calling the external signer.
	full := []string{
		"--url", "https://example.com/install.ps1",
		"--payload", "payload.ps1",
		"--expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"--manifest-out", "manifest.json",
		"--audit-out", "audit.json",
		"--signer-command", "sign",
		"--signer-pub", strings.Repeat("a", 64),
	}
	if err := runV2ReleaseCeremony(full); err == nil || !strings.Contains(err.Error(), "--trusted-signer") {
		t.Fatalf("missing trust set accepted: %v", err)
	}
}

func TestReleaseCeremonyCLIRoundTrip(t *testing.T) {
	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "payload.ps1")
	payload := []byte("Write-Output CEREMONY\n")
	if err := os.WriteFile(payloadPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	auditPath := filepath.Join(dir, "audit.json")

	// Use the same fake external command as the --signer-command tests: this
	// test binary, re-entered as a helper via GO_WANT_CLI_SIGNER.
	pubHex, _, _, err := fakeSignerKeys(t)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--url", "https://releases.example.com/install.ps1",
		"--payload", payloadPath,
		"--expires", time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		"--manifest-out", manifestPath,
		"--audit-out", auditPath,
		"--signer-command", os.Args[0],
		"--signer-arg", "-test.run=TestCLIExecSignerHelper",
		"--signer-pub", pubHex,
		"--trusted-signer", pubHex,
	}
	if err := runV2ReleaseCeremony(args); err != nil {
		t.Fatalf("ceremony CLI failed: %v", err)
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var m installer.ReleaseManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		t.Fatal(err)
	}
	if err := installer.VerifyRelease(m, payload, time.Now()); err != nil {
		t.Fatalf("published manifest does not verify: %v", err)
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var audit installer.ReleaseCeremonyAudit
	if err := json.Unmarshal(auditBytes, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.ManifestSHA256 == "" || audit.PayloadSHA256 != m.SHA256 {
		t.Fatalf("audit mismatch: %+v", audit)
	}
	if strings.Contains(string(auditBytes), "PRIVATE") {
		t.Fatal("audit contains private marker")
	}
}

func TestReleaseCeremonyCLIRejectsRotationDrop(t *testing.T) {
	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "payload.ps1")
	if err := os.WriteFile(payloadPath, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	pubHex, _, otherPubHex, err := fakeSignerKeys(t)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--url", "https://releases.example.com/install.ps1",
		"--payload", payloadPath,
		"--expires", time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		"--manifest-out", filepath.Join(dir, "manifest.json"),
		"--audit-out", filepath.Join(dir, "audit.json"),
		"--signer-command", os.Args[0],
		"--signer-arg", "-test.run=TestCLIExecSignerHelper",
		"--signer-pub", pubHex,
		"--trusted-signer", pubHex,
		"--next-trusted-signer", otherPubHex,
	}
	if err := runV2ReleaseCeremony(args); err == nil || !strings.Contains(err.Error(), "rotation") {
		t.Fatalf("rotation drop accepted: %v", err)
	}
}

func fakeSignerKeys(t *testing.T) (pubHex string, privSeed string, otherPubHex string, err error) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	seed := hex.EncodeToString(priv.Seed())
	t.Setenv("GO_WANT_CLI_SIGNER", "1")
	t.Setenv("CLI_SIGNER_SEED", seed)
	return hex.EncodeToString(pub), seed, hex.EncodeToString(other), nil
}
