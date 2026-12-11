package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/takomitkm/outboundall/internal/errs"
	installer "github.com/takomitkm/outboundall/internal/installer/v2"
)

func writeReleaseFixture(t *testing.T, url string, payload []byte) (manifestPath, payloadPath string, pub ed25519.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	m := installer.ReleaseManifest{
		URL: url, SHA256: hex.EncodeToString(sum[:]), Signer: hex.EncodeToString(pub),
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	m.Signature = hex.EncodeToString(ed25519.Sign(priv, []byte(url+"\n"+strings.ToLower(m.SHA256))))
	manifestPath = filepath.Join(dir, "manifest.json")
	payloadPath = filepath.Join(dir, "install.ps1")
	raw, _ := json.Marshal(m)
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payloadPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return manifestPath, payloadPath, pub
}

func TestReleaseVerifyCLIAcceptsTrustedRelease(t *testing.T) {
	payload := []byte("Write-Output RELEASE_PAYLOAD_OK")
	mp, pp, pub := writeReleaseFixture(t, "https://example.com/install.ps1", payload)
	if err := runV2ReleaseVerify([]string{
		"--manifest", mp, "--payload", pp,
		"--trusted-signer", hex.EncodeToString(pub),
		"--now", time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("trusted release rejected: %v", err)
	}
}

func TestReleaseVerifyCLIRejectsTamperedPayload(t *testing.T) {
	payload := []byte("Write-Output RELEASE_PAYLOAD_OK")
	mp, pp, pub := writeReleaseFixture(t, "https://example.com/install.ps1", payload)
	if err := os.WriteFile(pp, []byte("Write-Output TAMPERED"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runV2ReleaseVerify([]string{
		"--manifest", mp, "--payload", pp,
		"--trusted-signer", hex.EncodeToString(pub),
		"--now", time.Now().UTC().Format(time.RFC3339),
	}); err == nil {
		t.Fatal("tampered payload accepted")
	}
}

func TestReleaseVerifyCLIAcceptsSignerRotationOverlap(t *testing.T) {
	payload := []byte("Write-Output ROTATION_OK")
	oldManifest, oldPayload, oldPub := writeReleaseFixture(t, "https://example.com/install.ps1", payload)
	_, _, newPub := writeReleaseFixture(t, "https://example.com/install.ps1", payload)
	// The old manifest remains valid during the overlap window.
	if err := runV2ReleaseVerify([]string{
		"--manifest", oldManifest, "--payload", oldPayload,
		"--trusted-signer", hex.EncodeToString(oldPub),
		"--trusted-signer", hex.EncodeToString(newPub),
		"--now", time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("old signer rejected during overlap: %v", err)
	}
	// Comma-separated form of the same overlap window is equivalent.
	if err := runV2ReleaseVerify([]string{
		"--manifest", oldManifest, "--payload", oldPayload,
		"--trusted-signer", hex.EncodeToString(oldPub) + "," + hex.EncodeToString(newPub),
		"--now", time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("comma-separated overlap rejected: %v", err)
	}
	// Once the old key is retired, the old manifest must be refused.
	if err := runV2ReleaseVerify([]string{
		"--manifest", oldManifest, "--payload", oldPayload,
		"--trusted-signer", hex.EncodeToString(newPub),
		"--now", time.Now().UTC().Format(time.RFC3339),
	}); err == nil {
		t.Fatal("retired signer accepted after rotation")
	}
}

func TestReleaseSignCLIProducesVerifiableManifest(t *testing.T) {
	payload := []byte("Write-Output SIGNED_BY_CLI\n")
	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "payload.ps1")
	if err := os.WriteFile(payloadPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "release-key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if err := runV2ReleaseSign([]string{
		"--url", "https://example.com/install.ps1",
		"--payload", payloadPath,
		"--key", keyPath,
		"--expires", expires,
		"--out", manifestPath,
	}); err != nil {
		t.Fatalf("sign CLI failed: %v", err)
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var m installer.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if err := installer.VerifyRelease(m, payload, time.Now()); err != nil {
		t.Fatalf("manifest produced by sign CLI does not verify: %v", err)
	}
	if err := runV2ReleaseVerify([]string{
		"--manifest", manifestPath, "--payload", payloadPath,
		"--trusted-signer", m.Signer,
		"--now", time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("sign->verify CLI round trip failed: %v", err)
	}
}

func TestReleaseVerifyManifestCLIRejectsURLSwap(t *testing.T) {
	payload := []byte("Write-Output MANIFEST_ONLY\n")
	mp, _, pub := writeReleaseFixture(t, "https://example.com/install.ps1", payload)
	if err := runV2ReleaseVerifyManifest([]string{
		"--manifest", mp, "--trusted-signer", hex.EncodeToString(pub),
		"--now", time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	raw, err := os.ReadFile(mp)
	if err != nil {
		t.Fatal(err)
	}
	var m installer.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m.URL = "https://attacker.example.com/install.ps1"
	raw, _ = json.Marshal(m)
	if err := os.WriteFile(mp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runV2ReleaseVerifyManifest([]string{
		"--manifest", mp, "--trusted-signer", hex.EncodeToString(pub),
		"--now", time.Now().UTC().Format(time.RFC3339),
	}); err == nil {
		t.Fatal("URL swap accepted by manifest precheck")
	}
}

func TestCLIExecSignerHelper(t *testing.T) {
	if os.Getenv("GO_WANT_CLI_SIGNER") != "1" {
		return
	}
	seed, err := hex.DecodeString(os.Getenv("CLI_SIGNER_SEED"))
	if err != nil || len(seed) != ed25519.SeedSize {
		os.Exit(8)
	}
	key := ed25519.NewKeyFromSeed(seed)
	msg, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(9)
	}
	fmt.Print(hex.EncodeToString(ed25519.Sign(key, msg)))
	os.Exit(0)
}

func TestReleaseSignCLIRejectsSignerFlagAmbiguity(t *testing.T) {
	base := []string{
		"--url", "https://example.com/install.ps1",
		"--payload", "payload.ps1",
		"--expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	cases := [][]string{
		{"--key", "k.pem", "--signer-command", "sign", "--signer-pub", strings.Repeat("a", 64)},
		{},
		{"--signer-command", "sign"},
		{"--key", "k.pem", "--signer-pub", strings.Repeat("a", 64)},
		{"--key", "k.pem", "--signer-arg", "-x"},
	}
	for i, extra := range cases {
		args := append(append([]string{}, base...), extra...)
		if err := runV2ReleaseSign(args); err == nil || !errors.Is(err, errs.ErrUsage) {
			t.Errorf("case %d: want usage error, got %v", i, err)
		}
	}
}

func TestReleaseSignCLIExternalSigner(t *testing.T) {
	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "payload.ps1")
	payload := []byte("Write-Output EXTERNAL_SIGNER\n")
	if err := os.WriteFile(payloadPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_CLI_SIGNER", "1")
	t.Setenv("CLI_SIGNER_SEED", hex.EncodeToString(priv.Seed()))
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := runV2ReleaseSign([]string{
		"--url", "https://example.com/install.ps1",
		"--payload", payloadPath,
		"--signer-command", os.Args[0],
		"--signer-arg", "-test.run=TestCLIExecSignerHelper",
		"--signer-pub", hex.EncodeToString(pub),
		"--expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"--out", manifestPath,
	}); err != nil {
		t.Fatalf("external-signer CLI failed: %v", err)
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var m installer.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if err := installer.VerifyRelease(m, payload, time.Now()); err != nil {
		t.Fatalf("external-signed manifest does not verify: %v", err)
	}
}
