package installer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignReleaseProducesVerifiableManifest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("Write-Output SIGNED_PAYLOAD\n")
	expires := time.Now().Add(time.Hour)
	m, err := SignRelease("https://example.com/install.ps1?token=abc", payload, priv, expires)
	if err != nil {
		t.Fatal(err)
	}
	if m.Signer != hex.EncodeToString(pub) {
		t.Fatalf("signer=%s want %s", m.Signer, hex.EncodeToString(pub))
	}
	if err := VerifyRelease(m, payload, time.Now()); err != nil {
		t.Fatalf("signed manifest does not verify: %v", err)
	}
	if err := VerifyReleaseWithTrustedSigners(m, payload, []string{m.Signer}, time.Now()); err != nil {
		t.Fatalf("signed manifest does not verify against its pinned signer: %v", err)
	}
}

func TestSignReleaseRejectsBadInputs(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("payload")
	if _, err := SignRelease("http://example.com/install.ps1", payload, priv, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("HTTP release URL accepted")
	}
	if _, err := SignRelease("https://example.com/install.ps1", payload, nil, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("nil private key accepted")
	}
	if _, err := SignRelease("https://example.com/install.ps1", payload, priv, time.Now().Add(-time.Minute)); err == nil {
		t.Fatal("expired manifest signed")
	}
}

func TestLoadEd25519PrivateKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(dir, "key.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadEd25519PrivateKey(pemPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Public().(ed25519.PublicKey).Equal(priv.Public()) {
		t.Fatal("PEM key mismatch")
	}

	seedPath := filepath.Join(dir, "seed.hex")
	if err := os.WriteFile(seedPath, []byte(hex.EncodeToString(priv.Seed())), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadEd25519PrivateKey(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Public().(ed25519.PublicKey).Equal(priv.Public()) {
		t.Fatal("seed key mismatch")
	}

	badPath := filepath.Join(dir, "bad")
	if err := os.WriteFile(badPath, []byte("not-a-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519PrivateKey(badPath); err == nil || !strings.Contains(err.Error(), "neither PEM nor hex") {
		t.Fatalf("bad key accepted: %v", err)
	}
}
