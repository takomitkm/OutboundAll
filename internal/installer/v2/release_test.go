package installer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func signedManifest(t *testing.T, url string, payload []byte) (ReleaseManifest, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	m := ReleaseManifest{
		URL: url, SHA256: hex.EncodeToString(sum[:]), Signer: hex.EncodeToString(pub),
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	m.Signature = hex.EncodeToString(ed25519.Sign(priv, []byte(m.canonical())))
	return m, priv
}

func TestValidateReleaseRejectsIncompleteManifest(t *testing.T) {
	payload := []byte("install-script")
	good, _ := signedManifest(t, "https://example.com/install.ps1", payload)
	now := time.Now()
	if err := ValidateRelease(good, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		mut  func(m ReleaseManifest) ReleaseManifest
	}{
		{"no-https", func(m ReleaseManifest) ReleaseManifest { m.URL = "http://example.com/install.ps1"; return m }},
		{"no-sha", func(m ReleaseManifest) ReleaseManifest { m.SHA256 = ""; return m }},
		{"no-signer", func(m ReleaseManifest) ReleaseManifest { m.Signer = ""; return m }},
		{"no-signature", func(m ReleaseManifest) ReleaseManifest { m.Signature = ""; return m }},
		{"no-expiry", func(m ReleaseManifest) ReleaseManifest { m.ExpiresAt = ""; return m }},
		{"expired", func(m ReleaseManifest) ReleaseManifest {
			m.ExpiresAt = now.Add(-time.Hour).UTC().Format(time.RFC3339)
			return m
		}},
	} {
		m := tc.mut(good)
		if err := ValidateRelease(m, now); err == nil {
			t.Errorf("%s: incomplete manifest accepted", tc.name)
		}
	}
}

func TestVerifyReleaseRejectsTamperAndWrongSigner(t *testing.T) {
	payload := []byte("exact-bytes-of-installer")
	good, _ := signedManifest(t, "https://example.com/install.ps1?token=abc", payload)
	now := time.Now()
	if err := VerifyRelease(good, payload, now); err != nil {
		t.Fatal(err)
	}
	badPayload := append([]byte(nil), payload...)
	badPayload[0] ^= 1
	if err := VerifyRelease(good, badPayload, now); err == nil {
		t.Fatal("tampered payload accepted")
	}
	wrongSig := good
	wrongSig.URL = "https://attacker.example.com/install.ps1?token=abc"
	if err := VerifyRelease(wrongSig, payload, now); err == nil {
		t.Fatal("URL swap under same signature accepted")
	}
	other, _ := signedManifest(t, good.URL, payload)
	wrongSigner := good
	wrongSigner.Signature = other.Signature
	if err := VerifyRelease(wrongSigner, payload, now); err == nil {
		t.Fatal("signature from another key accepted")
	}
	badHash := good
	badHash.SHA256 = strings.Repeat("0", 64)
	if err := VerifyRelease(badHash, payload, now); err == nil {
		t.Fatal("manifest with wrong digest accepted")
	}
}
