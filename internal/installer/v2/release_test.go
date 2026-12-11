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

func TestVerifyReleaseWithTrustedSignersRotation(t *testing.T) {
	payload := []byte("rotation-payload")
	oldManifest, _ := signedManifest(t, "https://example.com/install.ps1", payload)
	newManifest, _ := signedManifest(t, "https://example.com/install.ps1", payload)
	otherManifest, _ := signedManifest(t, "https://example.com/install.ps1", payload)
	oldKey := oldManifest.Signer
	newKey := newManifest.Signer
	now := time.Now()

	for _, tc := range []struct {
		name     string
		manifest ReleaseManifest
		trusted  []string
		wantOK   bool
	}{
		{"old-only accepts old", oldManifest, []string{oldKey}, true},
		{"overlap accepts old", oldManifest, []string{oldKey, newKey}, true},
		{"overlap accepts new", newManifest, []string{oldKey, newKey}, true},
		{"new-only accepts new", newManifest, []string{newKey}, true},
		{"new-only rejects retired old", oldManifest, []string{newKey}, false},
		{"old-only rejects not-yet-trusted new", newManifest, []string{oldKey}, false},
		{"unknown signer rejected", otherManifest, []string{oldKey, newKey}, false},
		{"empty trust set rejected", oldManifest, nil, false},
		{"malformed key rejects whole set", oldManifest, []string{oldKey, "zz"}, false},
		{"duplicate key rejected", oldManifest, []string{oldKey, oldKey}, false},
		{"case/space normalized", oldManifest, []string{"  " + strings.ToUpper(oldKey) + "  "}, true},
	} {
		err := VerifyReleaseWithTrustedSigners(tc.manifest, payload, tc.trusted, now)
		if tc.wantOK && err != nil {
			t.Errorf("%s: rejected: %v", tc.name, err)
		}
		if !tc.wantOK && err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestVerifyReleaseManifestChecksSignatureWithoutPayload(t *testing.T) {
	payload := []byte("manifest-only")
	good, _ := signedManifest(t, "https://example.com/install.ps1", payload)
	now := time.Now()
	if err := VerifyReleaseManifest(good, []string{good.Signer}, now); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	swapped := good
	swapped.URL = "https://attacker.example.com/install.ps1"
	if err := VerifyReleaseManifest(swapped, []string{good.Signer}, now); err == nil {
		t.Fatal("URL swap accepted before payload fetch")
	}
	if err := VerifyReleaseManifest(good, []string{strings.Repeat("0", 64)}, now); err == nil {
		t.Fatal("wrong trusted signer accepted")
	}
	if err := VerifyReleaseManifest(good, nil, now); err == nil {
		t.Fatal("empty trust set accepted")
	}
}
