package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	installer "github.com/takomitkm/outboundall/internal/installer/v2"
)

func bootstrapManifest(t *testing.T, url string, payload []byte) installer.ReleaseManifest {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	m := installer.ReleaseManifest{
		URL: url, SHA256: hex.EncodeToString(sum[:]), Signer: hex.EncodeToString(pub),
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	// canonical() is unexported; sign the documented URL+"\n"+digest form.
	msg := m.URL + "\n" + hex.EncodeToString(sum[:])
	m.Signature = hex.EncodeToString(ed25519.Sign(priv, []byte(msg)))
	return m
}

type fetchFunc func(url string) ([]byte, error)

func (f fetchFunc) Fetch(url string) ([]byte, error) { return f(url) }

func TestBootstrapInstallRejectsBeforeFetchWhenManifestInvalid(t *testing.T) {
	fetched := false
	applied := false
	m := installer.ReleaseManifest{URL: "http://insecure/install.ps1"} // invalid
	err := runBootstrapInstall(bootstrapDeps{
		fetch: fetchFunc(func(string) ([]byte, error) { fetched = true; return nil, nil }),
		apply: func([]byte) error { applied = true; return nil },
	}, m, time.Now())
	if err == nil {
		t.Fatal("invalid manifest accepted")
	}
	if fetched || applied {
		t.Fatalf("side effects before validation: fetched=%v applied=%v", fetched, applied)
	}
}

func TestBootstrapInstallRejectsTamperedPayload(t *testing.T) {
	payload := []byte("installer-script")
	m := bootstrapManifest(t, "https://example.com/install.ps1", payload)
	applied := false
	tampered := append([]byte(nil), payload...)
	tampered[0] ^= 1
	err := runBootstrapInstall(bootstrapDeps{
		fetch: fetchFunc(func(string) ([]byte, error) { return tampered, nil }),
		apply: func([]byte) error { applied = true; return nil },
	}, m, time.Now())
	if err == nil {
		t.Fatal("tampered payload accepted")
	}
	if applied {
		t.Fatal("tampered payload was executed")
	}
}

func TestBootstrapInstallAppliesVerifiedPayload(t *testing.T) {
	payload := []byte("installer-script")
	m := bootstrapManifest(t, "https://example.com/install.ps1", payload)
	var got []byte
	if err := runBootstrapInstall(bootstrapDeps{
		fetch: fetchFunc(func(string) ([]byte, error) { return payload, nil }),
		apply: func(p []byte) error { got = p; return nil },
	}, m, time.Now()); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("apply got wrong bytes: %q", got)
	}
}
