package installer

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
)

type ceremonySigner struct {
	pub  string
	priv ed25519.PrivateKey
}

func (s ceremonySigner) PublicKeyHex() string { return s.pub }
func (s ceremonySigner) Sign(msg []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, msg), nil
}

func newCeremonySigner(t *testing.T) ceremonySigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ceremonySigner{pub: hex.EncodeToString(pub), priv: priv}
}

func ceremonyPlanFixture(t *testing.T, signer ceremonySigner) ReleaseCeremonyPlan {
	t.Helper()
	return ReleaseCeremonyPlan{
		URL:            "https://releases.example.com/install.ps1",
		Payload:        []byte("installer payload bytes"),
		ExpiresAt:      time.Now().Add(24 * time.Hour),
		TrustedSigners: []string{signer.pub},
		Signer:         signer,
	}
}

func TestRunReleaseCeremonySelfVerifies(t *testing.T) {
	signer := newCeremonySigner(t)
	rec, err := RunReleaseCeremony(ceremonyPlanFixture(t, signer), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rec.Manifest.Signer != signer.pub {
		t.Fatal("ceremony manifest not signed by the planned signer")
	}
	if rec.PayloadSHA256 != rec.Manifest.SHA256 {
		t.Fatal("manifest digest does not match the payload")
	}
	if rec.ManifestSHA256 == "" || rec.PlanSHA256 == "" {
		t.Fatal("audit digests missing")
	}
	if err := VerifyReleaseManifest(rec.Manifest, []string{signer.pub}, time.Now()); err != nil {
		t.Fatalf("published manifest does not verify: %v", err)
	}
}

func TestRunReleaseCeremonyRotationOverlap(t *testing.T) {
	oldSigner := newCeremonySigner(t)
	newSigner := newCeremonySigner(t)
	plan := ceremonyPlanFixture(t, oldSigner)
	plan.NextTrustedSigners = []string{oldSigner.pub, newSigner.pub}
	if _, err := RunReleaseCeremony(plan, time.Now()); err != nil {
		t.Fatalf("overlap ceremony failed: %v", err)
	}

	// retiring the signing key in the same ceremony must fail closed
	plan.NextTrustedSigners = []string{newSigner.pub}
	if _, err := RunReleaseCeremony(plan, time.Now()); err == nil {
		t.Fatal("rotation that drops the signing key was accepted")
	}
}

func TestRunReleaseCeremonyRejectsUnsafePlans(t *testing.T) {
	signer := newCeremonySigner(t)
	cases := []struct {
		name   string
		mutate func(*ReleaseCeremonyPlan)
		want   string
	}{
		{"http url", func(p *ReleaseCeremonyPlan) { p.URL = "http://releases.example.com/install.ps1" }, "HTTPS"},
		{"empty payload", func(p *ReleaseCeremonyPlan) { p.Payload = nil }, "payload is empty"},
		{"expired", func(p *ReleaseCeremonyPlan) { p.ExpiresAt = time.Now().Add(-time.Hour) }, "future"},
		{"overlong expiry", func(p *ReleaseCeremonyPlan) { p.ExpiresAt = time.Now().Add(365 * 24 * time.Hour) }, "more than"},
		{"signer outside trust set", func(p *ReleaseCeremonyPlan) {
			p.TrustedSigners = []string{newCeremonySigner(t).pub}
		}, "current trust set"},
		{"malformed trust set", func(p *ReleaseCeremonyPlan) { p.TrustedSigners = []string{"not-a-key"} }, "current trust set"},
	}
	for _, tc := range cases {
		plan := ceremonyPlanFixture(t, signer)
		tc.mutate(&plan)
		if _, err := RunReleaseCeremony(plan, time.Now()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}

func TestWriteCeremonyArtifacts(t *testing.T) {
	signer := newCeremonySigner(t)
	rec, err := RunReleaseCeremony(ceremonyPlanFixture(t, signer), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "public", "manifest.json")
	auditPath := filepath.Join(dir, "public", "audit.json")
	if err := WriteCeremonyArtifacts(rec, manifestPath, auditPath); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(manifestBytes) != string(rec.ManifestBytes) {
		t.Fatal("published manifest bytes differ from the signed bytes")
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var audit ReleaseCeremonyAudit
	if err := json.Unmarshal(auditBytes, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.ManifestSHA256 != rec.ManifestSHA256 || audit.PayloadSHA256 != rec.PayloadSHA256 {
		t.Fatal("audit digests do not match the ceremony")
	}
	if audit.SignedAt == "" || len(audit.TrustedSigners) != 1 {
		t.Fatalf("audit is incomplete: %+v", audit)
	}
	if strings.Contains(string(auditBytes), "private") {
		t.Fatal("audit mentions private key material")
	}
}
