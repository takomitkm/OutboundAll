package nodebuild

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"

	canonical "github.com/takomitkm/outboundall/internal/configv2"
	sshpolicy "github.com/takomitkm/outboundall/internal/sshpolicy/v2"
)

func keyPairs(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	_, npriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dpub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(npriv), dpub
}

func testConfig(t *testing.T, delayPub ed25519.PublicKey) *canonical.Config {
	t.Helper()
	c := canonical.Defaults(t.TempDir())
	c.Node.Mode = "persistent"
	c.Node.Transport.DelayAddr = "relay@delay.example.invalid:2222"
	c.Node.Transport.DelayIdentity = base64.StdEncoding.EncodeToString(delayPub)
	c.Node.Transport.NodeIdentity = "node-1"
	return c
}

func TestBuildRunnerRejectsNonPQSSH(t *testing.T) {
	_, dpub := keyPairs(t)
	cfg := testConfig(t, dpub)
	privB64, _ := keyPairs(t)
	in := Inputs{
		ReportKeyB64: privB64,
		DelayKeyB64:  base64.StdEncoding.EncodeToString(dpub),
		SSHExe:       "any",
		IdentityKey:  "/k",
		KnownHosts:   "/kh",
	}
	reject := func(string) ([]string, error) { return nil, sshpolicy.ErrNoPQKEX }
	if _, err := buildRunner(cfg, in, reject); !errors.Is(err, sshpolicy.ErrNoPQKEX) {
		t.Fatalf("expected ErrNoPQKEX, got %v", err)
	}
}

func TestBuildRunnerAcceptsPQSSH(t *testing.T) {
	_, dpub := keyPairs(t)
	cfg := testConfig(t, dpub)
	privB64, _ := keyPairs(t)
	in := Inputs{
		ReportKeyB64: privB64,
		DelayKeyB64:  base64.StdEncoding.EncodeToString(dpub),
		SSHExe:       "any",
		IdentityKey:  "/k",
		KnownHosts:   "/kh",
	}
	accept := func(string) ([]string, error) { return []string{"mlkem768x25519-sha256"}, nil }
	runner, err := buildRunner(cfg, in, accept)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if runner == nil {
		t.Fatal("nil runner")
	}
	if _, _, err := runner.ActiveTier(); err == nil {
		t.Fatal("expected no active tier before first cycle")
	}
}

func TestBuildRunnerRequiresMaterial(t *testing.T) {
	_, dpub := keyPairs(t)
	cfg := testConfig(t, dpub)
	in := Inputs{}
	if _, err := BuildRunner(cfg, in); !errors.Is(err, ErrNoReportKey) {
		t.Fatalf("expected ErrNoReportKey, got %v", err)
	}
	privB64, _ := keyPairs(t)
	in.ReportKeyB64 = privB64
	if _, err := BuildRunner(cfg, in); !errors.Is(err, ErrNoDelayKey) {
		t.Fatalf("expected ErrNoDelayKey, got %v", err)
	}
}

func TestSplitDelayAddr(t *testing.T) {
	for _, tc := range []struct{ in, host, port string }{
		{"relay@delay:2222", "relay@delay", "2222"},
		{"relay@delay", "relay@delay", "22"},
	} {
		h, p, err := splitDelayAddr(tc.in)
		if err != nil || h != tc.host || p != tc.port {
			t.Fatalf("split(%q) = %q,%q,%v", tc.in, h, p, err)
		}
	}
}
