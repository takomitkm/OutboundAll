package installer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

type testReleaseSigner struct {
	pubHex  string
	priv    ed25519.PrivateKey
	message []byte
}

func (s *testReleaseSigner) PublicKeyHex() string { return s.pubHex }
func (s *testReleaseSigner) Sign(message []byte) ([]byte, error) {
	s.message = append([]byte(nil), message...)
	return ed25519.Sign(s.priv, message), nil
}

func TestSignReleaseWithSignerUsesCanonicalAndVerifies(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := &testReleaseSigner{pubHex: hex.EncodeToString(pub), priv: priv}
	payload := []byte("external-signer-payload")
	m, err := SignReleaseWithSigner("https://example.com/install.ps1", payload, signer, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	want := "https://example.com/install.ps1\n" + m.SHA256
	if string(signer.message) != want {
		t.Fatalf("signer received %q want %q", signer.message, want)
	}
	if err := VerifyRelease(m, payload, time.Now()); err != nil {
		t.Fatalf("external-signed manifest does not verify: %v", err)
	}
}

func TestSignReleaseWithSignerRejectsPubMismatch(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	signer := &testReleaseSigner{pubHex: hex.EncodeToString(otherPub), priv: priv}
	if _, err := SignReleaseWithSigner("https://example.com/install.ps1", []byte("p"), signer, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("signature from a different key was accepted")
	}
}

func TestExecSignerHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_EXEC_SIGNER") != "1" {
		return
	}
	mode := os.Getenv("EXEC_SIGNER_MODE")
	if mode == "fail" {
		os.Exit(7)
	}
	if mode == "hang" {
		time.Sleep(2 * time.Second)
	}
	if mode == "flood" {
		msg, err := io.ReadAll(os.Stdin)
		if err != nil {
			os.Exit(9)
		}
		seed, err := hex.DecodeString(os.Getenv("EXEC_SIGNER_SEED"))
		if err != nil || len(seed) != ed25519.SeedSize {
			os.Exit(8)
		}
		fmt.Print(hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg)))
		fmt.Print(strings.Repeat(" ", 8192))
		os.Exit(0)
	}
	seed, err := hex.DecodeString(os.Getenv("EXEC_SIGNER_SEED"))
	if err != nil || len(seed) != ed25519.SeedSize {
		os.Exit(8)
	}
	key := ed25519.NewKeyFromSeed(seed)
	msg, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(9)
	}
	if mode == "malformed" {
		fmt.Print("not-a-hex-signature")
		os.Exit(0)
	}
	if mode == "wrongkey" {
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		key = other
	}
	fmt.Print(hex.EncodeToString(ed25519.Sign(key, msg)))
	os.Exit(0)
}

func execSignerFixture(t *testing.T) (ExecSigner, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_EXEC_SIGNER", "1")
	t.Setenv("EXEC_SIGNER_SEED", hex.EncodeToString(priv.Seed()))
	return ExecSigner{
		Path:      os.Args[0],
		Args:      []string{"-test.run=TestExecSignerHelperProcess"},
		PubKeyHex: hex.EncodeToString(pub),
		Timeout:   5 * time.Second,
	}, pub
}

func TestExecSignerSignsCanonical(t *testing.T) {
	signer, pub := execSignerFixture(t)
	message := []byte("https://example.com/install.ps1\nabc123")
	sig, err := signer.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, message, sig) {
		t.Fatal("external signer signature does not verify")
	}
	m, err := SignReleaseWithSigner("https://example.com/install.ps1", []byte("payload"), signer, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if m.Signer != hex.EncodeToString(pub) {
		t.Fatalf("manifest signer=%s", m.Signer)
	}
}

func TestExecSignerFailureModes(t *testing.T) {
	signer, _ := execSignerFixture(t)
	for _, mode := range []string{"fail", "malformed", "wrongkey"} {
		t.Setenv("EXEC_SIGNER_MODE", mode)
		if _, err := signer.Sign([]byte("message")); err == nil {
			t.Errorf("%s: external signer failure accepted", mode)
		}
	}
	t.Setenv("EXEC_SIGNER_MODE", "hang")
	hang, _ := execSignerFixture(t)
	hang.Timeout = 300 * time.Millisecond
	if _, err := hang.Sign([]byte("message")); err == nil {
		t.Error("hanging external signer accepted")
	}
	t.Setenv("EXEC_SIGNER_MODE", "flood")
	flood, _ := execSignerFixture(t)
	flood.MaxOutputBytes = ed25519.SignatureSize * 2
	if _, err := flood.Sign([]byte("message")); err == nil {
		t.Fatal("oversized external signer output accepted")
	}
	if _, err := (ExecSigner{Path: os.Args[0], Args: []string{"-test.run=TestExecSignerHelperProcess"}, PubKeyHex: strings.Repeat("0", 64)}).Sign([]byte("m")); err == nil {
		t.Fatal("missing/wrong public pin accepted")
	}
}
