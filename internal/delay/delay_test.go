package delay

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "delay-store.json")
	s, err := NewStore()
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RegisterNode("node-1", pub); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.NodeIDs()) != 1 || got.NodeIDs()[0] != "node-1" {
		t.Fatalf("nodes = %v", got.NodeIDs())
	}
	gotPub, err := got.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	origPub, _ := s.PublicKey()
	if base64.StdEncoding.EncodeToString(gotPub) != base64.StdEncoding.EncodeToString(origPub) {
		t.Fatal("public key changed across round trip")
	}
}

func TestLoadStoreRejectsBadVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte(`{"version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(path); err == nil {
		t.Fatal("expected version error")
	}
}

func TestLoadStoreRejectsMissingKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nokey.json")
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(path); err == nil {
		t.Fatal("expected missing key error")
	}
}

func TestBuildMachineRegistersNodes(t *testing.T) {
	s, err := NewStore()
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RegisterNode("node-1", pub); err != nil {
		t.Fatal(err)
	}
	dm, err := s.BuildMachine(time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dm == nil {
		t.Fatal("nil delay machine")
	}
}
