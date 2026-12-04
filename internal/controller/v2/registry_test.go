package v2

import (
	"path/filepath"
	"testing"
)

func TestRegistryValidate(t *testing.T) {
	r := &Registry{ConfigVersion: RegistryVersion, Machines: map[string]Machine{
		"n1": {Anchors: []Anchor{{
			NodeID: "id1", TailnetTarget: "node.tspoc.local", TailnetPort: 2222,
			OSUser: "outboundall", HostKeyFP: "SHA256:abc", ExpectedPeerID: "42",
			AllowedKEX: []string{"mlkem768x25519-sha256"},
		}}},
	}}
	if err := r.Validate(); err != nil {
		t.Fatalf("valid registry rejected: %v", err)
	}
	a, err := r.SelectAnchor("n1")
	if err != nil {
		t.Fatal(err)
	}
	target, err := a.SSHTarget()
	if err != nil || target != "node.tspoc.local:2222" {
		t.Fatalf("target=%q err=%v", target, err)
	}
}

func TestRejectMissingHostKeyPin(t *testing.T) {
	r := &Registry{ConfigVersion: RegistryVersion, Machines: map[string]Machine{
		"n1": {Anchors: []Anchor{{TailnetTarget: "x", TailnetPort: 2222}}},
	}}
	if err := r.Validate(); err == nil {
		t.Fatal("accepted missing host key pin")
	}
}

func TestRejectClassicalKEX(t *testing.T) {
	r := &Registry{ConfigVersion: RegistryVersion, Machines: map[string]Machine{
		"n1": {Anchors: []Anchor{{TailnetTarget: "x", TailnetPort: 2222, HostKeyFP: "SHA256:a", ExpectedPeerID: "1", AllowedKEX: []string{"curve25519-sha256"}}}},
	}}
	if err := r.Validate(); err == nil {
		t.Fatal("accepted classical KEX")
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "machines-v2.json")
	r := &Registry{ConfigVersion: RegistryVersion, Machines: map[string]Machine{
		"n1": {Anchors: []Anchor{{TailnetTarget: "x", TailnetPort: 2222, HostKeyFP: "SHA256:a", ExpectedPeerID: "1"}}},
	}}
	if err := Save(path, r); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || got.Machines["n1"].Anchors[0].TailnetPort != 2222 {
		t.Fatalf("roundtrip: %v %+v", err, got)
	}
}
