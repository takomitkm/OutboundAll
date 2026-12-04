package v2

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

func TestNewRejectsRelativeStateDir(t *testing.T) {
	c := cfgv2.Defaults()
	c.Tailnet.StateDir = "relative/state"
	if _, err := New(c); err == nil {
		t.Fatal("accepted relative state dir")
	}
}

func TestNewCreatesHardenedStateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tsnet-state")
	c := cfgv2.Defaults()
	c.Tailnet.StateDir = dir
	p, err := New(c)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	defer p.Close()
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("state dir missing: %v", err)
	}
}

func TestNotStartedBehavior(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	c := cfgv2.Defaults()
	c.Tailnet.StateDir = dir
	p, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Listen("tcp", ":2222"); err == nil {
		t.Fatal("Listen succeeded before start")
	}
	if _, err := p.LocalClient(); err == nil {
		t.Fatal("LocalClient succeeded before start")
	}
	if _, err := p.Status(context.Background()); err == nil {
		t.Fatal("Status succeeded before start")
	}
	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := p.Close(); err != nil { // idempotent
		t.Fatalf("second close: %v", err)
	}
}

func TestStartCanceledContext(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	c := cfgv2.Defaults()
	c.Tailnet.StateDir = dir
	p, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A canceled context must not produce a started provider.
	_ = p.Start(ctx, "") // control URL is invalid/unreachable; must fail fast or return
	if p.started {
		t.Fatal("provider started with canceled context")
	}
}

func TestIdentityFromWhoIsFailClosed(t *testing.T) {
	if _, err := identityFromWhoIs(nil); err == nil {
		t.Fatal("accepted nil WhoIs response")
	}
}

func TestVerifyIdentity(t *testing.T) {
	st := Status{StableID: "nodekey:abc"}
	if err := VerifyIdentity(st, identityv2.OutboundAllNodeIdentity{ID: "nodekey:abc"}); err != nil {
		t.Fatalf("matching identity rejected: %v", err)
	}
	err := VerifyIdentity(st, identityv2.OutboundAllNodeIdentity{ID: "nodekey:xyz"})
	if err == nil || !strings.Contains(err.Error(), "identity mismatch") {
		t.Fatalf("mismatched identity accepted: %v", err)
	}
}
