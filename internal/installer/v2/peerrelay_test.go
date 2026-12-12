package installer

import (
	"path/filepath"
	"testing"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
)

func TestApplyWritesPeerRelayConfig(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	p.TailnetControlURL = "https://headscale.example.com"
	p.PeerRelayPort = 40000
	p.PeerRelayStaticEndpoints = []string{"203.0.113.5:40000"}
	if _, err := ApplyWithOptions(p, ApplyOptions{
		Verify:    func() error { return nil },
		Autostart: func(string, string) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	cfg, err := configv2.Load(filepath.Join(p.DataDir, "config-v2.json"))
	if err != nil {
		t.Fatalf("installed config invalid: %v", err)
	}
	if cfg.Node.Tailnet.PeerRelayPort != 40000 {
		t.Fatalf("peer relay port = %d, want 40000", cfg.Node.Tailnet.PeerRelayPort)
	}
	if len(cfg.Node.Tailnet.PeerRelayStaticEndpoints) != 1 || cfg.Node.Tailnet.PeerRelayStaticEndpoints[0] != "203.0.113.5:40000" {
		t.Fatalf("static endpoints = %v", cfg.Node.Tailnet.PeerRelayStaticEndpoints)
	}
}

func TestApplyDefaultDisablesPeerRelay(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	p.TailnetControlURL = "https://headscale.example.com"
	if _, err := ApplyWithOptions(p, ApplyOptions{
		Verify:    func() error { return nil },
		Autostart: func(string, string) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	cfg, err := configv2.Load(filepath.Join(p.DataDir, "config-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Node.Tailnet.PeerRelayPort != 0 {
		t.Fatalf("fresh install enabled peer relay by default: %d", cfg.Node.Tailnet.PeerRelayPort)
	}
}
