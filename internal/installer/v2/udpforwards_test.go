package installer

import (
	"path/filepath"
	"testing"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
)

func TestApplyWritesUDPForwardsConfig(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	p.TailnetControlURL = "https://headscale.example.com"
	want := []configv2.UDPForward{{ListenPort: 9000, Target: "127.0.0.1:9001"}}
	p.UDPForwards = want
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
	if len(cfg.Node.UDPForwards) != 1 || cfg.Node.UDPForwards[0] != want[0] {
		t.Fatalf("udp_forwards = %+v, want %+v", cfg.Node.UDPForwards, want)
	}
}

func TestApplyDefaultDisablesUDPForwards(t *testing.T) {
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
	if len(cfg.Node.UDPForwards) != 0 {
		t.Fatalf("fresh install enabled udp forwards by default: %+v", cfg.Node.UDPForwards)
	}
}
