package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/takomitkm/outboundall/internal/delay"
	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
	controlv2 "github.com/takomitkm/outboundall/internal/transport/v2/control"
)

// TestV2DelayCLILifecycle exercises delay init -> register -> path-control
// through the real CLI entry points.
func TestV2DelayCLILifecycle(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "delay-store.json")

	if err := runV2Delay([]string{"init", "--store", store}); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := os.Stat(store); err != nil {
		t.Fatalf("store not created: %v", err)
	}
	// init must not overwrite an existing store.
	if err := runV2Delay([]string{"init", "--store", store}); err == nil {
		t.Fatal("expected refusal to overwrite an existing store")
	}

	npub, npriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(dir, "node.pub")
	if err := os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(npub)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runV2Delay([]string{"register", "--store", store, "--node", "node-1", "--pubkey-file", pubFile}); err != nil {
		t.Fatalf("register: %v", err)
	}

	// A signed report from the registered node must yield a signed decision.
	now := time.Now().UTC()
	report, err := tv2.NewReport("node-1", 1, now, time.Minute, []tv2.TierReport{
		{Tier: tv2.TierTailnet, Reachability: tv2.ReachUp,
			PQ: tv2.PQVerdict{Status: tv2.PQPass, Evidence: "kex: algorithm: mlkem768x25519-sha256"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Sign(npriv); err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}

	// path-control reads stdin and writes stdout; drive it through the same
	// handler the CLI uses.
	srv := &controlv2.Handler{Delay: mustMachine(t, store), TTL: time.Minute}
	var out strings.Builder
	if err := srv.Serve(strings.NewReader(string(line)+"\n"), &out); err != nil {
		t.Fatalf("serve: %v", err)
	}
	var resp controlv2.Response
	if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &resp); err != nil {
		t.Fatalf("response: %v: %q", err, out.String())
	}
	if resp.Error != "" {
		t.Fatalf("handler error: %s", resp.Error)
	}
	if resp.Decision == nil {
		t.Fatal("nil decision")
	}
	if resp.Decision.Selected != tv2.TierTailnet {
		t.Fatalf("selected %v", resp.Decision.Selected)
	}
}

func mustMachine(t *testing.T, store string) *tv2.DelayMachine {
	t.Helper()
	s, err := delay.LoadStore(store)
	if err != nil {
		t.Fatal(err)
	}
	dm, err := s.BuildMachine(time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	return dm
}
