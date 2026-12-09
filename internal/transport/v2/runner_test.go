package v2

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

type fakeProber struct {
	tier Tier
	rep  TierReport
	err  error
}

func (f *fakeProber) Tier() Tier { return f.tier }

func (f *fakeProber) Probe(context.Context) TierReport {
	if f.err != nil {
		return TierReport{Tier: f.tier, Reachability: ReachDown, PQ: PQVerdict{Status: PQUnverified}}
	}
	return f.rep
}

type fakeChannel struct {
	delay    *DelayMachine
	nodePub  ed25519.PublicKey
	requests int
	fail     error
}

func (c *fakeChannel) Submit(ctx context.Context, r PathReport) (PathDecision, error) {
	c.requests++
	if c.fail != nil {
		return PathDecision{}, c.fail
	}
	if err := c.delay.SubmitReport(r); err != nil {
		return PathDecision{}, err
	}
	return c.delay.Decide(r.NodeID, "test", time.Minute)
}

func newTestRunner(t *testing.T, probes []Prober) (*Runner, *fakeChannel) {
	t.Helper()
	npub, npriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dpub, dpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dm, err := NewDelayMachine(dpriv, time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dm.RegisterNode("node-1", npub); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager("node-1", dpub)
	if err != nil {
		t.Fatal(err)
	}
	ch := &fakeChannel{delay: dm}
	runner, err := NewRunner(RunnerConfig{
		NodeID:    "node-1",
		ReportKey: npriv,
		Probes:    probes,
		Channel:   ch,
		Manager:   mgr,
		ReportTTL: time.Minute,
		Interval:  time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return runner, ch
}

func TestRunnerCycleAppliesDecision(t *testing.T) {
	runner, ch := newTestRunner(t, []Prober{
		&fakeProber{tier: TierTailnet, rep: TierReport{
			Tier: TierTailnet, Reachability: ReachUp,
			PQ: PQVerdict{Status: PQPass, Evidence: "wg hybrid both ends"}}},
	})
	d, err := runner.Cycle(context.Background())
	if err != nil {
		t.Fatalf("cycle: %v", err)
	}
	if d.Selected != TierTailnet {
		t.Fatalf("selected %v", d.Selected)
	}
	tier, _, err := runner.ActiveTier()
	if err != nil {
		t.Fatalf("active tier: %v", err)
	}
	if tier != TierTailnet {
		t.Fatalf("active %v", tier)
	}
	if ch.requests != 1 {
		t.Fatalf("requests = %d", ch.requests)
	}
}

func TestRunnerFailsClosedWithoutPQ(t *testing.T) {
	runner, _ := newTestRunner(t, []Prober{
		&fakeProber{tier: TierTailnet, rep: TierReport{
			Tier: TierTailnet, Reachability: ReachUp,
			PQ: PQVerdict{Status: PQFail, Evidence: "curve25519"}}},
	})
	if _, err := runner.Cycle(context.Background()); !errors.Is(err, ErrNoSwitchPath) {
		t.Fatalf("expected no switch path, got %v", err)
	}
	if _, _, err := runner.ActiveTier(); !errors.Is(err, ErrNoPath) {
		t.Fatalf("expected ErrNoPath, got %v", err)
	}
}

func TestRunnerRequiresConfig(t *testing.T) {
	if _, err := NewRunner(RunnerConfig{}); err == nil {
		t.Fatal("expected error for empty config")
	}
	if _, err := NewRunner(RunnerConfig{NodeID: "n"}); !errors.Is(err, ErrNoReportKey) {
		t.Fatalf("expected ErrNoReportKey, got %v", err)
	}
}

func TestRunnerSwitchLoopChangesTier(t *testing.T) {
	tailnet := &fakeProber{tier: TierTailnet, rep: TierReport{
		Tier: TierTailnet, Reachability: ReachDown, PQ: PQVerdict{Status: PQUnverified}}}
	relay := &fakeProber{tier: TierSSHReverse, rep: TierReport{
		Tier: TierSSHReverse, Reachability: ReachUp,
		PQ: PQVerdict{Status: PQPass, Evidence: "ssh kex pq"}}}
	runner, _ := newTestRunner(t, []Prober{tailnet, relay})
	d, err := runner.Cycle(context.Background())
	if err != nil {
		t.Fatalf("cycle: %v", err)
	}
	if d.Selected != TierSSHReverse {
		t.Fatalf("selected %v", d.Selected)
	}
	// Tier1 recovers; after the stability window the runner switches back.
	tailnet.rep = TierReport{
		Tier: TierTailnet, Reachability: ReachUp,
		PQ: PQVerdict{Status: PQPass, Evidence: "wg hybrid both ends"}}
	for i := 0; i < 4; i++ {
		if _, err := runner.Cycle(context.Background()); err != nil {
			t.Fatalf("cycle %d: %v", i, err)
		}
	}
	tier, _, err := runner.ActiveTier()
	if err != nil {
		t.Fatalf("active tier: %v", err)
	}
	if tier != TierTailnet {
		t.Fatalf("expected switch back to tailnet, got %v", tier)
	}
}
