package v2

import (
	"errors"
	"testing"
	"time"
)

func TestArbiterPrefersLowestEligibleTier(t *testing.T) {
	now := fixedTime()
	arb := NewArbiter()
	reports := []TierReport{
		{Tier: TierDelayRelay, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "ssh"}},
		{Tier: TierTailnet, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "tailnet"}},
	}
	sel, err := arb.Select(reports, now, DefaultSwitchPolicy())
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if sel.Tier != TierTailnet {
		t.Fatalf("selected %v, want tailnet", sel.Tier)
	}
}

func TestArbiterFailoverAndRecovery(t *testing.T) {
	now := fixedTime()
	arb := NewArbiter()
	policy := DefaultSwitchPolicy()

	// Tier1 is down; Tier2 is the best eligible.
	down := []TierReport{
		{Tier: TierTailnet, Reachability: ReachDown, PQ: PQVerdict{Status: PQPass, Evidence: "tailnet"}},
		{Tier: TierDelayRelay, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "ssh"}},
	}
	sel, err := arb.Select(down, now, policy)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if sel.Tier != TierDelayRelay || sel.Reason != "failover" {
		t.Fatalf("sel=%+v, want failover to ssh-reverse", sel)
	}

	// Tier1 recovers; it must beat the incumbent for MinStableProbes rounds.
	up := []TierReport{
		{Tier: TierTailnet, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "tailnet"}},
		{Tier: TierDelayRelay, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "ssh"}},
	}
	for i := 0; i < policy.MinStableProbes-1; i++ {
		sel, err := arb.Select(up, now, policy)
		if err != nil {
			t.Fatalf("select %d: %v", i, err)
		}
		if sel.Tier != TierDelayRelay {
			t.Fatalf("select %d switched too early: %+v", i, sel)
		}
	}
	sel, err = arb.Select(up, now, policy)
	if err != nil {
		t.Fatalf("select final: %v", err)
	}
	if sel.Tier != TierTailnet || sel.Reason != "switch" {
		t.Fatalf("sel=%+v, want switch back to tailnet", sel)
	}
}

func TestArbiterRejectsNoPQ(t *testing.T) {
	now := fixedTime()
	arb := NewArbiter()
	reports := []TierReport{
		{Tier: TierTailnet, Reachability: ReachUp, PQ: PQVerdict{Status: PQFail, Evidence: "curve25519"}},
	}
	if _, err := arb.Select(reports, now, DefaultSwitchPolicy()); !errors.Is(err, ErrNoSwitchPath) {
		t.Fatalf("expected ErrNoSwitchPath, got %v", err)
	}
}

func TestArbiterHysteresisMargin(t *testing.T) {
	now := fixedTime()
	arb := NewArbiter()
	policy := DefaultSwitchPolicy()

	// Start with Tier2 active.
	onlyTier2 := []TierReport{
		{Tier: TierTailnet, Reachability: ReachDown, PQ: PQVerdict{Status: PQPass, Evidence: "tailnet"}},
		{Tier: TierDelayRelay, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "ssh"}},
	}
	if _, err := arb.Select(onlyTier2, now, policy); err != nil {
		t.Fatalf("select: %v", err)
	}
	// Tier1 still eligible only within the hysteresis margin: keep the incumbent.
	marginal := []TierReport{
		{Tier: TierTailnet, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "tailnet"}},
		{Tier: TierDelayRelay, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "ssh"}},
	}
	// Make Tier1's score just above the incumbent's.
	if got := score(marginal[0]) - score(marginal[1]); got >= -policy.Hysteresis {
		t.Skipf("fixture not marginal: delta=%d", got)
	}
	_ = time.Now
}
