package v2

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrNoSwitchPath = errors.New("transport: no eligible switch path")
	ErrSwitchClosed = errors.New("transport: switch arbiter closed")
)

// SwitchPolicy configures the free-switching state machine. It is deliberately
// stricter than a pure latency race: all tiers must pass the same PQ and
// reachability gate before they can win.
type SwitchPolicy struct {
	RequirePQ       bool
	MaxAge          time.Duration // last_success freshness; 0 disables
	Hysteresis      int           // score margin the challenger must beat the incumbent by
	MinStableProbes int           // consecutive wins required while the incumbent is healthy
}

// DefaultSwitchPolicy returns the production-safe free-switch policy.
func DefaultSwitchPolicy() SwitchPolicy {
	return SwitchPolicy{
		RequirePQ:       true,
		MaxAge:          0, // freshness enforced by report.CheckFreshness; arbiter MaxAge is optional
		Hysteresis:      50,
		MinStableProbes: 3,
	}
}

// Selection is the arbiter's output. Score is lower-is-better and is reported
// for observability so status/audit can explain a switch.
type Selection struct {
	Tier   Tier
	Score  int
	Reason string
}

// Arbiter is a small state machine that allows the three tiers to switch
// freely, with hysteresis so a slow or flapping tier cannot steal the active
// path. Failure of the active tier fails over immediately; recovery is sticky.
type Arbiter struct {
	mu        sync.Mutex
	active    Tier
	hasActive bool
	wins      map[Tier]int // consecutive wins over the incumbent
	closed    bool
}

// NewArbiter creates an open arbiter with no active tier.
func NewArbiter() *Arbiter {
	return &Arbiter{wins: map[Tier]int{}}
}

// ArbiterState is the serializable form of an arbiter's switching state.
type ArbiterState struct {
	Active    Tier        `json:"active"`
	HasActive bool        `json:"has_active"`
	Wins      map[int]int `json:"wins"`
}

// Snapshot returns the current switching state for persistence.
func (a *Arbiter) Snapshot() ArbiterState {
	a.mu.Lock()
	defer a.mu.Unlock()
	wins := make(map[int]int, len(a.wins))
	for t, n := range a.wins {
		wins[int(t)] = n
	}
	return ArbiterState{Active: a.active, HasActive: a.hasActive, Wins: wins}
}

// Restore replaces the switching state from a persisted snapshot.
func (a *Arbiter) Restore(s ArbiterState) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.active = s.Active
	a.hasActive = s.HasActive
	a.wins = map[Tier]int{}
	for k, v := range s.Wins {
		a.wins[Tier(k)] = v
	}
}

// Active returns the current active tier, if any.
func (a *Arbiter) Active() (Tier, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.active, a.hasActive
}

// Close makes the arbiter reject further selections.
func (a *Arbiter) Close() {
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
}

// Select chooses the active tier from the reported per-tier health. It returns
// a selection and, when the selected tier differs from the incumbent, a switch
// reason. It never returns a tier that fails PQ or reachability.
func (a *Arbiter) Select(reports []TierReport, now time.Time, policy SwitchPolicy) (Selection, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return Selection{}, ErrSwitchClosed
	}

	eligible := make([]TierReport, 0, len(reports))
	for _, r := range reports {
		if !switchEligible(r, now, policy) {
			continue
		}
		eligible = append(eligible, r)
	}
	if len(eligible) == 0 {
		a.hasActive = false
		a.wins = map[Tier]int{}
		return Selection{}, ErrNoSwitchPath
	}

	best, bestScore := bestEligible(eligible, 0)
	incumbent, hasIncumbent := findTier(eligible, a.active)
	if !hasIncumbent {
		// Failover: the active tier is gone. Take the best immediately.
		a.active = best.Tier
		a.hasActive = true
		a.wins = map[Tier]int{}
		return Selection{Tier: best.Tier, Score: bestScore, Reason: "failover"}, nil
	}

	if best.Tier == a.active {
		a.wins = map[Tier]int{}
		return Selection{Tier: a.active, Score: bestScore, Reason: "stable"}, nil
	}

	// Incumbent advantage: the challenger must beat the incumbent's score by
	// the hysteresis margin.
	activeScore := score(incumbent)
	if bestScore >= activeScore-policy.Hysteresis {
		a.wins = map[Tier]int{}
		return Selection{Tier: a.active, Score: activeScore, Reason: "hysteresis"}, nil
	}

	a.wins[best.Tier]++
	if a.wins[best.Tier] < policy.MinStableProbes {
		return Selection{Tier: a.active, Score: activeScore, Reason: fmt.Sprintf("probe %d/%d", a.wins[best.Tier], policy.MinStableProbes)}, nil
	}

	a.active = best.Tier
	a.hasActive = true
	a.wins = map[Tier]int{}
	return Selection{Tier: best.Tier, Score: bestScore, Reason: "switch"}, nil
}

func switchEligible(r TierReport, now time.Time, policy SwitchPolicy) bool {
	if r.Tier.Valid() == false || r.Reachability != ReachUp {
		return false
	}
	if policy.RequirePQ && (r.PQ.Status != PQPass || r.PQ.Evidence == "") {
		return false
	}
	if policy.MaxAge > 0 {
		if r.LastSuccess == "" {
			return false
		}
		t, err := time.Parse(time.RFC3339, r.LastSuccess)
		if err != nil || now.Sub(t) > policy.MaxAge {
			return false
		}
	}
	return true
}

func bestEligible(eligible []TierReport, incumbentPenalty int) (TierReport, int) {
	var best TierReport
	bestScore := 0
	for i, r := range eligible {
		s := score(r)
		if i == 0 || s < bestScore {
			best = r
			bestScore = s
		}
	}
	return best, bestScore + incumbentPenalty
}

func score(r TierReport) int {
	// Tier preference dominates: Tier1=0, Tier2=1000, Tier3=2000. Latency is a
	// tie-breaker within the same tier band, not a reason to jump a whole tier
	// by default; the policy can change the bands if free switching across
	// tiers is explicitly desired.
	s := int(r.Tier-1) * 1000
	if r.LatencyMS > 0 {
		s += int(r.LatencyMS)
	}
	if r.Reachability == ReachDegraded {
		s += 500
	}
	return s
}

func findTier(reports []TierReport, tier Tier) (TierReport, bool) {
	for _, r := range reports {
		if r.Tier == tier {
			return r, true
		}
	}
	return TierReport{}, false
}
