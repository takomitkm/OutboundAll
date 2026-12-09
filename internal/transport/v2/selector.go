package v2

import "errors"

var ErrNoEligibleTier = errors.New("transport: no eligible tier")

// Eligible reports whether a tier report can be selected. It deliberately
// ignores reachability degradation beyond "down" so the delay machine can
// apply its own policy, but a tier with no PQ pass is never eligible.
func Eligible(r TierReport) bool {
	return r.Tier.Valid() &&
		r.Reachability != ReachDown &&
		r.PQ.Status == PQPass &&
		r.PQ.Evidence != ""
}

// Select chooses the highest-priority eligible tier from a report. Higher
// priority means lower Tier number. If no tier is eligible, the delay machine
// must not issue a selection and the Node must report NO_TRANSPORT.
func Select(report PathReport) (Tier, error) {
	if err := report.Validate(); err != nil {
		return 0, err
	}
	var best Tier
	found := false
	for _, r := range report.Tiers {
		if !Eligible(r) {
			continue
		}
		if !found || r.Tier < best {
			best = r.Tier
			found = true
		}
	}
	if !found {
		return 0, ErrNoEligibleTier
	}
	return best, nil
}
