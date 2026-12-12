// Package v2 defines the OutboundAll transport contract.
//
// The package is deliberately transport-agnostic: it contains the typed tier
// model, structured PQ verdicts, signed path reports and decisions, the
// deterministic selection policy, and the Node-side state machine that gates
// admissions on a currently valid decision from the delay machine.
//
// Tier 2 (the v1-style SSH `-N -R` reverse loop) was deliberately retired: the
// product does not re-introduce that topology. The ladder is Tier 1 (Tailscale
// native transport) and Tier 3 (delay-machine application relay); the tier
// schema keeps the numeric gap so existing reports/decisions stay unambiguous.
//
// Tier 1 is managed entirely by Tailscale: direct UDP P2P (STUN/disco hole
// punching) is preferred; when direct is unavailable, Tailscale's native Peer
// Relay may be selected (including the destination node relaying traffic bound
// to itself, when enabled via tailnet.peer_relay_port and authorized by the
// Headscale grant); DERP is the final native fallback. OutboundAll does not run
// a parallel path state machine inside Tier 1.
package v2

import (
	"errors"
	"fmt"
)

// Tier identifies one rung of the transport ladder. The numeric order is the
// preference order: lower is preferred. Selection must never reorder tiers to
// preserve connectivity; a lower tier is chosen only when every higher tier is
// ineligible.
type Tier int

const (
	// TierTailnet is the default userspace Tailscale/tsnet path. Traffic does
	// not traverse the delay machine. Tailscale itself selects the path inside
	// this tier: direct UDP P2P first, native Peer Relay second, DERP last.
	TierTailnet Tier = 1
	// TierDelayRelay is an application relay on the delay machine. The delay
	// machine terminates the transport and relays the SSH byte stream; it is a
	// real middlebox and must be labelled as such.
	TierDelayRelay Tier = 3
)

var ErrBadTier = errors.New("transport: invalid tier")

// Valid reports whether t is one of the defined tiers.
func (t Tier) Valid() bool {
	switch t {
	case TierTailnet, TierDelayRelay:
		return true
	default:
		return false
	}
}

// String returns a stable identifier used in config, wire JSON, and logs.
func (t Tier) String() string {
	switch t {
	case TierTailnet:
		return "tailnet"
	case TierDelayRelay:
		return "delay-relay"
	default:
		return fmt.Sprintf("tier(%d)", int(t))
	}
}

// ParseTier parses the stable identifier or a numeric tier.
func ParseTier(s string) (Tier, error) {
	switch s {
	case "tailnet", "1":
		return TierTailnet, nil
	case "delay-relay", "3":
		return TierDelayRelay, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrBadTier, s)
	}
}

// Reachability is the Node-observed health of a tier at report time.
type Reachability string

const (
	ReachUp       Reachability = "up"
	ReachDegraded Reachability = "degraded"
	ReachDown     Reachability = "down"
)

// Valid reports whether r is a defined reachability value.
func (r Reachability) Valid() bool {
	switch r {
	case ReachUp, ReachDegraded, ReachDown:
		return true
	default:
		return false
	}
}

// PQStatus is the structured outcome of a post-quantum capability check.
// A tier is eligible only when Status is PQPass and Evidence is non-empty.
type PQStatus string

const (
	PQPass       PQStatus = "pass"
	PQFail       PQStatus = "fail"
	PQUnverified PQStatus = "unverified"
)

// Valid reports whether s is a defined PQ status.
func (s PQStatus) Valid() bool {
	switch s {
	case PQPass, PQFail, PQUnverified:
		return true
	default:
		return false
	}
}

var (
	ErrPQEvidenceMissing = errors.New("transport: PQ pass requires concrete evidence")
	ErrPQInvalid         = errors.New("transport: invalid PQ verdict")
)

// PQVerdict is never a free-form "connected" claim. Evidence must be a
// reproducible artifact: an SSH "kex: algorithm:" line, a WireGuard hybrid
// handshake log/metric reference, or a test-vector identifier.
type PQVerdict struct {
	Status    PQStatus `json:"status"`
	Evidence  string   `json:"evidence,omitempty"`
	CheckedAt string   `json:"checked_at,omitempty"` // RFC3339; kept as string for stable JSON
}

// Validate enforces the fail-closed evidence rule.
func (v PQVerdict) Validate() error {
	if !v.Status.Valid() {
		return fmt.Errorf("%w: %q", ErrPQInvalid, string(v.Status))
	}
	if v.Status == PQPass && v.Evidence == "" {
		return ErrPQEvidenceMissing
	}
	return nil
}
