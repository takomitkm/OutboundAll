package v3

import (
	"fmt"
	"sort"
	"time"

	enrollv2 "github.com/takomitkm/outboundall/internal/enroll/v2"
)

// MigrationPlan is a preview of what a v2 peer-only registry would become.
// It never assigns UserID automatically: unknown ownership stays legacy and
// cannot authorize user-level access.
type MigrationPlan struct {
	LegacyDevices []string `json:"legacy_devices"`
	Nodes         []string `json:"nodes"`
}

// PreviewMigration maps enrollv2 peer records to v3 legacy device-only
// records. It is idempotent in intent and does not mutate the source.
func PreviewMigration(src *enrollv2.Registry) (*Registry, MigrationPlan, error) {
	if src == nil {
		return nil, MigrationPlan{}, fmt.Errorf("authorize-v3: nil source registry")
	}
	out := NewRegistry()
	plan := MigrationPlan{}

	for id := range src.Nodes {
		out.Nodes[id] = Node{ID: id, Status: UserActive, OSUser: ""}
		plan.Nodes = append(plan.Nodes, id)
	}
	for sid, rec := range src.Peers {
		status := UserActive
		if rec.Status == "revoked" {
			status = UserRevoked
		}
		out.Devices[sid] = Device{
			StableID: sid,
			NodeKey:  rec.PeerNodeKey,
			Status:   status,
			Legacy:   true,
		}
		plan.LegacyDevices = append(plan.LegacyDevices, sid)
	}

	sort.Strings(plan.Nodes)
	sort.Strings(plan.LegacyDevices)
	if err := out.Validate(); err != nil {
		return nil, MigrationPlan{}, err
	}
	return out, plan, nil
}

// ApplyMigrationStamp records a migration audit event after the operator has
// reviewed the preview.
func (r *Registry) ApplyMigrationStamp(at time.Time, sourceFingerprint string) error {
	if r == nil {
		return fmt.Errorf("authorize-v3: nil registry")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Audit = append(r.Audit, AuditEvent{
		At:     at.UTC().Format(time.RFC3339),
		Action: "migrate-peer-only-v2",
		Detail: sourceFingerprint,
	})
	return nil
}
