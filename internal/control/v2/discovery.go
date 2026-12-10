package control

import (
	"errors"
	"fmt"

	controllerv2 "github.com/takomitkm/outboundall/internal/controller/v2"
	sshpolicy "github.com/takomitkm/outboundall/internal/sshpolicy/v2"
)

var ErrNoHostKeyPin = errors.New("control: catalog entry has no host key pin")

// AnchorFromCatalog converts a verified Node Catalog record into a Controller
// anchor. It never calls accept-new: the fingerprint must come from the
// catalog, and the KEX policy is copied from the PQ-only baseline.
func AnchorFromCatalog(entry NodeCatalogEntry) (controllerv2.Anchor, error) {
	if entry.SSHHostFingerprint == "" || entry.SSHHostKey == "" {
		return controllerv2.Anchor{}, ErrNoHostKeyPin
	}
	if entry.TailnetPort < 1 || entry.TailnetPort > 65535 {
		return controllerv2.Anchor{}, fmt.Errorf("control: invalid tailnet port %d", entry.TailnetPort)
	}
	return controllerv2.Anchor{
		Alias: entry.NodeID, NodeID: entry.NodeID,
		TailnetTarget: entry.NodeID, TailnetPort: entry.TailnetPort,
		OSUser: entry.WindowsUser, HostKeyPublic: entry.SSHHostKey,
		HostKeyFP: entry.SSHHostFingerprint, ExpectedPeerID: entry.StableID,
		MinTailscale: "1.106.0", MinOpenSSH: "9.9",
		AllowedKEX: append([]string(nil), sshpolicy.AllowedKEX...),
	}, nil
}

// DiscoveryRegistry builds the controller registry from the verified user's
// catalog view. It is intentionally exported for CLI use and tests.
func DiscoveryRegistry(s *Service, userID string) (*controllerv2.Registry, error) {
	if s == nil {
		return nil, errors.New("control: nil service")
	}
	entries, err := s.NodesForUser(userID)
	if err != nil {
		return nil, err
	}
	reg := &controllerv2.Registry{ConfigVersion: controllerv2.RegistryVersion, Machines: map[string]controllerv2.Machine{}}
	for _, e := range entries {
		a, err := AnchorFromCatalog(e)
		if err != nil {
			return nil, err
		}
		reg.Machines[e.NodeID] = controllerv2.Machine{Anchors: []controllerv2.Anchor{a}, Display: e.NodeID}
	}
	return reg, nil
}
