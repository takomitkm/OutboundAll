// Package revoke implements the four distinct revocation operations required
// by the v2 production task book. They must not be conflated:
//  1. OutboundAll user authorization revoke
//  2. OutboundAll B-device revoke
//  3. Headscale A-node expire/remove
//  4. Node uninstall (local data/process cleanup)
package revoke

import (
	"errors"
	"fmt"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
)

var (
	ErrMissingTarget  = errors.New("revoke: missing target")
	ErrNotImplemented = errors.New("revoke: operation not implemented")
)

// SessionCloser closes active bridge sessions for a device.
type SessionCloser interface {
	RevokePeer(stableID string) int
	RevokeAll() int
}

// HeadscaleClient is the minimal surface needed to expire/remove an A node.
// The real implementation belongs to the Control API and must keep the
// management token server-side.
type HeadscaleClient interface {
	ExpireNode(nodeID string) error
	RemoveNode(nodeID string) error
}

// Uninstaller removes a local Node installation. It must preserve user data
// unless explicitly requested, and must stop the process tree first.
type Uninstaller interface {
	UninstallNode(nodeID string, keepData bool) error
}

// Auditor records audit events with stable timestamps.
type Auditor interface {
	Record(action, target, detail string, at time.Time) error
}

// Service coordinates revocation across registry, bridge sessions, Headscale,
// local uninstall, and audit.
type Service struct {
	RegistryPath string
	Registry     *authv3.Registry
	Sessions     SessionCloser
	Headscale    HeadscaleClient
	Uninstaller  Uninstaller
	Auditor      Auditor
	Now          func() time.Time
}

// RevokeDevice revokes one B device. The user's other devices remain active.
func (s *Service) RevokeDevice(stableID string) (int, error) {
	if stableID == "" {
		return 0, ErrMissingTarget
	}
	closed := 0
	if s.Sessions != nil {
		closed = s.Sessions.RevokePeer(stableID)
	}
	if s.Registry != nil {
		if err := s.Registry.RevokeDeviceAndSave(s.RegistryPath, stableID, s.now()); err != nil {
			return closed, err
		}
	}
	if err := s.audit("revoke-device", stableID, fmt.Sprintf("closed=%d", closed)); err != nil {
		return closed, err
	}
	return closed, nil
}

// RevokeUser revokes a Headscale user's OutboundAll authorization and closes
// all active sessions for that user's devices.
func (s *Service) RevokeUser(userID string) (int, error) {
	if userID == "" {
		return 0, ErrMissingTarget
	}
	var deviceIDs []string
	if s.Registry != nil {
		deviceIDs = s.Registry.UserDeviceIDs(userID)
	}
	closed := 0
	if s.Sessions != nil {
		for _, id := range deviceIDs {
			closed += s.Sessions.RevokePeer(id)
		}
	}
	if s.Registry != nil {
		if err := s.Registry.RevokeUserAndSave(s.RegistryPath, userID, s.now()); err != nil {
			return closed, err
		}
	}
	if err := s.audit("revoke-user", userID, fmt.Sprintf("closed=%d devices=%d", closed, len(deviceIDs))); err != nil {
		return closed, err
	}
	return closed, nil
}

// RevokeHeadscaleNode expires or removes the A node in Headscale. It does not
// mutate the OutboundAll authorization registry.
func (s *Service) RevokeHeadscaleNode(nodeID, mode string) error {
	if nodeID == "" {
		return ErrMissingTarget
	}
	if s.Headscale == nil {
		return fmt.Errorf("%w: headscale client", ErrNotImplemented)
	}
	var err error
	switch mode {
	case "expire":
		err = s.Headscale.ExpireNode(nodeID)
	case "remove":
		err = s.Headscale.RemoveNode(nodeID)
	default:
		return fmt.Errorf("%w: unknown headscale revoke mode %q", ErrMissingTarget, mode)
	}
	if err != nil {
		return err
	}
	return s.audit("revoke-headscale-node", nodeID, "mode="+mode)
}

// UninstallNode is a local operation and must never silently revoke a
// Headscale node or another Windows user's Node.
func (s *Service) UninstallNode(nodeID string, keepData bool) error {
	if nodeID == "" {
		return ErrMissingTarget
	}
	if s.Uninstaller == nil {
		return fmt.Errorf("%w: uninstaller", ErrNotImplemented)
	}
	if err := s.Uninstaller.UninstallNode(nodeID, keepData); err != nil {
		return err
	}
	return s.audit("uninstall-node", nodeID, fmt.Sprintf("keep_data=%t", keepData))
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) audit(action, target, detail string) error {
	if s.Auditor == nil {
		return nil
	}
	return s.Auditor.Record(action, target, detail, s.now())
}
