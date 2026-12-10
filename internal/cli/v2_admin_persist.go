package cli

import (
	"os"
	"path/filepath"

	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
)

// controlStorePath is the durable Control API document inside the control dir.
func controlStorePath(controlDir string) string {
	return filepath.Join(controlDir, "control.json")
}

// createPersistedInvite creates a one-time, user-bound invite and writes it
// to the durable store (hash only). The returned struct carries the raw token
// for the one-line install command; the store never does.
func createPersistedInvite(controlDir, user string) (controlv2.Invite, error) {
	if err := os.MkdirAll(controlDir, 0o700); err != nil {
		return controlv2.Invite{}, err
	}
	path := controlStorePath(controlDir)
	svc, err := controlv2.LoadService(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return controlv2.Invite{}, err
		}
		svc = controlv2.NewService()
	}
	inv, err := svc.CreateInvite(user)
	if err != nil {
		return controlv2.Invite{}, err
	}
	if err := svc.Save(path); err != nil {
		return controlv2.Invite{}, err
	}
	return inv, nil
}
