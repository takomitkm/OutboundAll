//go:build !windows

package platform

import "os"

// HardenFile enforces 0600 on unix (owner read/write only).
func HardenFile(path string) error {
	return os.Chmod(path, 0o600)
}

// HardenDir enforces 0750 on unix (owner rwx, group rx) so child processes
// running as the same user can create files inside.
func HardenDir(path string) error {
	return os.Chmod(path, 0o750)
}
