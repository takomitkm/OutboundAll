package v2

import (
	"fmt"
	"os"

	"github.com/takomitkm/outboundall/internal/platform"
)

// HardenCAFiles applies the Win32-OpenSSH required ACL to every file used by
// certificate authentication. Win32 sshd refuses to read these files if the
// current user is not the sole writable principal.
func HardenCAFiles(paths ...string) error {
	for _, p := range paths {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("sshpolicy: CA file %s: %w", p, err)
		}
		if err := platform.HardenFile(p); err != nil {
			return fmt.Errorf("sshpolicy: harden CA file %s: %w", p, err)
		}
	}
	return nil
}
