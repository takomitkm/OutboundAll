//go:build !windows

package nodeproc

import (
	"os"
	"syscall"
)

// IsAlive consults the OS process table for a known pid (signal 0 / ESRCH).
// Windows uses a real handle query in kill_windows.go. It is a raw OS check:
// callers must own the pid (or verify process identity) before acting on it.
func IsAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

var _ = os.ErrProcessDone
