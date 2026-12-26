//go:build windows

package nodeproc

import (
	"golang.org/x/sys/windows"
)

// IsAlive queries the OS process table for a known pid via OpenProcess with
// PROCESS_QUERY_LIMITED_INFORMATION (STILL_ACTIVE = 259). It consults the real
// Win32 process state, not any application endpoint. Callers must own the pid
// (or verify process identity) before acting on it.
func IsAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}
