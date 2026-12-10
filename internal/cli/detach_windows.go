//go:build windows

package cli

import (
	"os/exec"
	"syscall"
)

// detachProcess starts a child that survives this process and has no console.
func detachProcess(cmd *exec.Cmd) error {
	// DETACHED_PROCESS (0x8) + CREATE_NEW_PROCESS_GROUP (0x200)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000008 | 0x00000200}
	return cmd.Start()
}
