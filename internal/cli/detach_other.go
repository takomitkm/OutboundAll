//go:build !windows

package cli

import (
	"os/exec"
	"syscall"
)

// detachProcess starts a child in a new session so it survives this process.
func detachProcess(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}
