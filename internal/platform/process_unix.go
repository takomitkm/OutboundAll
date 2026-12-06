//go:build !windows

package platform

import (
	"os/exec"
	"syscall"
)

// ConfigureChildProcess puts the child (sshd) in its own process group so the
// whole tree can be terminated with a single signal.
func ConfigureChildProcess(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// KillProcessTree terminates the child's process group (sshd and all session
// processes it forked). Falls back to the direct process kill.
func KillProcessTree(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}
