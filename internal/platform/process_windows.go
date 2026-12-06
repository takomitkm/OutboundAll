//go:build windows

package platform

import (
	"os/exec"
	"strconv"
)

// ConfigureChildProcess is a no-op on Windows; the process tree is terminated
// with taskkill /T at shutdown.
func ConfigureChildProcess(cmd *exec.Cmd) {}

// KillProcessTree terminates the process and all descendants. Windows sshd
// spawns sshd-session.exe per connection, so killing only the parent can leave
// session processes behind. taskkill /T asks Windows to terminate the tree;
// Process.Kill is kept as a best-effort fallback.
func KillProcessTree(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	_ = exec.Command("taskkill", "/T", "/F", "/PID", pid).Run()
	_ = cmd.Process.Kill() // ignore "already finished"
	return nil
}
