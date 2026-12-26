//go:build !windows

package nodeproc

import (
	"os"
	"os/exec"
	"syscall"

	"github.com/takomitkm/outboundall/internal/platform"
)

// killTree signals only this tracked child's process group (which
// platform.ConfigureChildProcess created for the Node), falling back to the
// direct pid. The pid comes from the handle captured at spawn, and Kill is a
// no-op once the handle has observed an exit.
func (p *Proc) killTree() error {
	pid := p.pid
	if pid <= 0 {
		return os.ErrProcessDone
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
		return nil
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}

var _ = exec.Cmd{}
var _ = platform.KillProcessTree
