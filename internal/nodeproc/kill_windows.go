//go:build windows

package nodeproc

import (
	"fmt"
	"os"
	"os/exec"
)

// killTree terminates only the tracked process and its descendants using the
// pid captured at spawn (taskkill /T /F /PID <pid>). Unlike a blanket
// image-name kill, it can never touch another user's Node or an unrelated
// instance. The process handle's own Kill is a fallback (e.g. when taskkill is
// unavailable); both targets are restricted to p.pid.
func (p *Proc) killTree() error {
	pid := p.pid
	if pid <= 0 {
		return os.ErrProcessDone
	}
	err := exec.Command("taskkill", "/T", "/F", "/PID", fmt.Sprint(pid)).Run()
	if err == nil {
		return nil
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}
