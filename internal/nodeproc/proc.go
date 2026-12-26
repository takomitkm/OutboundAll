// Package nodeproc tracks a spawned child process by its real OS process
// identity.
//
// It exists because process liveness must never be inferred from an
// application-level probe: a Node that is alive but still booting answers
// nothing on IPC, and a Node that has acknowledged a stop stays alive while it
// tears itself down. Both look "gone" to an IPC-only check. A Proc here is
// reaped with os/exec the way the OS defines it (wait4 on Unix, the process
// handle on Windows), so callers can distinguish running from exited and can
// wait for a confirmed exit instead of assuming one.
package nodeproc

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"time"
)

// ErrWaitTimeout is returned by WaitExit when the deadline passes first: the
// exit state is then UNKNOWN, never "exited".
var ErrWaitTimeout = errors.New("nodeproc: process did not exit before deadline")

// Proc is a handle for one spawned child process. The handle owns that
// process's identity: Alive, WaitExit and Kill consult the OS process state
// and act only on the process this handle was created for — never on a pid
// that could have been recycled by an unrelated process (the pid cannot be
// recycled while the child is still un-reaped).
type Proc struct {
	cmd *exec.Cmd
	pid int

	mu       sync.Mutex
	done     chan struct{} // closed when the reaper records the exit
	finished bool
	err      error
	state    *os.ProcessState
}

// Wrap adopts a command that has already been started via cmd.Start. Call
// Wrap exactly once per started command: it spawns the reaping goroutine
// (cmd.Wait), which prevents a zombie child for the life of the tracking
// process and records the exit status for Exited.
func Wrap(cmd *exec.Cmd) (*Proc, error) {
	if cmd == nil || cmd.Process == nil {
		return nil, errors.New("nodeproc: command not started")
	}
	p := &Proc{cmd: cmd, pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		p.mu.Lock()
		if !p.finished {
			p.finished = true
			p.err = err
			p.state = cmd.ProcessState // Wait populates it on a confirmed exit
		}
		p.mu.Unlock()
		close(p.done)
	}()
	return p, nil
}

// Pid is the OS process id captured at spawn time.
func (p *Proc) Pid() int {
	if p == nil {
		return 0
	}
	return p.pid
}

// Alive reports whether the tracked process is running, based on the OS
// process state — IPC readiness is irrelevant here. A child of this handle is
// either reaped (definitively exited) or still waitable; before the reaper
// observes the exit the conservative answer is "alive", which callers must
// treat as "cannot start another instance", never as "gone".
func (p *Proc) Alive() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.finished
}

// Exited reports a confirmed OS-level exit of the tracked process and returns
// its wait status (nil status before the reaper records one).
func (p *Proc) Exited() (bool, *os.ProcessState) {
	if p == nil {
		return false, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.finished {
		return false, nil
	}
	return true, p.state
}

// WaitExit blocks until the OS confirms the tracked process has exited or
// timeout elapses. A nil return means the exit was CONFIRMED (the child's own
// exit status, which is an error for signal-killed processes, is available via
// Exited and is deliberately not propagated here). ErrWaitTimeout means the
// exit could not be confirmed: callers must treat the state as unknown and
// must not start a replacement process.
func (p *Proc) WaitExit(timeout time.Duration) error {
	if p == nil {
		return errors.New("nodeproc: nil process")
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.done:
		return nil
	case <-timer.C:
		return ErrWaitTimeout
	}
}

// ExitErr returns the child process's wait error recorded on exit (nil when it
// exited successfully). Only valid once WaitExit/Exited confirms the exit.
func (p *Proc) ExitErr() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// Kill terminates exactly the tracked process — and, where the platform
// provides a tree-kill primitive, its descendants (the Node's sshd child) —
// and never any other process. It is a no-op once the exit is confirmed, so a
// recycled pid can not be hit through a stale handle.
func (p *Proc) Kill() error {
	if p == nil {
		return errors.New("nodeproc: nil process")
	}
	p.mu.Lock()
	finished := p.finished
	p.mu.Unlock()
	if finished {
		return nil
	}
	return p.killTree()
}
