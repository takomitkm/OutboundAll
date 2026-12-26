package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/takomitkm/outboundall/internal/nodeproc"
)

// nodeHandle is the process identity of one v2 Node spawned by this CLI
// process. It is the only handle a configure transaction may kill; nothing
// outside this process (other instances, other users) is ever signalled.
type nodeHandle struct {
	proc    *nodeproc.Proc
	dataDir string
}

func (h *nodeHandle) Alive() bool {
	return h != nil && h.proc != nil && h.proc.Alive()
}

func (h *nodeHandle) Pid() int {
	if h == nil || h.proc == nil {
		return 0
	}
	return h.proc.Pid()
}

// stopSpawned terminates exactly this handle's process and waits until the OS
// confirms its exit. It is safe against pid recycling: the tracked child is
// reaped by the handle's own goroutine, so its pid cannot be reused while
// Kill may target it, and Kill is a no-op once the exit is recorded. On
// failure the liveness state stays unknown — the caller must never proceed to
// start another Node.
func (h *nodeHandle) stopSpawned(dataDir string, timeout time.Duration) error {
	if h == nil || h.proc == nil {
		return errors.New("node handle: no spawned process to stop")
	}
	if h.dataDir != "" && h.dataDir != dataDir {
		return fmt.Errorf("node handle: data dir mismatch (%q vs %q)", h.dataDir, dataDir)
	}
	if exited, _ := h.proc.Exited(); exited {
		return nil // confirmed exit already
	}
	if err := h.proc.Kill(); err != nil {
		if exited, _ := h.proc.Exited(); exited {
			return nil // reaper observed the exit concurrently
		}
		return fmt.Errorf("kill spawned Node pid=%d: %w", h.Pid(), err)
	}
	if err := h.proc.WaitExit(timeout); err != nil {
		return fmt.Errorf("confirm exit of spawned Node pid=%d: %w", h.Pid(), err)
	}
	return nil
}

// startNodeProcess spawns a detached v2 Node and returns its tracked handle.
// The handle is created right after cmd.Start — before IPC could possibly be
// ready — so the transaction owns the process identity from the first moment.
func startNodeProcess(cfgPath, registryPath string) (*nodeHandle, error) {
	if configureTestHooks.start != nil {
		return configureTestHooks.start(cfgPath, registryPath)
	}
	return startV2NodeDetached(cfgPath, registryPath, "", "")
}
