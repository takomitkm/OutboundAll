package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/takomitkm/outboundall/internal/lockfile"
	"github.com/takomitkm/outboundall/internal/nodeproc"
)

// v2 node liveness markers under <dataDir>/state:
//
//	node.lock -- OS-managed exclusive lock held for the entire lifetime of one
//	             v2 node run process (flock / LockFileEx). The OS releases it
//	             automatically on exit, kill or crash — including when the
//	             process is alive but IPC is not ready yet, and with no CLI
//	             running. A dead process cannot leave a stale held lock.
//	node.pid  -- diagnostic pid of the process that acquired node.lock. Never
//	             an oracle of liveness (pids can be recycled); used to report
//	             the owning pid and to check identity for a spawned child.
//
// Other processes (including other users' instances) are never signalled: only
// a child handle created by this CLI process can be killed, and only while its
// pid still matches the recorded identity.
const (
	nodeLockName = "node.lock"
	nodePidName  = "node.pid"

	// nodePidUnknown marks a held OS lock whose owning pid could not be read.
	nodePidUnknown = -1
)

// nodeInstance describes the process that owns one v2 Node data directory.
// Pid == 0 means no live instance was observed; nodePidUnknown means a live
// holder has an unreadable identity.
type nodeInstance struct {
	Pid int
}

func (i nodeInstance) Alive() bool { return i.Pid != 0 }

// nodeLocks serializes lock probes/acquisitions inside this CLI process;
// across processes the OS lock itself is the serialization primitive.
var nodeLocks sync.Mutex

func nodeStateDir(dataDir string) string { return filepath.Join(dataDir, "state") }
func nodeLockPath(dataDir string) string { return filepath.Join(nodeStateDir(dataDir), nodeLockName) }
func nodePidPath(dataDir string) string  { return filepath.Join(nodeStateDir(dataDir), nodePidName) }

// acquireNodeInstance takes the exclusive OS lock for dataDir and records this
// process's pid. Returns lockfile.ErrLocked when another live Node owns it.
func acquireNodeInstance(dataDir string) (*lockfile.Lock, error) {
	nodeLocks.Lock()
	defer nodeLocks.Unlock()
	if err := os.MkdirAll(nodeStateDir(dataDir), 0o700); err != nil {
		return nil, err
	}
	lk, err := lockfile.TryAcquire(nodeLockPath(dataDir))
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(nodePidPath(dataDir), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		if relErr := lk.Release(); relErr != nil {
			return nil, fmt.Errorf("%w (lock release also failed: %v)", err, relErr)
		}
		return nil, err
	}
	return lk, nil
}

func releaseNodeInstance(dataDir string, lk *lockfile.Lock) error {
	if lk == nil {
		return nil
	}
	raw, err := os.ReadFile(nodePidPath(dataDir))
	if err == nil {
		if pid, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && pid == os.Getpid() {
			if rmErr := os.Remove(nodePidPath(dataDir)); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return rmErr
			}
		}
	}
	return lk.Release()
}

// probeNodeInstance checks whether a live Node process owns dataDir, using a
// short-lived non-blocking OS lock probe: ErrLocked means a live holder exists;
// a successful acquire means no holder exists and is released immediately.
// h, when non-nil, is a child spawned by this CLI and takes precedence.
func probeNodeInstance(dataDir string, h *nodeHandle) nodeInstance {
	if h != nil && h.Alive() {
		return nodeInstance{Pid: h.Pid()}
	}
	nodeLocks.Lock()
	defer nodeLocks.Unlock()
	lk, err := lockfile.TryAcquire(nodeLockPath(dataDir))
	if errors.Is(err, lockfile.ErrLocked) {
		if raw, rerr := os.ReadFile(nodePidPath(dataDir)); rerr == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && pid > 0 && nodeproc.IsAlive(pid) {
				return nodeInstance{Pid: pid}
			}
		}
		return nodeInstance{Pid: nodePidUnknown}
	}
	if err != nil {
		// Unexpected OS error: refuse to claim the instance is absent.
		return nodeInstance{Pid: nodePidUnknown}
	}
	if relErr := lk.Release(); relErr != nil {
		return nodeInstance{Pid: nodePidUnknown}
	}
	return nodeInstance{}
}

// nodeInstanceAlive reports whether a live Node process is known for dataDir,
// independent of IPC readiness. An unknown identity is treated as alive so no
// second instance is ever spawned over it.
func nodeInstanceAlive(dataDir string, h *nodeHandle) bool {
	return probeNodeInstance(dataDir, h).Alive()
}
