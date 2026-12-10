package cli

import (
	"fmt"
	"runtime"

	canonical "github.com/takomitkm/outboundall/internal/configv2"
	"github.com/takomitkm/outboundall/internal/node/v2/ipc"
)

// CurrentUserAuthorizer allows only the OS identity of the running process.
// Real peer credential checks happen in the transport (UDS peer UID / named
// pipe DACL); this is defense in depth.
type currentUserAuthorizer struct{ id ipc.Identity }

func CurrentUserAuthorizer() ipc.Authorizer {
	id, err := ipc.CurrentIdentityPublic()
	if err != nil {
		return currentUserAuthorizer{id: ipc.Identity{}}
	}
	return currentUserAuthorizer{id: id}
}

func (a currentUserAuthorizer) Allow(c ipc.Identity, op string) bool {
	if a.id.UID == "" || a.id.SID == "" {
		return false
	}
	return c.UID == a.id.UID && c.SID == a.id.SID
}

func newV2NodeIPC(cfg *canonical.Config, s *ipc.Server) (*ipc.Transport, error) {
	if runtime.GOOS == "windows" {
		name, err := ipc.NodePipeName(cfg.DataDir)
		if err != nil {
			return nil, err
		}
		return ipc.NewNamedPipe(name, s)
	}
	return ipc.NewUnix(fmt.Sprintf("%s/v2-node.ipc", cfg.DataDir), s)
}
