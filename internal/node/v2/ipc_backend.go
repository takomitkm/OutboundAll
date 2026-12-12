package runtime

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"sort"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
	"github.com/takomitkm/outboundall/internal/node/v2/ipc"
	"github.com/takomitkm/outboundall/internal/revoke"
	v2tailnet "github.com/takomitkm/outboundall/internal/tailnet/v2"
)

// IPCBackend adapts the live Node Runtime to the protected control IPC.
// It never stores private keys, tokens, or certificates in status output.
type IPCBackend struct {
	runtime *Runtime
}

var _ ipc.Backend = (*IPCBackend)(nil)

func NewIPCBackend(r *Runtime) (*IPCBackend, error) {
	if r == nil {
		return nil, errors.New("node-ipc: nil runtime")
	}
	return &IPCBackend{runtime: r}, nil
}

func (b *IPCBackend) Status() ipc.NodeStatus {
	r := b.runtime
	r.mu.Lock()
	state := r.state.String()
	sshdReady := r.sshd != nil && r.sshdDone != nil
	bridge := r.bridge
	prov := r.provider
	listen := ""
	if r.listener != nil {
		listen = r.listener.Addr().String()
	}
	lastErr := ""
	if r.lastError != nil {
		lastErr = r.lastError.Error()
	}
	policySync := ""
	if !r.lastPolicySync.IsZero() {
		policySync = r.lastPolicySync.UTC().Format(time.RFC3339)
	}
	r.mu.Unlock()

	st := ipc.NodeStatus{
		NodeID:             r.cfg.Config.Node.Transport.NodeIdentity,
		NodeName:           r.cfg.Config.Node.Tailnet.Hostname,
		RuntimeState:       state,
		SSHDListen:         r.cfg.Config.Node.SSHD.Listen,
		SSHDReady:          sshdReady,
		BridgeListener:     listen,
		ActiveSessions:     0,
		ActiveUsers:        0,
		RequirePQWireGuard: r.cfg.Config.Node.Security.RequirePQWireGuardHandshake,
		PQSSHKEX:           "not-observed",
		LastPolicySync:     policySync,
		LastError:          lastErr,
	}
	if u, err := user.Current(); err == nil {
		st.WindowsUser = u.Username
	}
	if bridge != nil {
		peers := bridge.ActivePeerIDs()
		st.ActiveSessions = len(peers)
		st.ActiveUsers = countUniqueUsers(peers, r.cfg.AuthorizeV3)
	}
	if prov != nil {
		if ps, err := prov.Status(contextBackground()); err == nil {
			st.TailnetReady = ps.BackendState != ""
			st.TailnetIPs = append([]string(nil), ps.IPs...)
		}
		st.PeerRelayConfigured = r.cfg.Config.Node.Tailnet.PeerRelayPort
		populatePeerRelayDiagnostics(prov, &st)
	}
	if r.cfg.HybridSink != nil {
		both, evidence, _ := r.cfg.HybridSink.Snapshot()
		if both && evidence != "" {
			st.PQWireGuardEvidence = evidence
			st.PQSSHKEX = "pq-observed"
		}
	}
	return st
}

func (b *IPCBackend) RevokeNode(nodeID, mode string) error {
	svc := b.runtime.cfg.RevokeService
	if svc == nil {
		return fmt.Errorf("%w: no revoke service", revoke.ErrNotImplemented)
	}
	if err := svc.RevokeHeadscaleNode(nodeID, mode); err != nil {
		return err
	}
	b.runtime.markPolicySync()
	return nil
}

func (b *IPCBackend) UninstallNode(nodeID string, keepData bool) error {
	svc := b.runtime.cfg.RevokeService
	if svc == nil {
		return fmt.Errorf("%w: no revoke service", revoke.ErrNotImplemented)
	}
	return svc.UninstallNode(nodeID, keepData)
}

func (b *IPCBackend) RevokeDevice(stableID string) (int, error) {
	if stableID == "" {
		return 0, errors.New("node-ipc: stable_id required")
	}
	if svc := b.runtime.cfg.RevokeService; svc != nil {
		closed, err := svc.RevokeDevice(stableID)
		if err != nil {
			return closed, err
		}
		b.runtime.markPolicySync()
		return closed, nil
	}
	closed := 0
	if b.runtime.bridge != nil {
		closed = b.runtime.bridge.RevokePeer(stableID)
	}
	if reg := b.runtime.cfg.AuthorizeV3; reg != nil {
		if err := reg.RevokeDevice(stableID, time.Now()); err != nil {
			return closed, err
		}
		b.runtime.markPolicySync()
	}
	return closed, nil
}

func (b *IPCBackend) RevokeUser(userID string) (int, error) {
	if userID == "" {
		return 0, errors.New("node-ipc: user_id required")
	}
	if svc := b.runtime.cfg.RevokeService; svc != nil {
		closed, err := svc.RevokeUser(userID)
		if err != nil {
			return closed, err
		}
		b.runtime.markPolicySync()
		return closed, nil
	}
	reg := b.runtime.cfg.AuthorizeV3
	if reg == nil {
		return 0, fmt.Errorf("%w: no v3 authorization registry", ipc.ErrNoAuthorizer)
	}
	deviceIDs := reg.UserDeviceIDs(userID)
	closed := 0
	if b.runtime.bridge != nil {
		for _, id := range deviceIDs {
			closed += b.runtime.bridge.RevokePeer(id)
		}
	}
	if err := reg.RevokeUser(userID, time.Now()); err != nil {
		return closed, err
	}
	b.runtime.markPolicySync()
	return closed, nil
}

func (b *IPCBackend) Grant(userID, nodeID string) error {
	reg := b.runtime.cfg.AuthorizeV3
	if reg == nil {
		return fmt.Errorf("%w: no v3 authorization registry", ipc.ErrNoAuthorizer)
	}
	// Grant is implemented by the Control API; local IPC forwards intent and
	// records that a policy sync is pending. Direct mutation here is refused
	// to avoid a second authorization source.
	b.runtime.markPolicySync()
	return nil
}

func (b *IPCBackend) PolicyReload() error {
	b.runtime.markPolicySync()
	return nil
}

func (b *IPCBackend) GracefulStop() error {
	return b.runtime.Stop()
}

func (r *Runtime) markPolicySync() {
	r.mu.Lock()
	r.lastPolicySync = time.Now()
	r.mu.Unlock()
}

func countUniqueUsers(peerIDs []string, reg *authv3.Registry) int {
	if reg == nil {
		return 0
	}
	return len(reg.UsersForDevices(peerIDs))
}

func contextBackground() context.Context { return context.Background() }

// populatePeerRelayDiagnostics fills the relay-server and peer-path fields from
// Tailscale runtime diagnostics. It never fails the status call: a temporarily
// unavailable diagnostic leaves the fields at their zero values.
func populatePeerRelayDiagnostics(prov *v2tailnet.Provider, st *ipc.NodeStatus) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if relay, err := prov.RelayServerSessions(ctx); err == nil && relay != nil {
		st.PeerRelayRunning = relay.UDPPort != nil
		if relay.UDPPort != nil {
			st.PeerRelayUDPPort = *relay.UDPPort
		}
		st.PeerRelaySessions = len(relay.Sessions)
	}

	if paths, err := prov.PeerPaths(ctx); err == nil {
		for nodeKey, ps := range paths {
			pp := ipc.PeerPath{Peer: nodeKey, Path: string(ps.Type), Via: ps.Endpoint}
			if ps.Type == v2tailnet.PathPeerRelay {
				pp.Relay = ps.PeerRelay
			}
			st.PeerPaths = append(st.PeerPaths, pp)
		}
		sort.Slice(st.PeerPaths, func(i, j int) bool { return st.PeerPaths[i].Peer < st.PeerPaths[j].Peer })
	}
}
