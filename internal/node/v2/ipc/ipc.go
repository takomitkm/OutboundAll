// Package ipc implements the protected local control channel for a running
// v2 Node. The CLI must not start a second Node just to read status.
package ipc

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrDenied       = errors.New("node-ipc: access denied")
	ErrUnknownOp    = errors.New("node-ipc: unknown operation")
	ErrNotRunning   = errors.New("node-ipc: node not running")
	ErrNoAuthorizer = errors.New("node-ipc: no authorization backend")
)

// Operations supported by the protected local IPC.
const (
	OpStatus        = "status"
	OpGrant         = "grant"
	OpRevokeDevice  = "revoke-device"
	OpRevokeUser    = "revoke-user"
	OpRevokeNode    = "revoke-node"
	OpUninstallNode = "uninstall-node"
	OpStop          = "stop"
	OpPolicyReload  = "policy-reload"
)

// Request is a control request. Args are operation-specific and never contain
// private keys or tokens.
type Request struct {
	Version int               `json:"version"`
	Op      string            `json:"op"`
	Args    map[string]string `json:"args,omitempty"`
}

// Response is the structured result of a control request. It must never
// contain secret material.
type Response struct {
	Version int         `json:"version"`
	OK      bool        `json:"ok"`
	Status  *NodeStatus `json:"status,omitempty"`
	Error   string      `json:"error,omitempty"`
	At      string      `json:"at,omitempty"`
}

// NodeStatus is the full status view required by the production task book.
// It deliberately has no key/token fields.
type NodeStatus struct {
	NodeID              string   `json:"node_id"`
	NodeName            string   `json:"node_name"`
	WindowsUser         string   `json:"windows_user"`
	RuntimeState        string   `json:"runtime_state"`
	SSHDListen          string   `json:"sshd_listen"`
	SSHDReady           bool     `json:"sshd_ready"`
	TailnetReady        bool     `json:"tailnet_ready"`
	TailnetIPs          []string `json:"tailnet_ips,omitempty"`
	BridgeListener      string   `json:"bridge_listener,omitempty"`
	ActiveSessions      int      `json:"active_sessions"`
	ActiveUsers         int      `json:"active_users"`
	RequirePQWireGuard  bool     `json:"require_pq_wireguard"`
	PQWireGuardEvidence string   `json:"pq_wireguard_evidence,omitempty"`
	PQSSHKEX            string   `json:"pq_ssh_kex,omitempty"`
	LastPolicySync      string   `json:"last_policy_sync,omitempty"`
	LastError           string   `json:"last_error,omitempty"`

	// Peer relay server state, read from Tailscale runtime diagnostics.
	// PeerRelayConfigured is the configured UDP port (0 = disabled).
	PeerRelayConfigured uint16 `json:"peer_relay_configured"`
	PeerRelayRunning    bool   `json:"peer_relay_running"`
	PeerRelayUDPPort    uint16 `json:"peer_relay_udp_port,omitempty"`
	PeerRelaySessions   int    `json:"peer_relay_sessions"`
	// PeerPaths reports the observed path to each peer: direct, peer-relay,
	// derp, or none. Never inferred from ping success.
	PeerPaths []PeerPath `json:"peer_paths,omitempty"`
}

// PeerPath is one peer's observed transport path, as reported by Tailscale.
type PeerPath struct {
	Peer  string `json:"peer"`
	Path  string `json:"path"`            // direct | peer-relay | derp | none
	Via   string `json:"via,omitempty"`   // direct endpoint, relay ip:port:vni, or DERP region
	Relay string `json:"relay,omitempty"` // relay endpoint when Path is peer-relay
}

// Backend is what the IPC calls into. A real Node implements it; tests use a
// stub to verify routing and fail-closed behavior without starting sshd.
type Backend interface {
	Status() NodeStatus
	RevokeDevice(stableID string) (int, error)
	RevokeUser(userID string) (int, error)
	RevokeNode(nodeID, mode string) error
	UninstallNode(nodeID string, keepData bool) error
	Grant(userID, nodeID string) error
	PolicyReload() error
	GracefulStop() error
}

// Authorizer decides whether a caller identity may perform an operation.
// Real implementations use the Windows token SID / Unix socket peer UID.
type Authorizer interface {
	Allow(caller Identity, op string) bool
}

// Identity identifies the IPC caller. It must be derived from OS peer
// credentials, never from request JSON.
type Identity struct {
	UID  string
	SID  string
	User string
}

// Server dispatches authorized requests to a Backend.
type Server struct {
	backend  Backend
	auth     Authorizer
	mu       sync.Mutex    // serializes mutating operations with stop/reload
	stopped  chan struct{} // closed after a successful OpStop
	stopOnce sync.Once
}

// Stopped is closed once a successful OpStop has stopped the runtime, so the
// process entrypoint can exit instead of lingering after 'v2 node stop'.
func (s *Server) Stopped() <-chan struct{} { return s.stopped }

func NewServer(backend Backend, auth Authorizer) (*Server, error) {
	if backend == nil {
		return nil, ErrNotRunning
	}
	if auth == nil {
		return nil, ErrNoAuthorizer
	}
	return &Server{
		backend: backend, auth: auth, stopped: make(chan struct{})}, nil
}

// Handle is the in-process entry point used by both real transports (named
// pipe / UDS) and tests.
func (s *Server) Handle(caller Identity, req Request) Response {
	now := time.Now().UTC().Format(time.RFC3339)
	resp := Response{Version: 1, At: now}
	if req.Version != 1 {
		resp.Error = fmt.Sprintf("unsupported version %d", req.Version)
		return resp
	}
	if !s.auth.Allow(caller, req.Op) {
		resp.Error = ErrDenied.Error()
		return resp
	}
	switch req.Op {
	case OpStatus:
		st := s.backend.Status()
		resp.OK = true
		resp.Status = &st
		return resp
	case OpGrant, OpRevokeDevice, OpRevokeUser, OpRevokeNode, OpUninstallNode, OpStop, OpPolicyReload:
		// Serialize mutations with revoke/stop/reload so no session can slip
		// in while a policy change or shutdown is in flight.
		s.mu.Lock()
		defer s.mu.Unlock()
		var err error
		switch req.Op {
		case OpGrant:
			err = s.backend.Grant(req.Args["user_id"], req.Args["node_id"])
		case OpRevokeDevice:
			var n int
			n, err = s.backend.RevokeDevice(req.Args["stable_id"])
			if err == nil {
				resp.Status = &NodeStatus{ActiveSessions: n}
			}
		case OpRevokeUser:
			var n int
			n, err = s.backend.RevokeUser(req.Args["user_id"])
			if err == nil {
				resp.Status = &NodeStatus{ActiveSessions: n}
			}
		case OpRevokeNode:
			err = s.backend.RevokeNode(req.Args["node_id"], req.Args["mode"])
		case OpUninstallNode:
			err = s.backend.UninstallNode(req.Args["node_id"], req.Args["keep_data"] == "true")
		case OpStop:
			err = s.backend.GracefulStop()
			if err == nil {
				s.stopOnce.Do(func() { close(s.stopped) })
			}
		case OpPolicyReload:
			err = s.backend.PolicyReload()
		}
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.OK = true
		return resp
	default:
		resp.Error = ErrUnknownOp.Error()
		return resp
	}
}
