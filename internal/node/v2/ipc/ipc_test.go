package ipc

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type allowAll struct{}

func (allowAll) Allow(Identity, string) bool { return true }

type stubBackend struct {
	mu             sync.Mutex
	status         NodeStatus
	revokeDevice   string
	revokeUser     string
	grants         []string
	reloads        int
	stops          int
	closedSessions int
	err            error
}

func (b *stubBackend) Status() NodeStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.status
}

func (b *stubBackend) RevokeDevice(id string) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.revokeDevice = id
	return b.closedSessions, b.err
}

func (b *stubBackend) RevokeUser(id string) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.revokeUser = id
	return b.closedSessions, b.err
}

func (b *stubBackend) RevokeNode(nodeID, mode string) error             { return b.err }
func (b *stubBackend) UninstallNode(nodeID string, keepData bool) error { return b.err }

func (b *stubBackend) Grant(user, node string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.grants = append(b.grants, user+"/"+node)
	return b.err
}

func (b *stubBackend) PolicyReload() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reloads++
	return b.err
}

func (b *stubBackend) GracefulStop() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stops++
	return b.err
}

type sameUserAuth struct{ want Identity }

func (a sameUserAuth) Allow(c Identity, op string) bool {
	return c.UID == a.want.UID && c.SID == a.want.SID
}

func TestStatusDoesNotExposeSecrets(t *testing.T) {
	caller := Identity{UID: "1000", SID: "S-1-5-21-1000", User: "takomi"}
	b := &stubBackend{status: NodeStatus{
		NodeID: "node-1", NodeName: "A-takomi", WindowsUser: "COMPUTER\\takomi",
		RuntimeState: "ready", SSHDListen: "127.0.0.1:19022", SSHDReady: true,
		TailnetReady: true, TailnetIPs: []string{"100.64.0.1"},
		ActiveSessions: 3, ActiveUsers: 2,
		RequirePQWireGuard: true, PQWireGuardEvidence: "hybrid initiation/response",
		PQSSHKEX: "mlkem768x25519-sha256", LastPolicySync: "2026-12-10T00:00:00Z",
	}}
	s, err := NewServer(b, sameUserAuth{want: caller})
	if err != nil {
		t.Fatal(err)
	}
	resp := s.Handle(caller, Request{Version: 1, Op: OpStatus})
	if !resp.OK || resp.Status == nil {
		t.Fatalf("status failed: %+v", resp)
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"PRIVATE KEY", "preauth", "token", "ca_key"} {
		if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(secret)) {
			t.Fatalf("status leaked %q: %s", secret, string(raw))
		}
	}
	if resp.Status.ActiveUsers != 2 || resp.Status.ActiveSessions != 3 {
		t.Fatalf("bad counts: %+v", resp.Status)
	}
}

func TestOtherUserCannotMutate(t *testing.T) {
	caller := Identity{UID: "1000", SID: "S-1-5-21-1000", User: "takomi"}
	other := Identity{UID: "1001", SID: "S-1-5-21-1001", User: "bob"}
	b := &stubBackend{status: NodeStatus{RuntimeState: "ready"}}
	s, err := NewServer(b, sameUserAuth{want: caller})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{OpRevokeDevice, OpRevokeUser, OpStop, OpPolicyReload, OpGrant} {
		resp := s.Handle(other, Request{Version: 1, Op: op, Args: map[string]string{
			"stable_id": "dev-1", "user_id": "u-1", "node_id": "A-1",
		}})
		if resp.OK || !strings.Contains(resp.Error, ErrDenied.Error()) {
			t.Fatalf("op %s: resp=%+v", op, resp)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.revokeDevice != "" || b.revokeUser != "" || b.stops != 0 || b.reloads != 0 || len(b.grants) != 0 {
		t.Fatalf("backend mutated by other user: %+v", b)
	}
}

func TestRevokeUserClosesSessions(t *testing.T) {
	caller := Identity{UID: "1000", SID: "S-1-5-21-1000", User: "takomi"}
	b := &stubBackend{closedSessions: 7}
	s, err := NewServer(b, sameUserAuth{want: caller})
	if err != nil {
		t.Fatal(err)
	}
	resp := s.Handle(caller, Request{Version: 1, Op: OpRevokeUser, Args: map[string]string{"user_id": "u-alice"}})
	if !resp.OK || resp.Status == nil || resp.Status.ActiveSessions != 7 {
		t.Fatalf("revoke user: %+v", resp)
	}
	if b.revokeUser != "u-alice" {
		t.Fatalf("wrong user revoked: %q", b.revokeUser)
	}
}

func TestRevokeFailureIsNotReportedSuccess(t *testing.T) {
	caller := Identity{UID: "1000", SID: "S-1-5-21-1000", User: "takomi"}
	b := &stubBackend{err: errors.New("bridge revoke failed")}
	s, err := NewServer(b, sameUserAuth{want: caller})
	if err != nil {
		t.Fatal(err)
	}
	resp := s.Handle(caller, Request{Version: 1, Op: OpRevokeDevice, Args: map[string]string{"stable_id": "dev-1"}})
	if resp.OK || !strings.Contains(resp.Error, "bridge revoke failed") {
		t.Fatalf("failure swallowed: %+v", resp)
	}
}

func TestUnknownOpAndVersionFailClosed(t *testing.T) {
	caller := Identity{UID: "1000", SID: "S-1-5-21-1000", User: "takomi"}
	s, err := NewServer(&stubBackend{}, sameUserAuth{want: caller})
	if err != nil {
		t.Fatal(err)
	}
	if resp := s.Handle(caller, Request{Version: 2, Op: OpStatus}); resp.OK {
		t.Fatalf("unsupported version accepted: %+v", resp)
	}
	if resp := s.Handle(caller, Request{Version: 1, Op: "delete-everything"}); resp.OK || !strings.Contains(resp.Error, ErrUnknownOp.Error()) {
		t.Fatalf("unknown op accepted: %+v", resp)
	}
}

func TestPolicyReloadAndStopAreSerialized(t *testing.T) {
	caller := Identity{UID: "1000", SID: "S-1-5-21-1000", User: "takomi"}
	b := &stubBackend{}
	s, err := NewServer(b, sameUserAuth{want: caller})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			op := OpPolicyReload
			if i%2 == 0 {
				op = OpRevokeDevice
			}
			s.Handle(caller, Request{Version: 1, Op: op, Args: map[string]string{"stable_id": "dev"}})
		}(i)
	}
	wg.Wait()
	if b.reloads != 10 {
		t.Fatalf("reloads=%d want 10", b.reloads)
	}
}

// A successful OpStop must signal process exit: without this the runtime stops
// but the node process lingers (observed in the Phase 10.2 Windows E2E: three
// stopped nodes stayed alive holding their sshd/data dirs).
func TestStopOpSignalsProcessExit(t *testing.T) {
	s, err := NewServer(&stubBackend{}, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Stopped():
		t.Fatal("Stopped fired before any stop")
	default:
	}
	resp := s.Handle(Identity{UID: "u", SID: "s"}, Request{Version: 1, Op: OpStop})
	if !resp.OK {
		t.Fatalf("stop rejected: %+v", resp)
	}
	select {
	case <-s.Stopped():
	case <-time.After(time.Second):
		t.Fatal("Stopped did not fire after successful stop")
	}
}

// The Node IPC pipe/socket name must be scoped to the data dir: two local
// nodes (stale + new, or two users' installs) must never share one endpoint.
func TestNodeIPCNameIsPerDataDir(t *testing.T) {
	a, err := nodeIPCName(`C:\data\a`)
	if err != nil {
		t.Fatal(err)
	}
	b, err := nodeIPCName(`C:\data\b`)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("same IPC name for different data dirs: %q", a)
	}
	a2, err := nodeIPCName(`C:\data\a`)
	if err != nil {
		t.Fatal(err)
	}
	if a != a2 {
		t.Fatalf("IPC name not stable: %q vs %q", a, a2)
	}
}
