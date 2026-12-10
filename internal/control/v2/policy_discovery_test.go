package control

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
)

type fakeNodeLister struct {
	nodes []HeadscaleNode
	err   error
	calls int
}

func (f *fakeNodeLister) ListNodes(ctx context.Context) ([]HeadscaleNode, error) {
	f.calls++
	return f.nodes, f.err
}

func hsNode(id, key, user string) HeadscaleNode {
	n := HeadscaleNode{ID: id, NodeKey: key, Name: "node-" + id}
	n.User.ID = user
	n.User.Name = "user-" + user
	return n
}

func policyDevicesFor(t *testing.T, svc *Service, pub ed25519.PublicKey, userID, nodeID string) []authv3.PolicyDevice {
	t.Helper()
	payload, err := svc.IssuePolicy(userID, nodeID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := authv3.VerifyPolicy(pub, payload, nodeID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return doc.Devices
}

// Discovery must register only the requested user's devices, and must skip
// entries without a stable id or NodeKey.
func TestSyncPolicyDevicesFiltersByUser(t *testing.T) {
	pub, priv := policySigner(t)
	svc := NewService()
	svc.SetPolicySigner(priv, 5*time.Minute)
	svc.SetNodeLister(&fakeNodeLister{nodes: []HeadscaleNode{
		hsNode("1", "nodekey:a", "1"),
		hsNode("2", "nodekey:b", "1"),
		hsNode("3", "nodekey:c", "2"), // another user
		hsNode("4", "", "1"),          // no key
		hsNode("5", "nodekey:e", ""),  // tagged / no user
	}})
	got, err := svc.SyncPolicyDevicesFromHeadscale(context.Background(), "1", "A-alice")
	if err != nil {
		t.Fatal(err)
	}
	if got != 2 {
		t.Fatalf("synced devices = %d, want 2", got)
	}
	devices := policyDevicesFor(t, svc, pub, "1", "A-alice")
	if len(devices) != 2 || devices[0].StableID != "1" || devices[1].StableID != "2" {
		t.Fatalf("wrong devices: %+v", devices)
	}
}

// A rotated NodeKey for the same StableID updates the existing grant.
func TestSyncPolicyDevicesUpdatesRotatedNodeKey(t *testing.T) {
	pub, priv := policySigner(t)
	svc := NewService()
	svc.SetPolicySigner(priv, 5*time.Minute)
	lister := &fakeNodeLister{nodes: []HeadscaleNode{hsNode("1", "nodekey:old", "1")}}
	svc.SetNodeLister(lister)
	if _, err := svc.SyncPolicyDevicesFromHeadscale(context.Background(), "1", "A-alice"); err != nil {
		t.Fatal(err)
	}
	if d := policyDevicesFor(t, svc, pub, "1", "A-alice"); d[0].NodeKey != "nodekey:old" {
		t.Fatalf("initial key wrong: %+v", d)
	}
	lister.nodes[0].NodeKey = "nodekey:new"
	if changed, err := svc.SyncPolicyDevicesFromHeadscale(context.Background(), "1", "A-alice"); err != nil || changed != 1 {
		t.Fatalf("rotation sync: changed=%d err=%v", changed, err)
	}
	if d := policyDevicesFor(t, svc, pub, "1", "A-alice"); d[0].NodeKey != "nodekey:new" {
		t.Fatalf("rotated key not applied: %+v", d)
	}
}

// The policy endpoint performs discovery before signing, so a Node with no
// local device registry gets the discovered grants automatically.
func TestPolicyEndpointUsesDiscoveredDevices(t *testing.T) {
	pub, priv := policySigner(t)
	svc := NewService()
	svc.SetPolicySigner(priv, 5*time.Minute)
	lister := &fakeNodeLister{nodes: []HeadscaleNode{hsNode("1", "nodekey:a", "1")}}
	svc.SetNodeLister(lister)
	srv := httptest.NewServer(NewControlMux(svc, &countingIssuer{}, EnrollOptions{}, AdminOptions{}))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/policy?user=1&node=A-alice")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	raw := make([]byte, 8192)
	n, _ := resp.Body.Read(raw)
	doc, err := authv3.VerifyPolicy(pub, raw[:n], "A-alice", time.Now())
	if err != nil || len(doc.Devices) != 1 || doc.Devices[0].StableID != "1" {
		t.Fatalf("discovered device missing: err=%v doc=%+v", err, doc)
	}
	if lister.calls != 1 {
		t.Fatalf("ListNodes calls = %d, want 1", lister.calls)
	}
}

// Discovery failure must fail closed: no signed policy is returned.
func TestPolicyEndpointFailsClosedWhenDiscoveryFails(t *testing.T) {
	_, priv := policySigner(t)
	svc := NewService()
	svc.SetPolicySigner(priv, 5*time.Minute)
	svc.SetNodeLister(&fakeNodeLister{err: context.DeadlineExceeded})
	srv := httptest.NewServer(NewControlMux(svc, &countingIssuer{}, EnrollOptions{}, AdminOptions{}))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/policy?user=1&node=A-alice")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("discovery failure status = %d, want 503", resp.StatusCode)
	}
}

// Discovered grants must be persisted in the Control store.
func TestPolicyEndpointPersistsDiscoveredDevices(t *testing.T) {
	pub, priv := policySigner(t)
	store := filepath.Join(t.TempDir(), "control.json")
	svc := NewService()
	svc.SetPolicySigner(priv, 5*time.Minute)
	svc.SetNodeLister(&fakeNodeLister{nodes: []HeadscaleNode{hsNode("1", "nodekey:a", "1")}})
	srv := httptest.NewServer(NewControlMux(svc, &countingIssuer{}, EnrollOptions{},
		AdminOptions{PersistPath: store}))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/policy?user=1&node=A-alice")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	reloaded, err := LoadService(store)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.SetPolicySigner(priv, 5*time.Minute)
	payload, err := reloaded.IssuePolicy("1", "A-alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := authv3.VerifyPolicy(pub, payload, "A-alice", time.Now())
	if err != nil || len(doc.Devices) != 1 || doc.Devices[0].StableID != "1" {
		t.Fatalf("discovered grant not persisted: err=%v doc=%+v", err, doc)
	}
}
