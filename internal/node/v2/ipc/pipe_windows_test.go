//go:build windows

package ipc

import (
	"context"
	"testing"
)

// Real named-pipe round trip: the server must create the pipe with the
// correct \\.\pipe\ prefix and the client must resolve the SAME per-user
// name. Both were broken (single-backslash prefix -> ERROR_INVALID_NAME;
// fixed literal server name vs per-user client name -> never found).
func TestNamedPipeRoundTrip(t *testing.T) {
	srv, err := NewServer(&stubBackend{status: NodeStatus{NodeName: "A-test"}}, allowAllAuthorizer{})
	if err != nil {
		t.Fatal(err)
	}
	name, err := NodePipeName(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tr, err := NewNamedPipe(name, srv)
	if err != nil {
		t.Fatalf("create named pipe: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = tr.Serve(ctx) }()
	defer tr.Close()

	cli, err := NewClient(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("status over pipe: %v", err)
	}
	if st.NodeName != "A-test" {
		t.Fatalf("wrong status over pipe: %+v", st)
	}
}

type allowAllAuthorizer struct{}

func (allowAllAuthorizer) Allow(Identity, string) bool { return true }
