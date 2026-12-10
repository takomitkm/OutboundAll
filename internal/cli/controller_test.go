package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/takomitkm/outboundall/internal/controller"
)

// sftpPortAnchor is a node-via-relay anchor with a remote loopback sshd port.
func sftpPortAnchor() controller.Anchor {
	return controller.Anchor{
		Node:       "node-a",
		RelayAddr:  "relay.example:2222",
		RelayUser:  "jumpuser",
		RemotePort: 4242,
	}
}

// TestSftpArgsNodePortFlag locks the sftp/ssh port-flag split: OpenSSH sftp
// takes uppercase -P, while ssh (used by the failover probe) takes -p.
func TestSftpArgsNodePortFlag(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OUTBOUNDALL_DATA_DIR", dir)
	os.MkdirAll(filepath.Join(dir, "keys"), 0o700)
	os.WriteFile(filepath.Join(dir, "keys", "manager.key"), []byte("dummy"), 0o600)
	args := sftpArgs(sftpPortAnchor())

	want := []string{
		"-i", managerKeyPath(),
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=" + controllerKnownHosts(),
		"-J", "jumpuser@relay.example:2222",
		"-P", "4242",
		"jumpuser@127.0.0.1",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("sftpArgs mismatch:\n got %q\nwant %q", args, want)
	}
	for _, a := range args {
		if a == "-p" {
			t.Fatal("sftpArgs must not contain the ssh-only lowercase -p port flag")
		}
	}
	if filepath.Base(managerKeyPath()) != "manager.key" {
		t.Fatalf("manager key path not reused: %s", managerKeyPath())
	}
	if got := controllerKnownHosts(); got != filepath.Join(os.Getenv("OUTBOUNDALL_DATA_DIR"), "known_hosts") {
		t.Fatalf("known_hosts path not reused: %s", got)
	}
}

// TestSftpArgsAliasPassThrough verifies ssh-alias anchors are passed through
// untouched: the alias owns its port/options in the user's ~/.ssh/config.
func TestSftpArgsAliasPassThrough(t *testing.T) {
	args := sftpArgs(controller.Anchor{Alias: "school-guest", LocalPort: 13401, RemotePort: 4242})
	if want := []string{"school-guest"}; !reflect.DeepEqual(args, want) {
		t.Fatalf("alias sftpArgs: got %q want %q", args, want)
	}
}

// TestSftpArgsLoopbackNoJump verifies co-located controller+relay anchors do
// not emit a jump hop (matching anchorArgs: jumping to 127.0.0.1:22 has no
// self-referential key on the relay).
func TestSftpArgsLoopbackNoJump(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OUTBOUNDALL_DATA_DIR", dir)
	os.MkdirAll(filepath.Join(dir, "keys"), 0o700)
	os.WriteFile(filepath.Join(dir, "keys", "manager.key"), []byte("dummy"), 0o600)
	a := controller.Anchor{Node: "local", RelayAddr: "127.0.0.1:2222", RelayUser: "user", RemotePort: 13435}
	args := sftpArgs(a)
	want := []string{
		"-i", managerKeyPath(),
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=" + controllerKnownHosts(),
		"-P", "13435",
		"user@127.0.0.1",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("sftpArgs(loopback) mismatch:\n got %q\nwant %q", args, want)
	}
}

// TestSftpArgsNoPort verifies no port flag is emitted when the anchor omits it,
// and the default relay user is "user".
func TestSftpArgsNoPort(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OUTBOUNDALL_DATA_DIR", dir)
	os.MkdirAll(filepath.Join(dir, "keys"), 0o700)
	os.WriteFile(filepath.Join(dir, "keys", "manager.key"), []byte("dummy"), 0o600)
	args := sftpArgs(controller.Anchor{Node: "n", RelayAddr: "relay.example:22"})
	want := []string{
		"-i", managerKeyPath(),
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=" + controllerKnownHosts(),
		"-J", "user@relay.example:22",
		"user@127.0.0.1",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("sftpArgs(no port) mismatch:\n got %q\nwant %q", args, want)
	}
}

// TestAnchorArgsKeepsLowercasePort guards the sibling path: ssh must keep -p.
func TestAnchorArgsKeepsLowercasePort(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OUTBOUNDALL_DATA_DIR", dir)
	os.MkdirAll(filepath.Join(dir, "keys"), 0o700)
	os.WriteFile(filepath.Join(dir, "keys", "manager.key"), []byte("dummy"), 0o600)
	args := anchorArgs(sftpPortAnchor())
	found := false
	for _, a := range args {
		if a == "-p" {
			found = true
		}
		if a == "-P" {
			t.Fatal("anchorArgs must not contain sftp-only uppercase -P")
		}
	}
	if !found {
		t.Fatalf("anchorArgs missing -p: %q", args)
	}
}

// TestControllerKnownHostsNoLeakedHandle locks the 2026-12-04 CI fix: the
// helper used to OpenFile without Close, so Windows refused to delete the
// file (TempDir cleanup: "known_hosts ... used by another process"). The file
// must be removable immediately after the call.
func TestControllerKnownHostsNoLeakedHandle(t *testing.T) {
	t.Setenv("OUTBOUNDALL_DATA_DIR", t.TempDir())
	p := controllerKnownHosts()
	if err := os.Remove(p); err != nil {
		t.Fatalf("known_hosts still held open after controllerKnownHosts(): %v", err)
	}
}
