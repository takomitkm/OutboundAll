package supervisor

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/takomitkm/outboundall/internal/config"
	"github.com/takomitkm/outboundall/internal/lockfile"
)

func TestBuildArgsContract(t *testing.T) {
	tun := Tunnel{
		Name:      "ssh",
		Remote:    "127.0.0.1:13441",
		Local:     "127.0.0.1:19022",
		KeyPath:   "keys/tunnel.key",
		RelayAddr: "10.101.54.192:18322",
		RelayUser: "user",
	}
	args := tun.BuildArgs("kh", config.Keepalive{IntervalSeconds: 15, CountMax: 3}, 10)
	joined := ""
	for _, a := range args {
		joined += a + "\x00"
	}
	for _, want := range []string{
		"-N\x00",
		"-R\x00",
		"127.0.0.1:13441:127.0.0.1:19022\x00", // exact literal -- permitlisten matches this (PITFALLS B1)
		"-p\x0018322\x00",
		"-i\x00keys/tunnel.key\x00",
		"BatchMode=yes",
		"ExitOnForwardFailure=yes",
		"ConnectTimeout=10",
		"ServerAliveInterval=15",
		"ServerAliveCountMax=3",
		"user@10.101.54.192",
	} {
		if !contains(joined, want) {
			t.Fatalf("args missing %q: %v", want, args)
		}
	}
	for _, banned := range []string{"localhost:", "0.0.0.0:"} {
		if contains(joined, banned) {
			t.Fatalf("security boundary violated (%q): %v", banned, args)
		}
	}
}

func contains(hay, needle string) bool {
	return len(needle) > 0 && len(hay) >= len(needle) && indexOf(hay, needle) >= 0
}

func indexOf(hay, needle string) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func TestTryAcquireInstanceLockAlreadyHeld(t *testing.T) {
	dataDir := t.TempDir()
	stateDir := filepath.Join(dataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	holder, err := lockfile.Acquire(filepath.Join(stateDir, "supervisor.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()

	type result struct {
		err error
	}
	ch := make(chan result, 1)
	go func() {
		l, err := TryAcquireInstanceLock(dataDir)
		if l != nil {
			l.Release()
		}
		ch <- result{err}
	}()
	select {
	case r := <-ch:
		if !errors.Is(r.err, lockfile.ErrLocked) {
			t.Fatalf("want ErrLocked, got %v", r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TryAcquireInstanceLock blocked while lock held")
	}
}

func TestProbeRelayRefused(t *testing.T) {
	// port 1 on loopback is our documented negative anchor (permitopen boundary too)
	if ProbeRelay("127.0.0.1:1", 300*time.Millisecond) {
		t.Fatal("nothing listens on 127.0.0.1:1; probe must fail")
	}
}
