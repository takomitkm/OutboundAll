package openssh

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCheckClientPQKEX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture uses a POSIX shim; production uses the real ssh.exe")
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "ssh-good")
	bad := filepath.Join(dir, "ssh-bad")
	body := "#!/bin/sh\ncat <<'EOF'\ncurve25519-sha256\nmlkem768x25519-sha256\nsntrup761x25519-sha512\nEOF\n"
	if err := os.WriteFile(good, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("#!/bin/sh\necho curve25519-sha256\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := CheckClientPQKEX(good)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v, want two PQ algorithms", got)
	}
	if _, err := CheckClientPQKEX(bad); !errors.Is(err, ErrNoPQKEX) {
		t.Fatalf("expected ErrNoPQKEX, got %v", err)
	}
}

func TestCurrentIsPinned(t *testing.T) {
	c := Current()
	if c.SHA256 == "" || c.URL == "" || c.Version == "" {
		t.Fatalf("incomplete pin: %+v", c)
	}
}
