package cli

import (
	"os"
	"path/filepath"
	"testing"

	canonical "github.com/takomitkm/outboundall/internal/configv2"
)

// The Node must serve SSH User CA certificate auth when the CA files are
// present in the conventional data-dir location, and must fail closed when
// only half of the pair is present (a principals file without a CA key, or a
// CA key without principals, silently means "no certificate auth worked").
func TestCAFilesFromDataDir(t *testing.T) {
	dir := t.TempDir()
	cfg := &canonical.Config{DataDir: dir}

	// No CA configured: legacy authorized_keys path, no error.
	f, err := caFilesFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.TrustedUserCAKeys != "" || f.AuthorizedPrincipalsFile != "" {
		t.Fatalf("unexpected CA files without CA dir: %+v", f)
	}

	caDir := filepath.Join(dir, "ca")
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		t.Fatal(err)
	}
	caPub := filepath.Join(caDir, "trusted_user_ca.pub")
	principals := filepath.Join(caDir, "principals")
	if err := os.WriteFile(caPub, []byte("ssh-ed25519 AAAA test-ca\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Half configured: CA key without principals must fail closed.
	if _, err := caFilesFor(cfg); err == nil {
		t.Fatal("half-configured CA (missing principals) accepted")
	}
	if err := os.WriteFile(principals, []byte("takomi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err = caFilesFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.TrustedUserCAKeys != caPub || f.AuthorizedPrincipalsFile != principals {
		t.Fatalf("CA files not wired: %+v", f)
	}
}
