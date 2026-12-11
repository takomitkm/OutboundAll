package installer

import (
	"errors"
	"os"
	"path/filepath"
)

// RemoveNodeFiles removes one Node's local files. Identity material (tsnet
// state and host keys) is preserved unless reset is true.
func RemoveNodeFiles(dataDir string, reset bool) error {
	if dataDir == "" {
		return errors.New("installer: data dir required")
	}
	if reset {
		return os.RemoveAll(dataDir)
	}
	entries := []string{
		"config-v2.json", "authorize-v3.json", "enroll-v2.json", "enroll.token.sha256",
		"logs", "state",
	}
	for _, name := range entries {
		if err := os.RemoveAll(filepath.Join(dataDir, name)); err != nil {
			return err
		}
	}
	return nil
}
