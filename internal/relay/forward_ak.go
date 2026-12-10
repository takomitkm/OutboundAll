// forward_ak.go -- optional forwarding-only authorized_keys maintenance.
//
// The relay's normal account owns the registry. A second, shell-less account
// (e.g. `oanode`) is used by nodes only to establish reverse tunnels; its
// authorized_keys lives at a path the relay account can write. Keeping it
// separate means node tunnel keys never gain the relay shell account's rights.
package relay

import (
	"errors"
	"os"
	"path/filepath"
)

// UpsertForwardNode adds/replaces one node line in a forwarding-only AK file.
func UpsertForwardNode(path, name, line string) error {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries := Parse(string(raw))
	entries, _ = UpsertNode(entries, name, line)
	return writeForwardAK(path, Render(entries))
}

// RemoveForwardNode deletes one node line from a forwarding-only AK file.
func RemoveForwardNode(path, name string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries := Parse(string(raw))
	entries, _ = RemoveNode(entries, name)
	return writeForwardAK(path, Render(entries))
}

func writeForwardAK(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
