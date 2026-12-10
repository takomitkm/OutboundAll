package revoke

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/takomitkm/outboundall/internal/platform"
)

// FileAuditor appends JSON audit events to a protected file. Each line is a
// complete event, so partial writes never corrupt earlier records.
type FileAuditor struct {
	mu   sync.Mutex
	path string
}

func NewFileAuditor(path string) (*FileAuditor, error) {
	if path == "" {
		return nil, ErrMissingTarget
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := platform.HardenDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := platform.HardenFile(path); err != nil {
		return nil, err
	}
	return &FileAuditor{path: path}, nil
}

func (a *FileAuditor) Record(action, target, detail string, at time.Time) error {
	if a == nil || a.path == "" {
		return ErrMissingTarget
	}
	line, err := json.Marshal(map[string]string{
		"at": at.UTC().Format(time.RFC3339), "action": action, "target": target, "detail": detail,
	})
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}
