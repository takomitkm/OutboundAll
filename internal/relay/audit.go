// audit.go -- append-only JSONL lifecycle trail for the relay. One line per
// event; existing lines are never rewritten, so the file is safe to tail while
// enroll/revoke/purge operations are in flight.
package relay

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AuditEvent is one relay lifecycle event. At is RFC3339 UTC; Event uses dotted
// names such as credential.issue / node.enroll. Node carries the affected node
// name (or credential id for credential-scoped events); Detail adds context.
type AuditEvent struct {
	At     string `json:"at"`
	Event  string `json:"event"`
	Node   string `json:"node"`
	Detail string `json:"detail,omitempty"`
}

// AppendAudit appends ev as a single JSON line to auditPath, creating the parent
// directory as needed. The file is kept mode 0600 and is opened O_APPEND so a
// concurrent reader never sees a partially rewritten history.
func AppendAudit(auditPath string, ev AuditEvent) error {
	if auditPath == "" {
		return fmt.Errorf("relay: audit path is empty")
	}
	if ev.At == "" {
		ev.At = time.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("audit %s: %w", auditPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(auditPath), 0o700); err != nil {
		return fmt.Errorf("audit %s: %w", auditPath, err)
	}
	f, err := os.OpenFile(auditPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("audit %s: %w", auditPath, err)
	}
	defer f.Close()
	if err := os.Chmod(auditPath, 0o600); err != nil {
		return fmt.Errorf("audit %s: %w", auditPath, err)
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("audit %s: %w", auditPath, err)
	}
	return nil
}

// ReadAudit returns events from auditPath in append order (oldest first).
// last <= 0 means all events; otherwise only the last `last` are returned.
// A missing audit file means an empty history (relay that never logged an event).
func ReadAudit(auditPath string, last int) ([]AuditEvent, error) {
	f, err := os.Open(auditPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("audit %s: %w", auditPath, err)
	}
	defer f.Close()

	var events []AuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("audit %s:%d: %w", auditPath, lineNo, err)
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("audit %s: %w", auditPath, err)
	}
	if last > 0 && len(events) > last {
		events = events[len(events)-last:]
	}
	return events, nil
}
