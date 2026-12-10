package control

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrKeyIssue = errors.New("control: failed to issue enrollment key")

// KeyIssuer mints a short-lived, single-use Headscale PreAuthKey for one
// verified user. It is implemented only on the protected 102 control host;
// Nodes never receive the management credential that backs it.
type KeyIssuer interface {
	IssuePreAuthKey(userID string) (string, error)
}

// EnrollmentResult carries the one-time key in memory only. Callers must
// inject it into the tsnet process environment and never persist it.
type EnrollmentResult struct {
	NodeID     string
	UserID     string
	PreAuthKey string
	ExpiresAt  string
}

// EnrollNode redeems a one-time invite for a verified user and mints a short
// PreAuthKey. The raw key is returned in memory only; the caller injects it
// into the Node process environment and never writes it to disk.
func EnrollNode(s *Service, issuer KeyIssuer, token, verifiedUserID string) (EnrollmentResult, error) {
	if err := validateEnrollmentInput(token, verifiedUserID); err != nil {
		return EnrollmentResult{}, err
	}
	if s == nil || issuer == nil {
		return EnrollmentResult{}, errors.New("control: enrollment service and key issuer are required")
	}
	entry, err := s.Redeem(token, verifiedUserID)
	if err != nil {
		return EnrollmentResult{}, err // ErrInvalidToken / ErrTokenUserMismatch
	}
	key, err := issuer.IssuePreAuthKey(verifiedUserID)
	if err != nil {
		return EnrollmentResult{}, fmt.Errorf("%w: %v", ErrKeyIssue, err)
	}
	return EnrollmentResult{
		NodeID: entry.NodeID, UserID: verifiedUserID, PreAuthKey: key,
		ExpiresAt: entry.ExpiresAt.UTC().Format(time.RFC3339),
	}, nil
}

func validateEnrollmentInput(token, verifiedUserID string) error {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(verifiedUserID) == "" {
		return fmt.Errorf("%w: token and verified user are required", ErrInvalidToken)
	}
	return nil
}

// EnrollNodePersisted is the durable variant: it redeems the invite, saves the
// used state (so a restart cannot replay it), and only then mints the key.
// A store failure aborts before any credential is handed out.
func EnrollNodePersisted(s *Service, issuer KeyIssuer, token, verifiedUserID, persistPath string) (EnrollmentResult, error) {
	if err := validateEnrollmentInput(token, verifiedUserID); err != nil {
		return EnrollmentResult{}, err
	}
	if s == nil || issuer == nil {
		return EnrollmentResult{}, errors.New("control: enrollment service and key issuer are required")
	}
	entry, err := s.Redeem(token, verifiedUserID)
	if err != nil {
		return EnrollmentResult{}, err
	}
	if persistPath != "" {
		if err := s.Save(persistPath); err != nil {
			return EnrollmentResult{}, fmt.Errorf("%w: store: %v", ErrKeyIssue, err)
		}
	}
	key, err := issuer.IssuePreAuthKey(verifiedUserID)
	if err != nil {
		return EnrollmentResult{}, fmt.Errorf("%w: %v", ErrKeyIssue, err)
	}
	return EnrollmentResult{
		NodeID: entry.NodeID, UserID: verifiedUserID, PreAuthKey: key,
		ExpiresAt: entry.ExpiresAt.UTC().Format(time.RFC3339),
	}, nil
}
