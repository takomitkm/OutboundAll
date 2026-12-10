package control

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// EnrollOptions configures the enrollment HTTP endpoint.
type EnrollOptions struct {
	// PersistPath, when set, saves the store after a successful redeem so a
	// restart cannot replay the invite. The save happens before the key is
	// issued: if it fails, no credential is handed out.
	PersistPath string
}

// NewEnrollHandler serves the one-line installer's enrollment exchange:
//
//	GET /enroll?token=<one-time-invite>
//
// The invite token is itself the credential; the bound user is derived
// server-side (never trusted from the request). If an X-Verified-User header
// is present it must match the invite's user. Responses never echo the token,
// the Headscale API key, or other secrets.
func NewEnrollHandler(svc *Service, issuer KeyIssuer, opts EnrollOptions) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/enroll", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		token := r.URL.Query().Get("token")
		if token == "" {
			writeErr(w, http.StatusBadRequest, "token required")
			return
		}
		if svc == nil || issuer == nil {
			writeErr(w, http.StatusServiceUnavailable, "enrollment not configured")
			return
		}
		boundUser, err := svc.UserForToken(token)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid or expired invite")
			return
		}
		if claimed := r.Header.Get("X-Verified-User"); claimed != "" && claimed != boundUser {
			writeErr(w, http.StatusForbidden, "invite bound to another user")
			return
		}
		res, err := EnrollNodePersisted(svc, issuer, token, boundUser, opts.PersistPath)
		if err != nil {
			if errors.Is(err, ErrKeyIssue) {
				writeErr(w, http.StatusBadGateway, "credential issuance failed")
			} else {
				writeErr(w, http.StatusUnauthorized, "invalid or expired invite")
			}
			return
		}
		out := struct {
			NodeID     string `json:"node_id"`
			PreAuthKey string `json:"pre_auth_key"`
			ExpiresAt  string `json:"expires_at"`
		}{NodeID: res.NodeID, PreAuthKey: res.PreAuthKey, ExpiresAt: res.ExpiresAt}
		_ = json.NewEncoder(w).Encode(out)
	})
	return mux
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + strings.ReplaceAll(msg, `"`, `'`) + `"}`))
}
