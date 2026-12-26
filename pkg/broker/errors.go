package broker

import (
	"encoding/json"
	"errors"
	"net/http"
)

// Sentinel errors returned by pkg/broker configuration validation and request enforcement.
var (
	ErrInvalidConfig    = errors.New("broker: invalid configuration")
	ErrConfigConflict   = errors.New("broker: conflicting route or tunnel policy")
	ErrRouteNotFound    = errors.New("broker: route not allowed")
	ErrMethodNotAllowed = errors.New("broker: HTTP method not allowed")
	ErrPathDenied       = errors.New("broker: path denied by policy")
	ErrActionNotAllowed = errors.New("broker: RPC action or query parameter not allowed")
	ErrPayloadTooLarge  = errors.New("broker: request body exceeds policy cap")
	ErrInvalidJSON      = errors.New("broker: invalid JSON body")
	ErrOutOfScope       = errors.New("broker: write target out of allowed scope")
	ErrGitPushDenied    = errors.New("broker: git-receive-pack is disabled")
	ErrGitRefDenied     = errors.New("broker: git push ref not allowed")
	ErrConnectDenied    = errors.New("broker: CONNECT destination denied")
	ErrL7Bypass         = errors.New("broker: CONNECT forbidden for L7-managed host")
	ErrSSRFBlocked      = errors.New("broker: upstream destination blocked by netguard")
	ErrSignerFailed     = errors.New("broker: upstream request signer failed")
)

func writeBrokerError(w http.ResponseWriter, status int, code string) {
	if code == "" {
		code = "forbidden"
	}
	payload, err := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: code})
	if err != nil {
		payload = []byte(`{"error":"forbidden"}`)
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}
