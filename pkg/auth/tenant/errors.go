package tenant

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/peter061112/gag/pkg/spi"
)

// Sentinel errors returned by pkg/auth/tenant.
// Callers may also inspect spi.ErrNotFound, spi.ErrConflict, and spi.ErrReadOnlyAccount via errors.Is.
var (
	ErrMissingPrincipal     = errors.New("tenant: missing principal in context")
	ErrInvalidPrincipal     = errors.New("tenant: invalid principal")
	ErrForbidden            = errors.New("tenant: forbidden")
	ErrCSRFInvalid          = errors.New("tenant: invalid CSRF token")
	ErrOriginNotAllowed     = errors.New("tenant: origin not allowed")
	ErrInsufficientScope    = errors.New("tenant: insufficient token scope")
	ErrCookieOnlyEndpoint   = errors.New("tenant: endpoint requires interactive cookie authentication")
	ErrAppScopeMismatch     = errors.New("tenant: app scope mismatch")
	ErrVisibilityRestricted = errors.New("tenant: operation blocked under restricted visibility")
	ErrRunNotFound          = errors.New("tenant: run not found")
	ErrRunAlreadyExists     = errors.New("tenant: run already active")
)

// Canonical anti-enumeration and error JSON payloads.
// Every 404 (missing ID or cross-owner access) emits the exact same byte sequence
// so callers cannot enumerate foreign resource identifiers.
var (
	canonicalNotFoundBody     = []byte(`{"error":"not_found"}`)
	canonicalConflictBody     = []byte(`{"error":"conflict"}`)
	canonicalUnauthorizedBody = []byte(`{"error":"unauthorized"}`)
)

// WriteNotFound writes the canonical anti-enumeration HTTP 404 response.
// Cross-owner private resource access and non-existent IDs emit byte-for-byte
// identical status, headers, and JSON body.
func WriteNotFound(w http.ResponseWriter) {
	writeJSONErrorBytes(w, http.StatusNotFound, canonicalNotFoundBody)
}

// WriteConflict writes the canonical HTTP 409 conflict response without
// exposing any information about the existing resource owner or metadata.
func WriteConflict(w http.ResponseWriter) {
	writeJSONErrorBytes(w, http.StatusConflict, canonicalConflictBody)
}

// WriteUnauthorized writes the canonical HTTP 401 unauthorized response.
func WriteUnauthorized(w http.ResponseWriter) {
	writeJSONErrorBytes(w, http.StatusUnauthorized, canonicalUnauthorizedBody)
}

// WriteForbidden writes a canonical HTTP 403 JSON response with the given error code.
func WriteForbidden(w http.ResponseWriter, code string) {
	if code == "" {
		code = "forbidden"
	}
	payload, err := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: code})
	if err != nil {
		payload = []byte(`{"error":"forbidden"}`)
	}
	writeJSONErrorBytes(w, http.StatusForbidden, payload)
}

// WriteDecisionError writes the HTTP response matching a denied RBAC Decision.
// Cross-owner 404 denials emit the exact byte-for-byte canonical not_found payload.
func WriteDecisionError(w http.ResponseWriter, dec Decision) {
	if dec.Allowed {
		return
	}
	switch dec.HTTPStatus {
	case http.StatusNotFound:
		WriteNotFound(w)
	case http.StatusConflict:
		WriteConflict(w)
	case http.StatusUnauthorized:
		WriteUnauthorized(w)
	default:
		code := dec.ErrorCode
		if code == "" {
			if errors.Is(dec.Err, spi.ErrReadOnlyAccount) {
				code = "read_only_account"
			} else {
				code = "forbidden"
			}
		}
		WriteForbidden(w, code)
	}
}

func writeJSONErrorBytes(w http.ResponseWriter, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
