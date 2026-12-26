package acp

import (
	"context"
	"errors"

	sdk "github.com/coder/acp-go-sdk"
)

// Standard JSON-RPC 2.0 and ACP error codes.
const (
	CodeParseError       = -32700
	CodeInvalidRequest   = -32600
	CodeMethodNotFound   = -32601
	CodeInvalidParams    = -32602
	CodeInternalError    = -32603
	CodeRequestCancelled = -32800
	CodeAuthRequired     = -32000
	CodeResourceNotFound = -32002
	CodeSessionBusy      = -32009
)

// Sentinel errors returned by internal/acp components.
var (
	ErrAuthRequired    = errors.New("acp: non-loopback bind requires an authenticator")
	ErrForbiddenOrigin = errors.New("acp: forbidden host or origin")
	ErrSessionNotFound = errors.New("acp: session not found")
	ErrSessionBusy     = errors.New("acp: session already has an active turn")
	ErrUnauthorized    = errors.New("acp: authentication required")
	ErrInvalidOption   = errors.New("acp: invalid configuration option")
	ErrUnsupportedMode = errors.New("acp: unsupported permission mode")
)

// NewResourceNotFound constructs an ACP -32002 resource_not_found JSON-RPC error.
func NewResourceNotFound(resource string, data any) *sdk.RequestError {
	payload := map[string]any{"resource": resource}
	if data != nil {
		payload["detail"] = data
	}
	return sdk.NewRequestError(CodeResourceNotFound, "Resource not found", payload)
}

// NewSessionBusy constructs a JSON-RPC server error (-32009) when a session in
// strict-exclusive mode already has an active turn in flight.
func NewSessionBusy(sessionID string) *sdk.RequestError {
	return sdk.NewRequestError(CodeSessionBusy, "Session busy", map[string]any{
		"sessionId": sessionID,
	})
}

// ToRequestError normalizes any Go error into an ACP *sdk.RequestError.
func ToRequestError(err error) *sdk.RequestError {
	if err == nil {
		return nil
	}
	var reqErr *sdk.RequestError
	if errors.As(err, &reqErr) {
		return reqErr
	}
	switch {
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrAuthRequired):
		return sdk.NewAuthRequired(map[string]any{"error": err.Error()})
	case errors.Is(err, ErrSessionNotFound):
		return NewResourceNotFound("session", err.Error())
	case errors.Is(err, ErrSessionBusy):
		return sdk.NewRequestError(CodeSessionBusy, "Session busy", map[string]any{"error": err.Error()})
	case errors.Is(err, ErrInvalidOption), errors.Is(err, ErrUnsupportedMode):
		return sdk.NewInvalidParams(map[string]any{"error": err.Error()})
	case errors.Is(err, context.Canceled):
		return sdk.NewRequestCancelled(map[string]any{"error": err.Error()})
	default:
		return sdk.NewInternalError(map[string]any{"error": err.Error()})
	}
}

func makeMeta(values map[string]any) sdk.Meta {
	if len(values) == 0 {
		return nil
	}
	m, _ := sdk.NewMeta(values)
	return m
}

func metaGetString(m sdk.Meta, key string) string {
	if m == nil {
		return ""
	}
	var s string
	if err := m.Get(key, &s); err != nil {
		return ""
	}
	return s
}

func metaGetInt(m sdk.Meta, key string) int {
	if m == nil {
		return 0
	}
	var n int
	if err := m.Get(key, &n); err == nil {
		return n
	}
	var f float64
	if err := m.Get(key, &f); err == nil {
		return int(f)
	}
	return 0
}
