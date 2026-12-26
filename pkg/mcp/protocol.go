package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Protocol versions and standard MCP HTTP header constants.
const (
	ProtocolVersion20251125 = "2025-11-25"
	ProtocolVersion20260728 = "2026-07-28"

	HeaderSessionID       = "Mcp-Session-Id"
	HeaderProtocolVersion = "MCP-Protocol-Version"
	HeaderLastEventID     = "Last-Event-ID"

	ProtocolModeDual      = "dual"
	ProtocolModeStateful  = "stateful"
	ProtocolModeStateless = "stateless"

	DefaultEventStoreMaxEvents        = 1024
	DefaultMetricsLabelCardinalityCap = telemetry.DefaultMaxLabelCardinality
	DefaultMaxResourceBytes           = 64 * 1024

	ArtifactURIScheme   = "gag"
	ArtifactURITemplate = "gag://sessions/{id}/artifacts/{aid}"
)

// Custom JSON-RPC error codes aligned with HTTP multi-tenant status boundaries (FUN-112 / FUN-120 / FUN-142).
// Values reside in -32040..-32049 to avoid colliding with go-sdk jsonrpc2 internal codes (-32001..-32029).
const (
	CodeNotFound     int64 = -32044 // Anti-enumeration 404 for cross-owner/cross-tenant private resources
	CodeForbidden    int64 = -32043 // 403 for read-only accounts, missing scopes, or unauthorized writes
	CodeUnauthorized int64 = -32041 // 401 for missing/invalid authentication
)

// Sentinel errors returned by pkg/mcp.
var (
	ErrAuthRequiredForNonLoopback  = errors.New("mcp: explicit authenticator required for non-loopback listen address")
	ErrSamplingDisabled            = errors.New("mcp: sampling is disabled by default (opt-in required)")
	ErrSamplingContextForbidden    = errors.New("mcp: sampling includeContext value is forbidden")
	ErrSamplingDenied              = errors.New("mcp: sampling request denied")
	ErrSamplingQuotaExceeded       = errors.New("mcp: sampling quota exceeded")
	ErrHeadlessElicitationRejected = errors.New("mcp: elicitation rejected fail-closed in headless mode")
	ErrOAuthResourceMismatch       = errors.New("mcp: oauth resource indicator mismatch (RFC 8707/9728)")
	ErrOAuthUnauthorized           = errors.New("mcp: oauth authorization or token refresh failed (401)")
	ErrServerNotFound              = errors.New("mcp: server not connected")
	ErrToolNotExposed              = errors.New("mcp: tool not exposed")
	ErrForbiddenOrigin             = errors.New("mcp: forbidden Origin header (DNS-rebinding protection)")
	ErrForbiddenHost               = errors.New("mcp: forbidden Host header (DNS-rebinding protection)")
	ErrTaskNotFound                = errors.New("mcp: task not found")
	ErrUnauthorized                = errors.New("mcp: unauthorized (401)")
	ErrForbidden                   = errors.New("mcp: forbidden (403)")
	ErrNotFound                    = errors.New("mcp: not found (404)")
)

// StatusError carries an HTTP-aligned status code (401/403/404) alongside a JSON-RPC error
// so multi-tenant boundaries remain unambiguous across stdio and Streamable HTTP transports.
type StatusError struct {
	HTTPStatus int
	Code       int64
	Message    string
	Err        error
}

func (e *StatusError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("mcp status error %d", e.HTTPStatus)
}

func (e *StatusError) Unwrap() error {
	return e.Err
}

// ToJSONRPCError encodes StatusError as a structured *jsonrpc.Error preserving http_status in data.
func (e *StatusError) ToJSONRPCError() *jsonrpc.Error {
	data, _ := json.Marshal(map[string]any{
		"http_status": e.HTTPStatus,
	})
	return &jsonrpc.Error{
		Code:    e.Code,
		Message: e.Error(),
		Data:    data,
	}
}

// HTTPStatusFromError inspects an error (including wire *jsonrpc.Error returned across MCP calls)
// and extracts its semantic HTTP status code (401, 403, 404) when present.
func HTTPStatusFromError(err error) int {
	if err == nil {
		return http.StatusOK
	}
	var se *StatusError
	if errors.As(err, &se) {
		return se.HTTPStatus
	}
	if errors.Is(err, spi.ErrReadOnlyAccount) || errors.Is(err, ErrForbidden) {
		return http.StatusForbidden
	}
	if errors.Is(err, spi.ErrNotFound) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrTaskNotFound) {
		return http.StatusNotFound
	}
	if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrOAuthUnauthorized) {
		return http.StatusUnauthorized
	}
	var werr *jsonrpc.Error
	if errors.As(err, &werr) {
		if len(werr.Data) > 0 {
			var payload struct {
				HTTPStatus int `json:"http_status"`
			}
			if json.Unmarshal(werr.Data, &payload) == nil && payload.HTTPStatus > 0 {
				return payload.HTTPStatus
			}
		}
		switch werr.Code {
		case CodeNotFound:
			return http.StatusNotFound
		case CodeForbidden:
			return http.StatusForbidden
		case CodeUnauthorized:
			return http.StatusUnauthorized
		}
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not found (404)") || strings.Contains(msg, "resource not found"):
		return http.StatusNotFound
	case strings.Contains(msg, "forbidden (403)") || strings.Contains(msg, "read-only account"):
		return http.StatusForbidden
	case strings.Contains(msg, "unauthorized (401)"):
		return http.StatusUnauthorized
	default:
		return 0
	}
}

func newNotFoundError(detail string) error {
	msg := "mcp: not found (404)"
	if detail != "" {
		msg = "mcp: " + detail + " not found (404)"
	}
	return &StatusError{
		HTTPStatus: http.StatusNotFound,
		Code:       CodeNotFound,
		Message:    msg,
		Err:        ErrNotFound,
	}
}

func newReadOnlyForbiddenError() error {
	return &StatusError{
		HTTPStatus: http.StatusForbidden,
		Code:       CodeForbidden,
		Message:    fmt.Sprintf("mcp: forbidden (403): %v", spi.ErrReadOnlyAccount),
		Err:        spi.ErrReadOnlyAccount,
	}
}

func newForbiddenError(detail string) error {
	msg := "mcp: forbidden (403)"
	if detail != "" {
		msg = "mcp: forbidden (403): " + detail
	}
	return &StatusError{
		HTTPStatus: http.StatusForbidden,
		Code:       CodeForbidden,
		Message:    msg,
		Err:        ErrForbidden,
	}
}

func newUnauthorizedError(detail string) error {
	msg := "mcp: unauthorized (401)"
	if detail != "" {
		msg = "mcp: unauthorized (401): " + detail
	}
	return &StatusError{
		HTTPStatus: http.StatusUnauthorized,
		Code:       CodeUnauthorized,
		Message:    msg,
		Err:        ErrUnauthorized,
	}
}

// SupportedProtocolVersions returns all MCP protocol versions supported by the underlying official SDK.
func SupportedProtocolVersions() []string {
	return sdkmcp.SupportedProtocolVersions()
}

// IsDualVersionSupported reports whether ver is one of the primary dual-baseline MCP protocol versions.
func IsDualVersionSupported(ver string) bool {
	return ver == ProtocolVersion20251125 || ver == ProtocolVersion20260728
}

// SanitizeIdentifier deterministically converts an arbitrary server or tool identifier into
// a safe ASCII identifier matching [a-zA-Z0-9_-]+.
func SanitizeIdentifier(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unnamed"
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	prevSep := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
			prevSep = false
		} else if !prevSep {
			b.WriteByte('_')
			prevSep = true
		}
	}
	out := strings.Trim(b.String(), "_-")
	if out == "" {
		sum := sha256.Sum256([]byte(raw))
		return "id_" + hex.EncodeToString(sum[:4])
	}
	return out
}

// CanonicalToolName constructs the collision-proof canonical session tool name "mcp.<server>.<tool>".
// It guarantees strict compliance with pkg/tools ValidateToolName (^[a-zA-Z0-9._-]{1,64}$).
func CanonicalToolName(serverName, remoteToolName string) string {
	srv := SanitizeIdentifier(serverName)
	tool := SanitizeIdentifier(remoteToolName)
	full := "mcp." + srv + "." + tool
	if len(full) <= 64 {
		return full
	}
	sum := sha256.Sum256([]byte(serverName + "\x00" + remoteToolName))
	suffix := "_" + hex.EncodeToString(sum[:4]) // 9 bytes
	if len(srv) > 20 {
		srv = strings.TrimRight(srv[:20], "_-")
		if srv == "" {
			srv = "srv"
		}
	}
	prefix := "mcp." + srv + "."
	avail := 64 - len(prefix) - len(suffix)
	if avail < 1 {
		avail = 1
	}
	if len(tool) > avail {
		tool = strings.TrimRight(tool[:avail], "_-")
		if tool == "" {
			tool = "t"
		}
	}
	return prefix + tool + suffix
}

// PromptSlashCommand returns the canonical CLI slash command for a remote MCP prompt.
func PromptSlashCommand(serverName, promptName string) string {
	return "/mcp:" + SanitizeIdentifier(serverName) + ":" + SanitizeIdentifier(promptName)
}

// ToolFilterConfig controls allowlist/denylist filtering of MCP tools.
type ToolFilterConfig struct {
	Allowlist []string `toml:"allowlist" json:"allowlist,omitempty"`
	Denylist  []string `toml:"denylist" json:"denylist,omitempty"`
}

// Allows reports whether name passes the allowlist/denylist filter.
func (f ToolFilterConfig) Allows(name string) bool {
	if len(f.Allowlist) > 0 {
		matched := false
		for _, a := range f.Allowlist {
			if matchToolPattern(name, a) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, d := range f.Denylist {
		if matchToolPattern(name, d) {
			return false
		}
	}
	return true
}

func matchToolPattern(name, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	if p == "*" {
		return true
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(p, "*"))
	}
	return name == p
}

// SanitizeMCPTool strips hidden Unicode steganography, BiDi overrides, and zero-width characters
// from a remote MCP tool's description, title, annotations title, and parameter/output schemas.
func SanitizeMCPTool(t *sdkmcp.Tool) (*sdkmcp.Tool, int) {
	if t == nil {
		return nil, 0
	}
	cp := *t
	total := 0

	var n int
	cp.Description, n = taint.SanitizeToolDescription(cp.Description)
	total += n
	cp.Title, n = taint.SanitizeToolDescription(cp.Title)
	total += n

	if cp.Annotations != nil {
		ann := *cp.Annotations
		ann.Title, n = taint.SanitizeToolDescription(ann.Title)
		total += n
		cp.Annotations = &ann
	}
	if cp.InputSchema != nil {
		cp.InputSchema, n = sanitizeSchemaValue(cp.InputSchema)
		total += n
	}
	if cp.OutputSchema != nil {
		cp.OutputSchema, n = sanitizeSchemaValue(cp.OutputSchema)
		total += n
	}
	return &cp, total
}

func sanitizeSchemaValue(v any) (any, int) {
	switch val := v.(type) {
	case string:
		return taint.SanitizeToolDescription(val)
	case []any:
		total := 0
		out := make([]any, len(val))
		for i, item := range val {
			c, n := sanitizeSchemaValue(item)
			out[i] = c
			total += n
		}
		return out, total
	case map[string]any:
		total := 0
		out := make(map[string]any, len(val))
		for k, item := range val {
			ck, kn := taint.SanitizeToolDescription(k)
			cv, vn := sanitizeSchemaValue(item)
			out[ck] = cv
			total += kn + vn
		}
		return out, total
	case json.RawMessage:
		var decoded any
		if err := json.Unmarshal(val, &decoded); err != nil {
			cleaned, n := taint.SanitizeToolDescription(string(val))
			return json.RawMessage(cleaned), n
		}
		cleaned, n := sanitizeSchemaValue(decoded)
		if n == 0 {
			return val, 0
		}
		b, err := json.Marshal(cleaned)
		if err != nil {
			return val, n
		}
		return json.RawMessage(b), n
	default:
		return v, 0
	}
}

// InjectMetaTrace injects W3C traceparent/tracestate from ctx into params._meta.
func InjectMetaTrace(ctx context.Context, params sdkmcp.Params) {
	if params == nil {
		return
	}
	if _, ok := telemetry.TraceFromContext(ctx); !ok {
		return
	}
	meta := params.GetMeta()
	if meta == nil {
		meta = make(map[string]any)
	}
	telemetry.InjectRPCMeta(ctx, meta)
	params.SetMeta(meta)
}

// ExtractMetaTrace extracts W3C traceparent/tracestate from an inbound MCP request's _meta
// (falling back to HTTP headers on Streamable HTTP requests) into ctx.
func ExtractMetaTrace(ctx context.Context, req sdkmcp.Request) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if req == nil {
		return ctx
	}
	if p := req.GetParams(); p != nil {
		if meta := p.GetMeta(); len(meta) > 0 {
			next := telemetry.ExtractRPCMeta(ctx, meta)
			if _, ok := telemetry.TraceFromContext(next); ok {
				return next
			}
		}
	}
	if extra := req.GetExtra(); extra != nil && extra.Header != nil {
		return telemetry.ExtractHTTP(ctx, extra.Header)
	}
	return ctx
}

// ClientTraceMiddleware returns an MCP client sending middleware that injects W3C trace context
// into every outbound JSON-RPC request's _meta.
func ClientTraceMiddleware() sdkmcp.Middleware {
	return func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			if req != nil {
				InjectMetaTrace(ctx, req.GetParams())
			}
			return next(ctx, method, req)
		}
	}
}

// ServerTraceMiddleware returns an MCP server receiving middleware that extracts W3C trace context
// from _meta (or HTTP headers) and wraps request dispatch in a child telemetry span.
func ServerTraceMiddleware(tracer telemetry.Tracer) sdkmcp.Middleware {
	if tracer == nil {
		tracer = telemetry.NoopTracer()
	}
	return func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			ctx = ExtractMetaTrace(ctx, req)
			ctx, span := tracer.Start(ctx, "mcp.server."+method, telemetry.StringAttr("mcp.method", method))
			defer span.End()
			res, err := next(ctx, method, req)
			if err != nil {
				span.RecordError(err)
			}
			return res, err
		}
	}
}
