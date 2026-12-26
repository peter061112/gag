package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/resilience"
)

// TrustLevel classifies provenance trustworthiness of a tool's output (aligned with FUN-110 & FUN-143).
type TrustLevel string

const (
	TrustTrusted     TrustLevel = "trusted"
	TrustSemiTrusted TrustLevel = "semi_trusted"
	TrustUntrusted   TrustLevel = "untrusted"
)

// ContentPartType and ContentPart alias pkg/resilience so tools and multimodal bridge share one type.
type (
	ContentPartType = resilience.ContentPartType
	ContentPart     = resilience.ContentPart
)

const (
	ContentPartText     = resilience.ContentPartText
	ContentPartImage    = resilience.ContentPartImage
	ContentPartDocument = resilience.ContentPartDocument
)

// Sentinel errors returned by pkg/tools.
var (
	ErrInvalidToolName    = errors.New("tools: invalid tool name")
	ErrDuplicateTool      = errors.New("tools: duplicate tool name")
	ErrToolNotFound       = errors.New("tools: tool not found")
	ErrToolDisabled       = errors.New("tool disabled; do not retry")
	ErrToolPanicked       = errors.New("ERR_TOOL_PANICKED: tool execution panicked")
	ErrPermissionDenied   = errors.New("tools: permission denied")
	ErrCapabilityInactive = errors.New("tools: capability not active")
	ErrInvalidArguments   = errors.New("tools: invalid arguments")
	ErrSandboxRejected    = errors.New("tools: sandbox policy rejected call")
)

var validToolNamePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

// ValidateToolName enforces [a-zA-Z0-9._-] and max length 64.
func ValidateToolName(name string) error {
	if !validToolNamePattern.MatchString(name) {
		return fmt.Errorf("%w: %q must match ^[a-zA-Z0-9._-]{1,64}$", ErrInvalidToolName, name)
	}
	return nil
}

// ToolSpec declares metadata, JSON Schema parameters, safety attributes, and trust level for a Tool.
type ToolSpec struct {
	Name            string          `json:"name"`
	Namespace       string          `json:"namespace,omitempty"`
	Group           string          `json:"tool_group,omitempty"`
	Description     string          `json:"description"`
	Parameters      json.RawMessage `json:"parameters"`
	ReadOnly        bool            `json:"read_only,omitempty"`
	Mutating        bool            `json:"mutating,omitempty"`
	Destructive     bool            `json:"destructive,omitempty"`
	RequireApproval bool            `json:"require_approval,omitempty"`
	Deferred        bool            `json:"deferred,omitempty"`
	Capability      string          `json:"capability,omitempty"`
	TrustLevel      TrustLevel      `json:"trust_level,omitempty"`
	UntrustedOutput bool            `json:"untrusted_output,omitempty"`
	Timeout         time.Duration   `json:"timeout,omitempty"`
	MaxOutputBytes  int             `json:"max_output_bytes,omitempty"`
}

// EffectiveGroup returns a low-cardinality tool_group Prometheus label for this tool.
func (s ToolSpec) EffectiveGroup() string {
	if g := strings.TrimSpace(s.Group); g != "" {
		return g
	}
	if ns := strings.TrimSpace(s.Namespace); ns != "" {
		if dot := strings.IndexByte(ns, '.'); dot > 0 {
			return ns[:dot]
		}
		return ns
	}
	return "default"
}

// IsHighRisk reports whether this tool performs mutating, destructive, or approval-gated actions.
func (s ToolSpec) IsHighRisk() bool {
	return s.Mutating || s.Destructive || s.RequireApproval
}

// IsUntrusted reports whether tool output must be wrapped in an untrusted fence and taint the session.
func (s ToolSpec) IsUntrusted() bool {
	return s.UntrustedOutput || s.TrustLevel == TrustUntrusted
}

// ToolResult is the structured execution result carrying text, typed data, multimodal parts,
// deterministic artifacts, protocol-whitelisted citation sources, and runtime error/spill metadata.
type ToolResult struct {
	Text           string                         `json:"text,omitempty"`
	Data           any                            `json:"data,omitempty"`
	ContentParts   []ContentPart                  `json:"content_parts,omitempty"`
	Artifacts      []events.ArtifactUpsertPayload `json:"artifacts,omitempty"`
	Sources        []events.SourceRef             `json:"sources,omitempty"`
	IsError        bool                           `json:"is_error,omitempty"`
	ErrorCode      string                         `json:"error_code,omitempty"`
	PanicRecovered bool                           `json:"panic_recovered,omitempty"`
	TaintTriggered bool                           `json:"taint_triggered,omitempty"`
	SpillRef       *resilience.SpillArtifactRef   `json:"spill_ref,omitempty"`
}

// ToResilienceInput converts ToolResult into a protocol-neutral multimodal bridge input.
func (r ToolResult) ToResilienceInput(callID, toolName string) resilience.ToolResultInput {
	return resilience.ToolResultInput{
		ToolCallID: callID,
		ToolName:   toolName,
		Text:       r.Text,
		Parts:      r.ContentParts,
		IsError:    r.IsError,
	}
}

// Tool is the low-level executable tool interface for Go SDK tools, scripts, and MCP bridges.
type Tool interface {
	Spec() ToolSpec
	Execute(ctx context.Context, args json.RawMessage) (ToolResult, error)
}

// ToolOption customizes ToolSpec metadata during NewFuncTool construction.
type ToolOption func(*ToolSpec)

// WithDescription sets or overrides the tool description.
func WithDescription(desc string) ToolOption {
	return func(s *ToolSpec) { s.Description = desc }
}

// WithNamespace assigns a logical namespace prefix (e.g. "jobs", "mcp.tracker").
func WithNamespace(ns string) ToolOption {
	return func(s *ToolSpec) { s.Namespace = strings.Trim(strings.TrimSpace(ns), ".") }
}

// WithGroup sets the low-cardinality tool_group Prometheus label for telemetry histograms.
func WithGroup(group string) ToolOption {
	return func(s *ToolSpec) { s.Group = strings.TrimSpace(group) }
}

// WithReadOnly marks the tool as read-only (safe for parallel Pass 3 execution).
func WithReadOnly(v bool) ToolOption {
	return func(s *ToolSpec) {
		s.ReadOnly = v
		if v {
			s.Mutating = false
			s.Destructive = false
		}
	}
}

// WithMutating marks the tool as state-mutating (disables parallel read-only batching and triggers taint checks).
func WithMutating(v bool) ToolOption {
	return func(s *ToolSpec) {
		s.Mutating = v
		if v {
			s.ReadOnly = false
		}
	}
}

// WithDestructive marks the tool as destructive (implies mutating and non-read-only).
func WithDestructive(v bool) ToolOption {
	return func(s *ToolSpec) {
		s.Destructive = v
		if v {
			s.Mutating = true
			s.ReadOnly = false
		}
	}
}

// WithRequireApproval flags that this tool requires explicit interactive/policy approval.
func WithRequireApproval(v bool) ToolOption {
	return func(s *ToolSpec) { s.RequireApproval = v }
}

// WithDeferred marks the tool for Tier-1 native defer_loading or Tier-2 dynamic gateway routing.
func WithDeferred(v bool) ToolOption {
	return func(s *ToolSpec) { s.Deferred = v }
}

// WithCapability binds this tool to a named L1 capability pack that must be active before execution.
func WithCapability(capID string) ToolOption {
	return func(s *ToolSpec) { s.Capability = strings.TrimSpace(capID) }
}

// WithTrustLevel sets the tool output provenance trust level. TrustUntrusted enables untrusted fencing.
func WithTrustLevel(level TrustLevel) ToolOption {
	return func(s *ToolSpec) {
		s.TrustLevel = level
		if level == TrustUntrusted {
			s.UntrustedOutput = true
		}
	}
}

// WithUntrustedOutput marks tool output as untrusted, automatically wrapping output in taint.WrapUntrusted
// and monotonically tainting the session tracker.
func WithUntrustedOutput(v bool) ToolOption {
	return func(s *ToolSpec) {
		s.UntrustedOutput = v
		if v {
			s.TrustLevel = TrustUntrusted
		}
	}
}

// WithTimeout sets the per-invocation execution timeout.
func WithTimeout(d time.Duration) ToolOption {
	return func(s *ToolSpec) {
		if d > 0 {
			s.Timeout = d
		}
	}
}

// WithMaxOutputBytes overrides the output truncation / spill byte ceiling for this tool.
func WithMaxOutputBytes(n int) ToolOption {
	return func(s *ToolSpec) {
		if n > 0 {
			s.MaxOutputBytes = n
		}
	}
}

type funcTool[In any, Out any] struct {
	spec ToolSpec
	fn   func(context.Context, In) (Out, error)
}

// NewFuncTool constructs a strongly-typed Go SDK Tool using reflection to auto-derive
// its JSON Schema from In, validate inputs on execution, and encode Out into ToolResult.
func NewFuncTool[In any, Out any](
	name, desc string,
	fn func(context.Context, In) (Out, error),
	opts ...ToolOption,
) (Tool, error) {
	if fn == nil {
		return nil, errors.New("tools: handler function must not be nil")
	}
	var zeroIn In
	schema, err := GenerateSchema(reflect.TypeOf(zeroIn))
	if err != nil {
		return nil, err
	}

	spec := ToolSpec{
		Name:        strings.TrimSpace(name),
		Description: desc,
		Parameters:  schema,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&spec)
		}
	}
	if spec.Namespace != "" && !strings.HasPrefix(spec.Name, spec.Namespace+".") {
		spec.Name = spec.Namespace + "." + spec.Name
	}
	if err := ValidateToolName(spec.Name); err != nil {
		return nil, err
	}

	return &funcTool[In, Out]{
		spec: spec,
		fn:   fn,
	}, nil
}

func (f *funcTool[In, Out]) Spec() ToolSpec {
	return f.spec
}

func (f *funcTool[In, Out]) Execute(ctx context.Context, args json.RawMessage) (ToolResult, error) {
	if err := ValidateArgsAgainstSchema(args, f.spec.Parameters); err != nil {
		return ToolResult{
			IsError:   true,
			ErrorCode: "invalid_arguments",
			Text:      err.Error(),
		}, err
	}

	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}

	var in In
	if err := json.Unmarshal(trimmed, &in); err != nil {
		wrapped := fmt.Errorf("%w: %v", ErrInvalidArguments, err)
		return ToolResult{
			IsError:   true,
			ErrorCode: "invalid_arguments",
			Text:      wrapped.Error(),
		}, wrapped
	}

	out, err := f.fn(ctx, in)
	if err != nil {
		// If the business function returned a structured ToolResult alongside the error, preserve fields.
		if tr, ok := any(out).(ToolResult); ok {
			tr.IsError = true
			if tr.Text == "" {
				tr.Text = err.Error()
			}
			return tr, err
		}
		return ToolResult{
			IsError: true,
			Text:    err.Error(),
		}, err
	}

	switch v := any(out).(type) {
	case ToolResult:
		return v, nil
	case *ToolResult:
		if v == nil {
			return ToolResult{}, nil
		}
		return *v, nil
	case string:
		return ToolResult{Text: v, Data: out}, nil
	default:
		encoded, mErr := json.Marshal(out)
		if mErr != nil {
			return ToolResult{IsError: true, Text: mErr.Error()}, mErr
		}
		return ToolResult{
			Text: string(encoded),
			Data: out,
		}, nil
	}
}

// RawTool implements Tool for dynamic scripts or MCP bridges with an explicit JSON Schema.
type RawTool struct {
	spec ToolSpec
	fn   func(ctx context.Context, args json.RawMessage) (ToolResult, error)
}

// NewRawTool constructs a Tool with a caller-supplied JSON Schema and raw JSON handler.
func NewRawTool(
	name, desc string,
	schema json.RawMessage,
	fn func(ctx context.Context, args json.RawMessage) (ToolResult, error),
	opts ...ToolOption,
) (Tool, error) {
	if fn == nil {
		return nil, errors.New("tools: raw handler must not be nil")
	}
	if len(bytes.TrimSpace(schema)) == 0 {
		schema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	spec := ToolSpec{
		Name:        strings.TrimSpace(name),
		Description: desc,
		Parameters:  schema,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&spec)
		}
	}
	if spec.Namespace != "" && !strings.HasPrefix(spec.Name, spec.Namespace+".") {
		spec.Name = spec.Namespace + "." + spec.Name
	}
	if err := ValidateToolName(spec.Name); err != nil {
		return nil, err
	}
	return &RawTool{spec: spec, fn: fn}, nil
}

func (r *RawTool) Spec() ToolSpec { return r.spec }

func (r *RawTool) Execute(ctx context.Context, args json.RawMessage) (ToolResult, error) {
	return r.fn(ctx, args)
}

// FilterSafeSources enforces the strict XSS protocol allowlist on Sources[]:
// permits http:// and https:// via events.FilterSafeSources plus safe single-slash
// site-relative paths ("/..."), rejecting protocol-relative "//", backslash "/\",
// control characters, javascript:, data:, vbscript:, and file:.
func FilterSafeSources(in []events.SourceRef) []events.SourceRef {
	if len(in) == 0 {
		return nil
	}
	out := make([]events.SourceRef, 0, len(in))
	for _, src := range in {
		if isSafeToolSourceURL(src.URL) {
			out = append(out, src)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isSafeToolSourceURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return false
		}
	}
	if len(events.FilterSafeSources([]events.SourceRef{{URL: trimmed}})) == 1 {
		return true
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, `/\`) {
		return true
	}
	return false
}
