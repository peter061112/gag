package gag

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

// RunTyped executes an L0 zero-tool, zero-session, zero-persistence strongly-typed
// structured LLM call returning T (FUN-141 §2.2.1).
// Automatically encodes OpenAI strict json_schema or Anthropic constrained tool_choice,
// validates output against the derived JSON Schema for T, and performs bounded self-repair
// retries (default 2, 0 to disable, hard cap 5).
func RunTyped[T any](ctx context.Context, rt *Runtime, req TypedRequest, opts ...TypedOption) (TypedResult[T], error) {
	var zero TypedResult[T]
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if rt == nil {
		return zero, fmt.Errorf("%w: runtime is nil", ErrInvalidArgument)
	}
	rt.mu.RLock()
	closed := rt.closed
	rt.mu.RUnlock()
	if closed {
		return zero, ErrRuntimeClosed
	}
	if rt.provider == nil {
		return zero, ErrProviderRequired
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&req)
		}
	}

	return executeTyped[T](ctx, rt, nil, "ephemeral", req)
}

// SessionRunTyped executes a session-scoped strongly-typed call (FUN-141 §2.2.1):
// when the session has tools registered, it first executes a ReAct turn inside sess
// to gather evidence via tools/subagents, then constrains final convergence to Go type T
// with full schema validation and bounded self-repair retries.
func SessionRunTyped[T any](ctx context.Context, sess *Session, req TypedRequest, opts ...TypedOption) (TypedResult[T], error) {
	var zero TypedResult[T]
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if sess == nil || sess.rt == nil {
		return zero, fmt.Errorf("%w: session is nil", ErrInvalidArgument)
	}
	sess.mu.RLock()
	closed := sess.closed
	archived := sess.meta.Archived
	sess.mu.RUnlock()
	if closed {
		return zero, ErrSessionClosed
	}
	if archived {
		return zero, ErrSessionArchived
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&req)
		}
	}

	// Step 1: Execute ReAct turn inside the session so tools/subagents can gather evidence.
	if strings.TrimSpace(req.Prompt) != "" {
		rh, err := sess.StartRun(ctx, PromptInput{
			Text:   req.Prompt,
			Model:  req.Model,
			Effort: req.Effort,
		})
		if err != nil {
			return zero, err
		}
		snap, waitErr := rh.Wait(ctx)
		if waitErr != nil {
			return zero, waitErr
		}
		// If the session turn already produced a valid JSON matching T directly, accept it without extra hop!
		schemaBytes, sErr := GenerateStrictSchema[T]()
		if sErr == nil && strings.TrimSpace(snap.FinalText) != "" {
			if val, raw, violations := parseAndValidateTyped[T](snap.FinalText, schemaBytes); len(violations) == 0 {
				recordRunTypedMetric(sess.rt, "session", sess.rt.providerName, "ok")
				return TypedResult[T]{
					Value:      val,
					RawJSON:    raw,
					Attempts:   1,
					Model:      snap.Model,
					Protocol:   effectiveTypedProtocol(sess.rt, req),
					DurationMS: snap.ExecutionSummary.DurationMS,
				}, nil
			}
		}
	}

	// Step 2: Run constrained convergence over full session history + tool evidence.
	sess.mu.RLock()
	histCopy := slices.Clone(sess.lastTurnHistory)
	if len(histCopy) == 0 {
		histCopy = slices.Clone(sess.history)
	}
	if req.Model == "" {
		req.Model = sess.meta.Model
	}
	sess.mu.RUnlock()

	convergeReq := req
	convergeReq.Messages = append(histCopy, req.Messages...)
	convergeReq.Prompt = "Based on the conversation and tool findings above, produce the final structured JSON output matching the required schema."
	return executeTyped[T](ctx, sess.rt, sess, "session", convergeReq)
}

func executeTyped[T any](ctx context.Context, rt *Runtime, sess *Session, mode string, req TypedRequest) (TypedResult[T], error) {
	var zero TypedResult[T]

	schemaBytes, err := GenerateStrictSchema[T]()
	if err != nil {
		return zero, fmt.Errorf("%w: derive schema: %v", ErrInvalidArgument, err)
	}

	proto := effectiveTypedProtocol(rt, req)
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = rt.cfg.Model
	}
	schemaName := strings.TrimSpace(req.SchemaName)
	if schemaName == "" {
		var zeroT T
		t := reflect.TypeOf(zeroT)
		for t != nil && t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if t != nil && t.Name() != "" {
			schemaName = sanitizeSchemaName(t.Name())
		} else {
			schemaName = "typed_response"
		}
	}

	maxRetries := resolveMaxTypedRetries(req)
	start := rt.clock()

	spanCtx, span := rt.tracer.Start(ctx, "gag.run_typed",
		telemetry.StringAttr("gag.typed.mode", mode),
		telemetry.StringAttr("gag.typed.protocol", string(proto)),
	)
	defer span.End()

	var sysBlocks []llm.SystemBlock
	if strings.TrimSpace(req.SystemPrompt) != "" {
		sysBlocks = append(sysBlocks, llm.SystemBlock{Text: req.SystemPrompt})
	}

	messages := make([]llm.Message, 0, len(req.Messages)+4)
	messages = append(messages, req.Messages...)
	if strings.TrimSpace(req.Prompt) != "" {
		messages = append(messages, llm.Message{
			Role:    "user",
			Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: req.Prompt}},
		})
	}

	effort := req.Effort
	if effort == "" {
		effort = spi.EffortNone
	}
	caps := rt.cfg.ModelCapabilities

	var (
		lastRaw        string
		lastViolations []SchemaViolation
		totalUsage     *llm.CanonicalUsage
	)

	for attempt := 1; attempt <= maxRetries+1; attempt++ {
		if err := spanCtx.Err(); err != nil {
			recordRunTypedMetric(rt, mode, rt.providerName, "error")
			return zero, err
		}

		llmReq := llm.Request{
			Model:           model,
			SystemBlocks:    sysBlocks,
			Messages:        slices.Clone(messages),
			Effort:          effort,
			MaxOutputTokens: req.MaxOutputTokens,
			Temperature:     req.Temperature,
			ExtraHeaders:    maps.Clone(req.ExtraHeaders),
			Capabilities:    &caps,
			StartedAt:       rt.clock(),
		}

		switch proto {
		case llm.ProtocolAnthropic:
			llmReq.Tools = []llm.ToolDefinition{{
				Name:        TypedOutputToolName,
				Description: "Return the final structured JSON output strictly matching the input schema.",
				Schema:      schemaBytes,
			}}
			llmReq.BodyOverrides = map[string]any{
				"tool_choice": map[string]any{
					"type": "tool",
					"name": TypedOutputToolName,
				},
			}
		default:
			llmReq.ResponseSchema = schemaBytes
			if proto == llm.ProtocolOpenAIChat {
				var schemaObj any
				_ = json.Unmarshal(schemaBytes, &schemaObj)
				llmReq.BodyOverrides = map[string]any{
					"response_format": map[string]any{
						"type": "json_schema",
						"json_schema": map[string]any{
							"name":   schemaName,
							"strict": true,
							"schema": schemaObj,
						},
					},
				}
			}
		}

		ch, err := rt.provider.Stream(spanCtx, llmReq)
		if err != nil {
			span.RecordError(err)
			recordRunTypedMetric(rt, mode, rt.providerName, "error")
			return zero, err
		}
		collected, err := llm.CollectStream(spanCtx, ch)
		if err != nil {
			span.RecordError(err)
			recordRunTypedMetric(rt, mode, rt.providerName, "error")
			return zero, err
		}

		if collected.Usage != nil {
			if totalUsage == nil {
				u := *collected.Usage
				totalUsage = &u
			} else {
				totalUsage.InputTokens += collected.Usage.InputTokens
				totalUsage.OutputTokens += collected.Usage.OutputTokens
				totalUsage.CacheReadTokens += collected.Usage.CacheReadTokens
				totalUsage.CacheWriteTokens += collected.Usage.CacheWriteTokens
				totalUsage.TotalTokens += collected.Usage.TotalTokens
				totalUsage.CostUSD += collected.Usage.CostUSD
			}
		}

		rawCandidate := extractTypedCandidate(proto, collected)
		lastRaw = rawCandidate

		val, canonicalRaw, violations := parseAndValidateTyped[T](rawCandidate, schemaBytes)
		if len(violations) == 0 {
			durMS := rt.clock().Sub(start).Milliseconds()
			recordRunTypedMetric(rt, mode, rt.providerName, "ok")

			if sess != nil {
				// Record final structured output on session DAG without mutating earlier evidence.
				now := rt.clock().UTC()
				node := DAGNode{
					ID:        rt.nextID("typed"),
					Role:      "assistant",
					Type:      "assistant",
					SurfaceOp: "append",
					Content:   string(canonicalRaw),
					Editable:  false,
					Children:  make([]string, 0),
					CreatedAt: now,
				}
				sess.mu.Lock()
				node.ParentID = sess.headID
				sess.appendDAGNodeLocked(node)
				sess.rebuildHistoryLocked()
				sess.publishSnapshotsLocked()
				sess.mu.Unlock()
			}

			return TypedResult[T]{
				Value:      val,
				RawJSON:    canonicalRaw,
				Attempts:   attempt,
				Model:      model,
				Protocol:   proto,
				Usage:      totalUsage,
				DurationMS: durMS,
			}, nil
		}

		lastViolations = violations
		if attempt <= maxRetries {
			if rt.sdkMetrics != nil && rt.sdkMetrics.RunTypedRepairRetriesTotal != nil {
				rt.sdkMetrics.RunTypedRepairRetriesTotal.Inc(mode)
			}
			// Append concise repair feedback for the next bounded retry attempt.
			messages = append(messages,
				llm.Message{
					Role:    "assistant",
					Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: rawCandidate}},
				},
				llm.Message{
					Role:    "user",
					Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: formatRepairFeedback(violations)}},
				},
			)
		}
	}

	redactedRaw := lastRaw
	if rt.redactor != nil {
		redactedRaw, _ = rt.redactor.RedactString(lastRaw)
	}
	recordRunTypedMetric(rt, mode, rt.providerName, "validation_failed")

	return zero, &ErrSchemaValidationFailed{
		Attempts:   maxRetries + 1,
		RawOutput:  redactedRaw,
		Violations: lastViolations,
	}
}

func recordRunTypedMetric(rt *Runtime, mode, provider, outcome string) {
	if rt != nil && rt.sdkMetrics != nil && rt.sdkMetrics.RunTypedCallsTotal != nil {
		rt.sdkMetrics.RunTypedCallsTotal.Inc(mode, provider, outcome)
	}
}

func effectiveTypedProtocol(rt *Runtime, req TypedRequest) llm.Protocol {
	if req.Protocol != "" {
		return req.Protocol
	}
	if rt != nil {
		if rt.provider != nil {
			if pp, ok := rt.provider.(protocolProvider); ok && pp.Protocol() != "" {
				return pp.Protocol()
			}
		}
		if rt.protocol != "" {
			return rt.protocol
		}
	}
	return llm.ProtocolOpenAIChat
}

func resolveMaxTypedRetries(req TypedRequest) int {
	var ptr *int
	if req.MaxValidationRetries != nil {
		ptr = req.MaxValidationRetries
	} else if req.MaxSchemaRetries != nil {
		ptr = req.MaxSchemaRetries
	}
	if ptr == nil {
		return DefaultMaxTypedRetries
	}
	n := *ptr
	if n < 0 {
		return 0
	}
	if n > HardMaxTypedRetries {
		return HardMaxTypedRetries
	}
	return n
}

func extractTypedCandidate(proto llm.Protocol, collected *llm.CollectedResponse) string {
	if collected == nil {
		return ""
	}
	if proto == llm.ProtocolAnthropic {
		for _, tc := range collected.ToolCalls {
			if tc.Name == TypedOutputToolName {
				return strings.TrimSpace(string(tc.Input))
			}
		}
		if len(collected.ToolCalls) > 0 {
			return strings.TrimSpace(string(collected.ToolCalls[0].Input))
		}
	}
	return strings.TrimSpace(collected.Text)
}

func formatRepairFeedback(violations []SchemaViolation) string {
	var b strings.Builder
	b.WriteString("Your previous JSON output failed schema validation with the following violation(s):\n")
	for _, v := range violations {
		b.WriteString("- ")
		if v.Path != "" {
			b.WriteString(v.Path)
			b.WriteString(" [")
			b.WriteString(v.Rule)
			b.WriteString("]: ")
		} else {
			b.WriteString("[")
			b.WriteString(v.Rule)
			b.WriteString("]: ")
		}
		b.WriteString(v.Message)
		b.WriteByte('\n')
	}
	b.WriteString("Return ONLY a valid JSON object strictly satisfying the schema.")
	return b.String()
}

// GenerateStrictSchema derives a strict JSON Schema for Go struct type T reusing
// pkg/tools.GenerateSchema and enforcing additionalProperties: false on all object nodes.
func GenerateStrictSchema[T any]() (json.RawMessage, error) {
	var zeroT T
	t := reflect.TypeOf(zeroT)
	base, err := tools.GenerateSchema(t)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := json.Unmarshal(base, &root); err != nil {
		return nil, err
	}
	enforceStrictAdditionalProps(root)
	out, err := json.Marshal(root)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

func enforceStrictAdditionalProps(node map[string]any) {
	if node == nil {
		return
	}
	if typ, _ := node["type"].(string); typ == "object" {
		if props, ok := node["properties"].(map[string]any); ok {
			if _, hasAP := node["additionalProperties"]; !hasAP {
				node["additionalProperties"] = false
			}
			for _, pv := range props {
				if pm, ok := pv.(map[string]any); ok {
					enforceStrictAdditionalProps(pm)
				}
			}
		}
	}
	if items, ok := node["items"].(map[string]any); ok {
		enforceStrictAdditionalProps(items)
	}
}

type strictSchemaNode struct {
	Type                 string                      `json:"type"`
	Properties           map[string]strictSchemaNode `json:"properties"`
	Required             []string                    `json:"required"`
	AdditionalProperties any                         `json:"additionalProperties"`
	Enum                 []any                       `json:"enum"`
	Minimum              *float64                    `json:"minimum"`
	Maximum              *float64                    `json:"maximum"`
	MinLength            *int                        `json:"minLength"`
	MaxLength            *int                        `json:"maxLength"`
	Items                *strictSchemaNode           `json:"items"`
}

func parseAndValidateTyped[T any](raw string, schemaBytes json.RawMessage) (T, json.RawMessage, []SchemaViolation) {
	var zero T
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 {
		return zero, nil, []SchemaViolation{{
			Path:    "$",
			Rule:    "json",
			Message: "empty output; expected JSON object",
		}}
	}

	violations := ValidateJSONAgainstSchema(trimmed, schemaBytes)
	if len(violations) > 0 {
		return zero, nil, violations
	}

	var out T
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return zero, nil, []SchemaViolation{{
			Path:    "$",
			Rule:    "unmarshal",
			Message: err.Error(),
		}}
	}

	// Preserve non-nil empty slices if struct had slice fields decoded from [].
	canonical, err := json.Marshal(out)
	if err != nil {
		canonical = trimmed
	}
	return out, json.RawMessage(canonical), nil
}

// ValidateJSONAgainstSchema validates rawJSON against schemaBytes and returns all
// structured SchemaViolations (required fields, additionalProperties: false, enum,
// closed-interval minimum/maximum, minLength/maxLength, nested structs, arrays, types).
func ValidateJSONAgainstSchema(rawJSON, schemaBytes json.RawMessage) []SchemaViolation {
	var root strictSchemaNode
	if err := json.Unmarshal(schemaBytes, &root); err != nil {
		return []SchemaViolation{{Path: "$", Rule: "schema", Message: err.Error()}}
	}

	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(rawJSON)))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return []SchemaViolation{{Path: "$", Rule: "json", Message: fmt.Sprintf("invalid JSON: %v", err)}}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return []SchemaViolation{{Path: "$", Rule: "json", Message: "trailing data after JSON value"}}
	}

	var violations []SchemaViolation
	validateStrictNode("$", val, root, &violations)
	return violations
}

func validateStrictNode(path string, val any, node strictSchemaNode, violations *[]SchemaViolation) {
	if val == nil {
		if node.Type != "" && node.Type != "null" {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "type",
				Message: fmt.Sprintf("expected %s, got null", node.Type),
			})
		}
		return
	}

	switch node.Type {
	case "object":
		m, ok := val.(map[string]any)
		if !ok {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "type",
				Message: "expected object",
			})
			return
		}
		for _, reqKey := range node.Required {
			v, exists := m[reqKey]
			if !exists || v == nil {
				*violations = append(*violations, SchemaViolation{
					Path:    joinSchemaPath(path, reqKey),
					Rule:    "required",
					Message: fmt.Sprintf("missing required field %q", reqKey),
				})
			}
		}
		disallowExtra := false
		if apBool, ok := node.AdditionalProperties.(bool); ok && !apBool {
			disallowExtra = true
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			v := m[k]
			prop, defined := node.Properties[k]
			if !defined {
				if disallowExtra {
					*violations = append(*violations, SchemaViolation{
						Path:    joinSchemaPath(path, k),
						Rule:    "additionalProperties",
						Message: fmt.Sprintf("unexpected property %q", k),
					})
				}
				continue
			}
			// Optional pointer fields explicitly serialized as null are allowed if NOT required.
			if v == nil && !slices.Contains(node.Required, k) {
				continue
			}
			validateStrictNode(joinSchemaPath(path, k), v, prop, violations)
		}

	case "array":
		arr, ok := val.([]any)
		if !ok {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "type",
				Message: "expected array",
			})
			return
		}
		if node.Items != nil {
			for i, item := range arr {
				validateStrictNode(fmt.Sprintf("%s[%d]", path, i), item, *node.Items, violations)
			}
		}

	case "string":
		s, ok := val.(string)
		if !ok {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "type",
				Message: "expected string",
			})
			return
		}
		runes := utf8.RuneCountInString(s)
		if node.MinLength != nil && runes < *node.MinLength {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "minLength",
				Message: fmt.Sprintf("length %d < minLength %d", runes, *node.MinLength),
			})
		}
		if node.MaxLength != nil && runes > *node.MaxLength {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "maxLength",
				Message: fmt.Sprintf("length %d > maxLength %d", runes, *node.MaxLength),
			})
		}
		if len(node.Enum) > 0 && !matchesStringEnum(s, node.Enum) {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "enum",
				Message: fmt.Sprintf("value %q not in allowed enum", s),
			})
		}

	case "boolean":
		if _, ok := val.(bool); !ok {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "type",
				Message: "expected boolean",
			})
		}

	case "integer", "number":
		num, ok := val.(json.Number)
		if !ok {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "type",
				Message: "expected " + node.Type,
			})
			return
		}
		if node.Type == "integer" {
			if _, err := strconv.ParseInt(num.String(), 10, 64); err != nil {
				*violations = append(*violations, SchemaViolation{
					Path:    path,
					Rule:    "type",
					Message: "expected integer",
				})
				return
			}
		}
		f, err := num.Float64()
		if err != nil {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "type",
				Message: "invalid numeric value",
			})
			return
		}
		if node.Minimum != nil && f < *node.Minimum {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "minimum",
				Message: fmt.Sprintf("value %v < minimum %v", f, *node.Minimum),
			})
		}
		if node.Maximum != nil && f > *node.Maximum {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "maximum",
				Message: fmt.Sprintf("value %v > maximum %v", f, *node.Maximum),
			})
		}
		if len(node.Enum) > 0 && !matchesFloatEnum(f, node.Enum) {
			*violations = append(*violations, SchemaViolation{
				Path:    path,
				Rule:    "enum",
				Message: fmt.Sprintf("value %v not in allowed enum", f),
			})
		}
	}
}

func joinSchemaPath(base, key string) string {
	if base == "$" {
		return key
	}
	return base + "." + key
}

func matchesStringEnum(s string, allowed []any) bool {
	for _, a := range allowed {
		if sv, ok := a.(string); ok && sv == s {
			return true
		}
	}
	return false
}

func matchesFloatEnum(v float64, allowed []any) bool {
	for _, a := range allowed {
		switch x := a.(type) {
		case float64:
			if x == v {
				return true
			}
		case json.Number:
			if f, err := x.Float64(); err == nil && f == v {
				return true
			}
		}
	}
	return false
}

func sanitizeSchemaName(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "typed_response"
	}
	return b.String()
}

// IsSchemaValidationError reports whether err is or wraps *ErrSchemaValidationFailed.
func IsSchemaValidationError(err error) (*ErrSchemaValidationFailed, bool) {
	var target *ErrSchemaValidationFailed
	if errors.As(err, &target) {
		return target, true
	}
	return nil, false
}
