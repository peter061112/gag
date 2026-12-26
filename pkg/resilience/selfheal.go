package resilience

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// ErrorKind classifies why a malformed tool call failed parsing or validation.
type ErrorKind string

const (
	ErrorKindNone                   ErrorKind = ""
	ErrorKindTruncatedJSON          ErrorKind = "truncated_json"
	ErrorKindInvalidJSONSyntax      ErrorKind = "invalid_json_syntax"
	ErrorKindDoubleEncodedJSON      ErrorKind = "double_encoded_json"
	ErrorKindStreamAborted          ErrorKind = "stream_aborted"
	ErrorKindStrictMetaToolRejected ErrorKind = "strict_meta_tool_rejected"
)

// coreMetaTools lists every FUN-106 core meta-tool plus Tier-2 gateway meta-tools that
// MUST strictly fail-closed on malformed arguments (zero auto-healing).
var coreMetaTools = map[string]struct{}{
	"activate_capabilities":   {},
	"activate_capability":     {},
	"enable_capabilities":     {},
	"enable_capability":       {},
	"deactivate_capabilities": {},
	"deactivate_capability":   {},
	"disable_capabilities":    {},
	"disable_capability":      {},
	"discover_env":            {},
	"list_capabilities":       {},
	"ask_user":                {},
	"dispatch_subagent":       {},
	"query_subagents":         {},
	"update_task_list":        {},
	"load_skill":              {},
	"tool_call":               {},
	"tool_search":             {},
}

// IsCoreMetaTool reports whether toolName is a protected core meta-tool whose arguments
// must strictly fail-closed without auto-healing.
func IsCoreMetaTool(toolName string) bool {
	_, ok := coreMetaTools[strings.TrimSpace(toolName)]
	return ok
}

// HealRequest describes one raw model tool call to validate or self-heal.
type HealRequest struct {
	ToolCallID          string
	ToolName            string
	RawArgs             string
	FinishReason        string          // e.g. "length" (OpenAI) or "max_tokens" (Anthropic)
	StreamAborted       bool            // true when SSE/stream cut off mid-tool_call
	Schema              json.RawMessage // optional JSON Schema for coercion & strict meta-tool validation
	UnwrapDoubleEncoded *bool           // default true for regular tools; always false for core meta-tools
	Metrics             *Metrics
}

// HealResult reports the outcome of HealToolCall, always providing a guaranteed-valid
// JSON Object in AntiPoisonArgs to prevent Zone 3 / upstream HTTP 400 history poisoning.
type HealResult struct {
	Valid          bool            `json:"valid"`
	Healed         bool            `json:"healed"`
	ErrorKind      ErrorKind       `json:"error_kind,omitempty"`
	ErrorOffset    int             `json:"error_offset,omitempty"`
	Repairs        []string        `json:"repairs,omitempty"`
	Args           json.RawMessage `json:"args,omitempty"`
	AntiPoisonArgs json.RawMessage `json:"anti_poison_args"`
	DiagnosticHint string          `json:"diagnostic_hint,omitempty"`
}

// HistoryToolPair represents the normalized Zone 3 tool_use + paired tool_result pair
// that guarantees valid wire replay to Anthropic Messages and OpenAI Chat/Responses.
type HistoryToolPair struct {
	ToolCallID  string          `json:"tool_call_id"`
	ToolName    string          `json:"tool_name"`
	SafeArgs    json.RawMessage `json:"safe_args"`
	NeedsError  bool            `json:"needs_error"`
	ErrorResult string          `json:"error_result,omitempty"`
}

// NormalizeForHistory builds a Zone-3-safe tool call + paired error tool_result pair.
// SafeArgs is guaranteed to be a valid JSON object so replay never causes HTTP 400/422.
func NormalizeForHistory(callID, toolName string, res HealResult) HistoryToolPair {
	safe := res.AntiPoisonArgs
	if !isValidJSONObject(safe) {
		safe = buildAntiPoisonPlaceholder(ErrorKindInvalidJSONSyntax)
	}
	pair := HistoryToolPair{
		ToolCallID: callID,
		ToolName:   toolName,
		SafeArgs:   safe,
		NeedsError: !res.Valid,
	}
	if !res.Valid {
		pair.ErrorResult = res.DiagnosticHint
		if pair.ErrorResult == "" {
			pair.ErrorResult = fmt.Sprintf("malformed arguments for tool %q (%s); please retry with valid JSON object", toolName, res.ErrorKind)
		}
	}
	return pair
}

// HealToolCall validates and repairs malformed model tool call arguments across 4 categories:
//  1. Markdown fences, trailing commas, and unquoted keys
//  2. Double-encoded top-level JSON strings and stringified object/array parameter values
//  3. Prose/whitespace wrapping and minor truncated closing braces/brackets
//  4. Schema-guided scalar type coercion ("42" -> 42, "true" -> true)
//
// Core meta-tools strictly bypass all healing and fail closed per FUN-106 G-04.
func HealToolCall(req HealRequest) HealResult {
	recordMetric := func(kind string) {
		if req.Metrics != nil && req.Metrics.SelfHealTotal != nil {
			req.Metrics.SelfHealTotal.Inc(kind)
		}
	}

	// Core meta-tool strict fail-closed gate (FUN-106 G-04 / FUN-132 §2.2).
	if IsCoreMetaTool(req.ToolName) {
		res := validateCoreMetaToolStrict(req)
		if !res.Valid {
			recordMetric(string(res.ErrorKind))
		}
		return res
	}

	raw := strings.TrimSpace(req.RawArgs)
	unwrapDouble := true
	if req.UnwrapDoubleEncoded != nil {
		unwrapDouble = *req.UnwrapDoubleEncoded
	}

	// Check if raw is already a strict, valid JSON object with no trailing garbage.
	if obj, ok := parseStrictSingleJSONObject([]byte(raw)); ok {
		coerced, repairs := applySchemaCoercions(obj, req.Schema)
		if len(repairs) > 0 {
			recordMetric("type_coercion")
			return HealResult{
				Valid:          true,
				Healed:         true,
				Repairs:        repairs,
				Args:           coerced,
				AntiPoisonArgs: coerced,
			}
		}
		return HealResult{
			Valid:          true,
			Healed:         false,
			Args:           obj,
			AntiPoisonArgs: obj,
		}
	}

	// Category: stream disconnect mid-frame -> fail cleanly with anti-poison placeholder.
	if req.StreamAborted {
		recordMetric(string(ErrorKindStreamAborted))
		placeholder := buildAntiPoisonPlaceholder(ErrorKindStreamAborted)
		offset := findJSONErrorOffset(raw)
		return HealResult{
			Valid:          false,
			ErrorKind:      ErrorKindStreamAborted,
			ErrorOffset:    offset,
			Args:           placeholder,
			AntiPoisonArgs: placeholder,
			DiagnosticHint: fmt.Sprintf("error_kind=%s offset=%d: tool call arguments were cut off by a stream interruption; please re-emit the complete tool call for %q.", ErrorKindStreamAborted, offset, req.ToolName),
		}
	}

	// Category: output token truncation (finish_reason="length" / "max_tokens").
	fr := strings.ToLower(strings.TrimSpace(req.FinishReason))
	if fr == "length" || fr == "max_tokens" {
		recordMetric(string(ErrorKindTruncatedJSON))
		placeholder := buildAntiPoisonPlaceholder(ErrorKindTruncatedJSON)
		offset := findJSONErrorOffset(raw)
		return HealResult{
			Valid:          false,
			ErrorKind:      ErrorKindTruncatedJSON,
			ErrorOffset:    offset,
			Args:           placeholder,
			AntiPoisonArgs: placeholder,
			DiagnosticHint: fmt.Sprintf("error_kind=%s offset=%d: tool call JSON for %q was truncated due to output token limit (%s); split large edits or file writes into smaller calls.", ErrorKindTruncatedJSON, offset, req.ToolName, fr),
		}
	}

	var repairs []string
	candidate := raw

	// Category 2a: Top-level double-encoded JSON string (e.g. "\"{\\\"path\\\":\\\"main.go\\\"}\"").
	if strings.HasPrefix(candidate, `"`) && strings.HasSuffix(candidate, `"`) {
		var inner string
		if err := json.Unmarshal([]byte(candidate), &inner); err == nil {
			innerTrim := strings.TrimSpace(inner)
			if !unwrapDouble {
				recordMetric(string(ErrorKindDoubleEncodedJSON))
				placeholder := buildAntiPoisonPlaceholder(ErrorKindDoubleEncodedJSON)
				return HealResult{
					Valid:          false,
					ErrorKind:      ErrorKindDoubleEncodedJSON,
					ErrorOffset:    0,
					Args:           placeholder,
					AntiPoisonArgs: placeholder,
					DiagnosticHint: fmt.Sprintf("error_kind=%s offset=0: arguments for %q were double-encoded as a JSON string; pass a JSON object directly.", ErrorKindDoubleEncodedJSON, req.ToolName),
				}
			}
			if strings.HasPrefix(innerTrim, "{") {
				candidate = innerTrim
				repairs = append(repairs, "double_encoded_json")
			}
		}
	}

	// Category 1a: Strip markdown code fences (```json ... ```).
	if stripped, changed := stripMarkdownFence(candidate); changed {
		candidate = stripped
		repairs = append(repairs, "markdown_fence")
	}

	// Category 3a: Strip surrounding prose / extra wrapping around top-level JSON object.
	if extracted, changed := extractOuterJSONObject(candidate); changed {
		candidate = extracted
		repairs = append(repairs, "unwrap_prose")
	}

	// Category 1b: Quote unquoted object keys and remove trailing commas.
	if fixed, changed := repairJSONSyntax(candidate); changed {
		candidate = fixed
		repairs = append(repairs, "syntax_repair")
	}

	// Category 3b: Close minor missing trailing '}' / ']' (when all strings are closed).
	if closed, changed := closeMinorTruncatedDelimiters(candidate); changed {
		candidate = closed
		repairs = append(repairs, "closing_brace")
	}

	// Re-parse after repairs.
	if obj, ok := parseStrictSingleJSONObject([]byte(candidate)); ok {
		coerced, coerceRepairs := applySchemaCoercions(obj, req.Schema)
		repairs = append(repairs, coerceRepairs...)
		if len(repairs) > 0 {
			recordMetric(repairs[0])
		}
		return HealResult{
			Valid:          true,
			Healed:         len(repairs) > 0,
			Repairs:        repairs,
			Args:           coerced,
			AntiPoisonArgs: coerced,
		}
	}

	// Irrecoverable invalid JSON syntax: return anti-poison placeholder + byte offset hint.
	offset := findJSONErrorOffset(raw)
	recordMetric(string(ErrorKindInvalidJSONSyntax))
	placeholder := buildAntiPoisonPlaceholder(ErrorKindInvalidJSONSyntax)
	return HealResult{
		Valid:          false,
		ErrorKind:      ErrorKindInvalidJSONSyntax,
		ErrorOffset:    offset,
		Args:           placeholder,
		AntiPoisonArgs: placeholder,
		DiagnosticHint: fmt.Sprintf("error_kind=%s offset=%d: invalid JSON arguments for %q; re-emit a single valid JSON object matching the tool schema.", ErrorKindInvalidJSONSyntax, offset, req.ToolName),
	}
}

func validateCoreMetaToolStrict(req HealRequest) HealResult {
	raw := strings.TrimSpace(req.RawArgs)
	placeholder := buildAntiPoisonPlaceholder(ErrorKindStrictMetaToolRejected)

	if req.StreamAborted {
		return HealResult{
			Valid:          false,
			ErrorKind:      ErrorKindStreamAborted,
			ErrorOffset:    findJSONErrorOffset(raw),
			Args:           placeholder,
			AntiPoisonArgs: placeholder,
			DiagnosticHint: fmt.Sprintf("core meta-tool %q rejected: stream aborted before complete JSON object", req.ToolName),
		}
	}

	// Must be strictly a single JSON object with zero trailing characters and no double encoding.
	objBytes, ok := parseStrictSingleJSONObject([]byte(raw))
	if !ok {
		offset := findJSONErrorOffset(raw)
		return HealResult{
			Valid:          false,
			ErrorKind:      ErrorKindStrictMetaToolRejected,
			ErrorOffset:    offset,
			Args:           placeholder,
			AntiPoisonArgs: placeholder,
			DiagnosticHint: fmt.Sprintf("core meta-tool %q requires a strict JSON object with no trailing data or double-encoding (offset=%d)", req.ToolName, offset),
		}
	}

	// When schema is provided, enforce DisallowUnknownFields + required non-null + strict types.
	if len(bytes.TrimSpace(req.Schema)) > 0 {
		if err := validateObjectAgainstSchemaStrict(objBytes, req.Schema); err != nil {
			return HealResult{
				Valid:          false,
				ErrorKind:      ErrorKindStrictMetaToolRejected,
				Args:           placeholder,
				AntiPoisonArgs: placeholder,
				DiagnosticHint: fmt.Sprintf("core meta-tool %q rejected: %v", req.ToolName, err),
			}
		}
	}

	return HealResult{
		Valid:          true,
		Healed:         false,
		Args:           objBytes,
		AntiPoisonArgs: objBytes,
	}
}

type simpleSchema struct {
	Type       string                  `json:"type"`
	Properties map[string]simpleSchema `json:"properties"`
	Required   []string                `json:"required"`
}

func validateObjectAgainstSchemaStrict(objBytes, schemaBytes json.RawMessage) error {
	var schema simpleSchema
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		return nil // non-object/unparseable schema skipped
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(objBytes))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return err
	}
	if m == nil {
		return fmt.Errorf("expected JSON object, got null")
	}

	// DisallowUnknownFields when properties are declared.
	if len(schema.Properties) > 0 {
		for k := range m {
			if _, allowed := schema.Properties[k]; !allowed {
				return fmt.Errorf("unknown field %q", k)
			}
		}
	}

	// Enforce required fields exist and are non-null.
	for _, reqKey := range schema.Required {
		val, exists := m[reqKey]
		if !exists || val == nil {
			return fmt.Errorf("required field %q is missing or null", reqKey)
		}
	}

	// Enforce exact JSON types (no string-to-int/bool coercion for core meta-tools).
	for k, val := range m {
		if val == nil {
			continue
		}
		prop, hasProp := schema.Properties[k]
		if !hasProp || prop.Type == "" {
			continue
		}
		if err := checkStrictValueType(k, val, prop.Type); err != nil {
			return err
		}
	}
	return nil
}

func checkStrictValueType(field string, val any, wantType string) error {
	switch wantType {
	case "string":
		if _, ok := val.(string); !ok {
			return fmt.Errorf("field %q expects string", field)
		}
	case "boolean":
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("field %q expects boolean", field)
		}
	case "integer":
		num, ok := val.(json.Number)
		if !ok {
			return fmt.Errorf("field %q expects integer", field)
		}
		if _, err := strconv.ParseInt(num.String(), 10, 64); err != nil {
			return fmt.Errorf("field %q expects integer", field)
		}
	case "number":
		if _, ok := val.(json.Number); !ok {
			return fmt.Errorf("field %q expects number", field)
		}
	case "array":
		if _, ok := val.([]any); !ok {
			return fmt.Errorf("field %q expects array", field)
		}
	case "object":
		if _, ok := val.(map[string]any); !ok {
			return fmt.Errorf("field %q expects object", field)
		}
	}
	return nil
}

func buildAntiPoisonPlaceholder(kind ErrorKind) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{
		"__gag_malformed_args__": true,
		"__gag_error_kind__":     string(kind),
	})
	return raw
}

func isValidJSONObject(raw []byte) bool {
	_, ok := parseStrictSingleJSONObject(raw)
	return ok
}

// parseStrictSingleJSONObject verifies raw is exactly ONE JSON object with no trailing
// non-whitespace tokens.
func parseStrictSingleJSONObject(raw []byte) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	// Reject any trailing tokens/garbage after the first JSON object.
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, false
	}
	// Ensure remaining unread buffer contains only whitespace.
	rest := trimmed[dec.InputOffset():]
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, false
	}
	return json.RawMessage(trimmed), true
}

func stripMarkdownFence(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "```") {
		return s, false
	}
	nl := strings.IndexByte(trimmed, '\n')
	if nl < 0 {
		return s, false
	}
	body := trimmed[nl+1:]
	if idx := strings.LastIndex(body, "```"); idx >= 0 {
		body = body[:idx]
	}
	return strings.TrimSpace(body), true
}

func extractOuterJSONObject(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	start := strings.IndexByte(trimmed, '{')
	if start < 0 {
		return s, false
	}
	end := strings.LastIndexByte(trimmed, '}')
	if start == 0 && (end == len(trimmed)-1 || end < 0) {
		return s, false
	}
	if end > start {
		return strings.TrimSpace(trimmed[start : end+1]), true
	}
	// Missing closing brace after leading prose.
	return strings.TrimSpace(trimmed[start:]), true
}

// repairJSONSyntax fixes trailing commas before '}'/']' and unquoted identifier keys
// while preserving everything inside double-quoted JSON strings untouched.
func repairJSONSyntax(s string) (string, bool) {
	if !strings.ContainsRune(s, '{') {
		return s, false
	}
	// Pass 1: quote unquoted object keys (e.g. {foo: 1, bar_2: "x"}).
	step1, changed1 := quoteUnquotedKeys(s)
	// Pass 2: remove trailing commas before '}' or ']'.
	step2, changed2 := stripTrailingCommas(step1)
	return step2, changed1 || changed2
}

func quoteUnquotedKeys(s string) (string, bool) {
	var out strings.Builder
	out.Grow(len(s) + 16)
	changed := false
	inStr := false
	escaped := false

	i := 0
	for i < len(s) {
		c := s[i]
		if inStr {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			i++
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			i++
			continue
		}
		if c == '{' || c == ',' {
			out.WriteByte(c)
			i++
			// Preserve whitespace.
			wsStart := i
			for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
				i++
			}
			out.WriteString(s[wsStart:i])

			// Check if an unquoted identifier key followed by ':' starts here.
			if i < len(s) && isIdentStart(s[i]) {
				kStart := i
				for i < len(s) && isIdentChar(s[i]) {
					i++
				}
				key := s[kStart:i]
				wsAfterStart := i
				for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
					i++
				}
				if i < len(s) && s[i] == ':' {
					out.WriteByte('"')
					out.WriteString(key)
					out.WriteByte('"')
					out.WriteString(s[wsAfterStart:i])
					changed = true
				} else {
					out.WriteString(key)
					out.WriteString(s[wsAfterStart:i])
				}
			}
			continue
		}
		out.WriteByte(c)
		i++
	}
	return out.String(), changed
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$'
}

func isIdentChar(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9') || b == '-'
}

func stripTrailingCommas(s string) (string, bool) {
	var out strings.Builder
	out.Grow(len(s))
	changed := false
	inStr := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n') {
				j++
			}
			if j < len(s) && (s[j] == '}' || s[j] == ']') {
				changed = true
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String(), changed
}

// closeMinorTruncatedDelimiters appends missing closing '}' / ']' (up to 3 levels)
// when all strings are properly terminated and the trailing token is complete.
func closeMinorTruncatedDelimiters(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "{") {
		return s, false
	}
	var stack []byte
	inStr := false
	escaped := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			stack = append(stack, '}')
		case '[':
			stack = append(stack, ']')
		case '}', ']':
			if len(stack) == 0 || stack[len(stack)-1] != c {
				return s, false
			}
			stack = stack[:len(stack)-1]
		}
	}
	if inStr || len(stack) == 0 || len(stack) > 3 {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(trimmed) + len(stack))
	b.WriteString(trimmed)
	for i := len(stack) - 1; i >= 0; i-- {
		b.WriteByte(stack[i])
	}
	return b.String(), true
}

// applySchemaCoercions repairs stringified JSON object/array parameter values and
// scalar type mismatches ("42" -> 42, "true" -> true) guided by JSON Schema.
func applySchemaCoercions(objBytes, schemaBytes json.RawMessage) (json.RawMessage, []string) {
	if len(bytes.TrimSpace(schemaBytes)) == 0 {
		return objBytes, nil
	}
	var schema simpleSchema
	if err := json.Unmarshal(schemaBytes, &schema); err != nil || len(schema.Properties) == 0 {
		return objBytes, nil
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(objBytes))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || m == nil {
		return objBytes, nil
	}

	var repairs []string
	changed := coerceMap(m, schema.Properties, &repairs)
	if !changed {
		return objBytes, nil
	}
	out, err := json.Marshal(m)
	if err != nil {
		return objBytes, nil
	}
	return out, repairs
}

func coerceMap(m map[string]any, props map[string]simpleSchema, repairs *[]string) bool {
	changed := false
	for key, val := range m {
		prop, ok := props[key]
		if !ok {
			continue
		}
		switch v := val.(type) {
		case string:
			trimmed := strings.TrimSpace(v)
			switch prop.Type {
			case "integer":
				if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
					m[key] = n
					*repairs = append(*repairs, "type_coercion")
					changed = true
				}
			case "number":
				if f, err := strconv.ParseFloat(trimmed, 64); err == nil {
					m[key] = f
					*repairs = append(*repairs, "type_coercion")
					changed = true
				}
			case "boolean":
				if b, err := strconv.ParseBool(strings.ToLower(trimmed)); err == nil {
					m[key] = b
					*repairs = append(*repairs, "type_coercion")
					changed = true
				}
			case "object":
				var nested map[string]any
				dec := json.NewDecoder(strings.NewReader(trimmed))
				dec.UseNumber()
				if err := dec.Decode(&nested); err == nil && nested != nil {
					m[key] = nested
					*repairs = append(*repairs, "stringified_object")
					changed = true
					if len(prop.Properties) > 0 {
						coerceMap(nested, prop.Properties, repairs)
					}
				}
			case "array":
				var arr []any
				dec := json.NewDecoder(strings.NewReader(trimmed))
				dec.UseNumber()
				if err := dec.Decode(&arr); err == nil && arr != nil {
					m[key] = arr
					*repairs = append(*repairs, "stringified_array")
					changed = true
				}
			}
		case map[string]any:
			if len(prop.Properties) > 0 {
				if coerceMap(v, prop.Properties, repairs) {
					changed = true
				}
			}
		}
	}
	return changed
}

func findJSONErrorOffset(raw string) int {
	var v any
	err := json.Unmarshal([]byte(raw), &v)
	if err == nil {
		return len(raw)
	}
	if synErr, ok := err.(*json.SyntaxError); ok {
		return int(synErr.Offset)
	}
	return len(raw)
}
