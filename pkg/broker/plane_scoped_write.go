package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// handleScopedJSONWrite enforces Plane 2 — Scoped JSON Body Write:
//  1. Hard bans DELETE (un-overridable by any config) and restricts to POST/PUT/PATCH.
//  2. Enforces streaming io.LimitReader hard cap <= 4 MiB (-> 413).
//  3. Enforces strict JSON syntax, single object value, duplicate-key rejection, and max nesting depth (-> 400).
//  4. Enforces dual path-prefix AND JSON body target-prefix allowlist checks (-> 403).
func (b *Broker) handleScopedJSONWrite(w http.ResponseWriter, r *http.Request, cr *compiledRoute) {
	// Hard ban DELETE unconditionally regardless of config.
	if r.Method == http.MethodDelete {
		b.recordDeny(r.Context(), "delete_hard_banned", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if _, ok := cr.allowedMethods[r.Method]; !ok {
		b.recordDeny(r.Context(), "method_not_allowed", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	rawPath := rawRequestPath(r)
	if hasPathTraversal(rawPath) {
		b.recordDeny(r.Context(), "path_traversal_denied", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "target_out_of_scope")
		return
	}

	forwardPath := computeForwardPath(r.URL.Path, cr)
	if !matchesAnyPathPrefix(forwardPath, cr.pathPrefixes) && !matchesAnyPathPrefix(r.URL.Path, cr.pathPrefixes) {
		b.recordDeny(r.Context(), "path_out_of_scope", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "target_out_of_scope")
		return
	}

	// Fast-path Content-Length check plus streaming io.LimitReader hard cap <= 4 MiB.
	limit := cr.maxBodyBytes
	if limit <= 0 || limit > MaxScopedWriteBodyBytes {
		limit = MaxScopedWriteBodyBytes
	}
	if r.ContentLength > limit {
		b.recordDeny(r.Context(), "payload_too_large", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
		return
	}
	if r.Body == nil {
		b.recordDeny(r.Context(), "invalid_json", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		b.recordDeny(r.Context(), "body_read_error", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusBadRequest, "invalid_body")
		return
	}
	if int64(len(bodyBytes)) > limit {
		b.recordDeny(r.Context(), "payload_too_large", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
		return
	}

	// Strict JSON syntax, duplicate-key detection, and max nesting depth check.
	rootObj, err := parseStrictJSONObject(bodyBytes, cr.maxJSONDepth)
	if err != nil {
		b.recordDeny(r.Context(), "invalid_json", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusBadRequest, "invalid_json")
		return
	}

	// JSON body target-prefix allowlist check: validate EVERY present matching target field
	// case-insensitively so mixed/aliased target fields cannot smuggle out-of-scope targets.
	targets, invalidTarget := extractBodyTargets(rootObj, cr.bodyFields)
	if invalidTarget || len(targets) == 0 {
		b.recordDeny(r.Context(), "body_target_out_of_scope", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "target_out_of_scope")
		return
	}
	for _, target := range targets {
		if hasPathTraversal(target) || !matchesAnyTargetPrefix(target, cr.targetPrefixes) {
			b.recordDeny(r.Context(), "body_target_out_of_scope", cr.rule.Name, r.Method, sanitizeReqTarget(r))
			writeBrokerError(w, http.StatusForbidden, "target_out_of_scope")
			return
		}
	}

	b.forwardUpstream(w, r, cr, forwardPath, bytes.NewReader(bodyBytes), int64(len(bodyBytes)))
}

// parseStrictJSONObject validates that raw is a single syntactically valid JSON
// object with no duplicate keys, no trailing tokens, and nesting depth <= maxDepth.
func parseStrictJSONObject(raw []byte, maxDepth int) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: empty body", ErrInvalidJSON)
	}
	if maxDepth <= 0 {
		maxDepth = DefaultMaxJSONDepth
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("%w: root must be a JSON object", ErrInvalidJSON)
	}

	obj, err := parseStrictObject(dec, 1, maxDepth)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data after JSON object", ErrInvalidJSON)
	}
	return obj, nil
}

func parseStrictObject(dec *json.Decoder, depth, maxDepth int) (map[string]any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: nesting depth exceeds %d", ErrInvalidJSON, maxDepth)
	}
	out := make(map[string]any)
	seenLower := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("%w: expected string object key", ErrInvalidJSON)
		}
		// Reject case-insensitive duplicate keys because Go encoding/json binds struct fields case-insensitively.
		lowerKey := strings.ToLower(key)
		if _, dup := seenLower[lowerKey]; dup {
			return nil, fmt.Errorf("%w: duplicate JSON key %q", ErrInvalidJSON, key)
		}
		seenLower[lowerKey] = struct{}{}
		val, err := parseStrictValue(dec, depth, maxDepth)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return nil, fmt.Errorf("%w: expected '}'", ErrInvalidJSON)
	}
	return out, nil
}

func parseStrictArray(dec *json.Decoder, depth, maxDepth int) ([]any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: nesting depth exceeds %d", ErrInvalidJSON, maxDepth)
	}
	out := make([]any, 0)
	for dec.More() {
		val, err := parseStrictValue(dec, depth, maxDepth)
		if err != nil {
			return nil, err
		}
		out = append(out, val)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return nil, fmt.Errorf("%w: expected ']'", ErrInvalidJSON)
	}
	return out, nil
}

func parseStrictValue(dec *json.Decoder, depth, maxDepth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	if delim, ok := tok.(json.Delim); ok {
		switch delim {
		case '{':
			return parseStrictObject(dec, depth+1, maxDepth)
		case '[':
			return parseStrictArray(dec, depth+1, maxDepth)
		default:
			return nil, fmt.Errorf("%w: unexpected delimiter %q", ErrInvalidJSON, delim)
		}
	}
	return tok, nil
}

// extractBodyTargets inspects EVERY configured dotted field path case-insensitively
// and collects all matching values. If any matched field is present with an empty or
// non-string value, invalid is returned as true (fail-closed).
func extractBodyTargets(obj map[string]any, fields []string) (targets []string, invalid bool) {
	for _, fieldPath := range fields {
		vals := lookupDottedCaseInsensitive(obj, fieldPath)
		for _, v := range vals {
			s, ok := v.(string)
			if !ok {
				invalid = true
				continue
			}
			trimmed := strings.TrimSpace(s)
			if trimmed == "" {
				invalid = true
				continue
			}
			targets = append(targets, trimmed)
		}
	}
	return targets, invalid
}

func lookupDottedCaseInsensitive(obj map[string]any, dotted string) []any {
	parts := strings.Split(dotted, ".")
	return walkDottedCaseInsensitive(obj, parts)
}

func walkDottedCaseInsensitive(cur any, parts []string) []any {
	if len(parts) == 0 {
		return []any{cur}
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return nil
	}
	want := parts[0]
	var results []any
	for k, v := range m {
		if strings.EqualFold(k, want) {
			results = append(results, walkDottedCaseInsensitive(v, parts[1:])...)
		}
	}
	return results
}

func matchesAnyPathPrefix(p string, prefixes []string) bool {
	for _, pre := range prefixes {
		if pathHasPrefixBoundary(p, pre) {
			return true
		}
	}
	return false
}

func matchesAnyTargetPrefix(target string, prefixes []string) bool {
	for _, pre := range prefixes {
		cleanPre := strings.TrimRight(pre, "/")
		if target == cleanPre || target == pre {
			return true
		}
		if strings.HasPrefix(target, cleanPre+"/") {
			return true
		}
	}
	return false
}
