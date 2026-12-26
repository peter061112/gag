package cassette

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/peter061112/gag/pkg/security/redactor"
)

const redactorAuditVersion = "redactor.v1"

// sensitiveHeaderExact lists HTTP headers whose entire value must always be scrubbed.
var sensitiveHeaderExact = map[string]string{
	"authorization":       "authorization",
	"proxy-authorization": "proxy_authorization",
	"x-api-key":           "api_key",
	"api-key":             "api_key",
	"x-auth-token":        "auth_token",
	"x-access-token":      "access_token",
	"x-session-token":     "session_token",
	"x-csrf-token":        "csrf_token",
	"cookie":              "cookie_val",
	"set-cookie":          "cookie_val",
}

// sensitiveQueryKeys lists URL query parameter names whose values are always scrubbed.
var sensitiveQueryKeys = map[string]struct{}{
	"key":           {},
	"api_key":       {},
	"apikey":        {},
	"api-key":       {},
	"token":         {},
	"access_token":  {},
	"auth":          {},
	"auth_token":    {},
	"secret":        {},
	"client_secret": {},
	"password":      {},
	"passwd":        {},
	"credential":    {},
	"sig":           {},
	"signature":     {},
	"session":       {},
	"session_id":    {},
	"cookie":        {},
}

// sensitiveJSONSecretKeys lists JSON keys whose non-empty string values should be scrubbed.
// Deliberately excludes benign token counter / cache routing keys (*_tokens, prompt_cache_key).
var sensitiveJSONSecretKeys = map[string]string{
	"api_key":        "api_key",
	"apikey":         "api_key",
	"api-key":        "api_key",
	"x-api-key":      "api_key",
	"access_token":   "access_token",
	"refresh_token":  "refresh_token",
	"auth_token":     "auth_token",
	"bearer_token":   "bearer_token",
	"client_secret":  "client_secret",
	"secret_key":     "secret_key",
	"private_key":    "private_key",
	"signing_key":    "signing_key",
	"webhook_secret": "webhook_secret",
	"password":       "password",
	"passwd":         "password",
	"authorization":  "authorization",
	"cookie":         "cookie_val",
	"set-cookie":     "cookie_val",
}

var (
	reRedactedPlaceholder = regexp.MustCompile(`^\[REDACTED:[a-z0-9_]+:fp=[0-9a-f]{8}\]$`)
	reAnyRedactedFP       = regexp.MustCompile(`\[REDACTED:([a-z0-9_]+):fp=[0-9a-f]{8}\]`)
)

var cookieAttrSet = map[string]struct{}{
	"path":        {},
	"domain":      {},
	"expires":     {},
	"max-age":     {},
	"samesite":    {},
	"priority":    {},
	"partitioned": {},
	"secure":      {},
	"httponly":    {},
}

func isAlreadyRedacted(s string) bool {
	return reRedactedPlaceholder.MatchString(strings.TrimSpace(s))
}

func makePlaceholder(r *redactor.Redactor, kind, raw string) string {
	return "[REDACTED:" + kind + ":fp=" + r.Fingerprint(raw) + "]"
}

func ensureRedactor(r *redactor.Redactor) *redactor.Redactor {
	if r != nil {
		return r
	}
	return redactor.New()
}

func classifySensitiveHeader(lowerName string) (string, bool) {
	if kind, ok := sensitiveHeaderExact[lowerName]; ok {
		return kind, true
	}
	if strings.Contains(lowerName, "secret") ||
		strings.Contains(lowerName, "token") ||
		strings.Contains(lowerName, "password") ||
		strings.Contains(lowerName, "credential") ||
		strings.Contains(lowerName, "api-key") ||
		strings.Contains(lowerName, "apikey") ||
		strings.Contains(lowerName, "cookie") {
		return "header_secret", true
	}
	return "", false
}

// RedactHeaders returns a deterministic, scrubbed copy of h and the number of redactions applied.
func RedactHeaders(h http.Header, r *redactor.Redactor) (map[string][]string, int) {
	r = ensureRedactor(r)
	if len(h) == 0 {
		return nil, 0
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := make(map[string][]string, len(keys))
	scrubs := 0
	for _, k := range keys {
		vals := h[k]
		if len(vals) == 0 {
			continue
		}
		lowerK := strings.ToLower(strings.TrimSpace(k))
		kind, isSensitive := classifySensitiveHeader(lowerK)
		outVals := make([]string, len(vals))
		for i, v := range vals {
			if isSensitive {
				redVal, n := redactSensitiveHeaderValue(lowerK, kind, v, r)
				outVals[i] = redVal
				scrubs += n
			} else {
				redVal, n := r.RedactString(v)
				outVals[i] = redVal
				scrubs += n
			}
		}
		out[k] = outVals
	}
	return out, scrubs
}

func redactSensitiveHeaderValue(lowerName, kind, val string, r *redactor.Redactor) (string, int) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || isAlreadyRedacted(trimmed) {
		return val, 0
	}
	switch lowerName {
	case "authorization", "proxy-authorization":
		if space := strings.IndexAny(trimmed, " \t"); space > 0 {
			scheme := trimmed[:space]
			cred := strings.TrimSpace(trimmed[space+1:])
			if cred == "" || isAlreadyRedacted(cred) {
				return scheme + " " + cred, 0
			}
			schemeLower := strings.ToLower(scheme)
			ckind := "auth_credential"
			switch schemeLower {
			case "bearer":
				ckind = "bearer_token"
			case "basic":
				ckind = "basic_auth"
			}
			return scheme + " " + makePlaceholder(r, ckind, cred), 1
		}
		return makePlaceholder(r, kind, trimmed), 1
	case "cookie", "set-cookie":
		return redactCookieHeaderValue(val, r)
	default:
		// Always scrub the full header value regardless of length or prefix format.
		return makePlaceholder(r, kind, trimmed), 1
	}
}

func redactCookieHeaderValue(val string, r *redactor.Redactor) (string, int) {
	parts := strings.Split(val, ";")
	scrubs := 0
	for i, rawSeg := range parts {
		leadingSpace := ""
		if strings.HasPrefix(rawSeg, " ") {
			leadingSpace = " "
		}
		seg := strings.TrimSpace(rawSeg)
		if eq := strings.IndexByte(seg, '='); eq > 0 {
			name := strings.TrimSpace(seg[:eq])
			cval := strings.TrimSpace(seg[eq+1:])
			if _, isAttr := cookieAttrSet[strings.ToLower(name)]; !isAttr && cval != "" && !isAlreadyRedacted(cval) {
				parts[i] = leadingSpace + name + "=" + makePlaceholder(r, "cookie_val", cval)
				scrubs++
				continue
			}
		}
		// Still run general redactor on non-KV cookie segments defensively.
		redSeg, n := r.RedactString(rawSeg)
		parts[i] = redSeg
		scrubs += n
	}
	return strings.Join(parts, ";"), scrubs
}

// RedactQuery scrubs secret query parameters and any secret-like query values,
// returning a deterministically ordered raw query string and redaction count.
func RedactQuery(rawQuery string, r *redactor.Redactor) (string, int) {
	r = ensureRedactor(r)
	if strings.TrimSpace(rawQuery) == "" {
		return "", 0
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		red, n := r.RedactString(rawQuery)
		return red, n
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	scrubs := 0
	var b strings.Builder
	first := true
	for _, k := range keys {
		lowerK := strings.ToLower(strings.TrimSpace(k))
		_, sensitiveKey := sensitiveQueryKeys[lowerK]
		if !sensitiveKey && (strings.Contains(lowerK, "secret") || strings.Contains(lowerK, "token") || strings.Contains(lowerK, "password") || strings.Contains(lowerK, "apikey") || strings.Contains(lowerK, "api_key")) {
			sensitiveKey = true
		}
		for _, v := range values[k] {
			if !first {
				b.WriteByte('&')
			}
			first = false
			b.WriteString(url.QueryEscape(k))
			b.WriteByte('=')
			if sensitiveKey && v != "" && !isAlreadyRedacted(v) {
				b.WriteString(makePlaceholder(r, "query_secret", v))
				scrubs++
			} else {
				redV, n := r.RedactString(v)
				scrubs += n
				if isAlreadyRedacted(redV) {
					b.WriteString(redV)
				} else {
					b.WriteString(url.QueryEscape(redV))
				}
			}
		}
	}
	return b.String(), scrubs
}

// RedactBody scrubs secrets from a JSON or plain-text payload using r.
// For valid JSON, every string value is scrubbed and secret-named keys are scrubbed unconditionally.
func RedactBody(body []byte, r *redactor.Redactor) ([]byte, int) {
	r = ensureRedactor(r)
	if len(body) == 0 {
		return nil, 0
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err == nil {
		// Ensure the entire body was one valid JSON document (not SSE / trailing garbage).
		var extra any
		if dec.Decode(&extra) == io.EOF {
			redVal, n := redactJSONValue("", parsed, r)
			if n == 0 {
				return bytes.Clone(body), 0
			}
			out, merr := json.Marshal(redVal)
			if merr == nil {
				return out, n
			}
		}
	}
	redBytes, n := r.RedactBytes(body)
	return bytes.Clone(redBytes), n
}

func redactJSONValue(parentKey string, v any, r *redactor.Redactor) (any, int) {
	switch x := v.(type) {
	case string:
		lowerK := strings.ToLower(strings.TrimSpace(parentKey))
		if kind, ok := sensitiveJSONSecretKeys[lowerK]; ok && x != "" && !isAlreadyRedacted(x) {
			if strings.Contains(x, "[REDACTED:") {
				redS, n := r.RedactString(x)
				return redS, n
			}
			return makePlaceholder(r, kind, x), 1
		}
		return r.RedactString(x)
	case []any:
		hits := 0
		out := make([]any, len(x))
		for i, elem := range x {
			nv, n := redactJSONValue("", elem, r)
			out[i] = nv
			hits += n
		}
		return out, hits
	case map[string]any:
		hits := 0
		out := make(map[string]any, len(x))
		for k, elem := range x {
			nv, n := redactJSONValue(k, elem, r)
			out[k] = nv
			hits += n
		}
		return out, hits
	default:
		return v, 0
	}
}

// RedactSSEChunk scrubs secrets from a raw SSE chunk string while preserving framing.
func RedactSSEChunk(chunk string, r *redactor.Redactor) (string, int) {
	r = ensureRedactor(r)
	if chunk == "" {
		return "", 0
	}
	// Run RedactString over the entire chunk first (catches tokens, Bearer, Cookie, PEM, high-entropy).
	return r.RedactString(chunk)
}

// RedactToolRecord scrubs all secret material from a ToolRecord in place (returning a copy).
func RedactToolRecord(rec ToolRecord, r *redactor.Redactor) (ToolRecord, int) {
	r = ensureRedactor(r)
	cp := rec
	total := 0
	if len(rec.Input) > 0 {
		redIn, n := RedactBody(rec.Input, r)
		cp.Input = json.RawMessage(redIn)
		total += n
	}
	if rec.Output != "" {
		redOut, n := r.RedactString(rec.Output)
		cp.Output = redOut
		total += n
	}
	if rec.Stderr != "" {
		redErr, n := r.RedactString(rec.Stderr)
		cp.Stderr = redErr
		total += n
	}
	if rec.Error != "" {
		redE, n := r.RedactString(rec.Error)
		cp.Error = redE
		total += n
	}
	return cp, total
}

// normalizeRedactedPlaceholders replaces fingerprints inside [REDACTED:<kind>:fp=<8hex>]
// with [REDACTED:<kind>:fp=*] so strict comparison can match redacted query/credential slots
// when offline replay uses a dummy key.
func normalizeRedactedPlaceholders(s string) string {
	return reAnyRedactedFP.ReplaceAllString(s, "[REDACTED:$1:fp=*]")
}

// VerifyNoSecrets scans raw persisted cassette bytes with r and returns the number of
// unredacted secret matches detected (must be 0 for clean cassettes).
func VerifyNoSecrets(data []byte, r *redactor.Redactor) int {
	r = ensureRedactor(r)
	if len(data) == 0 {
		return 0
	}
	// Replace already-valid [REDACTED:<kind>:fp=<8hex>] placeholders with a benign token
	// before scanning so built-in regexes (e.g. Cookie:) cannot re-match inside placeholders.
	masked := reAnyRedactedFP.ReplaceAll(data, []byte("[REDACTED]"))
	_, hits := r.RedactBytes(masked)
	return hits
}
