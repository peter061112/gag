package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"unicode/utf8"
)

// GenesisHash is the fixed 64-zero-hex prev_hash anchor for the very first audit record (seq=1).
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// DefaultMaxSummaryRunes caps RedactedArgsSummary length after sanitization.
const DefaultMaxSummaryRunes = 512

// TokenUsage captures optional token/cost accounting attached to an audit event.
type TokenUsage struct {
	CacheReadTokens  int64   `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens int64   `json:"cache_write_tokens,omitempty"`
	CostUSD          float64 `json:"cost_usd,omitempty"`
	InputTokens      int64   `json:"input_tokens,omitempty"`
	OutputTokens     int64   `json:"output_tokens,omitempty"`
}

// Event is the explicit allowlist schema for tamper-proof structured audit logs (FUN-144 §2.3).
type Event struct {
	Seq                 uint64      `json:"seq"`
	TS                  string      `json:"ts"`
	EventType           string      `json:"event_type"`
	ActorID             string      `json:"actor_id,omitempty"`
	TenantID            string      `json:"tenant_id,omitempty"`
	SessionID           string      `json:"session_id,omitempty"`
	RunID               string      `json:"run_id,omitempty"`
	TraceID             string      `json:"trace_id,omitempty"`
	ToolName            string      `json:"tool_name,omitempty"`
	RedactedArgsSummary string      `json:"redacted_args_summary,omitempty"`
	ArgsSHA256          string      `json:"args_sha256,omitempty"`
	ApprovalID          string      `json:"approval_id,omitempty"`
	ApprovalDecision    string      `json:"approval_decision,omitempty"`
	ApprovalActor       string      `json:"approval_actor,omitempty"`
	TaintLabels         []string    `json:"taint_labels,omitempty"`
	DurationMS          int64       `json:"duration_ms,omitempty"`
	ExitCode            int         `json:"exit_code,omitempty"`
	TokenUsage          *TokenUsage `json:"token_usage,omitempty"`
	PrevHash            string      `json:"prev_hash"`
	EntryHash           string      `json:"entry_hash"`
}

// canonicalEvent mirrors Event in strict alphabetical JSON key order and omits entry_hash
// so json.Marshal yields a deterministic canonical byte representation across platforms.
type canonicalEvent struct {
	ActorID             string      `json:"actor_id,omitempty"`
	ApprovalActor       string      `json:"approval_actor,omitempty"`
	ApprovalDecision    string      `json:"approval_decision,omitempty"`
	ApprovalID          string      `json:"approval_id,omitempty"`
	ArgsSHA256          string      `json:"args_sha256,omitempty"`
	DurationMS          int64       `json:"duration_ms,omitempty"`
	EventType           string      `json:"event_type"`
	ExitCode            int         `json:"exit_code,omitempty"`
	PrevHash            string      `json:"prev_hash"`
	RedactedArgsSummary string      `json:"redacted_args_summary,omitempty"`
	RunID               string      `json:"run_id,omitempty"`
	Seq                 uint64      `json:"seq"`
	SessionID           string      `json:"session_id,omitempty"`
	TaintLabels         []string    `json:"taint_labels,omitempty"`
	TenantID            string      `json:"tenant_id,omitempty"`
	TokenUsage          *TokenUsage `json:"token_usage,omitempty"`
	ToolName            string      `json:"tool_name,omitempty"`
	TraceID             string      `json:"trace_id,omitempty"`
	TS                  string      `json:"ts"`
}

// ComputeEntryHash computes sha256(prev_hash || canonical_json) for ev,
// excluding EntryHash from the canonical JSON representation.
func ComputeEntryHash(ev Event) (string, error) {
	ce := canonicalEvent{
		ActorID:             ev.ActorID,
		ApprovalActor:       ev.ApprovalActor,
		ApprovalDecision:    ev.ApprovalDecision,
		ApprovalID:          ev.ApprovalID,
		ArgsSHA256:          ev.ArgsSHA256,
		DurationMS:          ev.DurationMS,
		EventType:           ev.EventType,
		ExitCode:            ev.ExitCode,
		PrevHash:            ev.PrevHash,
		RedactedArgsSummary: ev.RedactedArgsSummary,
		RunID:               ev.RunID,
		Seq:                 ev.Seq,
		SessionID:           ev.SessionID,
		TaintLabels:         ev.TaintLabels,
		TenantID:            ev.TenantID,
		TokenUsage:          ev.TokenUsage,
		ToolName:            ev.ToolName,
		TraceID:             ev.TraceID,
		TS:                  ev.TS,
	}
	canonicalJSON, err := json.Marshal(ce)
	if err != nil {
		return "", fmt.Errorf("audit: marshal canonical event: %w", err)
	}
	h := sha256.New()
	h.Write([]byte(ev.PrevHash))
	h.Write(canonicalJSON)
	return hex.EncodeToString(h.Sum(nil)), nil
}

var (
	// Matches common URL schemes so userinfo (user:pass@), query (?...), and fragment (#...) are stripped.
	urlPattern = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp|postgres(?:ql)?|mysql|rediss?|s3)://[^\s"'<>)\]]+`)

	// Strips JSON-encoded authentication headers completely.
	jsonAuthHeaderPattern = regexp.MustCompile(`(?i)"(?:proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token|x-session-token|api-key)"\s*:\s*"[^"]*"`)

	// Strips CLI/HTTP-style authentication headers (e.g. Authorization: Bearer ..., Cookie: a=b, X-API-Key: ...).
	httpAuthHeaderPattern = regexp.MustCompile(`(?i)\b(?:proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token|x-session-token|api-key)\s*:\s*(?:bearer\s+\S+|basic\s+\S+|[^\r\n,;"'}\]]+)`)
)

// SanitizeText strips URL userinfo/query/fragment segments, removes authentication
// headers (Authorization, Cookie, Set-Cookie, Proxy-Authorization, X-API-Key, etc.),
// and truncates UTF-8 safely to maxRunes when maxRunes > 0.
func SanitizeText(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}

	// 1. Strip URL userinfo, query parameters, and fragments.
	cleaned := urlPattern.ReplaceAllStringFunc(raw, stripURLSecrets)

	// 2. Strip authentication headers (JSON and HTTP/CLI forms).
	cleaned = jsonAuthHeaderPattern.ReplaceAllString(cleaned, `"[REDACTED_AUTH]"`)
	cleaned = httpAuthHeaderPattern.ReplaceAllString(cleaned, "[REDACTED_AUTH]")

	// 3. UTF-8 safe rune truncation.
	if maxRunes > 0 && utf8.RuneCountInString(cleaned) > maxRunes {
		runes := []rune(cleaned)
		cleaned = string(runes[:maxRunes])
	}
	return cleaned
}

func stripURLSecrets(match string) string {
	// Trim trailing sentence punctuation that is not part of the URL itself.
	trailing := ""
	for len(match) > 0 {
		last := match[len(match)-1]
		if last == '.' || last == ',' || last == ';' || last == ')' || last == ']' {
			trailing = string(last) + trailing
			match = match[:len(match)-1]
			continue
		}
		break
	}
	u, err := url.Parse(match)
	if err != nil {
		return match + trailing
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String() + trailing
}

// SanitizeEvent returns a deep-copied, sanitized Event ready for chain hashing.
func SanitizeEvent(ev Event, maxSummaryRunes int) Event {
	if maxSummaryRunes <= 0 {
		maxSummaryRunes = DefaultMaxSummaryRunes
	}
	out := ev
	out.RedactedArgsSummary = SanitizeText(ev.RedactedArgsSummary, maxSummaryRunes)
	out.ApprovalDecision = SanitizeText(ev.ApprovalDecision, maxSummaryRunes)
	if ev.TaintLabels != nil {
		out.TaintLabels = slices.Clone(ev.TaintLabels)
	}
	if ev.TokenUsage != nil {
		tu := *ev.TokenUsage
		out.TokenUsage = &tu
	}
	return out
}
