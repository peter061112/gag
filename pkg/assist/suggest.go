package assist

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/router"
)

// SuggestService constants (FUN-146 §2.3).
const (
	DefaultSuggestCacheTTL     = 60 * time.Second
	DefaultSuggestCacheCap     = 256
	DefaultSuggestTimeout      = 8 * time.Second
	MaxSuggestionBytes         = 240
	MinOfflineSuggestions      = 4
	MaxReturnedSuggestions     = 5
	defaultSuggestTemplateVer  = "suggest-v1"
)

// SuggestRequest is accepted by POST /v1/assist/suggest.
type SuggestRequest struct {
	Query          string   `json:"query,omitempty"`
	Skills         []string `json:"skills,omitempty"`
	CurrentPath    string   `json:"current_path,omitempty"`
	SessionSummary string   `json:"session_summary,omitempty"`
	ForceRefresh   bool     `json:"force_refresh,omitempty"`
}

// SuggestResponse is returned by POST /v1/assist/suggest.
type SuggestResponse struct {
	Suggestions  []string `json:"suggestions"`
	Source       string   `json:"source"` // "llm" | "cache" | "offline"
	Fallback     bool     `json:"fallback"`
	PrefixSHA256 string   `json:"prefix_sha256,omitempty"`
}

// SuggestServiceConfig configures KV-cached prompt prediction and offline fallback.
type SuggestServiceConfig struct {
	Completer       *FastCompleter
	CatalogSummary  string // static capability catalog frozen into the System prefix
	TemplateVersion string
	CacheTTL        time.Duration // default 60s
	CacheCap        int           // default 256
	Timeout         time.Duration // default 8s
	OfflinePool     map[string][]string
	Clock           func() time.Time
}

// SuggestService predicts Top 4-5 actionable next-step prompts using a byte-frozen
// System prefix on models.roles.fast + EffortNone, 4-format output parsing & sanitization,
// 60s positive-only LRU/TTL caching, and deterministic offline fallback.
type SuggestService struct {
	cfg          SuggestServiceConfig
	cache        *TTLCache[SuggestResponse]
	systemPrefix string
	prefixSHA    string
}

// NewSuggestService constructs a SuggestService with a byte-frozen system prefix and 60s cache.
func NewSuggestService(cfg SuggestServiceConfig) *SuggestService {
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = DefaultSuggestCacheTTL
	}
	if cfg.CacheCap <= 0 {
		cfg.CacheCap = DefaultSuggestCacheCap
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultSuggestTimeout
	}
	if strings.TrimSpace(cfg.TemplateVersion) == "" {
		cfg.TemplateVersion = defaultSuggestTemplateVer
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	prefix := buildSuggestSystemPrefix(cfg.TemplateVersion, cfg.CatalogSummary)
	return &SuggestService{
		cfg:          cfg,
		cache:        NewTTLCache[SuggestResponse](cfg.CacheCap, cfg.CacheTTL, cfg.Clock),
		systemPrefix: prefix,
		prefixSHA:    HashSHA256Hex(prefix),
	}
}

func buildSuggestSystemPrefix(version, catalog string) string {
	var b strings.Builder
	b.WriteString("You are a fast, non-thinking contextual prompt predictor (")
	b.WriteString(version)
	b.WriteString(").\n")
	b.WriteString("Generate 4 to 5 concise, actionable follow-up prompts tailored to the user's current context.\n")
	b.WriteString("Return ONLY a JSON string array of 4 to 5 suggestions. Never include URLs, control characters, or secrets.\n")
	if strings.TrimSpace(catalog) != "" {
		b.WriteString("Capability catalog:\n")
		b.WriteString(strings.TrimSpace(catalog))
		b.WriteByte('\n')
	}
	return b.String()
}

// SystemPrefix returns the byte-frozen system prefix used for prompt prediction.
func (s *SuggestService) SystemPrefix() string {
	return s.systemPrefix
}

// PrefixSHA256 returns the hex SHA-256 digest of the byte-frozen system prefix.
func (s *SuggestService) PrefixSHA256() string {
	return s.prefixSHA
}

// CacheLen returns the current number of positive entries resident in the suggest cache.
func (s *SuggestService) CacheLen() int {
	return s.cache.Len()
}

// Suggest generates Top 4-5 sanitized prompt predictions using the 60s positive-only cache
// and deterministic offline fallback on any upstream error or empty result.
func (s *SuggestService) Suggest(ctx context.Context, req SuggestRequest) SuggestResponse {
	if ctx == nil {
		ctx = context.Background()
	}

	scope := TenantCacheScope(ctx)
	cacheKey := buildSuggestCacheKey(s.cfg.TemplateVersion, s.prefixSHA, scope, req)

	if !req.ForceRefresh {
		if cached, ok := s.cache.Get(cacheKey); ok {
			cached.Source = "cache"
			cached.Fallback = false
			return cached
		}
	}

	offlineFallback := func() SuggestResponse {
		return SuggestResponse{
			Suggestions:  s.offlineSuggestions(req),
			Source:       "offline",
			Fallback:     true,
			PrefixSHA256: s.prefixSHA,
		}
	}

	if s.cfg.Completer == nil {
		return offlineFallback()
	}

	userSuffix := buildSuggestUserSuffix(req)
	fastRes, err := s.cfg.Completer.Complete(ctx, FastRequest{
		Task:            "suggest",
		Role:            router.RoleFast,
		TemplateVersion: s.cfg.TemplateVersion,
		SystemPrefix:    s.systemPrefix,
		UserSuffix:      userSuffix,
		DisableCache:    true, // SuggestService owns the dedicated 60s positive-only cache
		Timeout:         s.cfg.Timeout,
	})
	if err != nil {
		// Never cache errors or offline fallbacks.
		return offlineFallback()
	}

	rawItems := ParseSuggestions(fastRes.Text)
	cleaned := SanitizeSuggestions(rawItems, MaxReturnedSuggestions)
	if len(cleaned) == 0 {
		return offlineFallback()
	}

	resp := SuggestResponse{
		Suggestions:  cleaned,
		Source:       "llm",
		Fallback:     false,
		PrefixSHA256: s.prefixSHA,
	}
	s.cache.Set(cacheKey, resp, s.cfg.CacheTTL)
	return resp
}

func buildSuggestCacheKey(version, prefixSHA, scope string, req SuggestRequest) string {
	skills := make([]string, 0, len(req.Skills))
	for _, sk := range req.Skills {
		if t := strings.ToLower(strings.TrimSpace(sk)); t != "" {
			skills = append(skills, t)
		}
	}
	sort.Strings(skills)
	return HashSHA256Hex(
		version,
		prefixSHA,
		scope,
		strings.ToLower(strings.TrimSpace(req.Query)),
		strings.Join(skills, ","),
		strings.TrimSpace(req.CurrentPath),
		strings.TrimSpace(req.SessionSummary),
	)
}

func buildSuggestUserSuffix(req SuggestRequest) string {
	var b strings.Builder
	if q := strings.TrimSpace(req.Query); q != "" {
		b.WriteString("query: ")
		b.WriteString(TruncateRunes(q, 300))
		b.WriteByte('\n')
	}
	if len(req.Skills) > 0 {
		b.WriteString("skills: ")
		b.WriteString(strings.Join(req.Skills, ", "))
		b.WriteByte('\n')
	}
	if p := strings.TrimSpace(req.CurrentPath); p != "" {
		b.WriteString("current_path: ")
		b.WriteString(TruncateRunes(p, 200))
		b.WriteByte('\n')
	}
	if sum := strings.TrimSpace(req.SessionSummary); sum != "" {
		b.WriteString("session_summary: ")
		b.WriteString(TruncateRunes(sum, 600))
		b.WriteByte('\n')
	}
	return b.String()
}

var (
	reANSI           = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]`)
	reBareURL        = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'\)\]]+`)
	reMarkdownLink   = regexp.MustCompile(`\[([^\]]+)\]\((?i:https?://[^)\s]+)\)`)
	reOrderedBullet  = regexp.MustCompile(`^\s*\d+[\.\)]\s+`)
	reUnorderedBullet = regexp.MustCompile(`^\s*[-*•+]\s+`)
)

// ParseSuggestions extracts candidate suggestions from 4 messy LLM output formats:
//  1. Bare JSON string array (["..."])
//  2. Wrapped JSON object ({"suggestions": [...]} / {"items": [...]} / {"prompts": [...]})
//  3. Markdown fenced code block (```json ... ``` or ``` ... ```)
//  4. Unordered or ordered Markdown bullet lists (- ..., * ..., 1. ..., 1) ...)
func ParseSuggestions(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	// Format 3: unwrap fenced code block first if present anywhere in the response.
	if unfenced, ok := extractFirstCodeFence(trimmed); ok {
		if items := parseJSONSuggestions(unfenced); len(items) > 0 {
			return items
		}
		if items := parseBulletSuggestions(unfenced); len(items) > 0 {
			return items
		}
	}

	// Formats 1 & 2: bare JSON array or wrapped JSON object.
	if items := parseJSONSuggestions(trimmed); len(items) > 0 {
		return items
	}

	// Format 4: Markdown ordered / unordered bullet list (or plain newline fallback).
	return parseBulletSuggestions(trimmed)
}

func extractFirstCodeFence(s string) (string, bool) {
	start := strings.Index(s, "```")
	if start < 0 {
		return "", false
	}
	afterOpen := s[start+3:]
	nl := strings.IndexByte(afterOpen, '\n')
	if nl < 0 {
		return "", false
	}
	body := afterOpen[nl+1:]
	end := strings.Index(body, "```")
	if end < 0 {
		return strings.TrimSpace(body), true
	}
	return strings.TrimSpace(body[:end]), true
}

func parseJSONSuggestions(s string) []string {
	var arr []string
	if err := json.Unmarshal([]byte(s), &arr); err == nil && len(arr) > 0 {
		return arr
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &obj); err == nil {
		for _, key := range []string{"suggestions", "items", "prompts", "questions"} {
			if rawList, ok := obj[key]; ok {
				var list []string
				if err := json.Unmarshal(rawList, &list); err == nil && len(list) > 0 {
					return list
				}
			}
		}
	}
	return nil
}

func parseBulletSuggestions(s string) []string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	var bullets []string
	var plain []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "```") {
			continue
		}
		if reOrderedBullet.MatchString(t) {
			bullets = append(bullets, reOrderedBullet.ReplaceAllString(t, ""))
			continue
		}
		if reUnorderedBullet.MatchString(t) {
			bullets = append(bullets, reUnorderedBullet.ReplaceAllString(t, ""))
			continue
		}
		plain = append(plain, t)
	}
	if len(bullets) > 0 {
		return bullets
	}
	return plain
}

// SanitizeSuggestions strips control characters and bare URLs, normalizes whitespace,
// case-fold deduplicates, safely truncates every item on UTF-8 rune boundaries to <= 240 bytes,
// and caps output to limit (default 5).
func SanitizeSuggestions(raw []string, limit int) []string {
	if limit <= 0 {
		limit = MaxReturnedSuggestions
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, min(len(raw), limit))
	for _, item := range raw {
		cleaned := SanitizeSuggestionText(item, MaxSuggestionBytes)
		if cleaned == "" {
			continue
		}
		key := strings.ToLower(cleaned)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, cleaned)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// SanitizeSuggestionText removes ANSI escapes, control chars, zero-width invisibles, and bare URLs,
// normalizes whitespace, and truncates safely on UTF-8 rune boundaries to <= maxBytes.
func SanitizeSuggestionText(raw string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = MaxSuggestionBytes
	}
	// Strip ANSI escape sequences first before stripping other control chars.
	s := reANSI.ReplaceAllString(raw, "")
	// Replace markdown links [label](https://...) with just label, then strip remaining bare URLs.
	s = reMarkdownLink.ReplaceAllString(s, "$1")
	s = reBareURL.ReplaceAllString(s, "")
	// Remove control chars and zero-width format characters.
	s = StripControlChars(s)
	// Strip wrapping quotes if left over from messy bullet lines.
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	// Collapse all whitespace runs into single spaces.
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	return TruncateUTF8Bytes(s, maxBytes)
}

// StripControlChars removes ASCII/Unicode control characters and invisible format chars,
// preserving normal printable text and converting tabs/newlines to spaces.
func StripControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' {
			b.WriteByte(' ')
			continue
		}
		if r == utf8.RuneError {
			continue
		}
		if unicode.IsControl(r) || r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\ufeff' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// TruncateUTF8Bytes truncates s so len(result) <= maxBytes without ever splitting a multi-byte UTF-8 rune.
func TruncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		rl := utf8.RuneLen(r)
		if rl < 0 {
			continue
		}
		if b.Len()+rl > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// TruncateRunes truncates s cleanly to at most maxRunes Unicode runes.
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:maxRunes]))
}

func (s *SuggestService) offlineSuggestions(req SuggestRequest) []string {
	var candidates []string

	// 1. Custom offline pool matched by active skills or path fragments.
	if len(s.cfg.OfflinePool) > 0 {
		for _, sk := range req.Skills {
			if list, ok := s.cfg.OfflinePool[strings.ToLower(strings.TrimSpace(sk))]; ok {
				candidates = append(candidates, list...)
			}
		}
		pathLower := strings.ToLower(req.CurrentPath)
		for key, list := range s.cfg.OfflinePool {
			if key != "" && strings.Contains(pathLower, strings.ToLower(key)) {
				candidates = append(candidates, list...)
			}
		}
	}

	// 2. Deterministic context-aware rule suggestions based on skills & current_path.
	for _, sk := range req.Skills {
		skClean := strings.TrimSpace(sk)
		if skClean != "" {
			candidates = append(candidates, "Run a quick diagnostic check using skill "+skClean)
		}
	}

	pathLower := strings.ToLower(req.CurrentPath)
	switch {
	case strings.Contains(pathLower, "test") || strings.Contains(pathLower, "spec"):
		candidates = append(candidates,
			"Run targeted unit tests with race detection and inspect any failures",
			"Identify uncovered branches and add edge-case assertions",
		)
	case strings.Contains(pathLower, "deploy") || strings.Contains(pathLower, "ops") || strings.Contains(pathLower, "k8s"):
		candidates = append(candidates,
			"Validate configuration diff and run a dry-run verification",
			"Check recent service health metrics and rollback readiness",
		)
	case strings.Contains(pathLower, "pkg/") || strings.Contains(pathLower, "src/"):
		candidates = append(candidates,
			"Summarize the architecture and key exported interfaces in this package",
			"Review error handling, concurrency safety, and resource cleanup",
		)
	}

	// 3. Universal baseline fallback pool guaranteeing 4-5 actionable suggestions.
	candidates = append(candidates,
		"Explain the root cause and propose a minimal verified fix",
		"Review recent changes for edge cases and missing unit tests",
		"Summarize current workspace status and list next steps",
		"Check performance bottlenecks and concurrency safety",
		"Draft a concise verification checklist before merging",
	)

	return SanitizeSuggestions(candidates, MaxReturnedSuggestions)
}
