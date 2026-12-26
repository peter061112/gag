package store

import (
	"strings"
	"unicode"
)

// FTSTokens holds dual-friendly pre-tokenized fields for SQLite FTS5 indexing:
//   - Tokens: code-identifier aware terms (ErrLeaseLost, snake_case, camelCase, http.Handler)
//   - CJKBigram: ordered overlapping CJK bigrams for contiguous Chinese/CJK phrase matching
//   - CJKUnigram: individual CJK runes for single-character queries
type FTSTokens struct {
	Tokens     string
	CJKBigram  string
	CJKUnigram string
}

func isCJKRune(r rune) bool {
	return unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r) ||
		unicode.Is(unicode.Hangul, r)
}

func isIdentPart(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' || r == '-'
}

// TokenizeForFTS extracts code-identifier tokens and CJK unigrams/bigrams
// from text so SQLite FTS5 matches both Chinese phrases and programming symbols
// (ErrLeaseLost, snake_case, camelCase, http.Handler) in milliseconds.
func TokenizeForFTS(text string) FTSTokens {
	if strings.TrimSpace(text) == "" {
		return FTSTokens{}
	}

	var codeTokens []string
	var cjkBigrams []string
	var cjkUnigrams []string

	runes := []rune(text)
	n := len(runes)
	i := 0
	for i < n {
		r := runes[i]
		if isCJKRune(r) {
			start := i
			for i < n && isCJKRune(runes[i]) {
				i++
			}
			run := runes[start:i]
			if len(cjkBigrams) > 0 {
				// Prevent cross-gap phrase matches across disjoint CJK runs.
				cjkBigrams = append(cjkBigrams, "_sep_")
			}
			for j := 0; j < len(run); j++ {
				cjkUnigrams = append(cjkUnigrams, string(run[j]))
				if j+1 < len(run) {
					cjkBigrams = append(cjkBigrams, string(run[j:j+2]))
				}
			}
			if len(run) == 1 {
				cjkBigrams = append(cjkBigrams, string(run[0]))
			}
			continue
		}

		if isIdentPart(r) && !isCJKRune(r) {
			start := i
			for i < n && isIdentPart(runes[i]) && !isCJKRune(runes[i]) {
				i++
			}
			raw := strings.Trim(string(runes[start:i]), ".-")
			if raw != "" {
				codeTokens = append(codeTokens, expandCodeIdentifier(raw)...)
			}
			continue
		}

		i++
	}

	return FTSTokens{
		Tokens:     strings.Join(codeTokens, " "),
		CJKBigram:  strings.Join(cjkBigrams, " "),
		CJKUnigram: strings.Join(cjkUnigrams, " "),
	}
}

// expandCodeIdentifier produces searchable normalized forms for a code symbol:
//   - "http.Handler" -> ["http_dot_handler", "http", "handler"]
//   - "ErrLeaseLost" -> ["errleaselost", "err", "lease", "lost"]
//   - "snake_case"   -> ["snake_case", "snake", "case"]
//   - "kebab-case"   -> ["kebab_dash_case", "kebab", "case"]
func expandCodeIdentifier(raw string) []string {
	seen := make(map[string]struct{}, 8)
	out := make([]string, 0, 8)
	add := func(tok string) {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" {
			return
		}
		if _, dup := seen[tok]; !dup {
			seen[tok] = struct{}{}
			out = append(out, tok)
		}
	}

	canonical := normalizeCodeToken(raw)
	add(canonical)

	// Split on '.', '-', '_' to index individual identifier segments.
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	for _, p := range parts {
		add(p)
		for _, sub := range splitCamelCase(p) {
			add(sub)
		}
	}
	return out
}

func normalizeCodeToken(raw string) string {
	s := strings.ToLower(strings.Trim(raw, ".-"))
	s = strings.ReplaceAll(s, ".", "_dot_")
	s = strings.ReplaceAll(s, "-", "_dash_")
	return s
}

func splitCamelCase(s string) []string {
	runes := []rune(s)
	if len(runes) == 0 {
		return nil
	}
	var parts []string
	start := 0
	for i := 1; i < len(runes); i++ {
		prev := runes[i-1]
		cur := runes[i]
		var next rune
		if i+1 < len(runes) {
			next = runes[i+1]
		}
		isBoundary := (unicode.IsLower(prev) && unicode.IsUpper(cur)) ||
			(unicode.IsDigit(prev) != unicode.IsDigit(cur)) ||
			(unicode.IsUpper(prev) && unicode.IsUpper(cur) && next != 0 && unicode.IsLower(next))
		if isBoundary {
			parts = append(parts, string(runes[start:i]))
			start = i
		}
	}
	parts = append(parts, string(runes[start:]))
	return parts
}

// BuildFTS5Clauses splits an arbitrary user search query into individual safe
// FTS5 MATCH clauses (one per CJK run or code/word term).
func BuildFTS5Clauses(rawQuery string) []string {
	trimmed := strings.TrimSpace(rawQuery)
	if trimmed == "" {
		return nil
	}

	var clauses []string
	runes := []rune(trimmed)
	n := len(runes)
	i := 0
	for i < n {
		r := runes[i]
		if isCJKRune(r) {
			start := i
			for i < n && isCJKRune(runes[i]) {
				i++
			}
			run := runes[start:i]
			switch len(run) {
			case 1:
				clauses = append(clauses, `cjk_unigrams:"`+escapeFTS5Term(string(run[0]))+`"`)
			case 2:
				clauses = append(clauses, `cjk_bigrams:"`+escapeFTS5Term(string(run))+`"`)
			default:
				bigrams := make([]string, 0, len(run)-1)
				for j := 0; j+1 < len(run); j++ {
					bigrams = append(bigrams, escapeFTS5Term(string(run[j:j+2])))
				}
				clauses = append(clauses, `cjk_bigrams:"`+strings.Join(bigrams, " ")+`"`)
			}
			continue
		}

		if isIdentPart(r) && !isCJKRune(r) {
			start := i
			for i < n && isIdentPart(runes[i]) && !isCJKRune(runes[i]) {
				i++
			}
			tok := normalizeCodeToken(string(runes[start:i]))
			if tok != "" {
				clauses = append(clauses, `tokens:"`+escapeFTS5Term(tok)+`"`)
			}
			continue
		}

		i++
	}
	return clauses
}

// BuildFTS5Query converts an arbitrary user search query into a safe FTS5 MATCH
// expression supporting Chinese/CJK phrases and code identifiers.
// Returns "" when the query contains no searchable runes.
func BuildFTS5Query(rawQuery string) string {
	clauses := BuildFTS5Clauses(rawQuery)
	if len(clauses) == 0 {
		return ""
	}
	return strings.Join(clauses, " AND ")
}

func escapeFTS5Term(s string) string {
	return strings.ReplaceAll(s, `"`, `""`)
}

// MatchesQueryPlaintext performs dialect-independent case-insensitive multi-term
// substring matching used as fallback on PostgreSQL, MySQL, and encrypted-at-rest
// sessions where plaintext is never stored in FTS5 shadow tables.
func MatchesQueryPlaintext(haystack, rawQuery string) bool {
	q := strings.TrimSpace(rawQuery)
	if q == "" {
		return false
	}
	lowerHay := strings.ToLower(haystack)
	for _, term := range strings.Fields(q) {
		if !strings.Contains(lowerHay, strings.ToLower(term)) {
			return false
		}
	}
	return true
}
