package redactor

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const (
	defaultMinLiteralLen    = 6
	defaultEntropyThreshold = 3.6
	defaultMinEntropyLen    = 16
	maxSmallDataURILen      = 4096
)

// ErrUnsafeWebURL is returned when a URL fails ValidateSafeWebURL checks.
var ErrUnsafeWebURL = errors.New("unsafe web URL")

type literalEntry struct {
	kind   string
	secret string
}

// Redactor detects and redacts sensitive credentials using registered literals,
// deterministic platform secret patterns, and keyword-scoped Shannon entropy.
type Redactor struct {
	mu               sync.RWMutex
	literals         []literalEntry
	maxLiteralLen    int
	salt             []byte
	minLiteralLen    int
	entropyThreshold float64
}

// Option customizes a Redactor instance.
type Option func(*Redactor)

// WithSalt sets an optional process- or tenant-scoped salt mixed into secret
// fingerprints. When empty, fingerprints are computed directly from the raw secret.
func WithSalt(salt []byte) Option {
	return func(r *Redactor) {
		if len(salt) > 0 {
			r.salt = append([]byte(nil), salt...)
		}
	}
}

// WithMinLiteralLen sets the minimum length accepted by RegisterLiteral.
// Values <= 0 use the default (6).
func WithMinLiteralLen(n int) Option {
	return func(r *Redactor) {
		if n > 0 {
			r.minLiteralLen = n
		}
	}
}

// WithEntropyThreshold overrides the Shannon entropy threshold used by
// keyword-associated high-entropy detection. Values <= 0 use the default (3.6).
func WithEntropyThreshold(threshold float64) Option {
	return func(r *Redactor) {
		if threshold > 0 {
			r.entropyThreshold = threshold
		}
	}
}

// New constructs a Redactor with built-in credential detectors and optional overrides.
func New(opts ...Option) *Redactor {
	r := &Redactor{
		minLiteralLen:    defaultMinLiteralLen,
		entropyThreshold: defaultEntropyThreshold,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// RegisterLiteral registers a known literal secret for longest-first exact redaction.
// Empty or very short strings (shorter than the configured minimum length) are ignored.
func (r *Redactor) RegisterLiteral(kind, secret string) {
	if len(secret) < r.minLiteralLen {
		return
	}
	if kind == "" {
		kind = "literal"
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Copy-on-write so concurrent readers iterating a prior snapshot never race.
	for i := range r.literals {
		if r.literals[i].secret == secret {
			if r.literals[i].kind == kind {
				return
			}
			next := make([]literalEntry, len(r.literals))
			copy(next, r.literals)
			next[i].kind = kind
			r.literals = next
			return
		}
	}
	next := make([]literalEntry, len(r.literals)+1)
	copy(next, r.literals)
	next[len(r.literals)] = literalEntry{
		kind:   kind,
		secret: secret,
	}
	sort.Slice(next, func(i, j int) bool {
		if len(next[i].secret) != len(next[j].secret) {
			return len(next[i].secret) > len(next[j].secret)
		}
		return next[i].secret < next[j].secret
	})
	r.literals = next
	if len(secret) > r.maxLiteralLen {
		r.maxLiteralLen = len(secret)
	}
}

// MaxLiteralLen returns the byte length of the longest registered literal secret.
func (r *Redactor) MaxLiteralLen() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.maxLiteralLen
}

// Fingerprint returns the deterministic 8-character lowercase hex SHA-256
// fingerprint for a raw secret value.
func (r *Redactor) Fingerprint(raw string) string {
	h := sha256.New()
	if len(r.salt) > 0 {
		h.Write(r.salt)
		h.Write([]byte{0})
	}
	h.Write([]byte(raw))
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:4])
}

func (r *Redactor) placeholder(kind, raw string) string {
	return "[REDACTED:" + kind + ":fp=" + r.Fingerprint(raw) + "]"
}

type matchSpan struct {
	start    int
	end      int
	kind     string
	priority int
}

var (
	// Multi-line PEM / SSH private key blocks.
	rePEMBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	// Built-in token prefix patterns (evaluated in a single DFA pass).
	rePrefixSecrets = regexp.MustCompile(
		`sk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{16,}` +
			`|sk-(?:proj-|svcacct-|admin-|live-|test-)?[A-Za-z0-9_-]{16,}` +
			`|github_pat_[A-Za-z0-9_]{20,}` +
			`|gh[pousr]_[A-Za-z0-9]{20,}` +
			`|glpat-[A-Za-z0-9_-]{16,}` +
			`|(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}` +
			`|xox[baprs]-[A-Za-z0-9-]{12,}` +
			`|eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}`,
	)

	// URL userinfo credentials: scheme://user:pass@host
	reURLCred = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://([^/\s:@]*:[^/\s@]+)@`)

	// HTTP Authorization Bearer / Basic credentials.
	reBearer = regexp.MustCompile(`(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]{12,})`)
	reBasic  = regexp.MustCompile(`(?i)\bBasic[ \t]+([A-Za-z0-9+/]{12,}={0,2})`)

	// Cookie and Set-Cookie headers (standalone or inline in logs).
	reCookieHeader = regexp.MustCompile(`(?i)\b(?:Set-)?Cookie:[ \t]*([^\r\n]+)`)

	// Whitelist patterns for common non-secret engineering identifiers.
	reGitSHA40        = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	reSHA256Digest    = regexp.MustCompile(`^sha(?:256|384|512):[0-9a-fA-F]{64,128}$`)
	reUUID            = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reGoPseudoVersion = regexp.MustCompile(`^v\d+\.\d+\.\d+-(?:0\.)?\d{14}-[0-9a-f]{12}(?:\+incompatible)?$`)
	reSmallDataURI    = regexp.MustCompile(`^data:image/(?:png|gif|svg\+xml|x-icon|webp|jpeg);base64,[A-Za-z0-9+/=]+$`)
	reRedactedMarker  = regexp.MustCompile(`^\[REDACTED:[a-z0-9_]+:fp=[0-9a-f]{8}\]$`)
)

// IsWhitelisted reports whether token is a known non-secret engineering
// identifier (40-hex Git SHA, sha256 digest, RFC 4122 UUID, Go pseudo-version,
// small image data URI, or an already-redacted placeholder).
func IsWhitelisted(token string) bool {
	if token == "" {
		return true
	}
	if strings.HasPrefix(token, "[REDACTED:") && reRedactedMarker.MatchString(token) {
		return true
	}
	if len(token) == 40 && reGitSHA40.MatchString(token) {
		return true
	}
	if len(token) == 36 && reUUID.MatchString(token) {
		return true
	}
	if strings.HasPrefix(token, "sha") && reSHA256Digest.MatchString(token) {
		return true
	}
	if strings.HasPrefix(token, "v") && reGoPseudoVersion.MatchString(token) {
		return true
	}
	if len(token) <= maxSmallDataURILen && strings.HasPrefix(token, "data:image/") && reSmallDataURI.MatchString(token) {
		return true
	}
	return false
}

// ShannonEntropy returns the Shannon entropy in bits per byte of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	length := float64(len(s))
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isLikelyBenignIdentifier(token string) bool {
	allLower := true
	allUpper := true
	slashes := 0
	hasBase64Sign := false
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !((c >= 'a' && c <= 'z') || c == '_' || c == '-' || c == '.') {
			allLower = false
		}
		if !((c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == '.') {
			allUpper = false
		}
		if c == '/' {
			slashes++
		}
		if c == '=' || c == '+' {
			hasBase64Sign = true
		}
	}
	if allLower || allUpper {
		return true
	}
	if slashes >= 2 && !hasBase64Sign && strings.HasPrefix(token, "/") {
		return true
	}
	return false
}

func hasSecretCharDiversity(token string) bool {
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for i := 0; i < len(token); i++ {
		c := token[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSymbol {
		classes++
	}
	return classes >= 2
}

func isPrefixBoundaryLeft(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func isWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func classifyPrefixSecret(tok string) string {
	switch {
	case strings.HasPrefix(tok, "sk-ant-"):
		return "anthropic_key"
	case strings.HasPrefix(tok, "sk-"):
		return "openai_key"
	case strings.HasPrefix(tok, "github_pat_"), strings.HasPrefix(tok, "gh"):
		return "github_token"
	case strings.HasPrefix(tok, "glpat-"):
		return "gitlab_token"
	case strings.HasPrefix(tok, "AKIA"), strings.HasPrefix(tok, "ASIA"),
		strings.HasPrefix(tok, "ABIA"), strings.HasPrefix(tok, "ACCA"):
		return "aws_access_key"
	case strings.HasPrefix(tok, "xox"):
		return "slack_token"
	case strings.HasPrefix(tok, "eyJ"):
		return "jwt"
	default:
		return "secret"
	}
}

func containsPrefixTrigger(s string) bool {
	return strings.Contains(s, "sk-") ||
		strings.Contains(s, "ghp_") ||
		strings.Contains(s, "gho_") ||
		strings.Contains(s, "ghu_") ||
		strings.Contains(s, "ghs_") ||
		strings.Contains(s, "ghr_") ||
		strings.Contains(s, "github_pat_") ||
		strings.Contains(s, "glpat-") ||
		strings.Contains(s, "AKIA") ||
		strings.Contains(s, "ASIA") ||
		strings.Contains(s, "ABIA") ||
		strings.Contains(s, "ACCA") ||
		strings.Contains(s, "xox") ||
		strings.Contains(s, "eyJ")
}

func containsCaseInsensitive(s, needleLower string) bool {
	n := len(needleLower)
	if n == 0 || len(s) < n {
		return false
	}
	firstLower := needleLower[0]
	firstUpper := firstLower
	if firstLower >= 'a' && firstLower <= 'z' {
		firstUpper = firstLower - ('a' - 'A')
	}
	pos := 0
	limit := len(s) - n
	for pos <= limit {
		rem := s[pos : limit+1]
		iLow := strings.IndexByte(rem, firstLower)
		iUp := -1
		if firstUpper != firstLower {
			iUp = strings.IndexByte(rem, firstUpper)
		}
		var step int
		switch {
		case iLow < 0 && iUp < 0:
			return false
		case iLow < 0:
			step = iUp
		case iUp < 0:
			step = iLow
		case iLow < iUp:
			step = iLow
		default:
			step = iUp
		}
		idx := pos + step
		matched := true
		for j := 1; j < n; j++ {
			b := s[idx+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != needleLower[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
		pos = idx + 1
	}
	return false
}

var cookieAttrNames = map[string]struct{}{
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

func (r *Redactor) findMatches(s string) []matchSpan {
	if s == "" {
		return nil
	}
	var spans []matchSpan

	// Priority 0: Registered literal secrets (longest-first).
	r.mu.RLock()
	literals := r.literals
	r.mu.RUnlock()
	for _, entry := range literals {
		offset := 0
		for offset < len(s) {
			idx := strings.Index(s[offset:], entry.secret)
			if idx < 0 {
				break
			}
			start := offset + idx
			end := start + len(entry.secret)
			spans = append(spans, matchSpan{
				start:    start,
				end:      end,
				kind:     entry.kind,
				priority: 0,
			})
			offset = end
		}
	}

	// Priority 1: Multi-line PEM / SSH private keys.
	if strings.Contains(s, "-----BEGIN ") && strings.Contains(s, "PRIVATE KEY") {
		for _, loc := range rePEMBlock.FindAllStringIndex(s, -1) {
			spans = append(spans, matchSpan{
				start:    loc[0],
				end:      loc[1],
				kind:     "private_key",
				priority: 1,
			})
		}
	}

	// Priority 2: Built-in high-confidence token prefixes & JWTs.
	if containsPrefixTrigger(s) {
		for _, loc := range rePrefixSecrets.FindAllStringIndex(s, -1) {
			start, end := loc[0], loc[1]
			if start > 0 && isPrefixBoundaryLeft(s[start-1]) {
				continue
			}
			tok := s[start:end]
			kind := classifyPrefixSecret(tok)
			if kind == "aws_access_key" && end < len(s) && isWordChar(s[end]) {
				continue
			}
			if IsWhitelisted(tok) {
				continue
			}
			spans = append(spans, matchSpan{
				start:    start,
				end:      end,
				kind:     kind,
				priority: 2,
			})
		}
	}

	// Priority 2: URL basic-auth credentials (scheme://user:pass@host).
	if strings.Contains(s, "://") && strings.Contains(s, "@") {
		for _, loc := range reURLCred.FindAllStringSubmatchIndex(s, -1) {
			credStart, credEnd := loc[2], loc[3]
			cred := s[credStart:credEnd]
			if strings.Contains(cred, "[REDACTED:") {
				continue
			}
			spans = append(spans, matchSpan{
				start:    credStart,
				end:      credEnd,
				kind:     "url_credential",
				priority: 2,
			})
		}
	}

	// Priority 3: HTTP Bearer / Basic authorization values.
	if containsCaseInsensitive(s, "bearer") {
		for _, loc := range reBearer.FindAllStringSubmatchIndex(s, -1) {
			tokStart, tokEnd := loc[2], loc[3]
			tok := s[tokStart:tokEnd]
			if IsWhitelisted(tok) || strings.HasPrefix(tok, "[REDACTED:") {
				continue
			}
			spans = append(spans, matchSpan{
				start:    tokStart,
				end:      tokEnd,
				kind:     "bearer_token",
				priority: 3,
			})
		}
	}
	if containsCaseInsensitive(s, "basic") {
		for _, loc := range reBasic.FindAllStringSubmatchIndex(s, -1) {
			tokStart, tokEnd := loc[2], loc[3]
			tok := s[tokStart:tokEnd]
			if IsWhitelisted(tok) || strings.HasPrefix(tok, "[REDACTED:") {
				continue
			}
			if decoded, err := base64.StdEncoding.DecodeString(tok); err != nil || !strings.ContainsRune(string(decoded), ':') {
				continue
			}
			spans = append(spans, matchSpan{
				start:    tokStart,
				end:      tokEnd,
				kind:     "basic_auth",
				priority: 3,
			})
		}
	}

	// Priority 3: Cookie / Set-Cookie header values.
	if strings.Contains(s, ":") && containsCaseInsensitive(s, "cookie:") {
		for _, loc := range reCookieHeader.FindAllStringSubmatchIndex(s, -1) {
			valStart, valEnd := loc[2], loc[3]
			headerVal := s[valStart:valEnd]
			pos := 0
			for pos < len(headerVal) {
				semi := strings.IndexByte(headerVal[pos:], ';')
				var seg string
				var segEnd int
				if semi < 0 {
					seg = headerVal[pos:]
					segEnd = len(headerVal)
				} else {
					seg = headerVal[pos : pos+semi]
					segEnd = pos + semi
				}
				if eq := strings.IndexByte(seg, '='); eq > 0 {
					name := strings.ToLower(strings.TrimSpace(seg[:eq]))
					if _, isAttr := cookieAttrNames[name]; !isAttr {
						rawValStart := valStart + pos + eq + 1
						rawValEnd := valStart + segEnd
						for rawValStart < rawValEnd && (s[rawValStart] == ' ' || s[rawValStart] == '\t') {
							rawValStart++
						}
						for rawValEnd > rawValStart && (s[rawValEnd-1] == ' ' || s[rawValEnd-1] == '\t') {
							rawValEnd--
						}
						cval := s[rawValStart:rawValEnd]
						if len(cval) >= 8 && !IsWhitelisted(cval) && !strings.HasPrefix(cval, "[REDACTED:") {
							spans = append(spans, matchSpan{
								start:    rawValStart,
								end:      rawValEnd,
								kind:     "cookie",
								priority: 3,
							})
						}
					}
				}
				if semi < 0 {
					break
				}
				pos = segEnd + 1
			}
		}
	}

	// Priority 3: Keyword + high-entropy heuristic (fast zero-regex separator scan).
	spans = r.scanKeywordHighEntropy(s, spans)

	return resolveOverlaps(spans)
}

func hasKeywordSuffix(keyLower, kw string) bool {
	if len(keyLower) < len(kw) || !strings.HasSuffix(keyLower, kw) {
		return false
	}
	if len(keyLower) == len(kw) {
		return true
	}
	sep := keyLower[len(keyLower)-len(kw)-1]
	return sep == '_' || sep == '-'
}

func matchesSecretKeyword(keyLower string) bool {
	if len(keyLower) < 5 {
		return false
	}
	switch keyLower[len(keyLower)-1] {
	case 't':
		return hasKeywordSuffix(keyLower, "secret")
	case 'n':
		return hasKeywordSuffix(keyLower, "token") || hasKeywordSuffix(keyLower, "authorization")
	case 'd':
		return hasKeywordSuffix(keyLower, "password") || hasKeywordSuffix(keyLower, "passwd")
	case 'y':
		return hasKeywordSuffix(keyLower, "api_key") ||
			hasKeywordSuffix(keyLower, "api-key") ||
			hasKeywordSuffix(keyLower, "apikey") ||
			hasKeywordSuffix(keyLower, "secret_key") ||
			hasKeywordSuffix(keyLower, "secret-key") ||
			hasKeywordSuffix(keyLower, "access_key") ||
			hasKeywordSuffix(keyLower, "access-key") ||
			hasKeywordSuffix(keyLower, "private_key") ||
			hasKeywordSuffix(keyLower, "private-key") ||
			hasKeywordSuffix(keyLower, "signing_key") ||
			hasKeywordSuffix(keyLower, "signing-key") ||
			hasKeywordSuffix(keyLower, "x-api-key") ||
			hasKeywordSuffix(keyLower, "aws_secret_access_key")
	default:
		return false
	}
}

func isKeyNameChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func isCandidateDelim(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '"', '\'', '`', ',', ';', ')', '}', ']':
		return true
	default:
		return false
	}
}

func nextSeparator(s string, from int) int {
	rem := s[from:]
	eq := strings.IndexByte(rem, '=')
	col := strings.IndexByte(rem, ':')
	switch {
	case eq < 0 && col < 0:
		return -1
	case eq < 0:
		return from + col
	case col < 0:
		return from + eq
	case eq < col:
		return from + eq
	default:
		return from + col
	}
}

func (r *Redactor) scanKeywordHighEntropy(s string, spans []matchSpan) []matchSpan {
	n := len(s)
	var keyBuf [64]byte

	for pos := 0; pos < n; {
		i := nextSeparator(s, pos)
		if i < 0 {
			break
		}
		pos = i + 1

		// Walk backward past optional spaces and a closing quote to read the key name.
		kEnd := i
		for kEnd > 0 && (s[kEnd-1] == ' ' || s[kEnd-1] == '\t') {
			kEnd--
		}
		if kEnd > 0 && (s[kEnd-1] == '"' || s[kEnd-1] == '\'') {
			kEnd--
		}
		if kEnd < 5 {
			continue
		}
		// Fast O(1) last-character rejection before reading key characters.
		last := s[kEnd-1]
		if last >= 'A' && last <= 'Z' {
			last += 'a' - 'A'
		}
		if last != 't' && last != 'n' && last != 'd' && last != 'y' {
			continue
		}
		kStart := kEnd
		for kStart > 0 && isKeyNameChar(s[kStart-1]) && kEnd-kStart < len(keyBuf) {
			kStart--
		}
		kLen := kEnd - kStart
		if kLen < 5 {
			continue
		}
		for j := 0; j < kLen; j++ {
			b := s[kStart+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			keyBuf[j] = b
		}
		if !matchesSecretKeyword(string(keyBuf[:kLen])) {
			continue
		}

		// Walk forward past spaces, optional auth scheme prefix, and optional opening quote.
		vStart := i + 1
		for vStart < n && (s[vStart] == ' ' || s[vStart] == '\t') {
			vStart++
		}
		if vStart < n && (s[vStart] == '"' || s[vStart] == '\'' || s[vStart] == '`') {
			vStart++
		} else {
			// Skip optional scheme token like "Token " or "ApiKey ".
			wEnd := vStart
			for wEnd < n && isWordChar(s[wEnd]) {
				wEnd++
			}
			if wEnd > vStart && wEnd < n && (s[wEnd] == ' ' || s[wEnd] == '\t') {
				wLen := wEnd - vStart
				if wLen <= 8 {
					var wBuf [8]byte
					for j := 0; j < wLen; j++ {
						b := s[vStart+j]
						if b >= 'A' && b <= 'Z' {
							b += 'a' - 'A'
						}
						wBuf[j] = b
					}
					switch string(wBuf[:wLen]) {
					case "token", "key", "apikey", "secret":
						vStart = wEnd
						for vStart < n && (s[vStart] == ' ' || s[vStart] == '\t') {
							vStart++
						}
					}
				}
			}
		}

		vEnd := vStart
		for vEnd < n && !isCandidateDelim(s[vEnd]) {
			vEnd++
		}
		if vEnd-vStart < defaultMinEntropyLen {
			continue
		}
		cand := s[vStart:vEnd]
		if strings.HasPrefix(cand, "[REDACTED:") || IsWhitelisted(cand) {
			continue
		}
		if isLikelyBenignIdentifier(cand) || !hasSecretCharDiversity(cand) {
			continue
		}
		if ShannonEntropy(cand) < r.entropyThreshold {
			continue
		}
		spans = append(spans, matchSpan{
			start:    vStart,
			end:      vEnd,
			kind:     "high_entropy",
			priority: 3,
		})
		pos = vEnd
	}
	return spans
}

// resolveOverlaps selects a non-overlapping set of match spans, preferring
// longer enclosing matches first (so a short literal never redacts only a slice
// of a larger secret), then lower priority number, then earlier start offset.
func resolveOverlaps(spans []matchSpan) []matchSpan {
	if len(spans) <= 1 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		li := spans[i].end - spans[i].start
		lj := spans[j].end - spans[j].start
		if li != lj {
			return li > lj
		}
		if spans[i].priority != spans[j].priority {
			return spans[i].priority < spans[j].priority
		}
		return spans[i].start < spans[j].start
	})

	accepted := make([]matchSpan, 0, len(spans))
	for _, sp := range spans {
		// Binary search in accepted (kept sorted by start) for overlap.
		idx := sort.Search(len(accepted), func(i int) bool {
			return accepted[i].start >= sp.start
		})
		overlaps := false
		if idx > 0 && accepted[idx-1].end > sp.start {
			overlaps = true
		}
		if !overlaps && idx < len(accepted) && accepted[idx].start < sp.end {
			overlaps = true
		}
		if overlaps {
			continue
		}
		accepted = append(accepted, matchSpan{})
		copy(accepted[idx+1:], accepted[idx:])
		accepted[idx] = sp
	}
	return accepted
}

// RedactString scans s and replaces all detected secrets with deterministic
// [REDACTED:<type>:fp=<8hex>] placeholders. Returns the redacted string and
// the number of replacements performed.
func (r *Redactor) RedactString(s string) (string, int) {
	spans := r.findMatches(s)
	if len(spans) == 0 {
		return s, 0
	}
	var b strings.Builder
	b.Grow(len(s) + len(spans)*16)
	cursor := 0
	for _, sp := range spans {
		b.WriteString(s[cursor:sp.start])
		b.WriteString(r.placeholder(sp.kind, s[sp.start:sp.end]))
		cursor = sp.end
	}
	b.WriteString(s[cursor:])
	return b.String(), len(spans)
}

// RedactBytes scans b and replaces all detected secrets with deterministic
// [REDACTED:<type>:fp=<8hex>] placeholders.
func (r *Redactor) RedactBytes(b []byte) ([]byte, int) {
	if len(b) == 0 {
		return b, 0
	}
	out, hits := r.RedactString(string(b))
	if hits == 0 {
		return b, 0
	}
	return []byte(out), hits
}

var reFallbackURLUserinfo = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`)

// SanitizeURL strips userinfo (user:pass@) and query parameters from raw so
// URLs can be logged or audited without leaking embedded credentials or tokens.
func SanitizeURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err == nil && u.Scheme != "" {
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		u.RawFragment = ""
		return u.String()
	}
	// Fallback for malformed URLs: strip userinfo and query/fragment defensively.
	cleaned := reFallbackURLUserinfo.ReplaceAllString(trimmed, "$1")
	if q := strings.IndexAny(cleaned, "?#"); q >= 0 {
		cleaned = cleaned[:q]
	}
	return cleaned
}

// ValidateSafeWebURL permits only http:// and https:// URLs with a non-empty
// host and no ASCII control characters, rejecting javascript:, data:, file:,
// vbscript:, and other non-web schemes.
func ValidateSafeWebURL(raw string) error {
	if raw == "" {
		return &unsafeURLError{detail: "empty URL"}
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return &unsafeURLError{detail: "URL contains control character"}
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return &unsafeURLError{detail: "malformed URL: " + err.Error()}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return &unsafeURLError{detail: "disallowed scheme: " + scheme}
	}
	if u.Hostname() == "" {
		return &unsafeURLError{detail: "missing host"}
	}
	return nil
}

type unsafeURLError struct {
	detail string
}

func (e *unsafeURLError) Error() string {
	return ErrUnsafeWebURL.Error() + ": " + e.detail
}

func (e *unsafeURLError) Unwrap() error {
	return ErrUnsafeWebURL
}
