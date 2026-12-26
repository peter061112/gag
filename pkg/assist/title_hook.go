package assist

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/router"
	"github.com/peter061112/gag/pkg/security/redactor"
)

// Canonical 4-bucket intent taxonomy (FUN-146 §2.4).
// Callers may also configure custom bucket sets (e.g. debug/feature/ops/qa) via TitleHookConfig.AllowedBuckets.
type IntentBucket string

const (
	BucketConsult      IntentBucket = "consult"
	BucketTroubleshoot IntentBucket = "troubleshoot"
	BucketExecute      IntentBucket = "execute"
	BucketOther        IntentBucket = "other"

	MaxTitleRunes           = 48
	DefaultTitleTimeout     = 8 * time.Second
	defaultTitleTemplateVer = "title-taxonomy-v1"
)

// DefaultIntentBuckets returns the canonical 4-bucket taxonomy list.
func DefaultIntentBuckets() []IntentBucket {
	return []IntentBucket{BucketConsult, BucketTroubleshoot, BucketExecute, BucketOther}
}

// SessionMeta stores persistent session title, 4-bucket intent taxonomy, optional business
// question_type, and the atomic manual=true override protection flag.
type SessionMeta struct {
	SessionID    string       `json:"session_id"`
	Title        string       `json:"title"`
	IntentBucket IntentBucket `json:"intent_bucket"`
	QuestionType string       `json:"question_type,omitempty"`
	Manual       bool         `json:"manual"`
	Version      uint64       `json:"version"`
	UpdatedAt    time.Time    `json:"updated_at"`
}

// SessionMetaStore provides atomic CAS persistence enforcing that manual=true metadata
// is NEVER overwritten by late asynchronous auto-naming or auto-classification tasks.
type SessionMetaStore interface {
	GetMeta(ctx context.Context, sessionID string) (SessionMeta, bool, error)
	SetManualMeta(ctx context.Context, sessionID, title string, bucket IntentBucket, questionType string) (SessionMeta, error)
	ApplyAutoMeta(ctx context.Context, sessionID, title string, bucket IntentBucket, questionType string) (applied bool, meta SessionMeta, err error)
}

// MemSessionMetaStore is a concurrency-safe reference SessionMetaStore with atomic manual=true CAS.
type MemSessionMetaStore struct {
	clock func() time.Time

	mu    sync.Mutex
	items map[string]SessionMeta
}

// NewMemSessionMetaStore creates an empty MemSessionMetaStore.
func NewMemSessionMetaStore(clock func() time.Time) *MemSessionMetaStore {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &MemSessionMetaStore{
		clock: clock,
		items: make(map[string]SessionMeta),
	}
}

// GetMeta retrieves the current SessionMeta for sessionID.
func (s *MemSessionMetaStore) GetMeta(_ context.Context, sessionID string) (SessionMeta, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.items[strings.TrimSpace(sessionID)]
	return m, ok, nil
}

// SetManualMeta atomically records a user-supplied title/taxonomy and latches Manual=true permanently.
func (s *MemSessionMetaStore) SetManualMeta(_ context.Context, sessionID, title string, bucket IntentBucket, questionType string) (SessionMeta, error) {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return SessionMeta{}, errors.New("assist: session_id is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cur := s.items[id]
	cur.SessionID = id
	if strings.TrimSpace(title) != "" {
		cur.Title = strings.TrimSpace(title)
	}
	if bucket != "" {
		cur.IntentBucket = bucket
	}
	if strings.TrimSpace(questionType) != "" {
		cur.QuestionType = strings.TrimSpace(questionType)
	}
	cur.Manual = true
	cur.Version++
	cur.UpdatedAt = s.clock().UTC()
	s.items[id] = cur
	return cur, nil
}

// ApplyAutoMeta executes an atomic conditional update (CAS): it ONLY writes when Manual == false.
// If the user has already set Manual == true, it refuses the update and returns (false, existing, nil).
func (s *MemSessionMetaStore) ApplyAutoMeta(_ context.Context, sessionID, title string, bucket IntentBucket, questionType string) (bool, SessionMeta, error) {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return false, SessionMeta{}, errors.New("assist: session_id is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cur, exists := s.items[id]
	if exists && cur.Manual {
		// Atomic manual=true protection: NEVER overwrite user-renamed title or manual taxonomy.
		return false, cur, nil
	}

	cur.SessionID = id
	cur.Title = title
	cur.IntentBucket = bucket
	cur.QuestionType = questionType
	cur.Manual = false
	cur.Version++
	cur.UpdatedAt = s.clock().UTC()
	s.items[id] = cur
	return true, cur, nil
}

// TitleTaxonomyResult captures the output of instant rule or async FastCompleter naming.
type TitleTaxonomyResult struct {
	SessionID    string       `json:"session_id"`
	Title        string       `json:"title"`
	IntentBucket IntentBucket `json:"intent_bucket"`
	QuestionType string       `json:"question_type,omitempty"`
	Applied      bool         `json:"applied"`
	ManualLocked bool         `json:"manual_locked"`
	Source       string       `json:"source"` // "llm" | "rule"
	Model        string       `json:"model,omitempty"`
	PrefixSHA256 string       `json:"prefix_sha256,omitempty"`
}

// TitleHookConfig configures TitleAndTaxonomyHook.
type TitleHookConfig struct {
	Completer       *FastCompleter
	Store           SessionMetaStore
	Redactor        *redactor.Redactor
	AllowedBuckets  []IntentBucket // defaults to [consult, troubleshoot, execute, other]
	FallbackBucket  IntentBucket   // defaults to last bucket in AllowedBuckets or "other"
	TemplateVersion string
	Timeout         time.Duration
	OnMetaUpdated   func(events.SessionMetaUpdate)
}

// TitleAndTaxonomyHook automatically generates <= 48-rune sanitized session titles and
// 4-bucket intent taxonomy via models.roles.title (falling back to models.roles.fast) with
// spi.EffortNone, strictly respecting atomic manual=true user override protection.
type TitleAndTaxonomyHook struct {
	cfg            TitleHookConfig
	redactor       *redactor.Redactor
	allowedBuckets []IntentBucket
	fallbackBucket IntentBucket
	systemPrefix   string
	prefixSHA      string

	wg sync.WaitGroup
}

// NewTitleAndTaxonomyHook constructs a TitleAndTaxonomyHook.
func NewTitleAndTaxonomyHook(cfg TitleHookConfig) *TitleAndTaxonomyHook {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTitleTimeout
	}
	if strings.TrimSpace(cfg.TemplateVersion) == "" {
		cfg.TemplateVersion = defaultTitleTemplateVer
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	if cfg.Store == nil {
		cfg.Store = NewMemSessionMetaStore(nil)
	}

	buckets := cfg.AllowedBuckets
	if len(buckets) == 0 {
		buckets = DefaultIntentBuckets()
	} else {
		cp := make([]IntentBucket, len(buckets))
		copy(cp, buckets)
		buckets = cp
	}
	fallback := cfg.FallbackBucket
	if fallback == "" {
		fallback = buckets[len(buckets)-1]
	}

	prefix := buildTitleSystemPrefix(cfg.TemplateVersion, buckets)
	return &TitleAndTaxonomyHook{
		cfg:            cfg,
		redactor:       red,
		allowedBuckets: buckets,
		fallbackBucket: fallback,
		systemPrefix:   prefix,
		prefixSHA:      HashSHA256Hex(prefix),
	}
}

func buildTitleSystemPrefix(version string, buckets []IntentBucket) string {
	names := make([]string, len(buckets))
	for i, b := range buckets {
		names[i] = string(b)
	}
	var b strings.Builder
	b.WriteString("You are a fast, non-thinking session title and intent taxonomy classifier (")
	b.WriteString(version)
	b.WriteString(").\n")
	b.WriteString("Return ONLY a strict JSON object with keys: title (<= 48 characters, concise, no quotes or secrets), intent_bucket (one of: ")
	b.WriteString(strings.Join(names, ", "))
	b.WriteString("), question_type (short snake_case subtype).\n")
	return b.String()
}

// SystemPrefix returns the byte-frozen system prefix used for auto-title & taxonomy generation.
func (h *TitleAndTaxonomyHook) SystemPrefix() string {
	return h.systemPrefix
}

// PrefixSHA256 returns the hex SHA-256 digest of the byte-frozen system prefix.
func (h *TitleAndTaxonomyHook) PrefixSHA256() string {
	return h.prefixSHA
}

// Wait blocks until all in-flight async refinement goroutines finish.
func (h *TitleAndTaxonomyHook) Wait() {
	h.wg.Wait()
}

// SetManualTitle allows the user to manually rename a session title (and optional taxonomy),
// latching manual=true atomically so no subsequent or in-flight auto-naming can overwrite it.
func (h *TitleAndTaxonomyHook) SetManualTitle(ctx context.Context, sessionID, title string, bucket IntentBucket, questionType string) (SessionMeta, error) {
	sanitized := h.SanitizeTitle(title)
	if sanitized == "" {
		return SessionMeta{}, errors.New("assist: manual title must be non-empty")
	}
	if bucket != "" {
		bucket = h.normalizeBucket(string(bucket))
	}
	meta, err := h.cfg.Store.SetManualMeta(ctx, sessionID, sanitized, bucket, strings.TrimSpace(questionType))
	if err != nil {
		return SessionMeta{}, err
	}
	h.emitMetaUpdate(meta)
	return meta, nil
}

// OnFirstTurnInstant synchronously generates an immediate rule-based title and 4-bucket classification
// and persists it via atomic CAS (respecting manual=true).
func (h *TitleAndTaxonomyHook) OnFirstTurnInstant(ctx context.Context, sessionID, firstUserMessage string) (TitleTaxonomyResult, error) {
	title := h.SanitizeTitle(firstUserMessage)
	if title == "" {
		title = "New Session"
	}
	bucket, qType := h.classifyByRules(firstUserMessage)

	applied, meta, err := h.cfg.Store.ApplyAutoMeta(ctx, sessionID, title, bucket, qType)
	if err != nil {
		return TitleTaxonomyResult{}, err
	}
	if applied {
		h.emitMetaUpdate(meta)
	}
	return TitleTaxonomyResult{
		SessionID:    sessionID,
		Title:        meta.Title,
		IntentBucket: meta.IntentBucket,
		QuestionType: meta.QuestionType,
		Applied:      applied,
		ManualLocked: meta.Manual,
		Source:       "rule",
		PrefixSHA256: h.prefixSHA,
	}, nil
}

// RefineSync runs FastCompleter on router.RoleTitle (automatically falling back to router.RoleFast)
// with spi.EffortNone, sanitizes/truncates to <= 48 runes, validates the 4-bucket enum, and writes
// atomically ONLY if manual == false.
func (h *TitleAndTaxonomyHook) RefineSync(ctx context.Context, sessionID, firstUserMessage, assistantPreview string) (TitleTaxonomyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Fast short-circuit check before even calling upstream LLM if already manual-locked.
	if existing, ok, err := h.cfg.Store.GetMeta(ctx, sessionID); err == nil && ok && existing.Manual {
		return TitleTaxonomyResult{
			SessionID:    sessionID,
			Title:        existing.Title,
			IntentBucket: existing.IntentBucket,
			QuestionType: existing.QuestionType,
			Applied:      false,
			ManualLocked: true,
			Source:       "rule",
			PrefixSHA256: h.prefixSHA,
		}, nil
	}

	if h.cfg.Completer == nil {
		return h.OnFirstTurnInstant(ctx, sessionID, firstUserMessage)
	}

	redUser, _ := h.redactor.RedactString(firstUserMessage)
	redAsst, _ := h.redactor.RedactString(assistantPreview)
	var suffix strings.Builder
	suffix.WriteString("user_message: ")
	suffix.WriteString(TruncateRunes(strings.TrimSpace(redUser), 800))
	if strings.TrimSpace(redAsst) != "" {
		suffix.WriteString("\nassistant_preview: ")
		suffix.WriteString(TruncateRunes(strings.TrimSpace(redAsst), 400))
	}

	fastRes, err := h.cfg.Completer.Complete(ctx, FastRequest{
		Task:            "title_taxonomy",
		Role:            router.RoleTitle, // prefers models.roles.title, falls back to models.roles.fast
		TemplateVersion: h.cfg.TemplateVersion,
		SystemPrefix:    h.systemPrefix,
		UserSuffix:      suffix.String(),
		DisableCache:    true,
		Timeout:         h.cfg.Timeout,
		MaxOutputTokens: 128,
	})
	if err != nil {
		return h.OnFirstTurnInstant(ctx, sessionID, firstUserMessage)
	}

	parsedTitle, parsedBucket, parsedQType, parseErr := h.parseLLMOutput(fastRes.Text)
	if parseErr != nil {
		return h.OnFirstTurnInstant(ctx, sessionID, firstUserMessage)
	}

	// Atomic CAS write: even if the user renamed the session WHILE the LLM call was in flight,
	// ApplyAutoMeta atomically checks manual==false and rejects the stale write.
	applied, meta, storeErr := h.cfg.Store.ApplyAutoMeta(ctx, sessionID, parsedTitle, parsedBucket, parsedQType)
	if storeErr != nil {
		return TitleTaxonomyResult{}, storeErr
	}
	if applied {
		h.emitMetaUpdate(meta)
	}
	return TitleTaxonomyResult{
		SessionID:    sessionID,
		Title:        meta.Title,
		IntentBucket: meta.IntentBucket,
		QuestionType: meta.QuestionType,
		Applied:      applied,
		ManualLocked: meta.Manual,
		Source:       "llm",
		Model:        fastRes.Model,
		PrefixSHA256: h.prefixSHA,
	}, nil
}

// RefineAsync launches RefineSync in a tracked background goroutine and returns a channel
// receiving the final TitleTaxonomyResult (always non-blocking and protected by manual=true CAS).
func (h *TitleAndTaxonomyHook) RefineAsync(ctx context.Context, sessionID, firstUserMessage, assistantPreview string) <-chan TitleTaxonomyResult {
	ch := make(chan TitleTaxonomyResult, 1)
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer close(ch)
		res, _ := h.RefineSync(ctx, sessionID, firstUserMessage, assistantPreview)
		ch <- res
	}()
	return ch
}

// SanitizeTitle strips control chars, redacts secrets via pkg/security/redactor, removes
// surrounding quotes, collapses whitespace, and truncates safely to <= 48 Unicode runes.
func (h *TitleAndTaxonomyHook) SanitizeTitle(raw string) string {
	s := reANSI.ReplaceAllString(raw, "")
	s = StripControlChars(s)
	s, _ = h.redactor.RedactString(s)
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"'`+"`")
	s = strings.Join(strings.Fields(s), " ")
	return TruncateRunes(s, MaxTitleRunes)
}

func (h *TitleAndTaxonomyHook) parseLLMOutput(raw string) (string, IntentBucket, string, error) {
	cleaned := stripMarkdownCodeFence(strings.TrimSpace(raw))
	var doc struct {
		Title        string `json:"title"`
		IntentBucket string `json:"intent_bucket"`
		Bucket       string `json:"bucket"`
		QuestionType string `json:"question_type"`
	}
	if err := json.Unmarshal([]byte(cleaned), &doc); err != nil {
		return "", "", "", err
	}
	title := h.SanitizeTitle(doc.Title)
	if title == "" {
		return "", "", "", errors.New("assist: empty auto-generated title")
	}
	rawBucket := doc.IntentBucket
	if rawBucket == "" {
		rawBucket = doc.Bucket
	}
	bucket := h.normalizeBucket(rawBucket)
	qType := TruncateRunes(strings.TrimSpace(StripControlChars(doc.QuestionType)), 64)
	return title, bucket, qType, nil
}

func (h *TitleAndTaxonomyHook) normalizeBucket(raw string) IntentBucket {
	norm := strings.ToLower(strings.TrimSpace(raw))
	for _, b := range h.allowedBuckets {
		if string(b) == norm {
			return b
		}
	}
	// Synonym bridge between canonical PRD buckets (consult/troubleshoot/execute/other)
	// and engineering alias buckets (qa/debug/feature/ops).
	aliasMap := map[string][]string{
		"debug":        {"troubleshoot"},
		"troubleshoot": {"debug"},
		"qa":           {"consult"},
		"consult":      {"qa"},
		"feature":      {"execute"},
		"ops":          {"execute"},
		"execute":      {"feature", "ops"},
	}
	if alts, ok := aliasMap[norm]; ok {
		for _, alt := range alts {
			for _, allowed := range h.allowedBuckets {
				if string(allowed) == alt {
					return allowed
				}
			}
		}
	}
	return h.fallbackBucket
}

func (h *TitleAndTaxonomyHook) classifyByRules(message string) (IntentBucket, string) {
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "error") || strings.Contains(lower, "panic") ||
		strings.Contains(lower, "fail") || strings.Contains(lower, "crash") ||
		strings.Contains(lower, "bug") || strings.Contains(lower, "debug") ||
		strings.Contains(lower, "报错") || strings.Contains(lower, "排查") || strings.Contains(lower, "故障"):
		return h.normalizeBucket(string(BucketTroubleshoot)), "error_diagnosis"

	case strings.Contains(lower, "implement") || strings.Contains(lower, "refactor") ||
		strings.Contains(lower, "deploy") || strings.Contains(lower, "fix") ||
		strings.Contains(lower, "build") || strings.Contains(lower, "write") ||
		strings.Contains(lower, "修改") || strings.Contains(lower, "实现") || strings.Contains(lower, "部署"):
		return h.normalizeBucket(string(BucketExecute)), "code_change"

	case strings.Contains(lower, "how") || strings.Contains(lower, "why") ||
		strings.Contains(lower, "what") || strings.Contains(lower, "explain") ||
		strings.Contains(lower, "compare") || strings.Contains(lower, "?") ||
		strings.Contains(lower, "原理") || strings.Contains(lower, "如何") || strings.Contains(lower, "为什么"):
		return h.normalizeBucket(string(BucketConsult)), "architecture_qa"

	default:
		return h.fallbackBucket, "general"
	}
}

func (h *TitleAndTaxonomyHook) emitMetaUpdate(meta SessionMeta) {
	if h.cfg.OnMetaUpdated == nil {
		return
	}
	title := meta.Title
	intent := string(meta.IntentBucket)
	var taxonomy []string
	if intent != "" {
		taxonomy = append(taxonomy, intent)
	}
	if meta.QuestionType != "" {
		taxonomy = append(taxonomy, meta.QuestionType)
	}
	h.cfg.OnMetaUpdated(events.SessionMetaUpdate{
		SessionID: meta.SessionID,
		Title:     &title,
		Intent:    &intent,
		Taxonomy:  taxonomy,
	})
}
