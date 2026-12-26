package assist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/router"
	"github.com/peter061112/gag/pkg/security/redactor"
)

// Default VoiceService bounds and cache timings (FUN-146 §2.2).
const (
	DefaultMaxVoiceConcurrent    = 16
	DefaultVoiceRetryAfterSec    = 2
	DefaultVoiceCorrectTimeout   = 14 * time.Second
	DefaultVoiceCorrectCacheTTL  = 90 * time.Second
	DefaultVoiceCorrectCacheSize = 128

	ErrCodeSensitiveText = "SENSITIVE_TEXT"

	defaultVoiceCorrectTemplateVersion = "voice-correct-v1"
)

// Sentinel errors returned by VoiceService.
var (
	ErrASRNotConfigured = errors.New("assist: ASR provider not configured")
	ErrVoiceRateLimited = errors.New("assist: voice transcription concurrency limit reached")
	ErrSensitiveText    = errors.New("assist: sensitive credential detected in text")
)

// TranscriptResult is returned by an ASRProvider implementation.
type TranscriptResult struct {
	Text       string  `json:"text"`
	Language   string  `json:"language,omitempty"`
	Confidence float64 `json:"confidence,omitempty"`
}

// ASRProvider is the pluggable speech-to-text backend interface (FUN-146 §2.2).
type ASRProvider interface {
	Name() string
	Transcribe(ctx context.Context, audio VerifiedAudio) (TranscriptResult, error)
}

// VoiceStatusResponse is returned by GET /v1/assist/voice/status.
type VoiceStatusResponse struct {
	Available         bool          `json:"available"`
	Provider          string        `json:"provider"`
	SupportedFormats  []AudioFormat `json:"supported_formats"`
	MaxBytes          int64         `json:"max_bytes"`
	MaxDurationSec    int           `json:"max_duration_sec"`
	CorrectionEnabled bool          `json:"correction_enabled"`
	MaxConcurrency    int           `json:"max_concurrency"`
	ActiveJobs        int64         `json:"active_jobs"`
	AvailableSlots    int64         `json:"available_slots"`
}

// VoiceTranscribeResponse is returned by POST /v1/assist/voice/transcribe.
type VoiceTranscribeResponse struct {
	Text        string      `json:"text"`
	Language    string      `json:"language,omitempty"`
	Confidence  float64     `json:"confidence,omitempty"`
	Format      AudioFormat `json:"format"`
	DurationSec float64     `json:"duration_sec"`
	SizeBytes   int64       `json:"size_bytes"`
}

// VoiceCorrectTurn holds one compact recent turn passed as context to voice correction.
type VoiceCorrectTurn struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// VoiceCorrectRequest is accepted by POST /v1/assist/voice/correct.
type VoiceCorrectRequest struct {
	Mode         string             `json:"mode"` // "partial" | "final"
	OriginalText string             `json:"original_text"`
	RecentTurns  []VoiceCorrectTurn `json:"recent_turns,omitempty"`
	CurrentPath  string             `json:"current_path,omitempty"`
	WizardSchema json.RawMessage    `json:"wizard_schema,omitempty"`
	ForceRefresh bool               `json:"force_refresh,omitempty"`
}

// VoiceCorrectResponse is the tri-state output returned by POST /v1/assist/voice/correct.
type VoiceCorrectResponse struct {
	OriginalText    string         `json:"original_text"`
	CorrectedText   string         `json:"corrected_text"`
	PolishedPrompt  string         `json:"polished_prompt"`
	Notes           []string       `json:"notes,omitempty"`
	ExtractedFields map[string]any `json:"extracted_fields,omitempty"`
	Mode            string         `json:"mode"`
	Source          string         `json:"source"` // "llm" | "cache" | "fallback"
	Corrected       bool           `json:"corrected"`
	Fallback        bool           `json:"fallback"`
	PrefixSHA256    string         `json:"prefix_sha256,omitempty"`
}

// VoiceServiceConfig configures ASR transcription and fast-path voice term correction.
type VoiceServiceConfig struct {
	ASR             ASRProvider
	Completer       *FastCompleter
	Redactor        *redactor.Redactor
	Glossary        []string      // domain terminology baked into byte-frozen System prefix
	TemplateVersion string        // version tag for prefix & cache keys
	MaxBytes        int64         // default 8 MiB
	MaxDuration     time.Duration // default 120s
	MaxConcurrency  int           // default 16
	RetryAfterSec   int           // Retry-After header seconds on 429 (default 2)
	CorrectTimeout  time.Duration // default 14s
	CorrectCacheTTL time.Duration // default 90s
	CorrectCacheCap int           // default 128
	Clock           func() time.Time
}

// VoiceService implements voice status inspection, strict-magic ASR transcription with
// concurrency limiting and SENSITIVE_TEXT blocking, and 14s zero-loss term correction.
type VoiceService struct {
	cfg          VoiceServiceConfig
	redactor     *redactor.Redactor
	sem          chan struct{}
	cache        *TTLCache[VoiceCorrectResponse]
	systemPrefix string
	prefixSHA    string
	activeJobs   atomic.Int64
}

// NewVoiceService constructs a VoiceService with safe defaults and a byte-frozen system prefix.
func NewVoiceService(cfg VoiceServiceConfig) *VoiceService {
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = MaxAudioBytes
	}
	if cfg.MaxDuration <= 0 {
		cfg.MaxDuration = MaxAudioDuration
	}
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = DefaultMaxVoiceConcurrent
	}
	if cfg.RetryAfterSec <= 0 {
		cfg.RetryAfterSec = DefaultVoiceRetryAfterSec
	}
	if cfg.CorrectTimeout <= 0 {
		cfg.CorrectTimeout = DefaultVoiceCorrectTimeout
	}
	if cfg.CorrectCacheTTL <= 0 {
		cfg.CorrectCacheTTL = DefaultVoiceCorrectCacheTTL
	}
	if cfg.CorrectCacheCap <= 0 {
		cfg.CorrectCacheCap = DefaultVoiceCorrectCacheSize
	}
	if strings.TrimSpace(cfg.TemplateVersion) == "" {
		cfg.TemplateVersion = defaultVoiceCorrectTemplateVersion
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}

	prefix := buildVoiceCorrectSystemPrefix(cfg.TemplateVersion, cfg.Glossary)
	return &VoiceService{
		cfg:          cfg,
		redactor:     red,
		sem:          make(chan struct{}, cfg.MaxConcurrency),
		cache:        NewTTLCache[VoiceCorrectResponse](cfg.CorrectCacheCap, cfg.CorrectCacheTTL, cfg.Clock),
		systemPrefix: prefix,
		prefixSHA:    HashSHA256Hex(prefix),
	}
}

func buildVoiceCorrectSystemPrefix(version string, glossary []string) string {
	var b strings.Builder
	b.WriteString("You are a fast, non-thinking voice dictation corrector and prompt polisher (")
	b.WriteString(version)
	b.WriteString(").\n")
	b.WriteString("Return ONLY a strict JSON object with keys: corrected_text (string), polished_prompt (string), notes (array of strings), extracted_fields (optional object when wizard_schema is provided).\n")
	b.WriteString("Preserve exact user intent, fix domain terms using the glossary below, and never invent credentials or private URLs.\n")
	if len(glossary) > 0 {
		b.WriteString("Domain glossary: ")
		b.WriteString(strings.Join(glossary, ", "))
		b.WriteByte('\n')
	}
	return b.String()
}

// SystemPrefix returns the byte-frozen system prefix used for voice term correction.
func (s *VoiceService) SystemPrefix() string {
	return s.systemPrefix
}

// PrefixSHA256 returns the hex SHA-256 digest of the byte-frozen voice correction prefix.
func (s *VoiceService) PrefixSHA256() string {
	return s.prefixSHA
}

// RetryAfterSeconds returns the configured Retry-After header value for HTTP 429 responses.
func (s *VoiceService) RetryAfterSeconds() int {
	return s.cfg.RetryAfterSec
}

// ActiveJobs returns the current number of running ASR transcription jobs.
func (s *VoiceService) ActiveJobs() int64 {
	return s.activeJobs.Load()
}

// CorrectCacheLen returns the number of positive entries currently cached for voice correction.
func (s *VoiceService) CorrectCacheLen() int {
	return s.cache.Len()
}

// Status reports availability, sanitized provider label, limits, and active concurrency slots.
func (s *VoiceService) Status() VoiceStatusResponse {
	active := s.activeJobs.Load()
	avail := int64(s.cfg.MaxConcurrency) - active
	if avail < 0 {
		avail = 0
	}
	providerName := "unconfigured"
	if s.cfg.ASR != nil {
		raw := strings.TrimSpace(s.cfg.ASR.Name())
		if raw != "" {
			sanitized, _ := s.redactor.RedactString(raw)
			providerName = sanitized
		} else {
			providerName = "configured"
		}
	}
	return VoiceStatusResponse{
		Available: s.cfg.ASR != nil,
		Provider:  providerName,
		SupportedFormats: []AudioFormat{
			AudioFormatWAV,
			AudioFormatOggOpus,
			AudioFormatFLAC,
			AudioFormatWebM,
			AudioFormatMP3,
		},
		MaxBytes:          s.cfg.MaxBytes,
		MaxDurationSec:    int(s.cfg.MaxDuration / time.Second),
		CorrectionEnabled: s.cfg.Completer != nil,
		MaxConcurrency:    s.cfg.MaxConcurrency,
		ActiveJobs:        active,
		AvailableSlots:    avail,
	}
}

// Transcribe validates binary magic bytes, size <= 8 MiB, duration <= 120s, acquires a bounded
// concurrency slot (max 16 -> ErrVoiceRateLimited), runs the pluggable ASRProvider, and scans
// output through pkg/security/redactor (blocking secrets with ErrSensitiveText).
func (s *VoiceService) Transcribe(ctx context.Context, rawAudio []byte) (VoiceTranscribeResponse, error) {
	if s.cfg.ASR == nil {
		return VoiceTranscribeResponse{}, ErrASRNotConfigured
	}
	verified, err := VerifyAudioWithLimits(rawAudio, s.cfg.MaxBytes, s.cfg.MaxDuration)
	if err != nil {
		return VoiceTranscribeResponse{}, err
	}

	// Non-blocking concurrency semaphore acquisition (default 16) -> immediate 429 backpressure.
	select {
	case s.sem <- struct{}{}:
		s.activeJobs.Add(1)
		defer func() {
			s.activeJobs.Add(-1)
			<-s.sem
		}()
	default:
		return VoiceTranscribeResponse{}, ErrVoiceRateLimited
	}

	res, err := s.cfg.ASR.Transcribe(ctx, verified)
	if err != nil {
		return VoiceTranscribeResponse{}, err
	}

	// Mandatory redactor gate before returning ASR output to client or downstream LLM.
	if _, hits := s.redactor.RedactString(res.Text); hits > 0 {
		return VoiceTranscribeResponse{}, ErrSensitiveText
	}

	return VoiceTranscribeResponse{
		Text:        res.Text,
		Language:    res.Language,
		Confidence:  res.Confidence,
		Format:      verified.Format,
		DurationSec: verified.Duration.Seconds(),
		SizeBytes:   verified.SizeBytes,
	}, nil
}

// Correct performs context-aware term correction and prompt polishing via FastCompleter
// (models.roles.fast + EffortNone + byte-frozen system prefix).
//   - Scans original_text with redactor FIRST and blocks secrets with ErrSensitiveText.
//   - Caches positive LLM results for 90s (max 128 LRU entries); NEVER caches failures/fallbacks.
//   - Enforces a 14s hard timeout and degrades gracefully with source="fallback", corrected=false,
//     fallback=true while preserving 100% of original_text (zero transcript loss).
func (s *VoiceService) Correct(ctx context.Context, req VoiceCorrectRequest) (VoiceCorrectResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "final"
	}
	if mode != "partial" && mode != "final" {
		return VoiceCorrectResponse{}, fmt.Errorf("assist: invalid voice correct mode %q (want partial or final)", req.Mode)
	}
	orig := strings.TrimSpace(req.OriginalText)
	if orig == "" {
		return VoiceCorrectResponse{}, errors.New("assist: original_text is required")
	}

	// Redactor gate BEFORE sending transcript to LLM: block sensitive credentials deterministically.
	if _, hits := s.redactor.RedactString(orig); hits > 0 {
		return VoiceCorrectResponse{}, ErrSensitiveText
	}
	for _, turn := range req.RecentTurns {
		if _, hits := s.redactor.RedactString(turn.Content); hits > 0 {
			return VoiceCorrectResponse{}, ErrSensitiveText
		}
	}

	scope := TenantCacheScope(ctx)
	cacheKey := buildVoiceCorrectCacheKey(s.cfg.TemplateVersion, s.prefixSHA, scope, mode, req)
	if !req.ForceRefresh {
		if cached, ok := s.cache.Get(cacheKey); ok {
			cached.Source = "cache"
			cached.Corrected = true
			cached.Fallback = false
			return cached, nil
		}
	}

	fallbackResp := VoiceCorrectResponse{
		OriginalText:   req.OriginalText,
		CorrectedText:  req.OriginalText,
		PolishedPrompt: req.OriginalText,
		Mode:           mode,
		Source:         "fallback",
		Corrected:      false,
		Fallback:       true,
		PrefixSHA256:   s.prefixSHA,
	}

	if s.cfg.Completer == nil {
		return fallbackResp, nil
	}

	userSuffix := buildVoiceCorrectUserSuffix(mode, req)
	fastRes, err := s.cfg.Completer.Complete(ctx, FastRequest{
		Task:            "voice_correct",
		Role:            router.RoleFast,
		TemplateVersion: s.cfg.TemplateVersion,
		SystemPrefix:    s.systemPrefix,
		UserSuffix:      userSuffix,
		DisableCache:    true, // VoiceService owns the dedicated 90s/128 positive-only cache
		Timeout:         s.cfg.CorrectTimeout,
	})
	if err != nil {
		// Zero-transcript-loss fallback; NEVER write failure/timeout to cache.
		return fallbackResp, nil
	}

	parsed, parseErr := parseVoiceCorrectLLMOutput(fastRes.Text, mode, req.OriginalText)
	if parseErr != nil {
		return fallbackResp, nil
	}

	// Defensively verify LLM output doesn't introduce sensitive patterns.
	if _, hits := s.redactor.RedactString(parsed.CorrectedText); hits > 0 {
		return VoiceCorrectResponse{}, ErrSensitiveText
	}
	if _, hits := s.redactor.RedactString(parsed.PolishedPrompt); hits > 0 {
		return VoiceCorrectResponse{}, ErrSensitiveText
	}

	parsed.OriginalText = req.OriginalText
	parsed.Mode = mode
	parsed.Source = "llm"
	parsed.Corrected = true
	parsed.Fallback = false
	parsed.PrefixSHA256 = s.prefixSHA

	// Positive-only cache insertion.
	s.cache.Set(cacheKey, parsed, s.cfg.CorrectCacheTTL)
	return parsed, nil
}

func buildVoiceCorrectCacheKey(version, prefixSHA, scope, mode string, req VoiceCorrectRequest) string {
	var turnsBuf strings.Builder
	maxTurns := len(req.RecentTurns)
	if maxTurns > 6 {
		req.RecentTurns = req.RecentTurns[maxTurns-6:]
	}
	for _, t := range req.RecentTurns {
		turnsBuf.WriteString(strings.TrimSpace(t.Role))
		turnsBuf.WriteByte(':')
		turnsBuf.WriteString(strings.TrimSpace(t.Content))
		turnsBuf.WriteByte('\n')
	}
	return HashSHA256Hex(
		version,
		prefixSHA,
		scope,
		mode,
		strings.TrimSpace(req.OriginalText),
		strings.TrimSpace(req.CurrentPath),
		turnsBuf.String(),
		strings.TrimSpace(string(req.WizardSchema)),
	)
}

func buildVoiceCorrectUserSuffix(mode string, req VoiceCorrectRequest) string {
	var b strings.Builder
	b.WriteString("mode: ")
	b.WriteString(mode)
	b.WriteByte('\n')
	if p := strings.TrimSpace(req.CurrentPath); p != "" {
		b.WriteString("current_path: ")
		b.WriteString(TruncateRunes(p, 200))
		b.WriteByte('\n')
	}
	if len(req.RecentTurns) > 0 {
		b.WriteString("recent_turns:\n")
		turns := req.RecentTurns
		if len(turns) > 6 {
			turns = turns[len(turns)-6:]
		}
		for _, t := range turns {
			b.WriteString("- ")
			b.WriteString(strings.TrimSpace(t.Role))
			b.WriteString(": ")
			b.WriteString(TruncateRunes(strings.TrimSpace(t.Content), 300))
			b.WriteByte('\n')
		}
	}
	if len(req.WizardSchema) > 0 {
		b.WriteString("wizard_schema: ")
		b.WriteString(TruncateRunes(strings.TrimSpace(string(req.WizardSchema)), 1024))
		b.WriteByte('\n')
	}
	b.WriteString("original_text: ")
	b.WriteString(TruncateRunes(strings.TrimSpace(req.OriginalText), 2000))
	return b.String()
}

func parseVoiceCorrectLLMOutput(raw, mode, original string) (VoiceCorrectResponse, error) {
	cleaned := stripMarkdownCodeFence(strings.TrimSpace(raw))
	var payload struct {
		CorrectedText   string         `json:"corrected_text"`
		PolishedPrompt  string         `json:"polished_prompt"`
		Notes           []string       `json:"notes"`
		ExtractedFields map[string]any `json:"extracted_fields"`
	}
	if err := json.Unmarshal([]byte(cleaned), &payload); err != nil {
		return VoiceCorrectResponse{}, err
	}
	corrected := strings.TrimSpace(payload.CorrectedText)
	polished := strings.TrimSpace(payload.PolishedPrompt)
	if corrected == "" && polished == "" {
		return VoiceCorrectResponse{}, errors.New("assist: empty corrected_text and polished_prompt")
	}
	if corrected == "" {
		corrected = original
	}
	if polished == "" {
		if mode == "partial" {
			polished = corrected
		} else {
			polished = corrected
		}
	}
	return VoiceCorrectResponse{
		OriginalText:    original,
		CorrectedText:   corrected,
		PolishedPrompt:  polished,
		Notes:           payload.Notes,
		ExtractedFields: payload.ExtractedFields,
		Mode:            mode,
	}, nil
}

func stripMarkdownCodeFence(s string) string {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "```") {
		return trimmed
	}
	firstNL := strings.IndexByte(trimmed, '\n')
	if firstNL < 0 {
		return trimmed
	}
	rest := trimmed[firstNL+1:]
	if endIdx := strings.LastIndex(rest, "```"); endIdx >= 0 {
		rest = rest[:endIdx]
	}
	return strings.TrimSpace(rest)
}
