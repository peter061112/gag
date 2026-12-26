package compaction

import (
	"bytes"
	"context"
	"encoding/base64"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"math"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/events"
)

// Estimator calibration and modality constants aligned with FUN-108 §2.2.
const (
	AlphaDefault               = 1.0
	AlphaMin                   = 0.85
	AlphaMax                   = 2.2
	DefaultEWMAWeight          = 0.30
	DefaultLegacyBytesPerToken = 3.2
	DefaultTokensPerPDFPage    = 1500
	DefaultImageFallbackTokens = 1024

	asciiBytesPerToken = 3.9
	codeBytesPerToken  = 2.6
	cjkBytesPerToken   = 1.4

	messageFramingTokens  = 4
	partFramingTokens     = 2
	toolPartFramingTokens = 8

	probeAlertBandFactor = 0.85
)

// CanonicalUsage mirrors the normalized upstream token accounting contract:
// InputTokens ALREADY includes CacheReadTokens + CacheCreationTokens.
type CanonicalUsage struct {
	InputTokens         int64 `json:"input_tokens"`
	OutputTokens        int64 `json:"output_tokens"`
	CacheReadTokens     int64 `json:"cache_read_tokens"`
	CacheCreationTokens int64 `json:"cache_creation_tokens"`
	CacheKnown          bool  `json:"cache_known"`
}

// AnchorTokens computes the exact usage-anchored baseline:
// anchor_tokens = InputTokens + OutputTokens.
// CacheReadTokens and CacheCreationTokens are NEVER double-added.
func AnchorTokens(u CanonicalUsage) int64 {
	in := u.InputTokens
	if in < 0 {
		in = 0
	}
	out := u.OutputTokens
	if out < 0 {
		out = 0
	}
	return in + out
}

// ContentPart represents a typed content block inside a conversation message.
type ContentPart struct {
	Type         string `json:"type"` // "text" | "thinking" | "tool_use" | "tool_result" | "image" | "pdf"
	Text         string `json:"text,omitempty"`
	Thinking     string `json:"thinking,omitempty"`
	ToolUseID    string `json:"tool_use_id,omitempty"`
	ToolName     string `json:"tool_name,omitempty"`
	ToolInput    string `json:"tool_input,omitempty"`
	MimeType     string `json:"mime_type,omitempty"`
	RawMedia     []byte `json:"-"`
	Base64Data   string `json:"base64_data,omitempty"`
	ImageDetail  string `json:"image_detail,omitempty"` // "low" | "high" (OpenAI)
	PDFPages     int    `json:"pdf_pages,omitempty"`
	ArtifactPath string `json:"artifact_path,omitempty"`
	Tainted      bool   `json:"tainted,omitempty"`
	IsError      bool   `json:"is_error,omitempty"`
}

// Message represents a single conversation turn or tool result message.
type Message struct {
	ID                         string        `json:"id,omitempty"`
	Role                       string        `json:"role"` // "user" | "assistant" | "tool" | "system"
	Parts                      []ContentPart `json:"parts"`
	PreserveDeepSeekThinking   bool          `json:"preserve_deepseek_thinking,omitempty"`
	DeepSeekThinkingKeyPresent bool          `json:"deepseek_thinking_key_present,omitempty"`
	Tainted                    bool          `json:"tainted,omitempty"`
	ModifiedFiles              []string      `json:"modified_files,omitempty"`
	SpillPointers              []string      `json:"spill_pointers,omitempty"`
}

// AnchorKey binds a usage anchor strictly to (leaf_entry_id, tokenizer_family).
type AnchorKey struct {
	LeafEntryID     string
	TokenizerFamily string
}

// CountTokensRequest is passed to an optional Anthropic POST /v1/messages/count_tokens probe.
type CountTokensRequest struct {
	Model        string
	SystemPrompt string
	ToolsBytes   []byte
	Messages     []Message
}

// TokenCounterProbe is a local interface for optional upstream token counting.
type TokenCounterProbe interface {
	CountTokens(ctx context.Context, req CountTokensRequest) (int64, error)
}

// EstimatorOptions configures Estimator behavior.
type EstimatorOptions struct {
	// BaselineBytesMode uses pure ceil(delta_bytes / 3.2) without calibration
	// for deterministic legacy-baseline verification (FUN-108 G-02).
	BaselineBytesMode bool
	EWMAWeight        float64
	TokensPerPDFPage  int64
	Probe             TokenCounterProbe
}

// PressureInput supplies the current session messages and metadata for accounting.
type PressureInput struct {
	Policy             Policy
	Provider           string // "anthropic" | "openai" | "deepseek" | ...
	Model              string
	LeafEntryID        string
	TokenizerFamily    string
	SystemPrompt       string
	ToolsBytes         []byte
	AllMessages        []Message
	DeltaMessages      []Message
	ActiveTurnMessages []Message
}

// PressureReport captures estimated input pressure, 5-segment breakdown, and headroom.
type PressureReport struct {
	AnchorUsed       bool                    `json:"anchor_used"`
	AnchorTokens     int64                   `json:"anchor_tokens"`
	DeltaTokens      int64                   `json:"delta_tokens"`
	EstimatedInput   int64                   `json:"context_used"`
	ContextCeiling   int64                   `json:"context_ceiling"`
	CompactThreshold int64                   `json:"compact_threshold"`
	UsageRatio       float64                 `json:"usage_ratio"`
	HeadroomTokens   int64                   `json:"headroom_tokens"`
	Alpha            float64                 `json:"alpha"`
	UsedProbe        bool                    `json:"used_probe,omitempty"`
	Breakdown        events.ContextBreakdown `json:"context_breakdown"`
}

// Estimator maintains usage-anchored context pressure accounting with typed text
// accounting, deterministic multimodal formulas (image.DecodeConfig & PDF pages),
// and EWMA alpha calibration clamped to [0.85, 2.2].
type Estimator struct {
	mu                sync.Mutex
	baselineBytesMode bool
	ewmaWeight        float64
	tokensPerPDFPage  int64
	probe             TokenCounterProbe

	hasAnchor    bool
	anchorKey    AnchorKey
	anchorTokens int64
	alpha        float64
}

// NewEstimator constructs a calibrated Estimator with alpha = 1.0.
func NewEstimator(opts EstimatorOptions) *Estimator {
	w := opts.EWMAWeight
	if w <= 0 || w > 1 {
		w = DefaultEWMAWeight
	}
	pdfCost := opts.TokensPerPDFPage
	if pdfCost <= 0 {
		pdfCost = DefaultTokensPerPDFPage
	}
	return &Estimator{
		baselineBytesMode: opts.BaselineBytesMode,
		ewmaWeight:        w,
		tokensPerPDFPage:  pdfCost,
		probe:             opts.Probe,
		alpha:             AlphaDefault,
	}
}

// SetAnchor binds upstream CanonicalUsage to (leaf_entry_id, tokenizer_family).
// Switching tokenizer_family resets EWMA alpha to 1.0.
func (e *Estimator) SetAnchor(leafEntryID, tokenizerFamily string, usage CanonicalUsage) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.hasAnchor && e.anchorKey.TokenizerFamily != tokenizerFamily {
		e.alpha = AlphaDefault
	}
	e.hasAnchor = true
	e.anchorKey = AnchorKey{
		LeafEntryID:     leafEntryID,
		TokenizerFamily: tokenizerFamily,
	}
	e.anchorTokens = AnchorTokens(usage)
}

// InvalidateAnchor clears the current usage anchor (e.g. after branch switch or compaction).
func (e *Estimator) InvalidateAnchor() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hasAnchor = false
	e.anchorKey = AnchorKey{}
	e.anchorTokens = 0
}

// HasValidAnchor reports whether the current anchor matches (leafEntryID, tokenizerFamily).
func (e *Estimator) HasValidAnchor(leafEntryID, tokenizerFamily string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.hasAnchor &&
		e.anchorKey.LeafEntryID == leafEntryID &&
		e.anchorKey.TokenizerFamily == tokenizerFamily
}

// Alpha returns the current EWMA calibration multiplier in [0.85, 2.2].
func (e *Estimator) Alpha() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.alpha
}

// UpdateCalibration updates EWMA alpha from observed actual vs raw estimated delta tokens,
// hard-clamping alpha into [0.85, 2.2].
func (e *Estimator) UpdateCalibration(actualDelta, rawEstimatedDelta int64) float64 {
	e.mu.Lock()
	defer e.mu.Unlock()

	if actualDelta <= 0 || rawEstimatedDelta <= 0 {
		return e.alpha
	}
	ratio := float64(actualDelta) / float64(rawEstimatedDelta)
	updated := (1.0-e.ewmaWeight)*e.alpha + e.ewmaWeight*ratio
	e.alpha = clampFloat64(updated, AlphaMin, AlphaMax)
	return e.alpha
}

// EstimateBaselineBytes computes the uncalibrated plain-text baseline ceil(deltaBytes / 3.2).
func EstimateBaselineBytes(deltaBytes int64) int64 {
	if deltaBytes <= 0 {
		return 0
	}
	return int64(math.Ceil(float64(deltaBytes) / DefaultLegacyBytesPerToken))
}

// EstimateTextTokens classifies runes into ASCII prose (~3.9 B/tok), dense code/JSON
// (~2.6 B/tok), and CJK/multi-byte Unicode (~1.4 UTF-8 B/tok) without framing.
func EstimateTextTokens(s string) int64 {
	if len(s) == 0 {
		return 0
	}
	var asciiBytes, codeBytes, cjkBytes int64
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if isDenseCodeByte(b) {
				codeBytes++
			} else {
				asciiBytes++
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		if size <= 0 {
			size = 1
		}
		cjkBytes += int64(size)
		i += size
	}
	toks := float64(asciiBytes)/asciiBytesPerToken +
		float64(codeBytes)/codeBytesPerToken +
		float64(cjkBytes)/cjkBytesPerToken
	return int64(math.Ceil(toks))
}

func isDenseCodeByte(b byte) bool {
	if b >= '0' && b <= '9' {
		return true
	}
	switch b {
	case '{', '}', '[', ']', '(', ')', ':', ';', ',', '.', '"', '\'', '`',
		'<', '>', '=', '+', '-', '*', '/', '\\', '&', '|', '!', '?', '_', '#', '@', '$', '%', '^', '~':
		return true
	default:
		return false
	}
}

// EstimateImageTokens decodes image dimensions from header bytes using stdlib
// image.DecodeConfig (PNG/JPEG/GIF) and applies the exact provider vision formula.
// It NEVER divides raw or Base64 byte lengths.
func EstimateImageTokens(rawMedia []byte, base64Data string, provider, detail string) (tokens int64, width int, height int, err error) {
	imgBytes := rawMedia
	if len(imgBytes) == 0 && base64Data != "" {
		decoded, decErr := decodeBase64Flexible(base64Data)
		if decErr != nil {
			return DefaultImageFallbackTokens, 0, 0, decErr
		}
		imgBytes = decoded
	}
	if len(imgBytes) == 0 {
		return DefaultImageFallbackTokens, 0, 0, nil
	}

	cfg, _, err := image.DecodeConfig(bytes.NewReader(imgBytes))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return DefaultImageFallbackTokens, 0, 0, err
	}
	width, height = cfg.Width, cfg.Height

	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "openai":
		if strings.EqualFold(strings.TrimSpace(detail), "low") {
			return 85, width, height, nil
		}
		w, h := float64(width), float64(height)
		// Step 1: fit within 2048x2048 preserving aspect ratio.
		if w > 2048 || h > 2048 {
			scale := 2048.0 / math.Max(w, h)
			w *= scale
			h *= scale
		}
		// Step 2: scale shortest side down to 768px.
		if math.Min(w, h) > 768 {
			scale := 768.0 / math.Min(w, h)
			w *= scale
			h *= scale
		}
		tilesX := int64(math.Ceil(w / 512.0))
		tilesY := int64(math.Ceil(h / 512.0))
		if tilesX < 1 {
			tilesX = 1
		}
		if tilesY < 1 {
			tilesY = 1
		}
		return 85 + 170*tilesX*tilesY, width, height, nil

	default:
		// Anthropic formula: scale longest edge to <= 1568px, then ceil(w * h / 750).
		w, h := float64(width), float64(height)
		if math.Max(w, h) > 1568 {
			scale := 1568.0 / math.Max(w, h)
			w *= scale
			h *= scale
		}
		t := int64(math.Ceil((w * h) / 750.0))
		if t < 1 {
			t = 1
		}
		return t, width, height, nil
	}
}

var rePDFPageMarker = regexp.MustCompile(`/Type\s*/Page\b`)

// EstimatePDFTokens estimates PDF token cost strictly from page count, never
// dividing raw or Base64 byte lengths.
func EstimatePDFTokens(rawMedia []byte, base64Data string, explicitPages int, tokensPerPage int64) (tokens int64, pages int) {
	if tokensPerPage <= 0 {
		tokensPerPage = DefaultTokensPerPDFPage
	}
	if explicitPages > 0 {
		return int64(explicitPages) * tokensPerPage, explicitPages
	}
	data := rawMedia
	if len(data) == 0 && base64Data != "" {
		if decoded, err := decodeBase64Flexible(base64Data); err == nil {
			data = decoded
		}
	}
	if len(data) > 0 {
		matches := rePDFPageMarker.FindAllIndex(data, -1)
		if len(matches) > 0 {
			pages = len(matches)
		}
	}
	if pages <= 0 {
		pages = 1
	}
	return int64(pages) * tokensPerPage, pages
}

func decodeBase64Flexible(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	if idx := strings.Index(trimmed, ";base64,"); idx >= 0 {
		trimmed = trimmed[idx+len(";base64,"):]
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(trimmed)
}

// EstimatePartTokens returns the uncalibrated raw typed token estimate for one ContentPart.
func (e *Estimator) EstimatePartTokens(p ContentPart, provider string) int64 {
	switch p.Type {
	case "image":
		toks, _, _, _ := EstimateImageTokens(p.RawMedia, p.Base64Data, provider, p.ImageDetail)
		return toks + partFramingTokens
	case "pdf":
		toks, _ := EstimatePDFTokens(p.RawMedia, p.Base64Data, p.PDFPages, e.tokensPerPDFPage)
		return toks + partFramingTokens
	case "thinking":
		return EstimateTextTokens(p.Thinking) + partFramingTokens
	case "tool_use":
		return EstimateTextTokens(p.ToolName) + EstimateTextTokens(p.ToolInput) + toolPartFramingTokens
	case "tool_result":
		return EstimateTextTokens(p.ToolName) + EstimateTextTokens(p.Text) + toolPartFramingTokens
	default:
		return EstimateTextTokens(p.Text) + partFramingTokens
	}
}

// EstimateMessageRawTokens computes raw typed tokens (including framing) for one Message.
func (e *Estimator) EstimateMessageRawTokens(m Message, provider string) int64 {
	total := int64(messageFramingTokens)
	for _, p := range m.Parts {
		total += e.EstimatePartTokens(p, provider)
	}
	return total
}

// EstimateMessagesRawTokens sums raw typed tokens across a slice of Messages.
func (e *Estimator) EstimateMessagesRawTokens(msgs []Message, provider string) int64 {
	var total int64
	for _, m := range msgs {
		total += e.EstimateMessageRawTokens(m, provider)
	}
	return total
}

func messagePlainBytes(m Message) int64 {
	var total int64
	for _, p := range m.Parts {
		total += int64(len(p.Text)) + int64(len(p.Thinking)) + int64(len(p.ToolInput)) + int64(len(p.ToolName))
	}
	return total
}

// EstimatePressure computes context pressure using the bound (leaf_entry_id,
// tokenizer_family) anchor when valid, falling back to full typed multimodal
// re-estimation when invalidated, optionally probing Anthropic count_tokens in
// the alert band, and returning a mathematically valid 5-segment ContextBreakdown.
func (e *Estimator) EstimatePressure(ctx context.Context, in PressureInput) PressureReport {
	e.mu.Lock()
	validAnchor := e.hasAnchor &&
		e.anchorKey.LeafEntryID == in.LeafEntryID &&
		e.anchorKey.TokenizerFamily == in.TokenizerFamily
	anchorVal := e.anchorTokens
	alpha := e.alpha
	baselineMode := e.baselineBytesMode
	probe := e.probe
	e.mu.Unlock()

	sysTokens := EstimateTextTokens(in.SystemPrompt)
	toolsTokens := EstimateTextTokens(string(in.ToolsBytes))

	var histTokens, toolOutTokens, activeTokens int64
	for _, m := range in.AllMessages {
		for _, p := range m.Parts {
			pt := e.EstimatePartTokens(p, in.Provider)
			if p.Type == "tool_result" {
				toolOutTokens += pt
			} else {
				histTokens += pt
			}
		}
		histTokens += messageFramingTokens
	}
	for _, m := range in.ActiveTurnMessages {
		activeTokens += e.EstimateMessageRawTokens(m, in.Provider)
	}

	var estInput, deltaTokens int64
	if validAnchor {
		if baselineMode {
			var deltaBytes int64
			for _, m := range in.DeltaMessages {
				deltaBytes += messagePlainBytes(m)
			}
			for _, m := range in.ActiveTurnMessages {
				deltaBytes += messagePlainBytes(m)
			}
			deltaTokens = EstimateBaselineBytes(deltaBytes)
		} else {
			rawDelta := e.EstimateMessagesRawTokens(in.DeltaMessages, in.Provider) +
				e.EstimateMessagesRawTokens(in.ActiveTurnMessages, in.Provider)
			deltaTokens = int64(math.Ceil(float64(rawDelta) * alpha))
		}
		estInput = anchorVal + deltaTokens
	} else {
		rawAll := sysTokens + toolsTokens + histTokens + toolOutTokens + activeTokens
		if baselineMode {
			var totalBytes int64
			totalBytes += int64(len(in.SystemPrompt)) + int64(len(in.ToolsBytes))
			for _, m := range in.AllMessages {
				totalBytes += messagePlainBytes(m)
			}
			for _, m := range in.ActiveTurnMessages {
				totalBytes += messagePlainBytes(m)
			}
			estInput = EstimateBaselineBytes(totalBytes)
		} else {
			estInput = int64(math.Ceil(float64(rawAll) * alpha))
		}
		deltaTokens = estInput
	}

	// Optional Anthropic native count_tokens probe in [0.85 * T_compact, U_max].
	usedProbe := false
	alertStart := int64(math.Floor(probeAlertBandFactor * float64(in.Policy.TCompact)))
	if in.Policy.EnableCountTokensProbe &&
		probe != nil &&
		strings.EqualFold(strings.TrimSpace(in.Provider), "anthropic") &&
		estInput >= alertStart {
		probeMsgs := make([]Message, 0, len(in.AllMessages)+len(in.ActiveTurnMessages))
		probeMsgs = append(probeMsgs, in.AllMessages...)
		probeMsgs = append(probeMsgs, in.ActiveTurnMessages...)
		if probed, err := probe.CountTokens(ctx, CountTokensRequest{
			Model:        in.Model,
			SystemPrompt: in.SystemPrompt,
			ToolsBytes:   in.ToolsBytes,
			Messages:     probeMsgs,
		}); err == nil && probed > 0 {
			estInput = probed
			usedProbe = true
		}
	}

	breakdown := reconcileBreakdown(estInput, events.ContextBreakdown{
		SystemPromptTokens: sysTokens,
		ToolsSchemaTokens:  toolsTokens,
		HistoryTokens:      histTokens,
		ToolOutputsTokens:  toolOutTokens,
		ActiveTurnTokens:   activeTokens,
	})

	var usageRatio float64
	if in.Policy.UMax > 0 {
		usageRatio = float64(estInput) / float64(in.Policy.UMax)
	}

	return PressureReport{
		AnchorUsed:       validAnchor,
		AnchorTokens:     anchorVal,
		DeltaTokens:      deltaTokens,
		EstimatedInput:   estInput,
		ContextCeiling:   in.Policy.UMax,
		CompactThreshold: in.Policy.TCompact,
		UsageRatio:       usageRatio,
		HeadroomTokens:   events.ComputeHeadroom(in.Policy.UMax, estInput),
		Alpha:            alpha,
		UsedProbe:        usedProbe,
		Breakdown:        breakdown,
	}
}

// reconcileBreakdown proportionally adjusts the 5 non-negative segments so that
// their sum equals targetUsed strictly (events.ContextBreakdown.Validate(used) == nil).
func reconcileBreakdown(targetUsed int64, raw events.ContextBreakdown) events.ContextBreakdown {
	if targetUsed <= 0 {
		return events.ContextBreakdown{}
	}
	rawSum := raw.Total()
	if rawSum == targetUsed {
		return raw
	}
	if rawSum <= 0 {
		return events.ContextBreakdown{HistoryTokens: targetUsed}
	}

	scale := float64(targetUsed) / float64(rawSum)
	out := events.ContextBreakdown{
		SystemPromptTokens: int64(math.Floor(float64(raw.SystemPromptTokens) * scale)),
		ToolsSchemaTokens:  int64(math.Floor(float64(raw.ToolsSchemaTokens) * scale)),
		HistoryTokens:      int64(math.Floor(float64(raw.HistoryTokens) * scale)),
		ToolOutputsTokens:  int64(math.Floor(float64(raw.ToolOutputsTokens) * scale)),
		ActiveTurnTokens:   int64(math.Floor(float64(raw.ActiveTurnTokens) * scale)),
	}
	diff := targetUsed - out.Total()
	if diff > 0 {
		out.HistoryTokens += diff
	} else if diff < 0 {
		need := -diff
		sub := func(field *int64) {
			if need <= 0 || *field <= 0 {
				return
			}
			take := min(*field, need)
			*field -= take
			need -= take
		}
		sub(&out.HistoryTokens)
		sub(&out.ToolOutputsTokens)
		sub(&out.ActiveTurnTokens)
		sub(&out.ToolsSchemaTokens)
		sub(&out.SystemPromptTokens)
	}
	return out
}

func clampFloat64(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
