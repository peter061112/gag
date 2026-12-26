package kv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// MaxAgentsMDBytes caps cascaded AGENTS.md content in Zone 2 at 32 KiB.
	MaxAgentsMDBytes = 32 * 1024

	// MaxAnthropicBreakpoints is the hard Anthropic ceiling of 4 cache breakpoints.
	MaxAnthropicBreakpoints = 4

	// DefaultRollingStep is the maximum block step between rolling Zone 3 breakpoints.
	DefaultRollingStep = 10

	// AnthropicCacheTTL1h and AnthropicCacheTTL5m are canonical Anthropic cache TTL strings.
	AnthropicCacheTTL1h = "1h"
	AnthropicCacheTTL5m = "5m"
)

// Sentinel errors returned by 4-Zone layout and breakpoint guards.
var (
	ErrZone2VolatileContent   = errors.New("kv: forbidden volatile content in Zone 2 static system prompt")
	ErrDeferredToolBreakpoint = errors.New("kv: cannot place Anthropic cache_control breakpoint on defer_loading tool")
	ErrInvalidTTLOrder        = errors.New("kv: Anthropic cache_control TTLs must be monotonically non-increasing")
	ErrInvalidTTLValue        = errors.New("kv: unsupported Anthropic cache_control TTL")
)

// TTLPolicy controls how Anthropic breakpoint TTL ordering violations are handled.
type TTLPolicy int

const (
	// TTLPolicyReject rejects requests whose configured TTLs increase downstream (e.g. 5m -> 1h).
	TTLPolicyReject TTLPolicy = iota
	// TTLPolicyClamp clamps downstream breakpoint TTLs to <= the previous breakpoint TTL.
	TTLPolicyClamp
)

// ToolDefinition describes a Zone 1 tool declaration.
type ToolDefinition struct {
	Name         string `json:"name"`
	Description  string `json:"description"`
	InputSchema  any    `json:"input_schema"`
	DeferLoading bool   `json:"defer_loading,omitempty"`
}

// SkillIndexEntry represents a resident skill name+description entry in Zone 2.
type SkillIndexEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// ContentBlock represents an immutable content block inside a Zone 3 history message.
type ContentBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	Thinking  string          `json:"thinking,omitempty"`
	Signature string          `json:"signature,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	ToolName  string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	Content   string          `json:"content,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
	// RawBytes, when non-empty, is emitted verbatim to preserve exact wire bytes.
	RawBytes json.RawMessage `json:"-"`
}

// HistoryMessage represents one append-only frozen turn in Zone 3.
type HistoryMessage struct {
	ID               string         `json:"id,omitempty"`
	Role             string         `json:"role"`
	Blocks           []ContentBlock `json:"content"`
	ReasoningContent string         `json:"reasoning_content,omitempty"`
}

// Zone4Tail carries all volatile per-turn context isolated strictly to messages[N].
type Zone4Tail struct {
	UserPrompt         string
	CurrentTime        string
	EnvSummary         string
	PathRules          []string
	LazySkills         []string
	ToolsChangedNotice string
	SteerTexts         []string
	QuotaWarning       string
	DynamicNotices     []string
}

// FourZoneInput supplies the 4 monotonically increasing volatility layers.
type FourZoneInput struct {
	Tools            []ToolDefinition
	BaseSystemPrompt string
	AgentsMD         string
	SkillIndex       []SkillIndexEntry
	History          []HistoryMessage
	Tail             Zone4Tail
}

// FourZoneLayout is the frozen, deterministic 4-Zone layout ready for encoding
// and drift inspection.
type FourZoneLayout struct {
	Zone1Tools        []ToolDefinition
	Zone1Bytes        []byte
	Zone1Hash         string
	Zone2SystemPrompt string
	Zone2Bytes        []byte
	Zone2Hash         string
	BasePrefixHash    string
	Zone3History      []HistoryMessage
	Zone3MessageBytes [][]byte
	Zone3Hash         string
	Zone4Message      HistoryMessage
	Zone4Bytes        []byte
}

var (
	reISO8601Timestamp = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	reTimeMarker       = regexp.MustCompile(`(?i)\b(?:current_time|current_date|timestamp|now_utc)\s*[:=]`)
	reGitStatus        = regexp.MustCompile(`(?i)(?:^|\n)\s*(?:On branch \S+|Changes not staged for commit:|Changes to be committed:|Untracked files:|nothing to commit, working tree clean)|\bgit\s+status\s*[:=]`)
	reUUIDv4           = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reRequestID        = regexp.MustCompile(`(?i)\b(?:request_id|trace_id|correlation_id)\s*[:=]`)
	reTokenCounter     = regexp.MustCompile(`(?i)\b(?:token_count|tokens_used|context_used|remaining_tokens|input_tokens_used)\s*[:=]`)
	reBudgetWarning    = regexp.MustCompile(`(?i)\b(?:budget_warning|quota_warning|quota_remaining|budget_remaining|remaining_budget|remaining_quota|balance_usd)\s*[:=]`)
)

// ValidateZone2Static rejects all 5 forbidden dynamic content classes from Zone 2:
// timestamps/dates, live git status output, random UUID/request IDs, live token
// counters, and dynamic budget/quota reminders (FUN-107 §2.1 & G-02).
func ValidateZone2Static(text string) error {
	switch {
	case reISO8601Timestamp.MatchString(text) || reTimeMarker.MatchString(text):
		return fmt.Errorf("%w: timestamp/date detected", ErrZone2VolatileContent)
	case reGitStatus.MatchString(text):
		return fmt.Errorf("%w: live git status output detected", ErrZone2VolatileContent)
	case reUUIDv4.MatchString(text) || reRequestID.MatchString(text):
		return fmt.Errorf("%w: random UUID or request/trace id detected", ErrZone2VolatileContent)
	case reTokenCounter.MatchString(text):
		return fmt.Errorf("%w: live token counter detected", ErrZone2VolatileContent)
	case reBudgetWarning.MatchString(text):
		return fmt.Errorf("%w: dynamic budget/quota warning detected", ErrZone2VolatileContent)
	default:
		return nil
	}
}

// ClampAgentsMD truncates AGENTS.md content strictly at MaxAgentsMDBytes (32 KiB)
// on a valid UTF-8 rune boundary.
func ClampAgentsMD(content string) string {
	if len(content) <= MaxAgentsMDBytes {
		return content
	}
	cut := MaxAgentsMDBytes
	for cut > 0 && !utf8.RuneStart(content[cut]) {
		cut--
	}
	return content[:cut]
}

// BuildFourZoneLayout assembles the deterministic 4-Zone layout and validates
// Zone 2 static immutability.
func BuildFourZoneLayout(in FourZoneInput) (*FourZoneLayout, error) {
	// Zone 1: sort tools by name and recursively canonicalize schemas.
	sortedTools := make([]ToolDefinition, len(in.Tools))
	copy(sortedTools, in.Tools)
	slices.SortFunc(sortedTools, func(a, b ToolDefinition) int {
		return strings.Compare(a.Name, b.Name)
	})
	for i := range sortedTools {
		if sortedTools[i].InputSchema != nil {
			cb, err := CanonicalJSON(sortedTools[i].InputSchema)
			if err != nil {
				return nil, fmt.Errorf("kv: canonicalize tool %q schema: %w", sortedTools[i].Name, err)
			}
			sortedTools[i].InputSchema = json.RawMessage(cb)
		}
	}
	zone1Bytes, err := CanonicalJSON(sortedTools)
	if err != nil {
		return nil, fmt.Errorf("kv: marshal Zone 1 tools: %w", err)
	}

	// Zone 2: BaseSystemPrompt + capped AGENTS.md + sorted resident skill index.
	var z2 strings.Builder
	z2.WriteString(strings.TrimSpace(in.BaseSystemPrompt))
	if agents := strings.TrimSpace(ClampAgentsMD(in.AgentsMD)); agents != "" {
		if z2.Len() > 0 {
			z2.WriteString("\n\n")
		}
		z2.WriteString("<agents_instructions>\n")
		z2.WriteString(agents)
		z2.WriteString("\n</agents_instructions>")
	}
	if len(in.SkillIndex) > 0 {
		skills := slices.Clone(in.SkillIndex)
		slices.SortFunc(skills, func(a, b SkillIndexEntry) int {
			return strings.Compare(a.Name, b.Name)
		})
		if z2.Len() > 0 {
			z2.WriteString("\n\n")
		}
		z2.WriteString("<skills_index>")
		for _, sk := range skills {
			z2.WriteByte('\n')
			z2.WriteString("- ")
			z2.WriteString(sk.Name)
			if sk.Description != "" {
				z2.WriteString(": ")
				z2.WriteString(sk.Description)
			}
		}
		z2.WriteString("\n</skills_index>")
	}
	zone2Text := z2.String()
	if err := ValidateZone2Static(zone2Text); err != nil {
		return nil, err
	}
	zone2Bytes := []byte(zone2Text)

	// Zone 3: preserve exact raw bytes of every frozen history message.
	zone3History := make([]HistoryMessage, len(in.History))
	zone3MsgBytes := make([][]byte, len(in.History))
	var z3All bytes.Buffer
	for i, msg := range in.History {
		cloned := cloneHistoryMessage(msg)
		zone3History[i] = cloned
		mb, err := serializeHistoryMessage(cloned)
		if err != nil {
			return nil, fmt.Errorf("kv: serialize Zone 3 history[%d]: %w", i, err)
		}
		zone3MsgBytes[i] = mb
		if i > 0 {
			z3All.WriteByte('\n')
		}
		z3All.Write(mb)
	}

	// Zone 4: volatile per-turn tail isolated strictly from Zones 1–3.
	zone4Msg := buildZone4Message(in.Tail)
	zone4Bytes, err := serializeHistoryMessage(zone4Msg)
	if err != nil {
		return nil, fmt.Errorf("kv: serialize Zone 4 tail: %w", err)
	}

	return &FourZoneLayout{
		Zone1Tools:        sortedTools,
		Zone1Bytes:        zone1Bytes,
		Zone1Hash:         SHA256Hex(zone1Bytes),
		Zone2SystemPrompt: zone2Text,
		Zone2Bytes:        zone2Bytes,
		Zone2Hash:         SHA256Hex(zone2Bytes),
		BasePrefixHash:    ComputeBasePrefixHash(zone2Bytes, zone1Bytes),
		Zone3History:      zone3History,
		Zone3MessageBytes: zone3MsgBytes,
		Zone3Hash:         SHA256Hex(z3All.Bytes()),
		Zone4Message:      zone4Msg,
		Zone4Bytes:        zone4Bytes,
	}, nil
}

func cloneHistoryMessage(m HistoryMessage) HistoryMessage {
	cp := HistoryMessage{
		ID:               m.ID,
		Role:             m.Role,
		ReasoningContent: m.ReasoningContent,
	}
	if len(m.Blocks) > 0 {
		cp.Blocks = make([]ContentBlock, len(m.Blocks))
		for i, b := range m.Blocks {
			bc := b
			if b.Input != nil {
				bc.Input = bytes.Clone(b.Input)
			}
			if b.RawBytes != nil {
				bc.RawBytes = bytes.Clone(b.RawBytes)
			}
			cp.Blocks[i] = bc
		}
	}
	return cp
}

func serializeHistoryMessage(m HistoryMessage) ([]byte, error) {
	type wireMsg struct {
		Role             string            `json:"role"`
		Content          []json.RawMessage `json:"content"`
		ReasoningContent string            `json:"reasoning_content,omitempty"`
	}
	blocks := make([]json.RawMessage, 0, len(m.Blocks))
	for _, b := range m.Blocks {
		if len(b.RawBytes) > 0 {
			blocks = append(blocks, bytes.Clone(b.RawBytes))
			continue
		}
		raw, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, raw)
	}
	return json.Marshal(wireMsg{
		Role:             m.Role,
		Content:          blocks,
		ReasoningContent: m.ReasoningContent,
	})
}

func buildZone4Message(t Zone4Tail) HistoryMessage {
	blocks := make([]ContentBlock, 0, 8)
	if t.CurrentTime != "" {
		blocks = append(blocks, ContentBlock{Type: "text", Text: "<current_time>" + t.CurrentTime + "</current_time>"})
	}
	if t.EnvSummary != "" {
		blocks = append(blocks, ContentBlock{Type: "text", Text: "<env_summary>\n" + t.EnvSummary + "\n</env_summary>"})
	}
	for _, rule := range t.PathRules {
		if rule != "" {
			blocks = append(blocks, ContentBlock{Type: "text", Text: "<path_rule>\n" + rule + "\n</path_rule>"})
		}
	}
	for _, sk := range t.LazySkills {
		if sk != "" {
			blocks = append(blocks, ContentBlock{Type: "text", Text: "<loaded_skill>\n" + sk + "\n</loaded_skill>"})
		}
	}
	if t.ToolsChangedNotice != "" {
		blocks = append(blocks, ContentBlock{Type: "text", Text: "<tools_changed>\n" + t.ToolsChangedNotice + "\n</tools_changed>"})
	}
	for _, st := range t.SteerTexts {
		if st != "" {
			blocks = append(blocks, ContentBlock{Type: "text", Text: "<steer>\n" + st + "\n</steer>"})
		}
	}
	if t.QuotaWarning != "" {
		blocks = append(blocks, ContentBlock{Type: "text", Text: "<quota_warning>" + t.QuotaWarning + "</quota_warning>"})
	}
	for _, n := range t.DynamicNotices {
		if n != "" {
			blocks = append(blocks, ContentBlock{Type: "text", Text: "<notice>" + n + "</notice>"})
		}
	}
	if t.UserPrompt != "" {
		blocks = append(blocks, ContentBlock{Type: "text", Text: t.UserPrompt})
	}
	return HistoryMessage{
		Role:   "user",
		Blocks: blocks,
	}
}

// CacheControl represents an Anthropic prompt caching breakpoint marker.
type CacheControl struct {
	Type string `json:"type"`          // "ephemeral"
	TTL  string `json:"ttl,omitempty"` // "1h" or "5m"
}

// AnthropicTool represents a tool entry in an Anthropic outbound request.
type AnthropicTool struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"input_schema,omitempty"`
	DeferLoading bool            `json:"defer_loading,omitempty"`
	CacheControl *CacheControl   `json:"cache_control,omitempty"`
}

// AnthropicSystemBlock represents the static Zone 2 system block.
type AnthropicSystemBlock struct {
	Type         string        `json:"type"`
	Text         string        `json:"text"`
	CacheControl *CacheControl `json:"cache_control,omitempty"`
}

// AnthropicContentBlock is a content block with optional cache_control breakpoint.
type AnthropicContentBlock struct {
	ContentBlock
	CacheControl *CacheControl `json:"cache_control,omitempty"`
}

// AnthropicMessage represents an Anthropic message in messages[].
type AnthropicMessage struct {
	Role             string                  `json:"role"`
	Content          []AnthropicContentBlock `json:"content"`
	ReasoningContent string                  `json:"reasoning_content,omitempty"`
}

// PlacedBreakpoint records the exact location and TTL of a placed Anthropic breakpoint.
type PlacedBreakpoint struct {
	Slot        int    // 1..4
	Zone        string // "tools" | "system" | "history"
	Index       int    // tool index, 0 for system, or message index in Zone 3
	TTL         string
	CumTokens   int
	SkippedSlot bool
}

// AnthropicOptions configures Anthropic breakpoint placement and TTL rules.
type AnthropicOptions struct {
	// Per-zone desired TTLs (default "5m"). Must satisfy ttl(bp1) >= ttl(bp2) >= ttl(bp3) >= ttl(bp4).
	ToolsTTL   string
	SystemTTL  string
	HistoryTTL string

	// TTLPolicy decides whether invalid TTL ordering returns an error or clamps downstream TTLs.
	TTLPolicy TTLPolicy

	// MinCacheTokens is the model's minimum cacheable prefix token threshold (e.g. 1024, 2048, 4096).
	// When > 0, breakpoints before reaching MinCacheTokens are merged forward instead of wasting slots.
	MinCacheTokens int

	// RollingStep controls the stride (1..10, default 10) for rolling Zone 3 breakpoints #3/#4.
	RollingStep int

	// ExplicitToolBreakpointIndex, when non-nil, tests explicit breakpoint placement on a specific tool
	// index and fails closed with ErrDeferredToolBreakpoint if that tool has defer_loading=true.
	ExplicitToolBreakpointIndex *int
}

// AnthropicRequest is the encoded Anthropic request with verified breakpoints.
type AnthropicRequest struct {
	Tools       []AnthropicTool        `json:"tools,omitempty"`
	System      []AnthropicSystemBlock `json:"system"`
	Messages    []AnthropicMessage     `json:"messages"`
	Breakpoints []PlacedBreakpoint     `json:"-"`
}

// TTLSeconds converts an Anthropic cache TTL string to seconds.
func TTLSeconds(ttl string) (int, error) {
	switch ttl {
	case "", AnthropicCacheTTL5m:
		return 300, nil
	case AnthropicCacheTTL1h:
		return 3600, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrInvalidTTLValue, ttl)
	}
}

// ValidateBreakpointOnTool enforces that a cache_control breakpoint is never
// placed on a tool marked defer_loading=true.
func ValidateBreakpointOnTool(tool ToolDefinition) error {
	if tool.DeferLoading {
		return fmt.Errorf("%w: tool %q has defer_loading=true", ErrDeferredToolBreakpoint, tool.Name)
	}
	return nil
}

// BuildAnthropicRequest constructs an Anthropic outbound request from layout with:
//   - Breakpoint #1 on the last non-deferred tool (skipped safely when 0 non-deferred tools);
//   - Breakpoint #2 at the end of static Zone 2 system prompt;
//   - Rolling Breakpoints #3 and #4 on Zone 3 with stride <= 10 within the 20-block lookback window;
//   - Strict monotonic non-increasing TTL ordering (1h -> 5m, never 5m -> 1h);
//   - Minimum cacheable prefix threshold merging (1024/2048/4096 tokens);
//   - Hard total cap of <= 4 breakpoints.
func BuildAnthropicRequest(layout *FourZoneLayout, opts AnthropicOptions) (*AnthropicRequest, error) {
	if layout == nil {
		return nil, errors.New("kv: layout is nil")
	}

	toolsTTL := defaultTTL(opts.ToolsTTL)
	sysTTL := defaultTTL(opts.SystemTTL)
	histTTL := defaultTTL(opts.HistoryTTL)

	// Validate TTL syntax early.
	if _, err := TTLSeconds(toolsTTL); err != nil {
		return nil, err
	}
	if _, err := TTLSeconds(sysTTL); err != nil {
		return nil, err
	}
	if _, err := TTLSeconds(histTTL); err != nil {
		return nil, err
	}

	step := opts.RollingStep
	if step <= 0 || step > DefaultRollingStep {
		step = DefaultRollingStep
	}

	// Build tools list (preserving canonical sorted order & schemas).
	aTools := make([]AnthropicTool, len(layout.Zone1Tools))
	lastNonDeferred := -1
	for i, t := range layout.Zone1Tools {
		var schema json.RawMessage
		if t.InputSchema != nil {
			if raw, ok := t.InputSchema.(json.RawMessage); ok {
				schema = bytes.Clone(raw)
			} else {
				cb, err := CanonicalJSON(t.InputSchema)
				if err != nil {
					return nil, err
				}
				schema = cb
			}
		}
		aTools[i] = AnthropicTool{
			Name:         t.Name,
			Description:  t.Description,
			InputSchema:  schema,
			DeferLoading: t.DeferLoading,
		}
		if !t.DeferLoading {
			lastNonDeferred = i
		}
	}

	if opts.ExplicitToolBreakpointIndex != nil {
		idx := *opts.ExplicitToolBreakpointIndex
		if idx < 0 || idx >= len(layout.Zone1Tools) {
			return nil, fmt.Errorf("kv: explicit tool breakpoint index %d out of range", idx)
		}
		if err := ValidateBreakpointOnTool(layout.Zone1Tools[idx]); err != nil {
			return nil, err
		}
		lastNonDeferred = idx
	}

	sysBlocks := []AnthropicSystemBlock{
		{Type: "text", Text: layout.Zone2SystemPrompt},
	}

	// Build Zone 3 messages (verbatim blocks) + Zone 4 tail message (if non-empty).
	aMsgs := make([]AnthropicMessage, 0, len(layout.Zone3History)+1)
	for _, m := range layout.Zone3History {
		aBlocks := make([]AnthropicContentBlock, len(m.Blocks))
		for j, blk := range m.Blocks {
			aBlocks[j] = AnthropicContentBlock{ContentBlock: blk}
		}
		aMsgs = append(aMsgs, AnthropicMessage{
			Role:             m.Role,
			Content:          aBlocks,
			ReasoningContent: m.ReasoningContent,
		})
	}
	if len(layout.Zone4Message.Blocks) > 0 {
		z4Blocks := make([]AnthropicContentBlock, len(layout.Zone4Message.Blocks))
		for j, blk := range layout.Zone4Message.Blocks {
			z4Blocks[j] = AnthropicContentBlock{ContentBlock: blk}
		}
		aMsgs = append(aMsgs, AnthropicMessage{
			Role:    layout.Zone4Message.Role,
			Content: z4Blocks,
		})
	}

	// Candidate breakpoint planning with minimum threshold merging and TTL monotonic validation.
	minTokens := opts.MinCacheTokens
	cumTokens := estimateBytesTokens(len(layout.Zone1Bytes))

	type bpCandidate struct {
		zone      string
		index     int
		ttl       string
		cumTokens int
	}
	candidates := make([]bpCandidate, 0, MaxAnthropicBreakpoints)

	// Candidate 1: Zone 1 last non-deferred tool (skip if 0 non-deferred tools or below min threshold).
	if lastNonDeferred >= 0 {
		if minTokens <= 0 || cumTokens >= minTokens {
			candidates = append(candidates, bpCandidate{
				zone:      "tools",
				index:     lastNonDeferred,
				ttl:       toolsTTL,
				cumTokens: cumTokens,
			})
		}
	}

	// Candidate 2: Zone 2 end of static system prompt.
	cumTokens += estimateBytesTokens(len(layout.Zone2Bytes))
	if len(layout.Zone2Bytes) > 0 && (minTokens <= 0 || cumTokens >= minTokens) {
		candidates = append(candidates, bpCandidate{
			zone:      "system",
			index:     0,
			ttl:       sysTTL,
			cumTokens: cumTokens,
		})
	}

	// Candidates 3 & 4: Rolling breakpoints on Zone 3 history (stride <= 10, max 2 slots).
	nHist := len(layout.Zone3History)
	if nHist > 0 {
		histCum := make([]int, nHist)
		running := cumTokens
		for i := 0; i < nHist; i++ {
			running += estimateBytesTokens(len(layout.Zone3MessageBytes[i]))
			histCum[i] = running
		}

		rollingIndices := computeRollingIndices(nHist, step)
		remainingSlots := MaxAnthropicBreakpoints - len(candidates)
		if remainingSlots > 2 {
			remainingSlots = 2
		}
		for _, idx := range rollingIndices {
			if remainingSlots <= 0 {
				break
			}
			if idx < 0 || idx >= nHist || len(aMsgs[idx].Content) == 0 {
				continue
			}
			if minTokens > 0 && histCum[idx] < minTokens {
				continue
			}
			candidates = append(candidates, bpCandidate{
				zone:      "history",
				index:     idx,
				ttl:       histTTL,
				cumTokens: histCum[idx],
			})
			remainingSlots--
		}

		// If minTokens deferred all earlier breakpoints, place one on the first Zone 3
		// message that crosses minTokens (if not already covered).
		if minTokens > 0 && len(candidates) == 0 {
			for i := 0; i < nHist; i++ {
				if histCum[i] >= minTokens && len(aMsgs[i].Content) > 0 {
					candidates = append(candidates, bpCandidate{
						zone:      "history",
						index:     i,
						ttl:       histTTL,
						cumTokens: histCum[i],
					})
					break
				}
			}
		}
	}

	// Enforce strict monotonically non-increasing TTL ordering: ttl(bp[i]) >= ttl(bp[i+1]).
	if len(candidates) > 1 {
		prevTTL := candidates[0].ttl
		prevZone := candidates[0].zone
		prevSec, _ := TTLSeconds(prevTTL)
		for i := 1; i < len(candidates); i++ {
			sec, err := TTLSeconds(candidates[i].ttl)
			if err != nil {
				return nil, err
			}
			if sec > prevSec {
				if opts.TTLPolicy == TTLPolicyClamp {
					candidates[i].ttl = prevTTL
					continue
				}
				return nil, fmt.Errorf("%w: %s (%s) precedes %s (%s)",
					ErrInvalidTTLOrder, prevTTL, prevZone, candidates[i].ttl, candidates[i].zone)
			}
			prevTTL = candidates[i].ttl
			prevZone = candidates[i].zone
			prevSec = sec
		}
	}

	// Apply breakpoints (strictly <= 4).
	placed := make([]PlacedBreakpoint, 0, len(candidates))
	for i, c := range candidates {
		if i >= MaxAnthropicBreakpoints {
			break
		}
		cc := &CacheControl{Type: "ephemeral", TTL: c.ttl}
		switch c.zone {
		case "tools":
			aTools[c.index].CacheControl = cc
		case "system":
			sysBlocks[c.index].CacheControl = cc
		case "history":
			lastBlk := len(aMsgs[c.index].Content) - 1
			aMsgs[c.index].Content[lastBlk].CacheControl = cc
		}
		placed = append(placed, PlacedBreakpoint{
			Slot:      i + 1,
			Zone:      c.zone,
			Index:     c.index,
			TTL:       c.ttl,
			CumTokens: c.cumTokens,
		})
	}

	return &AnthropicRequest{
		Tools:       aTools,
		System:      sysBlocks,
		Messages:    aMsgs,
		Breakpoints: placed,
	}, nil
}

func defaultTTL(ttl string) string {
	if ttl == "" {
		return AnthropicCacheTTL5m
	}
	return ttl
}

// computeRollingIndices picks up to 2 monotonically advancing breakpoint indices
// in Zone 3 [0..n-1] such that the anchor advances by stride <= step (<= 10) and
// the latest breakpoint stays within Anthropic's 20-block lookback window.
func computeRollingIndices(n, step int) []int {
	if n <= 0 {
		return nil
	}
	if n <= step {
		return []int{n - 1}
	}
	// Pin BP #3 at the last completed stride boundary strictly before n-1,
	// and place BP #4 at n-1 so every consecutive turn hits cache and step <= 10.
	anchor := ((n-1)/step)*step - 1
	if anchor < 0 {
		return []int{n - 1}
	}
	if anchor == n-1 {
		return []int{anchor}
	}
	return []int{anchor, n - 1}
}

func estimateBytesTokens(n int) int {
	if n <= 0 {
		return 0
	}
	return int(math.Ceil(float64(n) / 3.2))
}

// OpenAIOptions configures OpenAI outbound request assembly and prompt_cache_key.
type OpenAIOptions struct {
	SessionID            string
	Model                string
	PrefixVersion        int
	PromptCacheRetention string // e.g. "24h"
	UseScopedCacheKey    bool
}

// OpenAIRequest is the encoded OpenAI request with deterministic prompt_cache_key.
type OpenAIRequest struct {
	Model                string           `json:"model,omitempty"`
	Tools                []ToolDefinition `json:"tools,omitempty"`
	SystemPrompt         string           `json:"system"`
	Messages             []HistoryMessage `json:"messages"`
	PromptCacheKey       string           `json:"prompt_cache_key"`
	ScopedPromptCacheKey string           `json:"scoped_prompt_cache_key,omitempty"`
	PromptCacheRetention string           `json:"prompt_cache_retention,omitempty"`
}

// BuildOpenAIRequest encodes a 4-Zone layout for OpenAI with deterministic
// prompt_cache_key and verbatim history preservation.
func BuildOpenAIRequest(layout *FourZoneLayout, opts OpenAIOptions) (*OpenAIRequest, error) {
	if layout == nil {
		return nil, errors.New("kv: layout is nil")
	}
	msgs := make([]HistoryMessage, 0, len(layout.Zone3History)+1)
	for _, m := range layout.Zone3History {
		msgs = append(msgs, cloneHistoryMessage(m))
	}
	if len(layout.Zone4Message.Blocks) > 0 {
		msgs = append(msgs, cloneHistoryMessage(layout.Zone4Message))
	}

	versionKey := OpenAIPromptCacheKey(opts.SessionID, opts.PrefixVersion)
	scopedKey := OpenAIScopedPromptCacheKey(opts.SessionID, opts.Model, layout.Zone1Hash, layout.Zone2Hash)
	primaryKey := versionKey
	if opts.UseScopedCacheKey {
		primaryKey = scopedKey
	}

	return &OpenAIRequest{
		Model:                opts.Model,
		Tools:                slices.Clone(layout.Zone1Tools),
		SystemPrompt:         layout.Zone2SystemPrompt,
		Messages:             msgs,
		PromptCacheKey:       primaryKey,
		ScopedPromptCacheKey: scopedKey,
		PromptCacheRetention: opts.PromptCacheRetention,
	}, nil
}
