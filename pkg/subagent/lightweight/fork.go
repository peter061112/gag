package lightweight

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/spi"
)

const (
	// DefaultInheritPrefixMaxBytes is the default 160 KiB ceiling for parent prefix forking.
	DefaultInheritPrefixMaxBytes = 160 * 1024

	// DeferredSiblingToolResult is the canonical deterministic placeholder injected for
	// unexecuted sibling tool_use calls in CurrentAssistantContent so Turn 1 prefix
	// remains 100% byte-identical and protocol-valid.
	DeferredSiblingToolResult = "[deferred to parent agent]"
)

// ParentPrefixSnapshot captures the immutable parent conversation state at dispatch time
// (Zones 1, 2, 3 plus CurrentAssistantContent, prompt_cache_key, and Anthropic breakpoints).
// Callers must treat captured slices as immutable after dispatch.
type ParentPrefixSnapshot struct {
	Model                string            `json:"model"`
	Effort               spi.EffortLevel   `json:"effort,omitempty"`
	UltraConcurrent      bool              `json:"ultra_concurrent,omitempty"`
	MaxOutputTokens      int               `json:"max_output_tokens,omitempty"`
	PromptCacheKey       string            `json:"prompt_cache_key,omitempty"`
	PromptCacheRetention string            `json:"prompt_cache_retention,omitempty"`
	ExtraHeaders         map[string]string `json:"extra_headers,omitempty"`
	SystemBlocks         []llm.SystemBlock `json:"system_blocks,omitempty"`
	Tools                []llm.ToolDefinition `json:"tools,omitempty"`
	ParentRounds         []llm.Message     `json:"parent_rounds,omitempty"`
	CurrentAssistant     *llm.Message      `json:"current_assistant,omitempty"`
	// Optional shorthand: when CurrentAssistant is nil and CurrentAssistantContent is set,
	// it is wrapped as an assistant message appended immediately after ParentRounds.
	CurrentAssistantContent []llm.ContentPart `json:"current_assistant_content,omitempty"`
	// ContextWindowMaxBytes supplies U_max_bytes for adaptive fork threshold computation.
	ContextWindowMaxBytes int `json:"context_window_max_bytes,omitempty"`
}

// ForkOptions controls parent prefix fork inheritance and Zone 4 task/role injection.
type ForkOptions struct {
	InheritPrefix         bool
	InheritPrefixMaxBytes int
	ContextWindowMaxBytes int
	CurrentToolCallID     string
	TaskPrompt            string
	RolePrompt            string
	ColdStartSummary      string
}

// ForkedRequest is the assembled Turn 1 outbound LLM request for a lightweight subagent
// together with cryptographic prefix proof metadata.
type ForkedRequest struct {
	Request                llm.Request `json:"request"`
	Forked                 bool        `json:"forked"`
	Degraded               bool        `json:"degraded"`
	DegradeReason          string      `json:"degrade_reason,omitempty"`
	PrefixBytes            int         `json:"prefix_bytes"`
	EffectiveForkMaxBytes  int         `json:"effective_fork_max_bytes"`
	PrefixMessageCount     int         `json:"prefix_message_count"`
	PrefixSHA256           string      `json:"prefix_sha256"`
	DeferredSiblingCallIDs []string    `json:"deferred_sibling_call_ids,omitempty"`
}

// ComputeEffectiveForkMaxBytes implements the FUN-113 §2.3 adaptive fork ceiling:
// effective_fork_max_bytes = min(inherit_prefix_max_bytes, floor(0.5 * U_max_bytes)).
func ComputeEffectiveForkMaxBytes(configMaxBytes, contextWindowMaxBytes int) int {
	if configMaxBytes <= 0 {
		configMaxBytes = DefaultInheritPrefixMaxBytes
	}
	if contextWindowMaxBytes <= 0 {
		return configMaxBytes
	}
	halfWindow := contextWindowMaxBytes / 2
	if halfWindow < configMaxBytes {
		return halfWindow
	}
	return configMaxBytes
}

// canonicalPrefixEnvelope is the deterministic wire structure hashed and byte-compared
// between parent and forked child Turn 1 requests up through CurrentAssistantContent.
// It deliberately excludes all volatile per-subagent identifiers or timestamps.
type canonicalPrefixEnvelope struct {
	Model                string               `json:"model"`
	PromptCacheKey       string               `json:"prompt_cache_key,omitempty"`
	PromptCacheRetention string               `json:"prompt_cache_retention,omitempty"`
	Tools                []llm.ToolDefinition `json:"tools,omitempty"`
	SystemBlocks         []llm.SystemBlock    `json:"system_blocks,omitempty"`
	Messages             []llm.Message        `json:"messages,omitempty"`
}

// CanonicalPrefixBytes encodes the prefix slice (Tools + SystemBlocks + Messages[:prefixMessageCount]
// + PromptCacheKey + PromptCacheRetention + Anthropic cache_control breakpoints) into
// deterministic canonical JSON bytes and returns (bytes, sha256Hex, error).
func CanonicalPrefixBytes(req llm.Request, prefixMessageCount int) ([]byte, string, error) {
	n := prefixMessageCount
	if n < 0 || n > len(req.Messages) {
		n = len(req.Messages)
	}
	env := canonicalPrefixEnvelope{
		Model:                req.Model,
		PromptCacheKey:       req.PromptCacheKey,
		PromptCacheRetention: req.PromptCacheRetention,
		Tools:                req.Tools,
		SystemBlocks:         req.SystemBlocks,
		Messages:             req.Messages[:n],
	}
	raw, err := kv.CanonicalJSON(env)
	if err != nil {
		return nil, "", fmt.Errorf("lightweight: encode canonical prefix: %w", err)
	}
	return raw, kv.SHA256Hex(raw), nil
}

// ParentCanonicalPrefixBytes encodes the parent's exact prefix up through CurrentAssistantContent
// for direct SHA-256 and byte-equality verification against forked subagent Turn 1 requests.
func (p *ParentPrefixSnapshot) CanonicalPrefixBytes() ([]byte, string, int, error) {
	if p == nil {
		return nil, "", 0, nil
	}
	msgs := p.prefixMessages()
	req := llm.Request{
		Model:                p.Model,
		PromptCacheKey:       p.PromptCacheKey,
		PromptCacheRetention: p.PromptCacheRetention,
		Tools:                p.Tools,
		SystemBlocks:         p.SystemBlocks,
		Messages:             msgs,
	}
	raw, hash, err := CanonicalPrefixBytes(req, len(msgs))
	return raw, hash, len(msgs), err
}

func (p *ParentPrefixSnapshot) currentAssistantMessage() *llm.Message {
	if p == nil {
		return nil
	}
	if p.CurrentAssistant != nil {
		return p.CurrentAssistant
	}
	if len(p.CurrentAssistantContent) > 0 {
		return &llm.Message{
			Role:    "assistant",
			Content: p.CurrentAssistantContent,
		}
	}
	return nil
}

func (p *ParentPrefixSnapshot) prefixMessages() []llm.Message {
	if p == nil {
		return nil
	}
	cur := p.currentAssistantMessage()
	total := len(p.ParentRounds)
	if cur != nil {
		total++
	}
	msgs := make([]llm.Message, 0, total)
	msgs = append(msgs, p.ParentRounds...)
	if cur != nil {
		msgs = append(msgs, *cur)
	}
	return msgs
}

// BuildForkPrefix builds a Turn 1 outbound llm.Request for a lightweight subagent.
// When opts.InheritPrefix is true and the canonical parent prefix fits within
// min(inherit_prefix_max_bytes, floor(0.5 * U_max_bytes)), Zones 1–3 + CurrentAssistantContent,
// prompt_cache_key, and all Anthropic cache_control breakpoints are preserved 100% byte-for-byte;
// sibling tool_use calls receive "[deferred to parent agent]" and the subagent task/role prompt
// is appended cleanly in Zone 4. Otherwise it degrades gracefully to a compact cold-start request.
func BuildForkPrefix(parent *ParentPrefixSnapshot, opts ForkOptions) (*ForkedRequest, error) {
	ctxWinBytes := opts.ContextWindowMaxBytes
	if ctxWinBytes <= 0 && parent != nil {
		ctxWinBytes = parent.ContextWindowMaxBytes
	}
	effectiveMax := ComputeEffectiveForkMaxBytes(opts.InheritPrefixMaxBytes, ctxWinBytes)

	if parent == nil {
		req := buildColdStartRequest(nil, opts)
		return &ForkedRequest{
			Request:               req,
			Forked:                false,
			Degraded:              opts.InheritPrefix,
			DegradeReason:         "missing_parent_prefix",
			EffectiveForkMaxBytes: effectiveMax,
		}, nil
	}

	parentPrefixBytes, parentPrefixHash, prefixMsgCount, err := parent.CanonicalPrefixBytes()
	if err != nil {
		return nil, err
	}

	if !opts.InheritPrefix {
		req := buildColdStartRequest(parent, opts)
		return &ForkedRequest{
			Request:               req,
			Forked:                false,
			Degraded:              false,
			DegradeReason:         "inherit_prefix_disabled",
			PrefixBytes:           len(parentPrefixBytes),
			EffectiveForkMaxBytes: effectiveMax,
		}, nil
	}

	if len(parentPrefixBytes) > effectiveMax {
		req := buildColdStartRequest(parent, opts)
		return &ForkedRequest{
			Request:               req,
			Forked:                false,
			Degraded:              true,
			DegradeReason:         "prefix_exceeds_effective_max_bytes",
			PrefixBytes:           len(parentPrefixBytes),
			EffectiveForkMaxBytes: effectiveMax,
		}, nil
	}

	// Preserve Zone 1 tools[], Zone 2 system_blocks[], Zone 3 parent_rounds[],
	// CurrentAssistantContent, prompt_cache_key, prompt_cache_retention, headers,
	// and all Anthropic cache_control breakpoints verbatim without mutation.
	prefixMsgs := cloneMessages(parent.prefixMessages())
	zone4Msg, deferredIDs := buildZone4ForkTail(parent.currentAssistantMessage(), opts)

	allMsgs := make([]llm.Message, 0, len(prefixMsgs)+1)
	allMsgs = append(allMsgs, prefixMsgs...)
	if len(zone4Msg.Content) > 0 {
		allMsgs = append(allMsgs, zone4Msg)
	}

	req := llm.Request{
		Model:                parent.Model,
		SystemBlocks:         cloneSystemBlocks(parent.SystemBlocks),
		Tools:                cloneToolDefinitions(parent.Tools),
		Messages:             allMsgs,
		Effort:               parent.Effort,
		UltraConcurrent:      parent.UltraConcurrent,
		MaxOutputTokens:      parent.MaxOutputTokens,
		PromptCacheKey:       parent.PromptCacheKey,
		PromptCacheRetention: parent.PromptCacheRetention,
		ExtraHeaders:         maps.Clone(parent.ExtraHeaders),
	}

	// Verify 100% byte-identical prefix invariant before returning.
	forkedPrefixBytes, forkedPrefixHash, err := CanonicalPrefixBytes(req, prefixMsgCount)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(parentPrefixBytes, forkedPrefixBytes) || parentPrefixHash != forkedPrefixHash {
		return nil, fmt.Errorf("lightweight: internal prefix divergence detected (parent=%s child=%s)", parentPrefixHash, forkedPrefixHash)
	}

	return &ForkedRequest{
		Request:                req,
		Forked:                 true,
		Degraded:               false,
		PrefixBytes:            len(forkedPrefixBytes),
		EffectiveForkMaxBytes:  effectiveMax,
		PrefixMessageCount:     prefixMsgCount,
		PrefixSHA256:           forkedPrefixHash,
		DeferredSiblingCallIDs: deferredIDs,
	}, nil
}

func buildZone4ForkTail(curAssistant *llm.Message, opts ForkOptions) (llm.Message, []string) {
	parts := make([]llm.ContentPart, 0, 4)
	var deferredIDs []string

	if curAssistant != nil {
		for _, blk := range curAssistant.Content {
			if blk.Kind != llm.PartKindToolUse {
				continue
			}
			if opts.CurrentToolCallID != "" && blk.ToolCallID == opts.CurrentToolCallID {
				parts = append(parts, llm.ContentPart{
					Kind:              llm.PartKindToolResult,
					ToolCallID:        blk.ToolCallID,
					ToolName:          blk.ToolName,
					ToolResultContent: "[subagent task dispatched]",
				})
				continue
			}
			deferredIDs = append(deferredIDs, blk.ToolCallID)
			parts = append(parts, llm.ContentPart{
				Kind:              llm.PartKindToolResult,
				ToolCallID:        blk.ToolCallID,
				ToolName:          blk.ToolName,
				ToolResultContent: DeferredSiblingToolResult,
			})
		}
	}

	if rolePrompt := strings.TrimSpace(opts.RolePrompt); rolePrompt != "" {
		parts = append(parts, llm.ContentPart{
			Kind: llm.PartKindText,
			Text: rolePrompt,
		})
	}
	if taskPrompt := strings.TrimSpace(opts.TaskPrompt); taskPrompt != "" {
		parts = append(parts, llm.ContentPart{
			Kind: llm.PartKindText,
			Text: taskPrompt,
		})
	}

	return llm.Message{
		Role:    "user",
		Content: parts,
	}, deferredIDs
}

func buildColdStartRequest(parent *ParentPrefixSnapshot, opts ForkOptions) llm.Request {
	req := llm.Request{}
	if parent != nil {
		req.Model = parent.Model
		req.Effort = parent.Effort
		req.UltraConcurrent = parent.UltraConcurrent
		req.MaxOutputTokens = parent.MaxOutputTokens
		req.Tools = cloneToolDefinitions(parent.Tools)
		req.ExtraHeaders = maps.Clone(parent.ExtraHeaders)
	}
	if summary := strings.TrimSpace(opts.ColdStartSummary); summary != "" {
		req.SystemBlocks = []llm.SystemBlock{{Text: summary}}
	} else if parent != nil && len(parent.SystemBlocks) > 0 {
		// Preserve compact first system instruction block without replaying huge history.
		req.SystemBlocks = []llm.SystemBlock{{Text: parent.SystemBlocks[0].Text}}
	}

	parts := make([]llm.ContentPart, 0, 2)
	if rolePrompt := strings.TrimSpace(opts.RolePrompt); rolePrompt != "" {
		parts = append(parts, llm.ContentPart{Kind: llm.PartKindText, Text: rolePrompt})
	}
	if taskPrompt := strings.TrimSpace(opts.TaskPrompt); taskPrompt != "" {
		parts = append(parts, llm.ContentPart{Kind: llm.PartKindText, Text: taskPrompt})
	}
	if len(parts) > 0 {
		req.Messages = []llm.Message{{Role: "user", Content: parts}}
	}
	return req
}

func cloneCacheControl(cc *llm.CacheControl) *llm.CacheControl {
	if cc == nil {
		return nil
	}
	cp := *cc
	return &cp
}

func cloneSystemBlocks(in []llm.SystemBlock) []llm.SystemBlock {
	if len(in) == 0 {
		return nil
	}
	out := make([]llm.SystemBlock, len(in))
	for i, sb := range in {
		out[i] = llm.SystemBlock{
			Text:         sb.Text,
			CacheControl: cloneCacheControl(sb.CacheControl),
		}
	}
	return out
}

func cloneToolDefinitions(in []llm.ToolDefinition) []llm.ToolDefinition {
	if len(in) == 0 {
		return nil
	}
	out := make([]llm.ToolDefinition, len(in))
	for i, td := range in {
		out[i] = llm.ToolDefinition{
			Name:         td.Name,
			Description:  td.Description,
			Schema:       bytes.Clone(td.Schema),
			DeferLoad:    td.DeferLoad,
			Namespace:    td.Namespace,
			CacheControl: cloneCacheControl(td.CacheControl),
		}
	}
	return out
}

func cloneContentParts(in []llm.ContentPart) []llm.ContentPart {
	if len(in) == 0 {
		return nil
	}
	out := make([]llm.ContentPart, len(in))
	for i, p := range in {
		cp := p
		if p.Data != nil {
			cp.Data = bytes.Clone(p.Data)
		}
		if p.ToolInput != nil {
			cp.ToolInput = json.RawMessage(bytes.Clone(p.ToolInput))
		}
		if len(p.ToolResultParts) > 0 {
			cp.ToolResultParts = cloneContentParts(p.ToolResultParts)
		}
		cp.CacheControl = cloneCacheControl(p.CacheControl)
		out[i] = cp
	}
	return out
}

func cloneMessages(in []llm.Message) []llm.Message {
	if len(in) == 0 {
		return nil
	}
	out := make([]llm.Message, len(in))
	for i, m := range in {
		out[i] = llm.Message{
			Role:              m.Role,
			Content:           cloneContentParts(m.Content),
			ThinkingSignature: m.ThinkingSignature,
			ReasoningContent:  m.ReasoningContent,
			CacheControl:      cloneCacheControl(m.CacheControl),
		}
	}
	return out
}

// ComputeCommonPrefixMatchBytes computes how many leading canonical bytes of req
// match parentPrefixBytes, useful for cache-aware mock upstreams and verification.
func ComputeCommonPrefixMatchBytes(parentPrefixBytes, childRequestBytes []byte) int {
	n := min(len(parentPrefixBytes), len(childRequestBytes))
	for i := 0; i < n; i++ {
		if parentPrefixBytes[i] != childRequestBytes[i] {
			return i
		}
	}
	return n
}

// ContainsPrefixVolatilePollution scans serialized prefix bytes for forbidden
// dynamic timestamps or random UUIDv4 tokens that would bust KV-cache determinism.
func ContainsPrefixVolatilePollution(prefixBytes []byte) error {
	return kv.ValidateZone2Static(string(prefixBytes))
}

// ToolNames extracts the ordered slice of tool names from a request for invariance checks.
func ToolNames(toolsList []llm.ToolDefinition) []string {
	out := make([]string, len(toolsList))
	for i, t := range toolsList {
		out[i] = t.Name
	}
	return slices.Clone(out)
}
