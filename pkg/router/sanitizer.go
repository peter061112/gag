package router

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/peter061112/gag/pkg/llm"
)

// DefaultMaxToolCallIDLen is the strict cross-provider ceiling for tool_call_id length (FUN-131 §2.2.2).
const DefaultMaxToolCallIDLen = 40

// SanitizeTarget describes the source and destination wire dialects for WireSanitizer.
type SanitizeTarget struct {
	SourceProvider        string
	SourceProtocol        llm.Protocol
	TargetProvider        string
	TargetProtocol        llm.Protocol
	TargetDialect         Dialect
	MaxToolCallIDLen      int
	StripCacheControl     bool
	ExplicitEmptyThinking bool
	ForceStripSignatures  bool
}

// SanitizeResult contains the sanitized outbound clone (leaving the input Request untouched)
// along with deterministic bidirectional tool_call_id mappings and diagnostics.
type SanitizeResult struct {
	Request           llm.Request
	SignaturesStripped int
	ToolCallIDMap     map[string]string // original -> sanitized
	ReverseToolCallID map[string]string // sanitized -> original
	CacheControlStripped int
}

// WireSanitizer projects an append-only conversation history safely across heterogeneous
// model channels/protocols without mutating the original Request or session DAG.
type WireSanitizer struct{}

// NewWireSanitizer returns a stateless WireSanitizer.
func NewWireSanitizer() *WireSanitizer {
	return &WireSanitizer{}
}

// Sanitize clones req and enforces cross-provider wire safety invariants:
//  1. Strips opaque encrypted thinking signatures / encrypted_content when crossing endpoints.
//  2. Preserves empty thinking block ("thinking":"") when TargetDialect requires it (DeepSeek Anthropic),
//     or drops empty thinking blocks for incompatible targets.
//  3. Deterministically maps tool_call_id to <= MaxToolCallIDLen (default 40) [A-Za-z0-9_-] characters
//     preserving exact 1:1 pairing between tool_use and tool_result blocks.
//  4. Normalizes empty tool_use.ToolInput to {} and strips unsupported cache_control annotations.
func (w *WireSanitizer) Sanitize(req llm.Request, target SanitizeTarget) SanitizeResult {
	cp := llm.CloneRequest(req)

	maxIDLen := target.MaxToolCallIDLen
	if maxIDLen <= 0 {
		maxIDLen = DefaultMaxToolCallIDLen
	}
	stripSigs := target.ForceStripSignatures ||
		(target.SourceProvider != "" && target.TargetProvider != "" && target.SourceProvider != target.TargetProvider) ||
		(target.SourceProtocol != "" && target.TargetProtocol != "" && target.SourceProtocol != target.TargetProtocol)

	stripCache := target.StripCacheControl ||
		(target.TargetProtocol != "" && target.TargetProtocol != llm.ProtocolAnthropic)

	explicitEmptyThink := target.ExplicitEmptyThinking || target.TargetDialect == DialectDeepSeekAnthropic

	res := SanitizeResult{
		ToolCallIDMap:     make(map[string]string),
		ReverseToolCallID: make(map[string]string),
	}

	if stripCache {
		for i := range cp.SystemBlocks {
			if cp.SystemBlocks[i].CacheControl != nil {
				cp.SystemBlocks[i].CacheControl = nil
				res.CacheControlStripped++
			}
		}
		for i := range cp.Tools {
			if cp.Tools[i].CacheControl != nil {
				cp.Tools[i].CacheControl = nil
				res.CacheControlStripped++
			}
		}
	}

	for i := range cp.Messages {
		msg := &cp.Messages[i]
		if stripSigs && msg.ThinkingSignature != "" {
			msg.ThinkingSignature = ""
			res.SignaturesStripped++
		}
		if stripCache && msg.CacheControl != nil {
			msg.CacheControl = nil
			res.CacheControlStripped++
		}

		filtered := make([]llm.ContentPart, 0, len(msg.Content))
		for _, part := range msg.Content {
			if stripCache && part.CacheControl != nil {
				part.CacheControl = nil
				res.CacheControlStripped++
			}

			switch part.Kind {
			case llm.PartKindThinking:
				if stripSigs {
					if part.ThinkingSignature != "" {
						part.ThinkingSignature = ""
						res.SignaturesStripped++
					}
					if part.EncryptedContent != "" {
						part.EncryptedContent = ""
						res.SignaturesStripped++
					}
				}
				if part.Thinking == "" {
					if explicitEmptyThink {
						filtered = append(filtered, part)
					}
					// Otherwise drop empty thinking block so foreign targets don't choke on it.
					continue
				}
				filtered = append(filtered, part)

			case llm.PartKindToolUse:
				if part.ToolCallID != "" {
					part.ToolCallID = mapToolCallID(part.ToolCallID, maxIDLen, res.ToolCallIDMap, res.ReverseToolCallID)
				}
				part.ToolInput = llm.NormalizeToolInput(part.ToolInput)
				filtered = append(filtered, part)

			case llm.PartKindToolResult:
				if part.ToolCallID != "" {
					part.ToolCallID = mapToolCallID(part.ToolCallID, maxIDLen, res.ToolCallIDMap, res.ReverseToolCallID)
				}
				for j := range part.ToolResultParts {
					if stripCache && part.ToolResultParts[j].CacheControl != nil {
						part.ToolResultParts[j].CacheControl = nil
						res.CacheControlStripped++
					}
					if part.ToolResultParts[j].ToolCallID != "" {
						part.ToolResultParts[j].ToolCallID = mapToolCallID(
							part.ToolResultParts[j].ToolCallID,
							maxIDLen,
							res.ToolCallIDMap,
							res.ReverseToolCallID,
						)
					}
				}
				filtered = append(filtered, part)

			default:
				filtered = append(filtered, part)
			}
		}
		msg.Content = filtered
	}

	res.Request = cp
	return res
}

func mapToolCallID(orig string, maxLen int, forward, reverse map[string]string) string {
	if mapped, ok := forward[orig]; ok {
		return mapped
	}
	if len(orig) <= maxLen && isSafeToolCallID(orig) {
		if existing, taken := reverse[orig]; !taken || existing == orig {
			forward[orig] = orig
			reverse[orig] = orig
			return orig
		}
	}

	// Deterministic collision-safe identifier strictly within [A-Za-z0-9_-] and <= maxLen.
	prefix := extractSafePrefix(orig, 10)
	for attempt := 0; ; attempt++ {
		hInput := orig
		if attempt > 0 {
			hInput = orig + "#" + strconv.Itoa(attempt)
		}
		sum := sha256.Sum256([]byte(hInput))
		hashHex := hex.EncodeToString(sum[:8]) // 16 hex chars

		var candidate string
		if prefix != "" && len("tc_")+len(prefix)+1+len(hashHex) <= maxLen {
			candidate = "tc_" + prefix + "_" + hashHex
		} else if len("tc_")+len(hashHex) <= maxLen {
			candidate = "tc_" + hashHex
		} else {
			full := "tc_" + hex.EncodeToString(sum[:])
			if maxLen < len(full) {
				candidate = full[:maxLen]
			} else {
				candidate = full
			}
		}

		if existing, taken := reverse[candidate]; !taken || existing == orig {
			forward[orig] = candidate
			reverse[candidate] = orig
			return candidate
		}
	}
}

func isSafeToolCallID(id string) bool {
	if id == "" {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func extractSafePrefix(s string, maxChars int) string {
	var b strings.Builder
	b.Grow(maxChars)
	for i := 0; i < len(s) && b.Len() < maxChars; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	return strings.Trim(b.String(), "_-")
}
