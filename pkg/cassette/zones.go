package cassette

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
)

// DefaultVolatileFields are common Zone 4 volatile fields ignored during ReplaySemanticLoose
// when explicitly enabled or declared on a cassette.
var DefaultVolatileFields = []string{
	"run_id",
	"temp_dir",
	"timestamp",
	"current_time",
	"request_id",
	"trace_id",
}

// parsedRequest holds the canonicalized 4-Zone decomposition of an outbound LLM HTTP body.
type parsedRequest struct {
	Protocol          llm.Protocol
	CanonicalBody     []byte
	BodySHA256        string
	Model             string
	PromptCacheKey    string
	ToolNames         []string
	Role              string
	Zone1Bytes           []byte
	Zone2Bytes           []byte
	Zone3Bytes           []byte
	Zone4Bytes           []byte
	Zone1ContentBytes    []byte
	Zone2ContentBytes    []byte
	Zone3Messages        [][]byte
	Zone3ContentMessages [][]byte
	ZoneHashes           ZoneHashes
	HasBreakpoint     bool
	Blocks            []prefixBlock
	MissingThinkIndex int // >= 0 if an assistant thinking block is missing the "thinking" wire key
}

// prefixBlock represents one ordered cacheable segment extracted from a wire request.
type prefixBlock struct {
	Zone          string // "tools" | "system" | "history" | "tail"
	Index         int
	Bytes         []byte
	Hash          string
	Tokens        int64
	HasBreakpoint bool
	BreakpointTTL string
}

// DetectProtocol infers llm.Protocol from an HTTP request path.
func DetectProtocol(path string) llm.Protocol {
	p := strings.ToLower(strings.TrimSpace(path))
	switch {
	case strings.Contains(p, "/messages"):
		return llm.ProtocolAnthropic
	case strings.Contains(p, "/responses"):
		return llm.ProtocolOpenAIResponses
	case strings.Contains(p, "/chat/completions"):
		return llm.ProtocolOpenAIChat
	default:
		return llm.ProtocolOpenAIChat
	}
}

func parseLLMRequest(protocol llm.Protocol, path string, body []byte) (*parsedRequest, error) {
	if protocol == "" {
		protocol = DetectProtocol(path)
	}
	res := &parsedRequest{
		Protocol:          protocol,
		MissingThinkIndex: -1,
	}
	if len(bytes.TrimSpace(body)) == 0 {
		res.CanonicalBody = nil
		res.BodySHA256 = kv.SHA256Hex(nil)
		return res, nil
	}

	canonBody, err := kv.CanonicalizeJSONBytes(body)
	if err != nil {
		// Non-JSON payload fallback.
		res.CanonicalBody = bytes.Clone(body)
		res.BodySHA256 = kv.SHA256Hex(body)
		return res, nil
	}
	res.CanonicalBody = canonBody
	res.BodySHA256 = kv.SHA256Hex(canonBody)

	dec := json.NewDecoder(bytes.NewReader(canonBody))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return res, nil
	}

	if m, ok := obj["model"].(string); ok {
		res.Model = m
	}
	if pck, ok := obj["prompt_cache_key"].(string); ok {
		res.PromptCacheKey = pck
	}

	// Extract Zone 1: tools.
	if rawTools, ok := obj["tools"]; ok && rawTools != nil {
		z1, _ := kv.CanonicalJSON(rawTools)
		res.Zone1Bytes = z1
		z1Content, _ := kv.CanonicalJSON(stripCacheControl(rawTools))
		res.Zone1ContentBytes = z1Content
		res.ToolNames = extractToolNames(rawTools)
		if toolsArr, ok := rawTools.([]any); ok {
			for i, item := range toolsArr {
				tb, _ := kv.CanonicalJSON(stripCacheControl(item))
				bp, ttl := extractCacheControl(item)
				if bp {
					res.HasBreakpoint = true
				}
				res.Blocks = append(res.Blocks, prefixBlock{
					Zone:          "tools",
					Index:         i,
					Bytes:         tb,
					Hash:          kv.SHA256Hex(tb),
					Tokens:        estimateWireTokens(len(tb)),
					HasBreakpoint: bp,
					BreakpointTTL: ttl,
				})
			}
		}
	}

	// Extract Zone 2 (system / instructions / leading system messages) & Zone 3/4 messages.
	var convMsgs []any
	switch protocol {
	case llm.ProtocolAnthropic:
		if rawSys, ok := obj["system"]; ok && rawSys != nil {
			z2, _ := kv.CanonicalJSON(rawSys)
			res.Zone2Bytes = z2
			z2Content, _ := kv.CanonicalJSON(stripCacheControl(rawSys))
			res.Zone2ContentBytes = z2Content
			appendSystemBlocks(res, rawSys)
		}
		if rawMsgs, ok := obj["messages"].([]any); ok {
			convMsgs = rawMsgs
		}
	case llm.ProtocolOpenAIResponses:
		if rawInst, ok := obj["instructions"]; ok && rawInst != nil {
			z2, _ := kv.CanonicalJSON(rawInst)
			res.Zone2Bytes = z2
			res.Zone2ContentBytes = z2
			appendSystemBlocks(res, rawInst)
		}
		if rawInput, ok := obj["input"].([]any); ok {
			convMsgs = rawInput
		} else if rawInputStr, ok := obj["input"].(string); ok && rawInputStr != "" {
			convMsgs = []any{map[string]any{"role": "user", "content": rawInputStr}}
		}
	default: // OpenAI Chat Completions
		if rawMsgs, ok := obj["messages"].([]any); ok {
			var sysMsgs []any
			idx := 0
			for idx < len(rawMsgs) {
				if m, ok := rawMsgs[idx].(map[string]any); ok {
					role, _ := m["role"].(string)
					if role == "system" || role == "developer" {
						sysMsgs = append(sysMsgs, m)
						idx++
						continue
					}
				}
				break
			}
			if len(sysMsgs) > 0 {
				z2, _ := kv.CanonicalJSON(sysMsgs)
				res.Zone2Bytes = z2
				res.Zone2ContentBytes = z2
				appendSystemBlocks(res, sysMsgs)
			}
			convMsgs = rawMsgs[idx:]
		}
	}

	// Inspect conversation messages for missing assistant "thinking" key and split Zone 3 vs Zone 4.
	for i, msg := range convMsgs {
		if hasMissingThinkingWireKey(msg) && res.MissingThinkIndex < 0 {
			res.MissingThinkIndex = i
		}
	}

	if len(convMsgs) > 0 {
		if lastMap, ok := convMsgs[len(convMsgs)-1].(map[string]any); ok {
			if role, ok := lastMap["role"].(string); ok {
				res.Role = role
			}
		}
		// Zone 3: all frozen messages prior to the final volatile Zone 4 tail message.
		historyMsgs := convMsgs[:len(convMsgs)-1]
		tailMsg := convMsgs[len(convMsgs)-1]

		if len(historyMsgs) > 0 {
			var z3Buf bytes.Buffer
			res.Zone3Messages = make([][]byte, len(historyMsgs))
			res.Zone3ContentMessages = make([][]byte, len(historyMsgs))
			for i, hm := range historyMsgs {
				mb, _ := kv.CanonicalJSON(hm)
				res.Zone3Messages[i] = mb
				contentMB, _ := kv.CanonicalJSON(stripCacheControl(hm))
				res.Zone3ContentMessages[i] = contentMB
				if i > 0 {
					z3Buf.WriteByte('\n')
				}
				z3Buf.Write(mb)
				bp, ttl := extractMessageCacheControl(hm)
				if bp {
					res.HasBreakpoint = true
				}
				res.Blocks = append(res.Blocks, prefixBlock{
					Zone:          "history",
					Index:         i,
					Bytes:         contentMB,
					Hash:          kv.SHA256Hex(contentMB),
					Tokens:        estimateWireTokens(len(contentMB)),
					HasBreakpoint: bp,
					BreakpointTTL: ttl,
				})
			}
			res.Zone3Bytes = z3Buf.Bytes()
		}

		z4, _ := kv.CanonicalJSON(tailMsg)
		res.Zone4Bytes = z4
		z4Content, _ := kv.CanonicalJSON(stripCacheControl(tailMsg))
		bp, ttl := extractMessageCacheControl(tailMsg)
		if bp {
			res.HasBreakpoint = true
		}
		res.Blocks = append(res.Blocks, prefixBlock{
			Zone:          "tail",
			Index:         len(historyMsgs),
			Bytes:         z4Content,
			Hash:          kv.SHA256Hex(z4Content),
			Tokens:        estimateWireTokens(len(z4Content)),
			HasBreakpoint: bp,
			BreakpointTTL: ttl,
		})
	}

	res.ZoneHashes = ZoneHashes{
		BasePrefixHash: kv.ComputeBasePrefixHash(res.Zone2Bytes, res.Zone1Bytes),
		TierTools:      kv.SHA256Hex(res.Zone1Bytes),
		TierSystem:     kv.SHA256Hex(res.Zone2Bytes),
		TierHistory:    kv.SHA256Hex(res.Zone3Bytes),
		Zone4Hash:      kv.SHA256Hex(res.Zone4Bytes),
	}
	return res, nil
}

func appendSystemBlocks(res *parsedRequest, rawSys any) {
	switch s := rawSys.(type) {
	case []any:
		for i, item := range s {
			sb, _ := kv.CanonicalJSON(stripCacheControl(item))
			bp, ttl := extractCacheControl(item)
			if bp {
				res.HasBreakpoint = true
			}
			res.Blocks = append(res.Blocks, prefixBlock{
				Zone:          "system",
				Index:         i,
				Bytes:         sb,
				Hash:          kv.SHA256Hex(sb),
				Tokens:        estimateWireTokens(len(sb)),
				HasBreakpoint: bp,
				BreakpointTTL: ttl,
			})
		}
	default:
		sb, _ := kv.CanonicalJSON(stripCacheControl(s))
		res.Blocks = append(res.Blocks, prefixBlock{
			Zone:   "system",
			Index:  0,
			Bytes:  sb,
			Hash:   kv.SHA256Hex(sb),
			Tokens: estimateWireTokens(len(sb)),
		})
	}
}

// stripCacheControl returns a deep clone of v with transient Anthropic "cache_control"
// marker keys omitted so moving rolling breakpoints across Zone 3 history does not alter
// underlying block content hashes during KV prefix simulation.
func stripCacheControl(v any) any {
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = stripCacheControl(elem)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, elem := range x {
			if k == "cache_control" {
				continue
			}
			out[k] = stripCacheControl(elem)
		}
		return out
	default:
		return v
	}
}

func extractToolNames(rawTools any) []string {
	arr, ok := rawTools.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	names := make([]string, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if name, ok := m["name"].(string); ok && name != "" {
			names = append(names, name)
			continue
		}
		if fn, ok := m["function"].(map[string]any); ok {
			if name, ok := fn["name"].(string); ok && name != "" {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
}

func extractCacheControl(v any) (bool, string) {
	m, ok := v.(map[string]any)
	if !ok {
		return false, ""
	}
	cc, ok := m["cache_control"].(map[string]any)
	if !ok {
		return false, ""
	}
	t, _ := cc["type"].(string)
	if t == "" {
		return false, ""
	}
	ttl, _ := cc["ttl"].(string)
	if ttl == "" {
		ttl = kv.AnthropicCacheTTL5m
	}
	return true, ttl
}

func extractMessageCacheControl(v any) (bool, string) {
	if bp, ttl := extractCacheControl(v); bp {
		return true, ttl
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false, ""
	}
	if blocks, ok := m["content"].([]any); ok {
		for i := len(blocks) - 1; i >= 0; i-- {
			if bp, ttl := extractCacheControl(blocks[i]); bp {
				return true, ttl
			}
		}
	}
	return false, ""
}

// hasMissingThinkingWireKey reports whether msg is an assistant message containing a
// {"type":"thinking"} content block that omits the mandatory "thinking" key (which
// causes HTTP 422 on DeepSeek Anthropic-compatible endpoints).
func hasMissingThinkingWireKey(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	role, _ := m["role"].(string)
	if role != "assistant" {
		return false
	}
	blocks, ok := m["content"].([]any)
	if !ok {
		return false
	}
	for _, blk := range blocks {
		bm, ok := blk.(map[string]any)
		if !ok {
			continue
		}
		if tp, _ := bm["type"].(string); tp == "thinking" {
			if _, exists := bm["thinking"]; !exists {
				return true
			}
		}
	}
	return false
}

// estimateWireTokens deterministically estimates tokens from canonical wire byte length.
func estimateWireTokens(n int) int64 {
	if n <= 0 {
		return 0
	}
	// ~3.5 bytes per token, minimum 1 token for any non-empty block.
	toks := int64((n*10 + 34) / 35)
	if toks < 1 {
		toks = 1
	}
	return toks
}

var (
	reTagVolatile     = regexp.MustCompile(`(?s)<(current_time|timestamp|run_id|temp_dir|request_id|trace_id)>.*?</(?:current_time|timestamp|run_id|temp_dir|request_id|trace_id)>`)
	reISO8601Volatile = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	reUUIDVolatile    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
)

// computeSemanticKey builds the order-independent normalized fingerprint for ReplaySemanticLoose:
// (method, path, prompt_fingerprint, tool_names), ignoring declared volatile fields.
func computeSemanticKey(method, path string, canonicalBody []byte, toolNames []string, volatileFields []string) (promptFP string, canonicalKey string) {
	normalized := stripVolatileFromJSON(canonicalBody, volatileFields)
	promptFP = kv.SHA256Hex(normalized)[:24]
	toolsJoined := strings.Join(toolNames, ",")
	rawKey := fmt.Sprintf("%s|%s|%s|%s", strings.ToUpper(method), path, promptFP, toolsJoined)
	canonicalKey = kv.SHA256Hex([]byte(rawKey))[:24]
	return promptFP, canonicalKey
}

// computeToolCanonicalKey builds an order-independent fingerprint for Tool/MCP/AGMem replay.
func computeToolCanonicalKey(plane Plane, toolName, method string, input json.RawMessage, volatileFields []string) string {
	normIn := stripVolatileFromJSON(input, volatileFields)
	raw := fmt.Sprintf("%s|%s|%s|%s", plane, toolName, method, kv.SHA256Hex(normIn))
	return kv.SHA256Hex([]byte(raw))[:24]
}

func stripVolatileFromJSON(raw []byte, volatileFields []string) []byte {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	fieldSet := make(map[string]struct{}, len(volatileFields))
	for _, f := range volatileFields {
		if trimmed := strings.ToLower(strings.TrimSpace(f)); trimmed != "" {
			fieldSet[trimmed] = struct{}{}
		}
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return []byte(scrubVolatileText(string(raw), fieldSet))
	}
	cleaned := cleanVolatileValue(parsed, fieldSet)
	canon, err := kv.CanonicalJSON(cleaned)
	if err != nil {
		return raw
	}
	return canon
}

func cleanVolatileValue(v any, fieldSet map[string]struct{}) any {
	switch x := v.(type) {
	case string:
		return scrubVolatileText(x, fieldSet)
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = cleanVolatileValue(elem, fieldSet)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, elem := range x {
			if _, drop := fieldSet[strings.ToLower(strings.TrimSpace(k))]; drop {
				continue
			}
			out[k] = cleanVolatileValue(elem, fieldSet)
		}
		return out
	default:
		return v
	}
}

func scrubVolatileText(s string, fieldSet map[string]struct{}) string {
	if s == "" || len(fieldSet) == 0 {
		return s
	}
	out := s
	// Strip XML-tagged volatile blocks like <current_time>...</current_time> or <run_id>...</run_id>.
	out = reTagVolatile.ReplaceAllStringFunc(out, func(match string) string {
		if gt := strings.IndexByte(match, '>'); gt > 1 {
			tag := strings.ToLower(match[1:gt])
			if _, ok := fieldSet[tag]; ok {
				return "<" + tag + ">[VOLATILE]</" + tag + ">"
			}
		}
		return match
	})

	// Strip inline key=value or key: value declarations for declared volatile field names.
	for field := range fieldSet {
		out = scrubInlineField(out, field)
	}

	if _, ok := fieldSet["timestamp"]; ok {
		out = reISO8601Volatile.ReplaceAllString(out, "[VOLATILE_TS]")
	}
	if _, ok := fieldSet["current_time"]; ok {
		out = reISO8601Volatile.ReplaceAllString(out, "[VOLATILE_TS]")
	}
	if _, ok := fieldSet["run_id"]; ok {
		out = reUUIDVolatile.ReplaceAllString(out, "[VOLATILE_UUID]")
	}
	return out
}

func scrubInlineField(s, field string) string {
	if !strings.Contains(strings.ToLower(s), field) {
		return s
	}
	re := regexp.MustCompile(`(?i)(` + regexp.QuoteMeta(field) + `\s*[:=]\s*)([^\s,;}\]'"\n]+)`)
	return re.ReplaceAllString(s, "${1}[VOLATILE]")
}

// diffSnippet returns the byte offset of the first difference between a and b,
// plus short human-readable context snippets around that offset.
func diffSnippet(expected, actual []byte) (offset int, expSnippet, actSnippet string) {
	minLen := len(expected)
	if len(actual) < minLen {
		minLen = len(actual)
	}
	offset = minLen
	for i := 0; i < minLen; i++ {
		if expected[i] != actual[i] {
			offset = i
			break
		}
	}
	return offset, sliceContext(expected, offset), sliceContext(actual, offset)
}

func sliceContext(b []byte, offset int) string {
	if len(b) == 0 {
		return ""
	}
	start := offset - 20
	if start < 0 {
		start = 0
	}
	end := offset + 40
	if end > len(b) {
		end = len(b)
	}
	return string(b[start:end])
}
