package llm

import (
	"encoding/json"
	"slices"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// CloneRequest returns a deep copy of req so egress redaction, WireSanitizer,
// and protocol encoders never mutate caller-owned DAG messages or slices.
func CloneRequest(req Request) Request {
	cp := req
	if req.SystemBlocks != nil {
		cp.SystemBlocks = make([]SystemBlock, len(req.SystemBlocks))
		for i, sb := range req.SystemBlocks {
			cp.SystemBlocks[i] = SystemBlock{
				Text:         sb.Text,
				CacheControl: cloneCacheControl(sb.CacheControl),
			}
		}
	}
	if req.Tools != nil {
		cp.Tools = make([]ToolDefinition, len(req.Tools))
		for i, t := range req.Tools {
			cp.Tools[i] = ToolDefinition{
				Name:         t.Name,
				Description:  t.Description,
				Schema:       slices.Clone(t.Schema),
				DeferLoad:    t.DeferLoad,
				Namespace:    t.Namespace,
				CacheControl: cloneCacheControl(t.CacheControl),
			}
		}
	}
	if req.Messages != nil {
		cp.Messages = make([]Message, len(req.Messages))
		for i, m := range req.Messages {
			cp.Messages[i] = cloneMessage(m)
		}
	}
	if req.Temperature != nil {
		v := *req.Temperature
		cp.Temperature = &v
	}
	if req.TopP != nil {
		v := *req.TopP
		cp.TopP = &v
	}
	if req.TopK != nil {
		v := *req.TopK
		cp.TopK = &v
	}
	if req.ResponseSchema != nil {
		cp.ResponseSchema = slices.Clone(req.ResponseSchema)
	}
	if req.Metadata != nil {
		cp.Metadata = make(map[string]string, len(req.Metadata))
		for k, v := range req.Metadata {
			cp.Metadata[k] = v
		}
	}
	if req.ExtraHeaders != nil {
		cp.ExtraHeaders = make(map[string]string, len(req.ExtraHeaders))
		for k, v := range req.ExtraHeaders {
			cp.ExtraHeaders[k] = v
		}
	}
	if req.BodyOverrides != nil {
		cp.BodyOverrides = cloneAnyMap(req.BodyOverrides)
	}
	if req.Capabilities != nil {
		c := cloneCapabilities(*req.Capabilities)
		cp.Capabilities = &c
	}
	return cp
}

func cloneCacheControl(cc *CacheControl) *CacheControl {
	if cc == nil {
		return nil
	}
	cp := *cc
	return &cp
}

func cloneMessage(m Message) Message {
	cp := Message{
		Role:              m.Role,
		ThinkingSignature: m.ThinkingSignature,
		ReasoningContent:  m.ReasoningContent,
		CacheControl:      cloneCacheControl(m.CacheControl),
	}
	if m.Content != nil {
		cp.Content = make([]ContentPart, len(m.Content))
		for i, p := range m.Content {
			cp.Content[i] = cloneContentPart(p)
		}
	}
	return cp
}

func cloneContentPart(p ContentPart) ContentPart {
	cp := p
	if p.Data != nil {
		cp.Data = slices.Clone(p.Data)
	}
	if p.ToolInput != nil {
		cp.ToolInput = slices.Clone(p.ToolInput)
	}
	if p.ToolResultParts != nil {
		cp.ToolResultParts = make([]ContentPart, len(p.ToolResultParts))
		for i, sub := range p.ToolResultParts {
			cp.ToolResultParts[i] = cloneContentPart(sub)
		}
	}
	cp.CacheControl = cloneCacheControl(p.CacheControl)
	return cp
}

func cloneCapabilities(c ModelCapabilities) ModelCapabilities {
	cp := c
	if c.InputModalities != nil {
		cp.InputModalities = slices.Clone(c.InputModalities)
	}
	if c.EffortWireMap != nil {
		cp.EffortWireMap = make(map[spi.EffortLevel]EffortWireSpec, len(c.EffortWireMap))
		for k, v := range c.EffortWireMap {
			cp.EffortWireMap[k] = v
		}
	}
	return cp
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneAnyValue(v)
	}
	return dst
}

func cloneAnyValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneAnyMap(x)
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = cloneAnyValue(elem)
		}
		return out
	default:
		return x
	}
}

// RedactEgressRequest returns a deep-copied Request with all user/system/assistant
// text, thinking text, tool arguments, and tool results scrubbed through r (FUN-143).
// Opaque provider thinking signatures and raw binary image/PDF payloads are preserved intact.
func RedactEgressRequest(req Request, r *redactor.Redactor) (Request, int) {
	cp := CloneRequest(req)
	if r == nil {
		return cp, 0
	}
	totalHits := 0
	for i := range cp.SystemBlocks {
		redacted, hits := r.RedactString(cp.SystemBlocks[i].Text)
		cp.SystemBlocks[i].Text = redacted
		totalHits += hits
	}
	for i := range cp.Messages {
		if cp.Messages[i].ReasoningContent != "" {
			redacted, hits := r.RedactString(cp.Messages[i].ReasoningContent)
			cp.Messages[i].ReasoningContent = redacted
			totalHits += hits
		}
		for j := range cp.Messages[i].Content {
			totalHits += redactPartInPlace(&cp.Messages[i].Content[j], r)
		}
	}
	return cp, totalHits
}

func redactPartInPlace(p *ContentPart, r *redactor.Redactor) int {
	hits := 0
	switch p.Kind {
	case PartKindText:
		var n int
		p.Text, n = r.RedactString(p.Text)
		hits += n
	case PartKindThinking:
		var n int
		p.Thinking, n = r.RedactString(p.Thinking)
		hits += n
	case PartKindToolUse:
		if len(p.ToolInput) > 0 {
			redactedJSON, n := redactJSONStrings(p.ToolInput, r)
			p.ToolInput = redactedJSON
			hits += n
		}
	case PartKindToolResult:
		if p.ToolResultContent != "" {
			var n int
			p.ToolResultContent, n = r.RedactString(p.ToolResultContent)
			hits += n
		}
		for i := range p.ToolResultParts {
			hits += redactPartInPlace(&p.ToolResultParts[i], r)
		}
	}
	return hits
}

func redactJSONStrings(raw json.RawMessage, r *redactor.Redactor) (json.RawMessage, int) {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		s, hits := r.RedactString(string(raw))
		return json.RawMessage(s), hits
	}
	redacted, hits := walkRedactJSON(parsed, r)
	if hits == 0 {
		return raw, 0
	}
	out, err := json.Marshal(redacted)
	if err != nil {
		return raw, 0
	}
	return json.RawMessage(out), hits
}

func walkRedactJSON(v any, r *redactor.Redactor) (any, int) {
	switch x := v.(type) {
	case string:
		return r.RedactString(x)
	case []any:
		hits := 0
		for i, elem := range x {
			nv, n := walkRedactJSON(elem, r)
			x[i] = nv
			hits += n
		}
		return x, hits
	case map[string]any:
		hits := 0
		for k, elem := range x {
			nv, n := walkRedactJSON(elem, r)
			x[k] = nv
			hits += n
		}
		return x, hits
	default:
		return v, 0
	}
}
