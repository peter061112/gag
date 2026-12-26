package llm

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

func (c *Client) encodeOpenAIChatRequest(req Request, caps ModelCapabilities) ([]byte, error) {
	payload := map[string]any{
		"model":  req.Model,
		"stream": true,
	}
	if !caps.WireQuirks.OmitStreamOptions {
		payload["stream_options"] = map[string]any{"include_usage": true}
	}
	if req.MaxOutputTokens > 0 {
		payload["max_tokens"] = req.MaxOutputTokens
	}

	// Effort mapping: EffortNone MUST explicitly send reasoning_effort: "none".
	if spec, ok := ResolveEffortSpec(req.Effort, caps); ok {
		if req.Effort == spi.EffortNone {
			payload["reasoning_effort"] = "none"
		} else if spec.ReasoningEffort != "" {
			payload["reasoning_effort"] = spec.ReasoningEffort
		}
	}

	// Sampling parameters: strip when thinking is active and model forbids them.
	if !ShouldStripSamplingParams(req.Effort, caps) {
		if req.Temperature != nil {
			payload["temperature"] = *req.Temperature
		}
		if req.TopP != nil {
			payload["top_p"] = *req.TopP
		}
		if req.TopK != nil {
			payload["top_k"] = *req.TopK
		}
	}

	if req.PromptCacheKey != "" && !caps.WireQuirks.OmitPromptCacheKey {
		payload["prompt_cache_key"] = req.PromptCacheKey
	}
	if req.PromptCacheRetention != "" && !caps.WireQuirks.OmitPromptCacheRetention {
		payload["prompt_cache_retention"] = req.PromptCacheRetention
	}
	if len(req.ResponseSchema) > 0 {
		payload["response_format"] = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "response",
				"schema": req.ResponseSchema,
				"strict": true,
			},
		}
	}

	msgs, err := encodeOpenAIChatMessages(req.SystemBlocks, req.Messages, caps)
	if err != nil {
		return nil, err
	}
	payload["messages"] = msgs

	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			fn := map[string]any{
				"name":       t.Name,
				"parameters": NormalizeToolInput(t.Schema),
			}
			if t.Description != "" {
				fn["description"] = t.Description
			}
			tools = append(tools, map[string]any{
				"type":     "function",
				"function": fn,
			})
		}
		payload["tools"] = tools
	}

	if len(c.cfg.BodyOverrides) > 0 {
		mergeBodyOverrides(payload, c.cfg.BodyOverrides)
	}
	if len(req.BodyOverrides) > 0 {
		mergeBodyOverrides(payload, req.BodyOverrides)
	}

	return json.Marshal(payload)
}

func encodeOpenAIChatMessages(sysBlocks []SystemBlock, messages []Message, caps ModelCapabilities) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(sysBlocks)+len(messages))
	if len(sysBlocks) > 0 {
		parts := make([]string, 0, len(sysBlocks))
		for _, sb := range sysBlocks {
			if sb.Text != "" {
				parts = append(parts, sb.Text)
			}
		}
		if len(parts) > 0 {
			out = append(out, map[string]any{
				"role":    "system",
				"content": strings.Join(parts, "\n\n"),
			})
		}
	}

	for _, msg := range messages {
		if msg.Role == "tool" || hasOnlyToolResults(msg.Content) {
			for _, p := range msg.Content {
				if p.Kind != PartKindToolResult {
					continue
				}
				content := p.ToolResultContent
				if content == "" && len(p.ToolResultParts) > 0 {
					content = joinTextParts(p.ToolResultParts)
				}
				out = append(out, map[string]any{
					"role":         "tool",
					"tool_call_id": p.ToolCallID,
					"content":      content,
				})
			}
			continue
		}

		if msg.Role == "assistant" {
			var textBuf strings.Builder
			var reasoningBuf strings.Builder
			if msg.ReasoningContent != "" {
				reasoningBuf.WriteString(msg.ReasoningContent)
			}
			var toolCalls []map[string]any
			for _, p := range msg.Content {
				switch p.Kind {
				case PartKindText:
					textBuf.WriteString(p.Text)
				case PartKindThinking:
					// OpenAI wire uses reasoning_content, never an invalid "thinking":"" field.
					if p.Thinking != "" {
						reasoningBuf.WriteString(p.Thinking)
					}
				case PartKindToolUse:
					args := NormalizeToolInput(p.ToolInput)
					toolCalls = append(toolCalls, map[string]any{
						"id":   p.ToolCallID,
						"type": "function",
						"function": map[string]any{
							"name":      p.ToolName,
							"arguments": string(args),
						},
					})
				}
			}
			m := map[string]any{
				"role": "assistant",
			}
			if textBuf.Len() > 0 || len(toolCalls) == 0 {
				m["content"] = textBuf.String()
			} else {
				m["content"] = nil
			}
			if len(toolCalls) > 0 {
				m["tool_calls"] = toolCalls
			}
			// Preserve multi-turn reasoning_content (critical for DeepSeek & reasoning models with tool_calls).
			if reasoningBuf.Len() > 0 {
				m["reasoning_content"] = reasoningBuf.String()
			} else if caps.RequireReasoningRoundtripWithTools && len(toolCalls) > 0 {
				m["reasoning_content"] = ""
			}
			out = append(out, m)
			continue
		}

		// User or system message: may contain text, images, PDFs, or interleaved tool_results.
		var multiParts []map[string]any
		var pendingToolMsgs []map[string]any
		hasNonText := false
		for _, p := range msg.Content {
			switch p.Kind {
			case PartKindText:
				multiParts = append(multiParts, map[string]any{
					"type": "text",
					"text": p.Text,
				})
			case PartKindImage:
				hasNonText = true
				mimeType, rawBytes, err := DecodeAndValidateImage(p, caps.MaxImageBytes)
				if err != nil {
					return nil, err
				}
				dataURI := "data:" + mimeType + ";base64," + base64.StdEncoding.EncodeToString(rawBytes)
				multiParts = append(multiParts, map[string]any{
					"type": "image_url",
					"image_url": map[string]any{
						"url": dataURI,
					},
				})
			case PartKindDocument:
				hasNonText = true
				rawBytes, err := DecodeAndValidatePDF(p, caps)
				if err != nil {
					return nil, err
				}
				filename := p.Filename
				if filename == "" {
					filename = "document.pdf"
				}
				dataURI := "data:application/pdf;base64," + base64.StdEncoding.EncodeToString(rawBytes)
				multiParts = append(multiParts, map[string]any{
					"type": "file",
					"file": map[string]any{
						"filename":  filename,
						"file_data": dataURI,
					},
				})
			case PartKindToolResult:
				content := p.ToolResultContent
				if content == "" && len(p.ToolResultParts) > 0 {
					content = joinTextParts(p.ToolResultParts)
				}
				pendingToolMsgs = append(pendingToolMsgs, map[string]any{
					"role":         "tool",
					"tool_call_id": p.ToolCallID,
					"content":      content,
				})
			}
		}

		out = append(out, pendingToolMsgs...)
		if len(multiParts) > 0 {
			if !hasNonText && len(multiParts) == 1 {
				out = append(out, map[string]any{
					"role":    msg.Role,
					"content": multiParts[0]["text"],
				})
			} else {
				out = append(out, map[string]any{
					"role":    msg.Role,
					"content": multiParts,
				})
			}
		}
	}
	return out, nil
}

func (c *Client) encodeOpenAIResponsesRequest(req Request, caps ModelCapabilities) ([]byte, error) {
	payload := map[string]any{
		"model":  req.Model,
		"stream": true,
	}
	if req.MaxOutputTokens > 0 {
		payload["max_output_tokens"] = req.MaxOutputTokens
	}
	if len(req.SystemBlocks) > 0 {
		parts := make([]string, 0, len(req.SystemBlocks))
		for _, sb := range req.SystemBlocks {
			if sb.Text != "" {
				parts = append(parts, sb.Text)
			}
		}
		if len(parts) > 0 {
			payload["instructions"] = strings.Join(parts, "\n\n")
		}
	}

	if spec, ok := ResolveEffortSpec(req.Effort, caps); ok {
		if req.Effort == spi.EffortNone {
			payload["reasoning"] = map[string]any{"effort": "none"}
		} else if spec.ReasoningEffort != "" {
			payload["reasoning"] = map[string]any{"effort": spec.ReasoningEffort}
		}
	}

	if !ShouldStripSamplingParams(req.Effort, caps) {
		if req.Temperature != nil {
			payload["temperature"] = *req.Temperature
		}
		if req.TopP != nil {
			payload["top_p"] = *req.TopP
		}
	}

	if req.PromptCacheKey != "" && !caps.WireQuirks.OmitPromptCacheKey {
		payload["prompt_cache_key"] = req.PromptCacheKey
	}
	if req.PromptCacheRetention != "" && !caps.WireQuirks.OmitPromptCacheRetention {
		payload["prompt_cache_retention"] = req.PromptCacheRetention
	}
	if len(req.ResponseSchema) > 0 {
		payload["text"] = map[string]any{
			"format": map[string]any{
				"type":   "json_schema",
				"name":   "response",
				"schema": req.ResponseSchema,
				"strict": true,
			},
		}
	}

	items, err := encodeResponsesInputItems(req.Messages, caps)
	if err != nil {
		return nil, err
	}
	payload["input"] = items

	var tools []map[string]any
	hasDeferred := false
	for _, t := range req.Tools {
		toolObj := map[string]any{
			"type":       "function",
			"name":       t.Name,
			"parameters": NormalizeToolInput(t.Schema),
		}
		if t.Description != "" {
			toolObj["description"] = t.Description
		}
		if t.DeferLoad {
			toolObj["defer_loading"] = true
			hasDeferred = true
		}
		if t.Namespace != "" {
			toolObj["namespace"] = t.Namespace
		}
		tools = append(tools, toolObj)
	}
	if req.ToolSearch || hasDeferred {
		tools = append(tools, map[string]any{"type": "tool_search"})
	}
	if len(tools) > 0 {
		payload["tools"] = tools
	}

	if len(c.cfg.BodyOverrides) > 0 {
		mergeBodyOverrides(payload, c.cfg.BodyOverrides)
	}
	if len(req.BodyOverrides) > 0 {
		mergeBodyOverrides(payload, req.BodyOverrides)
	}
	return json.Marshal(payload)
}

func encodeResponsesInputItems(messages []Message, caps ModelCapabilities) ([]map[string]any, error) {
	items := make([]map[string]any, 0, len(messages))
	for _, msg := range messages {
		var contentBlocks []map[string]any
		var extraItems []map[string]any

		for _, p := range msg.Content {
			switch p.Kind {
			case PartKindText:
				blockType := "input_text"
				if msg.Role == "assistant" {
					blockType = "output_text"
				}
				contentBlocks = append(contentBlocks, map[string]any{
					"type": blockType,
					"text": p.Text,
				})
			case PartKindThinking:
				if p.Thinking != "" {
					extraItems = append(extraItems, map[string]any{
						"type": "reasoning",
						"summary": []map[string]any{
							{"type": "summary_text", "text": p.Thinking},
						},
					})
				}
			case PartKindImage:
				mimeType, rawBytes, err := DecodeAndValidateImage(p, caps.MaxImageBytes)
				if err != nil {
					return nil, err
				}
				contentBlocks = append(contentBlocks, map[string]any{
					"type":      "input_image",
					"image_url": "data:" + mimeType + ";base64," + base64.StdEncoding.EncodeToString(rawBytes),
				})
			case PartKindDocument:
				rawBytes, err := DecodeAndValidatePDF(p, caps)
				if err != nil {
					return nil, err
				}
				filename := p.Filename
				if filename == "" {
					filename = "document.pdf"
				}
				contentBlocks = append(contentBlocks, map[string]any{
					"type":      "input_file",
					"filename":  filename,
					"file_data": "data:application/pdf;base64," + base64.StdEncoding.EncodeToString(rawBytes),
				})
			case PartKindToolUse:
				extraItems = append(extraItems, map[string]any{
					"type":      "function_call",
					"call_id":   p.ToolCallID,
					"name":      p.ToolName,
					"arguments": string(NormalizeToolInput(p.ToolInput)),
				})
			case PartKindToolResult:
				outStr := p.ToolResultContent
				if outStr == "" && len(p.ToolResultParts) > 0 {
					outStr = joinTextParts(p.ToolResultParts)
				}
				extraItems = append(extraItems, map[string]any{
					"type":    "function_call_output",
					"call_id": p.ToolCallID,
					"output":  outStr,
				})
			}
		}

		if len(contentBlocks) > 0 {
			items = append(items, map[string]any{
				"type":    "message",
				"role":    msg.Role,
				"content": contentBlocks,
			})
		}
		items = append(items, extraItems...)
	}
	return items, nil
}

type activeToolCall struct {
	id      string
	name    string
	argsBuf strings.Builder
	started bool
	done    bool
}

func (c *Client) parseOpenAIChatStream(
	r io.Reader,
	req Request,
	caps ModelCapabilities,
	frozenPricing ModelPricing,
	gwID, upID string,
	firstTokenEmitted *bool,
	emit func(StreamEvent) bool,
) error {
	reader := newSSEReader(r)
	toolCalls := make(map[int]*activeToolCall)
	var toolOrder []int
	var rawFinishReason string
	var textChars, thinkChars, toolCount int
	var sawDone bool

	flushTools := func() {
		for _, idx := range toolOrder {
			tc := toolCalls[idx]
			if tc == nil || tc.done {
				continue
			}
			tc.done = true
			toolCount++
			emit(StreamEvent{
				Kind:              EventToolCallDone,
				Index:             idx,
				ToolCallID:        tc.id,
				ToolName:          tc.name,
				ToolInput:         NormalizeToolInput(json.RawMessage(tc.argsBuf.String())),
				GatewayRequestID:  gwID,
				UpstreamRequestID: upID,
			})
		}
	}

	for {
		frame, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		data := strings.TrimSpace(frame.Data)
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			sawDone = true
			break
		}

		// Handle in-band SSE error frame (event: error or JSON error object).
		if errObj := parseInBandSSEError(frame.Event, data, c.cfg.ProviderName, gwID, upID, *firstTokenEmitted); errObj != nil {
			return errObj
		}

		var chunk struct {
			Choices []struct {
				Index        int     `json:"index"`
				FinishReason *string `json:"finish_reason"`
				Delta        struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					Reasoning        string `json:"reasoning"`
					ToolCalls        []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Type     string `json:"type"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens        int64 `json:"prompt_tokens"`
				CompletionTokens    int64 `json:"completion_tokens"`
				TotalTokens         int64 `json:"total_tokens"`
				PromptTokensDetails *struct {
					CachedTokens *int64 `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
				CompletionTokensDetails *struct {
					ReasoningTokens *int64 `json:"reasoning_tokens"`
				} `json:"completion_tokens_details"`
				CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			return fmt.Errorf("llm: decode openai chat sse chunk: %w", err)
		}

		for _, ch := range chunk.Choices {
			reasoning := ch.Delta.ReasoningContent
			if reasoning == "" {
				reasoning = ch.Delta.Reasoning
			}
			if reasoning != "" {
				thinkChars += len(reasoning)
				if !emit(StreamEvent{
					Kind:              EventThinkDelta,
					Index:             ch.Index,
					Delta:             reasoning,
					GatewayRequestID:  gwID,
					UpstreamRequestID: upID,
				}) {
					return nil
				}
			}
			if ch.Delta.Content != "" {
				textChars += len(ch.Delta.Content)
				if !emit(StreamEvent{
					Kind:              EventContentDelta,
					Index:             ch.Index,
					Delta:             ch.Delta.Content,
					GatewayRequestID:  gwID,
					UpstreamRequestID: upID,
				}) {
					return nil
				}
			}
			for _, tcDelta := range ch.Delta.ToolCalls {
				tc, ok := toolCalls[tcDelta.Index]
				if !ok {
					tc = &activeToolCall{}
					toolCalls[tcDelta.Index] = tc
					toolOrder = append(toolOrder, tcDelta.Index)
				}
				if tcDelta.ID != "" {
					tc.id = tcDelta.ID
				}
				if tcDelta.Function.Name != "" {
					tc.name = tcDelta.Function.Name
				}
				if !tc.started && (tc.id != "" || tc.name != "") {
					tc.started = true
					if !emit(StreamEvent{
						Kind:              EventToolCallStart,
						Index:             tcDelta.Index,
						ToolCallID:        tc.id,
						ToolName:          tc.name,
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					}) {
						return nil
					}
				}
				if tcDelta.Function.Arguments != "" {
					tc.argsBuf.WriteString(tcDelta.Function.Arguments)
					if !emit(StreamEvent{
						Kind:              EventToolCallDelta,
						Index:             tcDelta.Index,
						ToolCallID:        tc.id,
						ToolName:          tc.name,
						Delta:             tcDelta.Function.Arguments,
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					}) {
						return nil
					}
				}
			}
			if ch.FinishReason != nil && *ch.FinishReason != "" {
				rawFinishReason = *ch.FinishReason
			}
		}

		if chunk.Usage != nil {
			var cacheRead, cacheWrite, reasoningTok *int64
			if chunk.Usage.PromptTokensDetails != nil {
				cacheRead = chunk.Usage.PromptTokensDetails.CachedTokens
			}
			cacheWrite = chunk.Usage.CacheCreationInputTokens
			if chunk.Usage.CompletionTokensDetails != nil {
				reasoningTok = chunk.Usage.CompletionTokensDetails.ReasoningTokens
			}
			u := NormalizeOpenAIUsage(
				chunk.Usage.PromptTokens,
				chunk.Usage.CompletionTokens,
				chunk.Usage.TotalTokens,
				cacheRead, cacheWrite, reasoningTok,
				req.StartedAt, frozenPricing, caps.ContextLimit,
			)
			emit(StreamEvent{
				Kind:              EventUsage,
				Usage:             &u,
				GatewayRequestID:  gwID,
				UpstreamRequestID: upID,
			})
		}
	}

	flushTools()

	if !sawDone && rawFinishReason == "" {
		return io.ErrUnexpectedEOF
	}

	stopReason := NormalizeStopReason(rawFinishReason)
	if textChars == 0 && thinkChars == 0 && toolCount == 0 && stopReason != StopReasonContentFilter && stopReason != StopReasonPauseTurn {
		return ErrEmptyResponse
	}

	emit(StreamEvent{
		Kind:              EventDone,
		StopReason:        stopReason,
		RawStopReason:     rawFinishReason,
		GatewayRequestID:  gwID,
		UpstreamRequestID: upID,
	})
	return nil
}

func (c *Client) parseOpenAIResponsesStream(
	r io.Reader,
	req Request,
	caps ModelCapabilities,
	frozenPricing ModelPricing,
	gwID, upID string,
	firstTokenEmitted *bool,
	emit func(StreamEvent) bool,
) error {
	reader := newSSEReader(r)
	toolByItemID := make(map[string]*activeToolCall)
	var toolOrder []*activeToolCall
	var textChars, thinkChars, toolCount int
	var rawStopReason string
	var completed bool

	for {
		frame, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		data := strings.TrimSpace(frame.Data)
		if data == "" || data == "[DONE]" {
			continue
		}
		if errObj := parseInBandSSEError(frame.Event, data, c.cfg.ProviderName, gwID, upID, *firstTokenEmitted); errObj != nil {
			return errObj
		}

		var ev struct {
			Type        string `json:"type"`
			OutputIndex int    `json:"output_index"`
			ItemID      string `json:"item_id"`
			Delta       string `json:"delta"`
			Arguments   string `json:"arguments"`
			Item        *struct {
				ID        string `json:"id"`
				Type      string `json:"type"`
				CallID    string `json:"call_id"`
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
			} `json:"item"`
			Response *struct {
				Status            string `json:"status"`
				IncompleteDetails *struct {
					Reason string `json:"reason"`
				} `json:"incomplete_details"`
				Error *struct {
					Code    string `json:"code"`
					Type    string `json:"type"`
					Message string `json:"message"`
				} `json:"error"`
				Usage *struct {
					InputTokens        int64 `json:"input_tokens"`
					OutputTokens       int64 `json:"output_tokens"`
					TotalTokens        int64 `json:"total_tokens"`
					InputTokensDetails *struct {
						CachedTokens *int64 `json:"cached_tokens"`
					} `json:"input_tokens_details"`
					OutputTokensDetails *struct {
						ReasoningTokens *int64 `json:"reasoning_tokens"`
					} `json:"output_tokens_details"`
				} `json:"usage"`
			} `json:"response"`
		}
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			return fmt.Errorf("llm: decode openai responses sse chunk: %w", err)
		}
		evType := ev.Type
		if evType == "" {
			evType = frame.Event
		}

		switch evType {
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
			if ev.Delta != "" {
				thinkChars += len(ev.Delta)
				if !emit(StreamEvent{
					Kind:              EventThinkDelta,
					Index:             ev.OutputIndex,
					Delta:             ev.Delta,
					GatewayRequestID:  gwID,
					UpstreamRequestID: upID,
				}) {
					return nil
				}
			}
		case "response.output_text.delta":
			if ev.Delta != "" {
				textChars += len(ev.Delta)
				if !emit(StreamEvent{
					Kind:              EventContentDelta,
					Index:             ev.OutputIndex,
					Delta:             ev.Delta,
					GatewayRequestID:  gwID,
					UpstreamRequestID: upID,
				}) {
					return nil
				}
			}
		case "response.output_item.added":
			if ev.Item != nil && ev.Item.Type == "function_call" {
				key := ev.Item.ID
				if key == "" {
					key = ev.Item.CallID
				}
				tc := &activeToolCall{
					id:      ev.Item.CallID,
					name:    ev.Item.Name,
					started: true,
				}
				if tc.id == "" {
					tc.id = key
				}
				toolByItemID[key] = tc
				toolOrder = append(toolOrder, tc)
				if !emit(StreamEvent{
					Kind:              EventToolCallStart,
					Index:             ev.OutputIndex,
					ToolCallID:        tc.id,
					ToolName:          tc.name,
					GatewayRequestID:  gwID,
					UpstreamRequestID: upID,
				}) {
					return nil
				}
			}
		case "response.function_call_arguments.delta":
			tc := toolByItemID[ev.ItemID]
			if tc == nil {
				tc = &activeToolCall{id: ev.ItemID, started: true}
				toolByItemID[ev.ItemID] = tc
				toolOrder = append(toolOrder, tc)
			}
			if ev.Delta != "" {
				tc.argsBuf.WriteString(ev.Delta)
				if !emit(StreamEvent{
					Kind:              EventToolCallDelta,
					Index:             ev.OutputIndex,
					ToolCallID:        tc.id,
					ToolName:          tc.name,
					Delta:             ev.Delta,
					GatewayRequestID:  gwID,
					UpstreamRequestID: upID,
				}) {
					return nil
				}
			}
		case "response.function_call_arguments.done":
			tc := toolByItemID[ev.ItemID]
			if tc != nil && !tc.done {
				tc.done = true
				toolCount++
				args := ev.Arguments
				if args == "" {
					args = tc.argsBuf.String()
				}
				emit(StreamEvent{
					Kind:              EventToolCallDone,
					Index:             ev.OutputIndex,
					ToolCallID:        tc.id,
					ToolName:          tc.name,
					ToolInput:         NormalizeToolInput(json.RawMessage(args)),
					GatewayRequestID:  gwID,
					UpstreamRequestID: upID,
				})
			}
		case "response.output_item.done":
			if ev.Item != nil && ev.Item.Type == "function_call" {
				key := ev.Item.ID
				if key == "" {
					key = ev.Item.CallID
				}
				tc := toolByItemID[key]
				if tc == nil {
					tc = &activeToolCall{id: ev.Item.CallID, name: ev.Item.Name}
					toolByItemID[key] = tc
				}
				if !tc.done {
					tc.done = true
					toolCount++
					args := ev.Item.Arguments
					if args == "" {
						args = tc.argsBuf.String()
					}
					emit(StreamEvent{
						Kind:              EventToolCallDone,
						Index:             ev.OutputIndex,
						ToolCallID:        tc.id,
						ToolName:          tc.name,
						ToolInput:         NormalizeToolInput(json.RawMessage(args)),
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					})
				}
			}
		case "response.failed":
			errType := "server_error"
			errMsg := "response failed"
			if ev.Response != nil && ev.Response.Error != nil {
				if ev.Response.Error.Type != "" {
					errType = ev.Response.Error.Type
				} else if ev.Response.Error.Code != "" {
					errType = ev.Response.Error.Code
				}
				if ev.Response.Error.Message != "" {
					errMsg = ev.Response.Error.Message
				}
			}
			return &UpstreamError{
				StatusCode:        200,
				Provider:          c.cfg.ProviderName,
				ErrorType:         errType,
				Message:           errMsg,
				InBandSSE:         true,
				AfterFirstToken:   *firstTokenEmitted,
				Retryable:         !*firstTokenEmitted && IsRetryableInBandErrorType(errType),
				FaultLayer:        telemetry.UpstreamLayerUpstream,
				GatewayRequestID:  gwID,
				UpstreamRequestID: upID,
			}
		case "response.completed", "response.incomplete":
			completed = true
			if ev.Response != nil {
				if ev.Response.IncompleteDetails != nil && ev.Response.IncompleteDetails.Reason != "" {
					rawStopReason = ev.Response.IncompleteDetails.Reason
				} else if toolCount > 0 {
					rawStopReason = "tool_calls"
				} else {
					rawStopReason = ev.Response.Status
				}
				if ev.Response.Usage != nil {
					var cacheRead, reasoningTok *int64
					if ev.Response.Usage.InputTokensDetails != nil {
						cacheRead = ev.Response.Usage.InputTokensDetails.CachedTokens
					}
					if ev.Response.Usage.OutputTokensDetails != nil {
						reasoningTok = ev.Response.Usage.OutputTokensDetails.ReasoningTokens
					}
					u := NormalizeOpenAIUsage(
						ev.Response.Usage.InputTokens,
						ev.Response.Usage.OutputTokens,
						ev.Response.Usage.TotalTokens,
						cacheRead, nil, reasoningTok,
						req.StartedAt, frozenPricing, caps.ContextLimit,
					)
					emit(StreamEvent{
						Kind:              EventUsage,
						Usage:             &u,
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					})
				}
			}
		}
	}

	// Flush any unclosed tool calls.
	for i, tc := range toolOrder {
		if tc != nil && !tc.done {
			tc.done = true
			toolCount++
			emit(StreamEvent{
				Kind:              EventToolCallDone,
				Index:             i,
				ToolCallID:        tc.id,
				ToolName:          tc.name,
				ToolInput:         NormalizeToolInput(json.RawMessage(tc.argsBuf.String())),
				GatewayRequestID:  gwID,
				UpstreamRequestID: upID,
			})
		}
	}

	if !completed {
		return io.ErrUnexpectedEOF
	}

	stopReason := NormalizeStopReason(rawStopReason)
	if toolCount > 0 && stopReason == StopReasonEndTurn {
		stopReason = StopReasonToolUse
	}
	if textChars == 0 && thinkChars == 0 && toolCount == 0 && stopReason != StopReasonContentFilter && stopReason != StopReasonPauseTurn {
		return ErrEmptyResponse
	}
	emit(StreamEvent{
		Kind:              EventDone,
		StopReason:        stopReason,
		RawStopReason:     rawStopReason,
		GatewayRequestID:  gwID,
		UpstreamRequestID: upID,
	})
	return nil
}

func parseInBandSSEError(eventName, data, provider, gwID, upID string, afterFirstToken bool) *UpstreamError {
	var parsed struct {
		Type  string `json:"type"`
		Error *struct {
			Type    string `json:"type"`
			Code    any    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(data), &parsed); err != nil {
		if eventName == "error" {
			return &UpstreamError{
				StatusCode:        200,
				Provider:          provider,
				ErrorType:         "stream_error",
				Message:           data,
				InBandSSE:         true,
				AfterFirstToken:   afterFirstToken,
				Retryable:         false,
				FaultLayer:        telemetry.UpstreamLayerUpstream,
				GatewayRequestID:  gwID,
				UpstreamRequestID: upID,
			}
		}
		return nil
	}
	if eventName != "error" && parsed.Type != "error" && parsed.Error == nil {
		return nil
	}
	errType := "stream_error"
	errMsg := "in-band SSE error"
	if parsed.Error != nil {
		if parsed.Error.Type != "" {
			errType = parsed.Error.Type
		} else if parsed.Error.Code != nil {
			errType = fmt.Sprint(parsed.Error.Code)
		}
		if parsed.Error.Message != "" {
			errMsg = parsed.Error.Message
		}
	}
	return &UpstreamError{
		StatusCode:        200,
		Provider:          provider,
		ErrorType:         errType,
		Message:           errMsg,
		InBandSSE:         true,
		AfterFirstToken:   afterFirstToken,
		Retryable:         !afterFirstToken && IsRetryableInBandErrorType(errType),
		FaultLayer:        telemetry.UpstreamLayerUpstream,
		GatewayRequestID:  gwID,
		UpstreamRequestID: upID,
	}
}

func hasOnlyToolResults(parts []ContentPart) bool {
	if len(parts) == 0 {
		return false
	}
	for _, p := range parts {
		if p.Kind != PartKindToolResult {
			return false
		}
	}
	return true
}

func joinTextParts(parts []ContentPart) string {
	var b strings.Builder
	for _, p := range parts {
		if p.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(p.Text)
		}
	}
	return b.String()
}
