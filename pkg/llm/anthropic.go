package llm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// anthropicThinkingBlock intentionally omits omitempty on Thinking so empty
// thinking text always serializes as `"thinking":""` (preventing HTTP 422 on
// DeepSeek Anthropic-compatible endpoints per FUN-105 §2.2.1).
type anthropicThinkingBlock struct {
	Type      string `json:"type"`
	Thinking  string `json:"thinking"`
	Signature string `json:"signature,omitempty"`
}

func (c *Client) encodeAnthropicRequest(req Request, caps ModelCapabilities, streaming bool) ([]byte, error) {
	payload := map[string]any{
		"model": req.Model,
	}
	if streaming {
		payload["stream"] = true
		maxTokens := req.MaxOutputTokens
		if maxTokens <= 0 {
			if caps.MaxOutput > 0 {
				maxTokens = caps.MaxOutput
			} else {
				maxTokens = 4096
			}
		}
		payload["max_tokens"] = maxTokens
	}

	if len(req.SystemBlocks) > 0 {
		sysArr := make([]map[string]any, 0, len(req.SystemBlocks))
		for _, sb := range req.SystemBlocks {
			blk := map[string]any{
				"type": "text",
				"text": sb.Text,
			}
			if sb.CacheControl != nil {
				blk["cache_control"] = encodeCacheControl(sb.CacheControl)
			}
			sysArr = append(sysArr, blk)
		}
		payload["system"] = sysArr
	}

	// Effort mapping: EffortNone MUST explicitly send thinking: {"type": "disabled"}.
	if spec, ok := ResolveEffortSpec(req.Effort, caps); ok {
		if req.Effort == spi.EffortNone || spec.ThinkingType == "disabled" {
			payload["thinking"] = map[string]any{"type": "disabled"}
		} else {
			thinkingObj := map[string]any{"type": spec.ThinkingType}
			if spec.ThinkingType == "" {
				thinkingObj["type"] = "enabled"
			}
			if thinkingObj["type"] == "enabled" && spec.BudgetTokens > 0 {
				thinkingObj["budget_tokens"] = spec.BudgetTokens
			}
			payload["thinking"] = thinkingObj
			if spec.AnthropicEffort != "" {
				payload["output_config"] = map[string]any{"effort": spec.AnthropicEffort}
			}
		}
	}

	// Sampling parameters: strip temperature, top_p, top_k when thinking is active & flagged.
	if streaming && !ShouldStripSamplingParams(req.Effort, caps) {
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

	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			toolObj := map[string]any{
				"name":         t.Name,
				"input_schema": NormalizeToolInput(t.Schema),
			}
			if t.Description != "" {
				toolObj["description"] = t.Description
			}
			if t.DeferLoad {
				toolObj["defer_loading"] = true
			}
			if t.CacheControl != nil {
				toolObj["cache_control"] = encodeCacheControl(t.CacheControl)
			}
			tools = append(tools, toolObj)
		}
		payload["tools"] = tools
	}

	msgs, err := encodeAnthropicMessages(req.Messages, caps)
	if err != nil {
		return nil, err
	}
	payload["messages"] = msgs

	if len(c.cfg.BodyOverrides) > 0 {
		mergeBodyOverrides(payload, c.cfg.BodyOverrides)
	}
	if len(req.BodyOverrides) > 0 {
		mergeBodyOverrides(payload, req.BodyOverrides)
	}

	return json.Marshal(payload)
}

func encodeCacheControl(cc *CacheControl) map[string]any {
	m := map[string]any{"type": cc.Type}
	if cc.TTL != "" {
		m["ttl"] = cc.TTL
	}
	return m
}

func encodeAnthropicMessages(messages []Message, caps ModelCapabilities) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(messages))
	for _, msg := range messages {
		role := msg.Role
		if role == "tool" {
			role = "user"
		}
		blocks := make([]any, 0, len(msg.Content))
		for _, p := range msg.Content {
			blk, err := encodeAnthropicPart(p, msg.ThinkingSignature, caps)
			if err != nil {
				return nil, err
			}
			if blk != nil {
				blocks = append(blocks, blk)
			}
		}
		// Attach message-level cache_control to the last content block if set.
		if msg.CacheControl != nil && len(blocks) > 0 {
			if lastMap, ok := blocks[len(blocks)-1].(map[string]any); ok {
				if _, exists := lastMap["cache_control"]; !exists {
					lastMap["cache_control"] = encodeCacheControl(msg.CacheControl)
				}
			}
		}
		out = append(out, map[string]any{
			"role":    role,
			"content": blocks,
		})
	}
	return out, nil
}

func encodeAnthropicPart(p ContentPart, fallbackSig string, caps ModelCapabilities) (any, error) {
	switch p.Kind {
	case PartKindText:
		m := map[string]any{
			"type": "text",
			"text": p.Text,
		}
		if p.CacheControl != nil {
			m["cache_control"] = encodeCacheControl(p.CacheControl)
		}
		return m, nil

	case PartKindThinking:
		sig := p.ThinkingSignature
		if sig == "" {
			sig = fallbackSig
		}
		// Struct without omitempty on Thinking guarantees `"thinking":""` even when empty!
		return anthropicThinkingBlock{
			Type:      "thinking",
			Thinking:  p.Thinking,
			Signature: sig,
		}, nil

	case PartKindImage:
		mimeType, rawBytes, err := DecodeAndValidateImage(p, caps.MaxImageBytes)
		if err != nil {
			return nil, err
		}
		m := map[string]any{
			"type": "image",
			"source": map[string]any{
				"type":       "base64",
				"media_type": mimeType,
				"data":       base64.StdEncoding.EncodeToString(rawBytes),
			},
		}
		if p.CacheControl != nil {
			m["cache_control"] = encodeCacheControl(p.CacheControl)
		}
		return m, nil

	case PartKindDocument:
		rawBytes, err := DecodeAndValidatePDF(p, caps)
		if err != nil {
			return nil, err
		}
		m := map[string]any{
			"type": "document",
			"source": map[string]any{
				"type":       "base64",
				"media_type": "application/pdf",
				"data":       base64.StdEncoding.EncodeToString(rawBytes),
			},
		}
		if p.CacheControl != nil {
			m["cache_control"] = encodeCacheControl(p.CacheControl)
		}
		return m, nil

	case PartKindToolUse:
		m := map[string]any{
			"type":  "tool_use",
			"id":    p.ToolCallID,
			"name":  p.ToolName,
			"input": NormalizeToolInput(p.ToolInput),
		}
		if p.CacheControl != nil {
			m["cache_control"] = encodeCacheControl(p.CacheControl)
		}
		return m, nil

	case PartKindToolResult:
		m := map[string]any{
			"type":        "tool_result",
			"tool_use_id": p.ToolCallID,
		}
		if p.IsError {
			m["is_error"] = true
		}
		if len(p.ToolResultParts) > 0 {
			subBlocks := make([]any, 0, len(p.ToolResultParts))
			for _, sub := range p.ToolResultParts {
				sb, err := encodeAnthropicPart(sub, "", caps)
				if err != nil {
					return nil, err
				}
				if sb != nil {
					subBlocks = append(subBlocks, sb)
				}
			}
			m["content"] = subBlocks
		} else {
			m["content"] = p.ToolResultContent
		}
		if p.CacheControl != nil {
			m["cache_control"] = encodeCacheControl(p.CacheControl)
		}
		return m, nil

	case PartKindToolReference:
		return map[string]any{
			"type":      "tool_reference",
			"tool_name": p.ToolRefName,
		}, nil

	default:
		return nil, nil
	}
}

func (c *Client) parseAnthropicStream(
	r io.Reader,
	req Request,
	caps ModelCapabilities,
	frozenPricing ModelPricing,
	gwID, upID string,
	firstTokenEmitted *bool,
	emit func(StreamEvent) bool,
) error {
	reader := newSSEReader(r)

	type blockState struct {
		blockType string
		toolID    string
		toolName  string
		argsBuf   strings.Builder
	}
	blocks := make(map[int]*blockState)

	var (
		rawInputTokens int64
		outputTokens   int64
		cacheRead      *int64
		cacheCreation  *int64
		hasUsage       bool
		rawStopReason  string
		sawMessageStop bool
		textChars      int
		thinkChars     int
		toolCount      int
	)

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

		if errObj := parseInBandSSEError(frame.Event, data, c.cfg.ProviderName, gwID, upID, *firstTokenEmitted); errObj != nil {
			return errObj
		}

		var ev struct {
			Type    string `json:"type"`
			Index   int    `json:"index"`
			Message *struct {
				Usage *struct {
					InputTokens              int64  `json:"input_tokens"`
					OutputTokens             int64  `json:"output_tokens"`
					CacheReadInputTokens     *int64 `json:"cache_read_input_tokens"`
					CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
				} `json:"usage"`
			} `json:"message"`
			ContentBlock *struct {
				Type      string          `json:"type"`
				Text      string          `json:"text"`
				Thinking  string          `json:"thinking"`
				Signature string          `json:"signature"`
				ID        string          `json:"id"`
				Name      string          `json:"name"`
				Input     json.RawMessage `json:"input"`
			} `json:"content_block"`
			Delta *struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				Thinking    string `json:"thinking"`
				Signature   string `json:"signature"`
				PartialJSON string `json:"partial_json"`
				StopReason  string `json:"stop_reason"`
			} `json:"delta"`
			Usage *struct {
				InputTokens              *int64 `json:"input_tokens"`
				OutputTokens             *int64 `json:"output_tokens"`
				CacheReadInputTokens     *int64 `json:"cache_read_input_tokens"`
				CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			return fmt.Errorf("llm: decode anthropic sse event: %w", err)
		}
		evType := ev.Type
		if evType == "" {
			evType = frame.Event
		}

		switch evType {
		case "ping":
			continue

		case "message_start":
			if ev.Message != nil && ev.Message.Usage != nil {
				hasUsage = true
				rawInputTokens = ev.Message.Usage.InputTokens
				outputTokens = ev.Message.Usage.OutputTokens
				if ev.Message.Usage.CacheReadInputTokens != nil {
					v := *ev.Message.Usage.CacheReadInputTokens
					cacheRead = &v
				}
				if ev.Message.Usage.CacheCreationInputTokens != nil {
					v := *ev.Message.Usage.CacheCreationInputTokens
					cacheCreation = &v
				}
			}

		case "content_block_start":
			if ev.ContentBlock == nil {
				continue
			}
			st := &blockState{blockType: ev.ContentBlock.Type}
			blocks[ev.Index] = st
			switch ev.ContentBlock.Type {
			case "thinking":
				if ev.ContentBlock.Thinking != "" || ev.ContentBlock.Signature != "" {
					thinkChars += len(ev.ContentBlock.Thinking)
					if !emit(StreamEvent{
						Kind:              EventThinkDelta,
						Index:             ev.Index,
						Delta:             ev.ContentBlock.Thinking,
						Signature:         ev.ContentBlock.Signature,
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					}) {
						return nil
					}
				}
			case "text":
				if ev.ContentBlock.Text != "" {
					textChars += len(ev.ContentBlock.Text)
					if !emit(StreamEvent{
						Kind:              EventContentDelta,
						Index:             ev.Index,
						Delta:             ev.ContentBlock.Text,
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					}) {
						return nil
					}
				}
			case "tool_use":
				st.toolID = ev.ContentBlock.ID
				st.toolName = ev.ContentBlock.Name
				if len(ev.ContentBlock.Input) > 0 && string(trimSpaceBytes(ev.ContentBlock.Input)) != "{}" {
					st.argsBuf.Write(ev.ContentBlock.Input)
				}
				if !emit(StreamEvent{
					Kind:              EventToolCallStart,
					Index:             ev.Index,
					ToolCallID:        st.toolID,
					ToolName:          st.toolName,
					GatewayRequestID:  gwID,
					UpstreamRequestID: upID,
				}) {
					return nil
				}
			}

		case "content_block_delta":
			if ev.Delta == nil {
				continue
			}
			switch ev.Delta.Type {
			case "thinking_delta":
				if ev.Delta.Thinking != "" {
					thinkChars += len(ev.Delta.Thinking)
					if !emit(StreamEvent{
						Kind:              EventThinkDelta,
						Index:             ev.Index,
						Delta:             ev.Delta.Thinking,
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					}) {
						return nil
					}
				}
			case "signature_delta":
				if ev.Delta.Signature != "" {
					if !emit(StreamEvent{
						Kind:              EventThinkDelta,
						Index:             ev.Index,
						Signature:         ev.Delta.Signature,
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					}) {
						return nil
					}
				}
			case "text_delta":
				if ev.Delta.Text != "" {
					textChars += len(ev.Delta.Text)
					if !emit(StreamEvent{
						Kind:              EventContentDelta,
						Index:             ev.Index,
						Delta:             ev.Delta.Text,
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					}) {
						return nil
					}
				}
			case "input_json_delta":
				st := blocks[ev.Index]
				var id, name string
				if st != nil {
					st.argsBuf.WriteString(ev.Delta.PartialJSON)
					id = st.toolID
					name = st.toolName
				}
				if ev.Delta.PartialJSON != "" {
					if !emit(StreamEvent{
						Kind:              EventToolCallDelta,
						Index:             ev.Index,
						ToolCallID:        id,
						ToolName:          name,
						Delta:             ev.Delta.PartialJSON,
						GatewayRequestID:  gwID,
						UpstreamRequestID: upID,
					}) {
						return nil
					}
				}
			}

		case "content_block_stop":
			st := blocks[ev.Index]
			if st != nil && st.blockType == "tool_use" {
				toolCount++
				emit(StreamEvent{
					Kind:              EventToolCallDone,
					Index:             ev.Index,
					ToolCallID:        st.toolID,
					ToolName:          st.toolName,
					ToolInput:         NormalizeToolInput(json.RawMessage(st.argsBuf.String())),
					GatewayRequestID:  gwID,
					UpstreamRequestID: upID,
				})
			}

		case "message_delta":
			if ev.Delta != nil && ev.Delta.StopReason != "" {
				rawStopReason = ev.Delta.StopReason
			}
			if ev.Usage != nil {
				hasUsage = true
				if ev.Usage.InputTokens != nil {
					rawInputTokens = *ev.Usage.InputTokens
				}
				if ev.Usage.OutputTokens != nil {
					outputTokens = *ev.Usage.OutputTokens
				}
				if ev.Usage.CacheReadInputTokens != nil {
					v := *ev.Usage.CacheReadInputTokens
					cacheRead = &v
				}
				if ev.Usage.CacheCreationInputTokens != nil {
					v := *ev.Usage.CacheCreationInputTokens
					cacheCreation = &v
				}
			}

		case "message_stop":
			sawMessageStop = true
		}
	}

	if !sawMessageStop {
		return io.ErrUnexpectedEOF
	}

	if hasUsage {
		u := NormalizeAnthropicUsage(
			rawInputTokens, outputTokens,
			cacheRead, cacheCreation,
			req.StartedAt, frozenPricing, caps.ContextLimit,
		)
		emit(StreamEvent{
			Kind:              EventUsage,
			Usage:             &u,
			GatewayRequestID:  gwID,
			UpstreamRequestID: upID,
		})
	}

	stopReason := NormalizeStopReason(rawStopReason)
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

func (c *Client) countAnthropicTokens(ctx context.Context, req Request, caps ModelCapabilities) (int64, error) {
	// Fast path if we already learned this endpoint/model returns 404/501.
	if _, unsupported := c.countTokensUnsupported.Load(req.Model); unsupported {
		return EstimateTokens(req, caps.TokenizerFamily), nil
	}

	bodyBytes, err := c.encodeAnthropicRequest(req, caps, false)
	if err != nil {
		return 0, err
	}

	spanCtx, span := c.tracer.Start(ctx, "llm.count_tokens",
		telemetry.StringAttr("llm.provider", c.cfg.ProviderName),
		telemetry.StringAttr("llm.model", req.Model),
	)
	defer span.End()

	httpReq, err := c.newHTTPRequest(spanCtx, http.MethodPost, "/v1/messages/count_tokens", req.Model, bodyBytes, req.ExtraHeaders)
	if err != nil {
		return 0, err
	}
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		span.RecordError(err)
		return 0, err
	}
	defer resp.Body.Close()

	telemetry.BackfillGatewayRequestIDs(span, resp.Header)

	// Non-fatal graceful fallback on HTTP 404 or 501 (FUN-105 §2.1.3).
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		c.countTokensUnsupported.Store(req.Model, true)
		estimated := EstimateTokens(req, caps.TokenizerFamily)
		if c.cfg.DriverMetrics != nil && c.cfg.DriverMetrics.CountTokensFallbackTotal != nil {
			c.cfg.DriverMetrics.CountTokensFallbackTotal.Inc(c.cfg.ProviderName, strconv.Itoa(resp.StatusCode))
		}
		if c.cfg.OnCountTokensFallback != nil {
			c.cfg.OnCountTokensFallback(req.Model, resp.StatusCode, estimated)
		}
		return estimated, nil
	}

	gwID := strings.TrimSpace(resp.Header.Get("X-Oneapi-Request-Id"))
	upID := strings.TrimSpace(resp.Header.Get("X-Request-Id"))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		uerr := c.parseHTTPError(resp, gwID, upID)
		span.RecordError(uerr)
		return 0, uerr
	}

	var parsed struct {
		InputTokens int64 `json:"input_tokens"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&parsed); err != nil {
		return 0, fmt.Errorf("llm: decode count_tokens response: %w", err)
	}
	return parsed.InputTokens, nil
}
