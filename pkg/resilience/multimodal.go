package resilience

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
)

// DefaultMaxAttachmentBytes is the default single multimodal attachment ceiling (10 MiB).
const DefaultMaxAttachmentBytes = 10 * 1024 * 1024

// ContentPartType classifies a multimodal tool result block.
type ContentPartType string

const (
	ContentPartText     ContentPartType = "text"
	ContentPartImage    ContentPartType = "image"
	ContentPartDocument ContentPartType = "document"
)

// ContentPart represents a single unified text, image, or PDF document block returned by a tool or MCP server.
type ContentPart struct {
	Type     ContentPartType `json:"type"`
	Text     string          `json:"text,omitempty"`
	MimeType string          `json:"mime_type,omitempty"`
	Data     []byte          `json:"data,omitempty"`
	Filename string          `json:"filename,omitempty"`
	Width    int             `json:"width,omitempty"`
	Height   int             `json:"height,omitempty"`
	Pages    int             `json:"pages,omitempty"`
	Summary  string          `json:"summary,omitempty"`
	Path     string          `json:"path,omitempty"`
}

// ProviderProtocol identifies the upstream LLM wire format for multimodal tool result adaptation.
type ProviderProtocol string

const (
	ProtocolAnthropic       ProviderProtocol = "anthropic"
	ProtocolOpenAIResponses ProviderProtocol = "openai_responses"
	ProtocolOpenAIChat      ProviderProtocol = "openai_chat"
)

// ModelCapabilities declares the input modalities supported by the active upstream model.
type ModelCapabilities struct {
	SupportsVision bool
	SupportsPDF    bool
}

// ToolResultInput is the protocol-neutral multimodal tool output passed into FormatToolResultForProvider.
type ToolResultInput struct {
	ToolCallID string
	ToolName   string
	Text       string
	Parts      []ContentPart
	IsError    bool
}

// MultimodalOptions configures validation limits, degradation spill storage, and metrics.
type MultimodalOptions struct {
	MaxAttachmentBytes int
	Spill              *SpillManager
	Metrics            *Metrics
}

// FormattedProviderResult contains wire-ready messages/items for the target provider protocol.
type FormattedProviderResult struct {
	Protocol     ProviderProtocol
	Degraded     bool
	Messages     []map[string]any
	ArtifactRefs []SpillArtifactRef
}

// DetectMediaMIME inspects real magic bytes (PNG, JPEG, GIF, WebP, PDF) and rejects unknown/corrupt bytes.
func DetectMediaMIME(data []byte) (string, error) {
	if len(data) < 4 {
		return "", fmt.Errorf("%w: payload too short (%d bytes)", ErrInvalidMedia, len(data))
	}
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "image/png", nil
	case len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
		return "image/jpeg", nil
	case len(data) >= 6 && (bytes.Equal(data[:6], []byte("GIF87a")) || bytes.Equal(data[:6], []byte("GIF89a"))):
		return "image/gif", nil
	case len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return "image/webp", nil
	case len(data) >= 5 && bytes.Equal(data[:5], []byte("%PDF-")):
		return "application/pdf", nil
	default:
		return "", fmt.Errorf("%w: unrecognized file header magic bytes", ErrInvalidMedia)
	}
}

// ValidateContentPart validates magic bytes, declared-vs-detected MIME agreement, and attachment size ceiling.
func ValidateContentPart(part ContentPart, maxBytes int) (string, error) {
	if part.Type == ContentPartText {
		return "text/plain", nil
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAttachmentBytes
	}
	if len(part.Data) == 0 {
		return "", fmt.Errorf("%w: empty binary media payload", ErrInvalidMedia)
	}
	if len(part.Data) > maxBytes {
		return "", fmt.Errorf("%w: %d bytes > limit %d", ErrAttachmentTooLarge, len(part.Data), maxBytes)
	}
	detected, err := DetectMediaMIME(part.Data)
	if err != nil {
		return "", err
	}
	if part.Type == ContentPartImage && !strings.HasPrefix(detected, "image/") {
		return "", fmt.Errorf("%w: image part contains non-image magic %q", ErrInvalidMedia, detected)
	}
	if part.Type == ContentPartDocument && detected != "application/pdf" {
		return "", fmt.Errorf("%w: document part expects application/pdf, detected %q", ErrInvalidMedia, detected)
	}
	if declared := strings.ToLower(strings.TrimSpace(part.MimeType)); declared != "" && declared != detected {
		return "", fmt.Errorf("%w: declared mime %q disagrees with detected %q", ErrInvalidMedia, declared, detected)
	}
	return detected, nil
}

// AdaptMCPImageContent decodes and validates an MCP ImageContent base64 payload into a unified ContentPart.
func AdaptMCPImageContent(mimeType, b64Data string, maxBytes int) (ContentPart, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Data))
	if err != nil {
		return ContentPart{}, fmt.Errorf("%w: invalid base64: %v", ErrInvalidMedia, err)
	}
	part := ContentPart{
		Type:     ContentPartImage,
		MimeType: strings.ToLower(strings.TrimSpace(mimeType)),
		Data:     raw,
	}
	detected, err := ValidateContentPart(part, maxBytes)
	if err != nil {
		return ContentPart{}, err
	}
	part.MimeType = detected
	return part, nil
}

// FormatToolResultForProvider adapts a single multimodal tool result to Anthropic Messages,
// OpenAI Responses, or OpenAI Chat Completions wire payloads, automatically degrading unsupported
// media modalities to descriptive text summaries + artifact_ref (zero HTTP 400).
func FormatToolResultForProvider(
	protocol ProviderProtocol,
	in ToolResultInput,
	caps ModelCapabilities,
	opts MultimodalOptions,
) (FormattedProviderResult, error) {
	if protocol == ProtocolOpenAIChat {
		return FormatToolBatchForOpenAIChat([]ToolResultInput{in}, caps, opts)
	}

	maxBytes := opts.MaxAttachmentBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAttachmentBytes
	}

	switch protocol {
	case ProtocolAnthropic:
		return formatAnthropic(in, caps, opts, maxBytes)
	case ProtocolOpenAIResponses:
		return formatOpenAIResponses(in, caps, opts, maxBytes)
	default:
		return FormattedProviderResult{}, fmt.Errorf("resilience: unsupported provider protocol %q", protocol)
	}
}

func formatAnthropic(in ToolResultInput, caps ModelCapabilities, opts MultimodalOptions, maxBytes int) (FormattedProviderResult, error) {
	blocks := make([]map[string]any, 0, len(in.Parts)+1)
	var refs []SpillArtifactRef
	degraded := false

	if in.Text != "" {
		blocks = append(blocks, map[string]any{
			"type": "text",
			"text": in.Text,
		})
	}

	for idx, part := range in.Parts {
		if part.Type == ContentPartText {
			if part.Text != "" {
				blocks = append(blocks, map[string]any{
					"type": "text",
					"text": part.Text,
				})
			}
			continue
		}
		mimeType, err := ValidateContentPart(part, maxBytes)
		if err != nil {
			return FormattedProviderResult{}, err
		}

		supported := (part.Type == ContentPartImage && caps.SupportsVision) ||
			(part.Type == ContentPartDocument && caps.SupportsPDF)
		if !supported {
			degraded = true
			desc, ref, err := degradeMediaPart(in.ToolCallID, in.ToolName, idx, part, mimeType, opts.Spill)
			if err != nil {
				return FormattedProviderResult{}, err
			}
			if ref != nil {
				refs = append(refs, *ref)
			}
			blocks = append(blocks, map[string]any{
				"type": "text",
				"text": desc,
			})
			continue
		}

		b64 := base64.StdEncoding.EncodeToString(part.Data)
		blockType := "image"
		if part.Type == ContentPartDocument {
			blockType = "document"
		}
		blocks = append(blocks, map[string]any{
			"type": blockType,
			"source": map[string]any{
				"type":       "base64",
				"media_type": mimeType,
				"data":       b64,
			},
		})
	}

	if len(blocks) == 0 {
		blocks = append(blocks, map[string]any{"type": "text", "text": ""})
	}

	msg := map[string]any{
		"type":        "tool_result",
		"tool_use_id": in.ToolCallID,
		"is_error":    in.IsError,
		"content":     blocks,
	}
	recordBridgeMetric(opts.Metrics, ProtocolAnthropic, degraded, false)
	return FormattedProviderResult{
		Protocol:     ProtocolAnthropic,
		Degraded:     degraded,
		Messages:     []map[string]any{msg},
		ArtifactRefs: refs,
	}, nil
}

func formatOpenAIResponses(in ToolResultInput, caps ModelCapabilities, opts MultimodalOptions, maxBytes int) (FormattedProviderResult, error) {
	items := make([]map[string]any, 0, len(in.Parts)+1)
	var refs []SpillArtifactRef
	degraded := false

	if in.Text != "" {
		items = append(items, map[string]any{
			"type": "input_text",
			"text": in.Text,
		})
	}

	for idx, part := range in.Parts {
		if part.Type == ContentPartText {
			if part.Text != "" {
				items = append(items, map[string]any{
					"type": "input_text",
					"text": part.Text,
				})
			}
			continue
		}
		mimeType, err := ValidateContentPart(part, maxBytes)
		if err != nil {
			return FormattedProviderResult{}, err
		}

		supported := (part.Type == ContentPartImage && caps.SupportsVision) ||
			(part.Type == ContentPartDocument && caps.SupportsPDF)
		if !supported {
			degraded = true
			desc, ref, err := degradeMediaPart(in.ToolCallID, in.ToolName, idx, part, mimeType, opts.Spill)
			if err != nil {
				return FormattedProviderResult{}, err
			}
			if ref != nil {
				refs = append(refs, *ref)
			}
			items = append(items, map[string]any{
				"type": "input_text",
				"text": desc,
			})
			continue
		}

		dataURI := fmt.Sprintf("data:%s;base64,%s", mimeType, base64.StdEncoding.EncodeToString(part.Data))
		if part.Type == ContentPartDocument {
			fname := part.Filename
			if fname == "" {
				fname = fmt.Sprintf("attachment-%d.pdf", idx+1)
			}
			items = append(items, map[string]any{
				"type":      "input_file",
				"filename":  fname,
				"file_data": dataURI,
			})
		} else {
			items = append(items, map[string]any{
				"type":      "input_image",
				"image_url": dataURI,
			})
		}
	}

	if len(items) == 0 {
		items = append(items, map[string]any{"type": "input_text", "text": ""})
	}

	msg := map[string]any{
		"type":    "function_call_output",
		"call_id": in.ToolCallID,
		"output":  items,
	}
	recordBridgeMetric(opts.Metrics, ProtocolOpenAIResponses, degraded, false)
	return FormattedProviderResult{
		Protocol:     ProtocolOpenAIResponses,
		Degraded:     degraded,
		Messages:     []map[string]any{msg},
		ArtifactRefs: refs,
	}, nil
}

// FormatToolBatchForOpenAIChat formats a batch of tool results for OpenAI Chat Completions:
// every role="tool" message stays pure string text (never embedding image_url), and a single
// companion role="user" message carrying all supported visual blocks is appended strictly AFTER
// the contiguous role="tool" batch (avoiding HTTP 400 rejections).
func FormatToolBatchForOpenAIChat(
	batch []ToolResultInput,
	caps ModelCapabilities,
	opts MultimodalOptions,
) (FormattedProviderResult, error) {
	maxBytes := opts.MaxAttachmentBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAttachmentBytes
	}

	toolMsgs := make([]map[string]any, 0, len(batch))
	companionParts := make([]map[string]any, 0)
	var refs []SpillArtifactRef
	degraded := false

	for _, in := range batch {
		var textBuf strings.Builder
		if in.Text != "" {
			textBuf.WriteString(in.Text)
		}

		for idx, part := range in.Parts {
			if part.Type == ContentPartText {
				if part.Text != "" {
					if textBuf.Len() > 0 {
						textBuf.WriteByte('\n')
					}
					textBuf.WriteString(part.Text)
				}
				continue
			}

			mimeType, err := ValidateContentPart(part, maxBytes)
			if err != nil {
				return FormattedProviderResult{}, err
			}

			// OpenAI Chat Completions supports image_url on companion user messages when SupportsVision is true.
			// PDF documents or non-vision models degrade cleanly to descriptive text + artifact_ref.
			if part.Type == ContentPartImage && caps.SupportsVision {
				refNote := formatMediaDescriptor("attached", part, mimeType, part.Path)
				if textBuf.Len() > 0 {
					textBuf.WriteByte('\n')
				}
				textBuf.WriteString(refNote)

				dataURI := fmt.Sprintf("data:%s;base64,%s", mimeType, base64.StdEncoding.EncodeToString(part.Data))
				companionParts = append(companionParts, map[string]any{
					"type": "image_url",
					"image_url": map[string]any{
						"url": dataURI,
					},
				})
				continue
			}

			degraded = true
			desc, ref, err := degradeMediaPart(in.ToolCallID, in.ToolName, idx, part, mimeType, opts.Spill)
			if err != nil {
				return FormattedProviderResult{}, err
			}
			if ref != nil {
				refs = append(refs, *ref)
			}
			if textBuf.Len() > 0 {
				textBuf.WriteByte('\n')
			}
			textBuf.WriteString(desc)
		}

		toolMsgs = append(toolMsgs, map[string]any{
			"role":         "tool",
			"tool_call_id": in.ToolCallID,
			"content":      textBuf.String(),
		})
	}

	messages := make([]map[string]any, 0, len(toolMsgs)+1)
	messages = append(messages, toolMsgs...)

	hasCompanion := len(companionParts) > 0
	if hasCompanion {
		content := make([]map[string]any, 0, len(companionParts)+1)
		content = append(content, map[string]any{
			"type": "text",
			"text": fmt.Sprintf("Attached %d visual media block(s) from preceding tool call results.", len(companionParts)),
		})
		content = append(content, companionParts...)
		messages = append(messages, map[string]any{
			"role":    "user",
			"content": content,
		})
	}

	recordBridgeMetric(opts.Metrics, ProtocolOpenAIChat, degraded, hasCompanion)
	return FormattedProviderResult{
		Protocol:     ProtocolOpenAIChat,
		Degraded:     degraded,
		Messages:     messages,
		ArtifactRefs: refs,
	}, nil
}

func degradeMediaPart(
	callID, toolName string,
	idx int,
	part ContentPart,
	mimeType string,
	spill *SpillManager,
) (string, *SpillArtifactRef, error) {
	refPath := part.Path
	var savedRef *SpillArtifactRef
	if spill != nil {
		ext := extForMIME(mimeType)
		artifactID := fmt.Sprintf("%s-media-%d", callID, idx)
		ref, err := spill.StoreBinaryArtifact(artifactID, toolName, ext, mimeType, part.Data)
		if err != nil {
			return "", nil, err
		}
		savedRef = &ref
		refPath = ref.URI
	}
	desc := formatMediaDescriptor("degraded", part, mimeType, refPath)
	return desc, savedRef, nil
}

func formatMediaDescriptor(mode string, part ContentPart, mimeType, refPath string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[media %s: mime=%s size_bytes=%d", mode, mimeType, len(part.Data))
	if part.Filename != "" {
		fmt.Fprintf(&b, " filename=%q", part.Filename)
	}
	if part.Width > 0 && part.Height > 0 {
		fmt.Fprintf(&b, " dimensions=%dx%d", part.Width, part.Height)
	}
	if part.Pages > 0 {
		fmt.Fprintf(&b, " pages=%d", part.Pages)
	}
	if refPath != "" {
		fmt.Fprintf(&b, " artifact_ref=%q", refPath)
	}
	if part.Summary != "" {
		fmt.Fprintf(&b, " summary=%q", part.Summary)
	}
	b.WriteByte(']')
	return b.String()
}

func extForMIME(mimeType string) string {
	switch mimeType {
	case "image/png":
		return ".png"
	case "image/jpeg":
		return ".jpg"
	case "image/gif":
		return ".gif"
	case "image/webp":
		return ".webp"
	case "application/pdf":
		return ".pdf"
	default:
		return ".bin"
	}
}

func recordBridgeMetric(m *Metrics, proto ProviderProtocol, degraded, companion bool) {
	if m == nil || m.MultimodalBridgeTotal == nil {
		return
	}
	mode := "native"
	switch {
	case degraded:
		mode = "degraded"
	case companion:
		mode = "companion_user"
	}
	m.MultimodalBridgeTotal.Inc(string(proto), mode)
}
