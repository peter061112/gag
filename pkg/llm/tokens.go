package llm

import (
	"math"
	"strings"
	"unicode/utf8"
)

// EstimateTokens provides a deterministic local token estimate parameterized by
// tokenizerFamily (used for graceful CountTokens fallback on HTTP 404/501).
func EstimateTokens(req Request, tokenizerFamily string) int64 {
	charsPerToken := charsPerTokenForFamily(tokenizerFamily)
	var total float64

	for _, sb := range req.SystemBlocks {
		total += estimateStringTokens(sb.Text, charsPerToken) + 4
	}
	for _, tool := range req.Tools {
		total += estimateStringTokens(tool.Name, charsPerToken)
		total += estimateStringTokens(tool.Description, charsPerToken)
		total += estimateStringTokens(string(tool.Schema), charsPerToken) + 12
	}
	for _, msg := range req.Messages {
		total += 4 // per-message framing overhead
		if msg.ReasoningContent != "" {
			total += estimateStringTokens(msg.ReasoningContent, charsPerToken)
		}
		for _, part := range msg.Content {
			total += estimatePartTokens(part, charsPerToken)
		}
	}

	est := int64(math.Ceil(total))
	if est < 1 && (len(req.Messages) > 0 || len(req.SystemBlocks) > 0) {
		return 1
	}
	return est
}

func estimatePartTokens(part ContentPart, charsPerToken float64) float64 {
	switch part.Kind {
	case PartKindText:
		return estimateStringTokens(part.Text, charsPerToken)
	case PartKindThinking:
		return estimateStringTokens(part.Thinking, charsPerToken)
	case PartKindToolUse:
		return estimateStringTokens(part.ToolName, charsPerToken) +
			estimateStringTokens(string(part.ToolInput), charsPerToken) + 10
	case PartKindToolResult:
		t := estimateStringTokens(part.ToolResultContent, charsPerToken) + 6
		for _, sub := range part.ToolResultParts {
			t += estimatePartTokens(sub, charsPerToken)
		}
		return t
	case PartKindToolReference:
		return estimateStringTokens(part.ToolRefName, charsPerToken) + 4
	case PartKindImage:
		return 1000 // conservative baseline for image tile tokens
	case PartKindDocument:
		size := len(part.Data)
		if size == 0 {
			size = len(part.DataURL) * 3 / 4
		}
		est := float64(size) / 256.0
		if est < 256 {
			est = 256
		}
		return est
	default:
		return estimateStringTokens(part.Text, charsPerToken)
	}
}

func charsPerTokenForFamily(family string) float64 {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "o200k", "o200k_base", "gpt4o":
		return 4.2
	case "cl100k", "cl100k_base":
		return 4.0
	case "claude", "anthropic":
		return 3.6
	case "deepseek":
		return 3.8
	case "llama", "qwen", "sentencepiece":
		return 3.7
	default:
		return 3.8
	}
}

func estimateStringTokens(s string, asciiCharsPerToken float64) float64 {
	if s == "" {
		return 0
	}
	var asciiCount, nonASCIIRunes int
	for i := 0; i < len(s); {
		if s[i] < utf8.RuneSelf {
			asciiCount++
			i++
		} else {
			_, size := utf8.DecodeRuneInString(s[i:])
			nonASCIIRunes++
			i += size
		}
	}
	return float64(asciiCount)/asciiCharsPerToken + float64(nonASCIIRunes)*1.5
}
