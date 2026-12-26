package acp

import (
	"encoding/base64"
	"fmt"
	"strings"

	sdk "github.com/coder/acp-go-sdk"

	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
)

// ParsePromptContent routes ACP prompt ContentBlocks into Zone 4 (kv.Zone4Tail)
// without touching Zones 1-3, enforcing modality checks against the active model.
func ParsePromptContent(
	sessionID string,
	blocks []sdk.ContentBlock,
	catalog *config.ModelCatalog,
	activeModel string,
	nonVisionPolicy NonVisionImagePolicy,
) (PromptInput, *sdk.RequestError) {
	if nonVisionPolicy == "" {
		nonVisionPolicy = DegradePolicyNotice
	}
	caps := ComputePromptCapabilities(catalog, activeModel)

	in := PromptInput{
		SessionID: sessionID,
		RawBlocks: append([]sdk.ContentBlock(nil), blocks...),
	}
	var textParts []string

	for _, blk := range blocks {
		switch {
		case blk.Text != nil:
			textParts = append(textParts, blk.Text.Text)
			in.RichBlocks = append(in.RichBlocks, RichContentItem{
				Kind: "text",
				Text: blk.Text.Text,
			})

		case blk.Resource != nil:
			res := blk.Resource.Resource
			switch {
			case res.TextResourceContents != nil:
				tr := res.TextResourceContents
				mime := ""
				if tr.MimeType != nil {
					mime = *tr.MimeType
				}
				notice := formatEmbeddedTextResource(tr.Uri, mime, tr.Text)
				in.Zone4Tail.DynamicNotices = append(in.Zone4Tail.DynamicNotices, notice)
				in.RichBlocks = append(in.RichBlocks, RichContentItem{
					Kind:     "resource",
					URI:      tr.Uri,
					MimeType: mime,
					Text:     tr.Text,
				})
			case res.BlobResourceContents != nil:
				br := res.BlobResourceContents
				mime := ""
				if br.MimeType != nil {
					mime = *br.MimeType
				}
				decoded, _ := base64.StdEncoding.DecodeString(br.Blob)
				notice := fmt.Sprintf("<embedded_resource uri=%q mime=%q bytes=%d/>", br.Uri, mime, len(decoded))
				in.Zone4Tail.DynamicNotices = append(in.Zone4Tail.DynamicNotices, notice)
				in.RichBlocks = append(in.RichBlocks, RichContentItem{
					Kind:     "resource",
					URI:      br.Uri,
					MimeType: mime,
					Data:     decoded,
				})
			}

		case blk.ResourceLink != nil:
			rl := blk.ResourceLink
			mime := ""
			if rl.MimeType != nil {
				mime = *rl.MimeType
			}
			desc := ""
			if rl.Description != nil {
				desc = *rl.Description
			}
			notice := formatResourceLink(rl.Name, rl.Uri, mime, desc)
			in.Zone4Tail.DynamicNotices = append(in.Zone4Tail.DynamicNotices, notice)
			in.RichBlocks = append(in.RichBlocks, RichContentItem{
				Kind:     "resource_link",
				Name:     rl.Name,
				URI:      rl.Uri,
				MimeType: mime,
				Text:     desc,
			})

		case blk.Image != nil:
			img := blk.Image
			uri := ""
			if img.Uri != nil {
				uri = *img.Uri
			}
			if !caps.Image {
				reason := fmt.Sprintf(
					"active model %q does not support image input; switch to a vision-capable model (e.g. via /model) to inspect this image (%s)",
					activeModel, img.MimeType,
				)
				if nonVisionPolicy == DegradePolicyReject {
					return PromptInput{}, sdk.NewInvalidParams(map[string]any{
						"error":       reason,
						"activeModel": activeModel,
						"capability":  "image",
					})
				}
				in.Zone4Tail.DynamicNotices = append(in.Zone4Tail.DynamicNotices, "<image_degraded>"+reason+"</image_degraded>")
				in.RichBlocks = append(in.RichBlocks, RichContentItem{
					Kind:          "image",
					URI:           uri,
					MimeType:      img.MimeType,
					Degraded:      true,
					DegradeReason: reason,
				})
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(img.Data)
			if err != nil {
				return PromptInput{}, sdk.NewInvalidParams(map[string]any{
					"error": fmt.Sprintf("invalid base64 image data: %v", err),
				})
			}
			in.Images = append(in.Images, llm.ContentPart{
				Kind:      llm.PartKindImage,
				MediaType: img.MimeType,
				Data:      raw,
			})
			in.Zone4Tail.DynamicNotices = append(
				in.Zone4Tail.DynamicNotices,
				fmt.Sprintf("<image_attachment mime=%q bytes=%d uri=%q/>", img.MimeType, len(raw), uri),
			)
			in.RichBlocks = append(in.RichBlocks, RichContentItem{
				Kind:     "image",
				URI:      uri,
				MimeType: img.MimeType,
				Data:     raw,
			})

		case blk.Audio != nil:
			aud := blk.Audio
			if !caps.Audio {
				reason := fmt.Sprintf(
					"active model %q does not support audio input; omitted audio block (%s)",
					activeModel, aud.MimeType,
				)
				if nonVisionPolicy == DegradePolicyReject {
					return PromptInput{}, sdk.NewInvalidParams(map[string]any{
						"error":       reason,
						"activeModel": activeModel,
						"capability":  "audio",
					})
				}
				in.Zone4Tail.DynamicNotices = append(in.Zone4Tail.DynamicNotices, "<audio_degraded>"+reason+"</audio_degraded>")
				in.RichBlocks = append(in.RichBlocks, RichContentItem{
					Kind:          "audio",
					MimeType:      aud.MimeType,
					Degraded:      true,
					DegradeReason: reason,
				})
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(aud.Data)
			if err != nil {
				return PromptInput{}, sdk.NewInvalidParams(map[string]any{
					"error": fmt.Sprintf("invalid base64 audio data: %v", err),
				})
			}
			in.Audio = append(in.Audio, llm.ContentPart{
				Kind:      llm.PartKindDocument,
				MediaType: aud.MimeType,
				Data:      raw,
			})
			in.Zone4Tail.DynamicNotices = append(
				in.Zone4Tail.DynamicNotices,
				fmt.Sprintf("<audio_attachment mime=%q bytes=%d/>", aud.MimeType, len(raw)),
			)
			in.RichBlocks = append(in.RichBlocks, RichContentItem{
				Kind:     "audio",
				MimeType: aud.MimeType,
				Data:     raw,
			})
		}
	}

	in.Text = strings.Join(textParts, "\n")
	in.Zone4Tail.UserPrompt = in.Text
	return in, nil
}

// BuildZone4Layout assembles a kv.FourZoneLayout with rich prompt content
// isolated strictly inside Zone 4 so Zones 1-3 prefix hashes stay immutable.
func BuildZone4Layout(basePrefix kv.FourZoneInput, promptInput PromptInput) (*kv.FourZoneLayout, error) {
	in := basePrefix
	in.Tail = promptInput.Zone4Tail
	if in.Tail.UserPrompt == "" {
		in.Tail.UserPrompt = promptInput.Text
	}
	return kv.BuildFourZoneLayout(in)
}

func formatEmbeddedTextResource(uri, mime, text string) string {
	var b strings.Builder
	b.WriteString("<embedded_resource uri=\"")
	b.WriteString(uri)
	b.WriteByte('"')
	if mime != "" {
		b.WriteString(" mime=\"")
		b.WriteString(mime)
		b.WriteByte('"')
	}
	b.WriteString(">\n")
	b.WriteString(text)
	b.WriteString("\n</embedded_resource>")
	return b.String()
}

func formatResourceLink(name, uri, mime, desc string) string {
	var b strings.Builder
	b.WriteString("<resource_link name=\"")
	b.WriteString(name)
	b.WriteString("\" uri=\"")
	b.WriteString(uri)
	b.WriteByte('"')
	if mime != "" {
		b.WriteString(" mime=\"")
		b.WriteString(mime)
		b.WriteByte('"')
	}
	if desc != "" {
		b.WriteString(" description=\"")
		b.WriteString(desc)
		b.WriteByte('"')
	}
	b.WriteString("/>")
	return b.String()
}
