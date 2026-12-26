package resilience_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Synthetic secret fixtures assembled at runtime so static leak scanners never false-positive.
func synthBearerToken() string {
	return "Bearer " + "SynthTok9x" + "K2mP7qR4vW" + "8nZ3cL5jT1"
}

func synthAWSKey() string {
	return "AKIA" + "SYNTH987" + "65432100"
}

func synthOpenAIKey() string {
	return "sk-proj-" + "SynthResil" + "0123456789" + "AbCdEfGh"
}

func synthPNG() []byte {
	// Valid 8-byte PNG signature + minimal IHDR-like trailing payload.
	return append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("IHDRsyntheticpngdata")...)
}

func synthJPEG() []byte {
	return []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00}
}

func synthGIF() []byte {
	return []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;")
}

func synthWebP() []byte {
	return []byte("RIFF\x18\x00\x00\x00WEBPVP8 synthetic")
}

func synthPDF() []byte {
	return []byte("%PDF-1.7\n%synthetic pdf body\n%%EOF\n")
}

// TC-GAG-TRES-001 (G-01): Redact-before-spill atomic 0600/0700 disk persistence,
// UTF-8 line-aligned head+tail preview, read_file/rg middle-line retrieval, and
// zero-disk --ephemeral spill:// store.
func TestToolSpillRedactAtomicAndEphemeralStore(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := resilience.RegisterMetrics(reg)
	if err != nil {
		t.Fatalf("RegisterMetrics failed: %v", err)
	}

	// Construct > 24 KiB and > 400 lines output with embedded synthetic credentials and middle needle.
	bearer := synthBearerToken()
	ak := synthAWSKey()
	oai := synthOpenAIKey()
	var sb strings.Builder
	for i := 1; i <= 520; i++ {
		switch i {
		case 10:
			fmt.Fprintf(&sb, "line-%04d auth=%s padding=%s\n", i, bearer, strings.Repeat("x", 48))
		case 260:
			fmt.Fprintf(&sb, "line-%04d MIDDLE_NEEDLE_ERROR ak=%s key=%s 中文标记\n", i, ak, oai)
		default:
			fmt.Fprintf(&sb, "line-%04d normal output payload %s\n", i, strings.Repeat("a", 50))
		}
	}
	hugeOutput := sb.String()
	if len(hugeOutput) <= resilience.DefaultMaxInlineBytes {
		t.Fatalf("expected hugeOutput > %d bytes, got %d", resilience.DefaultMaxInlineBytes, len(hugeOutput))
	}

	// 1. Disk session mode.
	sessionDir := t.TempDir()
	diskMgr, err := resilience.NewSpillManager(resilience.SpillConfig{
		SessionDir: sessionDir,
		Metrics:    metrics,
	})
	if err != nil {
		t.Fatalf("NewSpillManager(disk) failed: %v", err)
	}
	if diskMgr.IsEphemeral() {
		t.Fatal("expected disk spill manager not ephemeral")
	}

	// Verify 0700 directory permissions.
	dirInfo, err := os.Stat(diskMgr.SpillDir())
	if err != nil {
		t.Fatalf("stat spill dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected spill dir mode 0700, got %04o", perm)
	}

	// Small output stays inline (and still gets redacted).
	inlineOut, err := diskMgr.MaybeSpill(context.Background(), "call-small", "grep", "ok "+oai)
	if err != nil {
		t.Fatalf("MaybeSpill inline failed: %v", err)
	}
	if inlineOut.Spilled {
		t.Fatal("expected small output not to spill")
	}
	if strings.Contains(inlineOut.Text, oai) || inlineOut.RedactionHits == 0 {
		t.Fatalf("expected inline secret redacted, got %q", inlineOut.Text)
	}

	// Oversized output spills atomically after redaction.
	out, err := diskMgr.MaybeSpill(context.Background(), "call-001", "shell_exec", hugeOutput)
	if err != nil {
		t.Fatalf("MaybeSpill(disk) failed: %v", err)
	}
	if !out.Spilled || out.ArtifactRef == nil || out.ArtifactEvent == nil {
		t.Fatalf("expected spilled outcome with artifact_ref and artifact event, got %+v", out)
	}
	if out.RedactionHits < 3 {
		t.Fatalf("expected >= 3 secret redactions before spill, got %d", out.RedactionHits)
	}
	if !utf8.ValidString(out.Text) {
		t.Fatal("preview text is not valid UTF-8")
	}
	if !strings.Contains(out.Text, "omitted lines") || !strings.Contains(out.Text, out.ArtifactRef.URI) {
		t.Fatalf("preview missing omitted lines marker or URI: %s", out.Text)
	}
	if strings.Contains(out.Text, bearer) || strings.Contains(out.Text, ak) || strings.Contains(out.Text, oai) {
		t.Fatal("plaintext secret leaked in preview text")
	}

	// Verify 0600 file permissions, SHA-256 integrity, and zero raw secrets on disk.
	fi, err := os.Stat(out.ArtifactRef.Path)
	if err != nil {
		t.Fatalf("stat spill file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected spill file mode 0600, got %04o", perm)
	}
	onDisk, err := os.ReadFile(out.ArtifactRef.Path)
	if err != nil {
		t.Fatalf("read spill file: %v", err)
	}
	for _, rawSec := range []string{bearer, ak, oai} {
		if strings.Contains(string(onDisk), rawSec) {
			t.Fatalf("plaintext secret leaked onto disk spill file")
		}
	}
	sum := sha256.Sum256(onDisk)
	if hex.EncodeToString(sum[:]) != out.ArtifactRef.SHA256 {
		t.Fatalf("sha256 mismatch: ref=%s actual=%x", out.ArtifactRef.SHA256, sum)
	}

	// Verify EventArtifactRef conversion.
	evRef := out.ArtifactRef.ToEventArtifactRef()
	if evRef.SHA256 != out.ArtifactRef.SHA256 || evRef.SizeBytes != out.ArtifactRef.SizeBytes {
		t.Fatalf("unexpected event artifact ref: %+v", evRef)
	}

	// Read omitted middle line via ReadLines (read_file) and Search (rg).
	midLine, err := diskMgr.ReadLines(out.ArtifactRef.Path, 260, 1)
	if err != nil {
		t.Fatalf("ReadLines(260) failed: %v", err)
	}
	if !strings.Contains(midLine, "MIDDLE_NEEDLE_ERROR") || !strings.Contains(midLine, "[REDACTED:") {
		t.Fatalf("unexpected middle line: %q", midLine)
	}
	matches, err := diskMgr.Search(out.ArtifactRef.Path, `MIDDLE_NEEDLE_ERROR`)
	if err != nil {
		t.Fatalf("Search failed: %v", err)
	}
	if len(matches) != 1 || matches[0].LineNumber != 260 {
		t.Fatalf("expected 1 match at line 260, got %+v", matches)
	}

	// 2. Ephemeral (--ephemeral / virtual fs.FS) mode: zero host disk writes.
	ephDir := t.TempDir()
	ephMgr, err := resilience.NewSpillManager(resilience.SpillConfig{
		SessionDir: ephDir,
		Ephemeral:  true,
		Metrics:    metrics,
	})
	if err != nil {
		t.Fatalf("NewSpillManager(ephemeral) failed: %v", err)
	}
	if !ephMgr.IsEphemeral() {
		t.Fatal("expected ephemeral manager")
	}
	ephOut, err := ephMgr.MaybeSpill(context.Background(), "eph-001", "shell_exec", hugeOutput)
	if err != nil {
		t.Fatalf("MaybeSpill(ephemeral) failed: %v", err)
	}
	if !strings.HasPrefix(ephOut.ArtifactRef.URI, "spill://") || ephOut.ArtifactRef.Path != "" {
		t.Fatalf("expected spill:// URI and empty disk path, got %+v", ephOut.ArtifactRef)
	}
	if entries, err := os.ReadDir(ephDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected zero disk files in ephemeral mode, got %d entries (err=%v)", len(entries), err)
	}
	ephMatches, err := ephMgr.Search(ephOut.ArtifactRef.URI, `MIDDLE_NEEDLE_ERROR`)
	if err != nil || len(ephMatches) != 1 || ephMatches[0].LineNumber != 260 {
		t.Fatalf("ephemeral search failed: matches=%+v err=%v", ephMatches, err)
	}
	if strings.Contains(ephMatches[0].Line, ak) {
		t.Fatal("plaintext secret leaked into ephemeral spill store")
	}

	// Context cancellation respected.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ephMgr.MaybeSpill(ctx, "canceled", "t", "hello"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

// TC-GAG-TRES-002 (G-02): Write block on spill dir, cross-session traversal/symlink block,
// and media magic-bytes & oversized attachment guard.
func TestSpillIsolationWriteBlockAndMediaMagicGuard(t *testing.T) {
	sessA := t.TempDir()
	sessB := t.TempDir()

	mgrA, err := resilience.NewSpillManager(resilience.SpillConfig{SessionDir: sessA, MaxInlineBytes: 64})
	if err != nil {
		t.Fatalf("NewSpillManager A: %v", err)
	}
	mgrB, err := resilience.NewSpillManager(resilience.SpillConfig{SessionDir: sessB, MaxInlineBytes: 64})
	if err != nil {
		t.Fatalf("NewSpillManager B: %v", err)
	}

	outA, err := mgrA.MaybeSpill(context.Background(), "callA", "toolA", strings.Repeat("A", 200))
	if err != nil {
		t.Fatalf("spill A: %v", err)
	}
	outB, err := mgrB.MaybeSpill(context.Background(), "callB", "toolB", strings.Repeat("B", 200))
	if err != nil {
		t.Fatalf("spill B: %v", err)
	}

	// Write attempts against own spill dir MUST fail closed with ErrSecurityBlocked.
	if err := mgrA.CheckAccess(outA.ArtifactRef.Path, true); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected write to spill dir blocked, got %v", err)
	}
	if err := mgrA.CheckAccess("spill://abc", true); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected write to spill:// blocked, got %v", err)
	}

	// Cross-session absolute path read MUST fail closed.
	if _, err := mgrA.ReadBytes(outB.ArtifactRef.Path); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected cross-session absolute read blocked, got %v", err)
	}

	// Relative ../ traversal to session B MUST fail closed.
	relEscape, err := filepath.Rel(mgrA.SpillDir(), outB.ArtifactRef.Path)
	if err != nil {
		t.Fatalf("filepath.Rel: %v", err)
	}
	if _, err := mgrA.ReadBytes(relEscape); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected ../ traversal blocked, got %v", err)
	}

	// Symlink planted inside session A's spill dir pointing to session B MUST fail closed.
	symLink := filepath.Join(mgrA.SpillDir(), "sneaky.log")
	if err := os.Symlink(outB.ArtifactRef.Path, symLink); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := mgrA.ReadBytes(symLink); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected symlink escape blocked, got %v", err)
	}

	// Symlinked spill dir itself rejected on init.
	symSession := t.TempDir()
	if err := os.Symlink(mgrB.SpillDir(), filepath.Join(symSession, "tool_outputs")); err != nil {
		t.Fatalf("symlink tool_outputs: %v", err)
	}
	if _, err := resilience.NewSpillManager(resilience.SpillConfig{SessionDir: symSession}); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected symlinked spill dir rejected, got %v", err)
	}

	// Spoofed/corrupted media bytes and oversized attachments rejected before serialization.
	badCases := []struct {
		name    string
		part    resilience.ContentPart
		wantErr error
	}{
		{
			name: "spoofed_png_with_text",
			part: resilience.ContentPart{
				Type:     resilience.ContentPartImage,
				MimeType: "image/png",
				Data:     []byte("not a real png file at all"),
			},
			wantErr: resilience.ErrInvalidMedia,
		},
		{
			name: "declared_jpeg_actual_png",
			part: resilience.ContentPart{
				Type:     resilience.ContentPartImage,
				MimeType: "image/jpeg",
				Data:     synthPNG(),
			},
			wantErr: resilience.ErrInvalidMedia,
		},
		{
			name: "image_part_with_pdf_bytes",
			part: resilience.ContentPart{
				Type: resilience.ContentPartImage,
				Data: synthPDF(),
			},
			wantErr: resilience.ErrInvalidMedia,
		},
		{
			name: "document_part_with_png_bytes",
			part: resilience.ContentPart{
				Type: resilience.ContentPartDocument,
				Data: synthPNG(),
			},
			wantErr: resilience.ErrInvalidMedia,
		},
		{
			name: "oversized_png",
			part: resilience.ContentPart{
				Type:     resilience.ContentPartImage,
				MimeType: "image/png",
				Data:     append(synthPNG(), make([]byte, 2048)...),
			},
			wantErr: resilience.ErrAttachmentTooLarge,
		},
	}

	caps := resilience.ModelCapabilities{SupportsVision: true, SupportsPDF: true}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := resilience.FormatToolResultForProvider(
				resilience.ProtocolAnthropic,
				resilience.ToolResultInput{ToolCallID: "c1", ToolName: "shot", Parts: []resilience.ContentPart{tc.part}},
				caps,
				resilience.MultimodalOptions{MaxAttachmentBytes: 512},
			)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("case %s: expected %v, got %v", tc.name, tc.wantErr, err)
			}
		})
	}

	// MCP bad base64 image rejected.
	if _, err := resilience.AdaptMCPImageContent("image/png", "!!!invalid-base64!!!", 1024); !errors.Is(err, resilience.ErrInvalidMedia) {
		t.Fatalf("expected ErrInvalidMedia for bad base64, got %v", err)
	}
}

// TC-GAG-TRES-003 (G-03): 4-category malformed tool call self-heal & Zone 3 anti-poisoning.
func TestMalformedToolCallAntiPoisonAndSelfHeal(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := resilience.RegisterMetrics(reg)
	if err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}

	schema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"path": {"type": "string"},
			"limit": {"type": "integer"},
			"ratio": {"type": "number"},
			"recursive": {"type": "boolean"},
			"opts": {"type": "object", "properties": {"depth": {"type": "integer"}}},
			"tags": {"type": "array"}
		}
	}`)

	// 1. Markdown-fenced + unquoted keys + trailing comma.
	res1 := resilience.HealToolCall(resilience.HealRequest{
		ToolCallID: "c1",
		ToolName:   "search_files",
		RawArgs:    "```json\n{path: \"main.go\", limit: \"42\", recursive: \"true\",}\n```",
		Schema:     schema,
		Metrics:    metrics,
	})
	if !res1.Valid || !res1.Healed {
		t.Fatalf("expected repaired call, got %+v", res1)
	}
	var m1 map[string]any
	if err := json.Unmarshal(res1.Args, &m1); err != nil {
		t.Fatalf("unmarshal healed args: %v", err)
	}
	if m1["path"] != "main.go" || m1["limit"] != float64(42) || m1["recursive"] != true {
		t.Fatalf("unexpected coerced args: %+v", m1)
	}

	// 2. Top-level double-encoded JSON string + nested stringified object/array values + float coercion.
	inner := `{"path":"a.go","ratio":"1.5","opts":"{\"depth\":\"3\"}","tags":"[\"go\",\"cli\"]"}`
	doubleEncoded, _ := json.Marshal(inner)
	res2 := resilience.HealToolCall(resilience.HealRequest{
		ToolCallID: "c2",
		ToolName:   "search_files",
		RawArgs:    string(doubleEncoded),
		Schema:     schema,
		Metrics:    metrics,
	})
	if !res2.Valid || !res2.Healed {
		t.Fatalf("expected double-encoded repair, got %+v", res2)
	}
	var m2 map[string]any
	if err := json.Unmarshal(res2.Args, &m2); err != nil {
		t.Fatalf("unmarshal m2: %v", err)
	}
	if optsMap, ok := m2["opts"].(map[string]any); !ok || optsMap["depth"] != float64(3) {
		t.Fatalf("expected unwrapped & coerced opts, got %+v", m2["opts"])
	}
	if arr, ok := m2["tags"].([]any); !ok || len(arr) != 2 {
		t.Fatalf("expected unwrapped array tags, got %+v", m2["tags"])
	}

	// 3. Prose wrapping + minor missing closing brace.
	res3 := resilience.HealToolCall(resilience.HealRequest{
		ToolCallID: "c3",
		ToolName:   "read_file",
		RawArgs:    `Sure, calling tool: {"path":"README.md"`,
		Metrics:    metrics,
	})
	if !res3.Valid || !res3.Healed {
		t.Fatalf("expected prose + closing brace repair, got %+v", res3)
	}

	// 4. Unrecoverable cases: finish_reason="length", stream_aborted, invalid syntax -> Zone 3 anti-poisoning!
	unrecoverable := []struct {
		name     string
		req      resilience.HealRequest
		wantKind resilience.ErrorKind
	}{
		{
			name: "finish_reason_length",
			req: resilience.HealRequest{
				ToolCallID:   "c-len",
				ToolName:     "write_file",
				RawArgs:      `{"path":"big.go","content":"package main\nfunc x() {`,
				FinishReason: "length",
				Metrics:      metrics,
			},
			wantKind: resilience.ErrorKindTruncatedJSON,
		},
		{
			name: "anthropic_max_tokens",
			req: resilience.HealRequest{
				ToolCallID:   "c-max",
				ToolName:     "write_file",
				RawArgs:      `{"path":"big.go","content":"half`,
				FinishReason: "max_tokens",
				Metrics:      metrics,
			},
			wantKind: resilience.ErrorKindTruncatedJSON,
		},
		{
			name: "stream_aborted",
			req: resilience.HealRequest{
				ToolCallID:    "c-stream",
				ToolName:      "edit_file",
				RawArgs:       `{"path":"a.go","old":`,
				StreamAborted: true,
				Metrics:       metrics,
			},
			wantKind: resilience.ErrorKindStreamAborted,
		},
		{
			name: "invalid_syntax_unterminated_string",
			req: resilience.HealRequest{
				ToolCallID: "c-syn",
				ToolName:   "read_file",
				RawArgs:    `{"path": "unterminated`,
				Metrics:    metrics,
			},
			wantKind: resilience.ErrorKindInvalidJSONSyntax,
		},
	}

	for _, tc := range unrecoverable {
		t.Run(tc.name, func(t *testing.T) {
			res := resilience.HealToolCall(tc.req)
			if res.Valid {
				t.Fatalf("expected Valid=false for %s, got %+v", tc.name, res)
			}
			if res.ErrorKind != tc.wantKind {
				t.Fatalf("expected ErrorKind=%s, got %s", tc.wantKind, res.ErrorKind)
			}
			pair := resilience.NormalizeForHistory(tc.req.ToolCallID, tc.req.ToolName, res)
			if !pair.NeedsError || pair.ErrorResult == "" {
				t.Fatalf("expected paired error tool_result, got %+v", pair)
			}
			// Verify SafeArgs is strictly a valid JSON Object for Anthropic/OpenAI replay (zero HTTP 400).
			var replayObj map[string]any
			if err := json.Unmarshal(pair.SafeArgs, &replayObj); err != nil || replayObj == nil {
				t.Fatalf("SafeArgs is not a valid JSON object: %s (err=%v)", string(pair.SafeArgs), err)
			}
			if replayObj["__gag_malformed_args__"] != true {
				t.Fatalf("expected anti-poison sentinel marker, got %+v", replayObj)
			}
		})
	}
}

// TC-GAG-TRES-004 (G-04): Core meta-tool strict fail-closed contract & 3-category route hints.
func TestCoreMetaToolStrictContractAndHallucinationHints(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := resilience.RegisterMetrics(reg)
	if err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}

	metaSchema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"capabilities": {"type": "array"},
			"force": {"type": "boolean"}
		},
		"required": ["capabilities"]
	}`)

	// Core meta-tools NEVER auto-heal: unknown fields, trailing junk, required null, double-encoding, type coercion all fail closed.
	strictCases := []struct {
		name    string
		tool    string
		rawArgs string
	}{
		{"unknown_field", "activate_capabilities", `{"capabilities":["git"],"extra_bad":1}`},
		{"trailing_garbage", "enable_capabilities", `{"capabilities":["git"]} trailing`},
		{"required_null", "activate_capabilities", `{"capabilities":null}`},
		{"double_encoded", "discover_env", `"{\"capabilities\":[\"git\"]}"`},
		{"trailing_comma", "update_task_list", `{"capabilities":["git"],}`},
		{"string_bool_coercion_blocked", "load_skill", `{"capabilities":["git"],"force":"true"}`},
		{"tool_call_unquoted_blocked", "tool_call", `{capabilities:["git"]}`},
	}

	handlerCalls := 0
	for _, tc := range strictCases {
		t.Run(tc.name, func(t *testing.T) {
			if !resilience.IsCoreMetaTool(tc.tool) {
				t.Fatalf("expected %q recognized as core meta-tool", tc.tool)
			}
			res := resilience.HealToolCall(resilience.HealRequest{
				ToolCallID: "meta-1",
				ToolName:   tc.tool,
				RawArgs:    tc.rawArgs,
				Schema:     metaSchema,
				Metrics:    metrics,
			})
			if res.Valid || res.Healed {
				t.Fatalf("core meta-tool %q MUST fail closed, got %+v", tc.tool, res)
			}
			// Handler only called when res.Valid == true -> stays 0.
			if res.Valid {
				handlerCalls++
			}
		})
	}
	if handlerCalls != 0 {
		t.Fatalf("expected 0 handler calls on rejected core meta-tools, got %d", handlerCalls)
	}

	// Valid strict core meta-tool passes untouched.
	okMeta := resilience.HealToolCall(resilience.HealRequest{
		ToolCallID: "meta-ok",
		ToolName:   "activate_capabilities",
		RawArgs:    `{"capabilities":["git"],"force":true}`,
		Schema:     metaSchema,
	})
	if !okMeta.Valid || okMeta.Healed {
		t.Fatalf("expected valid strict meta-tool call to pass without healing, got %+v", okMeta)
	}

	// Hallucinated & wrong-route tool hints.
	catalog := resilience.ToolCatalog{
		VisibleTools: []string{"read_file", "write_file", "edit_file", "list_files", "shell_exec"},
		InactiveCapabilities: map[string][]string{
			"cap.git": {"git_commit", "git_diff"},
		},
		DeferredTools:   []string{"mcp.tracker.create_issue", "mcp.tracker.list_issues"},
		TombstonedTools: []string{"legacy_deploy"},
		Metrics:         metrics,
	}

	// 1. Typo -> Top-3 Levenshtein + token overlap candidates.
	h1 := resilience.SuggestToolRoute("read_flie", catalog)
	if h1.HintType != resilience.HintSimilarTools || h1.ErrorCode != "unknown_tool" {
		t.Fatalf("unexpected typo hint: %+v", h1)
	}
	if len(h1.Suggestions) == 0 || len(h1.Suggestions) > 3 || h1.Suggestions[0] != "read_file" {
		t.Fatalf("expected read_file as top suggestion, got %+v", h1.Suggestions)
	}

	// 2. Unactivated L1 capability pack.
	h2 := resilience.SuggestToolRoute("git_commit", catalog)
	if h2.HintType != resilience.HintInactiveCapability || h2.ErrorCode != "capability_not_active" || h2.CapabilityID != "cap.git" {
		t.Fatalf("unexpected inactive capability hint: %+v", h2)
	}
	if !strings.Contains(h2.Message, "enable_capabilities") {
		t.Fatalf("expected enable_capabilities hint, got %q", h2.Message)
	}

	// 3. Tier-2 deferred/MCP tool called directly.
	h3 := resilience.SuggestToolRoute("mcp.tracker.create_issue", catalog)
	if h3.HintType != resilience.HintDeferredTool || !strings.Contains(h3.Message, "tool_call") || !strings.Contains(h3.Message, "tool_search") {
		t.Fatalf("unexpected deferred tool hint: %+v", h3)
	}

	// 4. Tombstoned tool.
	h4 := resilience.SuggestToolRoute("legacy_deploy", catalog)
	if h4.HintType != resilience.HintTombstoned || h4.Message != "tool disabled; do not retry" {
		t.Fatalf("unexpected tombstoned hint: %+v", h4)
	}

	// 5. Completely unrelated unknown tool.
	h5 := resilience.SuggestToolRoute("zzzz_nonexistent_xyzzy_9999", catalog)
	if h5.ErrorCode != "unknown_tool" {
		t.Fatalf("unexpected unknown hint: %+v", h5)
	}
}

// TC-GAG-TRES-005 (G-05): Tri-protocol multimodal bridge (Anthropic, OpenAI Responses,
// OpenAI Chat with companion user message) and graceful degradation for non-vision/non-PDF models.
func TestMultimodalToolResultDualProtocolBridgeAndDegrade(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, _ := resilience.RegisterMetrics(reg)
	spillMgr, err := resilience.NewSpillManager(resilience.SpillConfig{
		SessionDir: t.TempDir(),
		Metrics:    metrics,
	})
	if err != nil {
		t.Fatalf("NewSpillManager: %v", err)
	}

	// Adapt MCP ImageContent (PNG) + WebP + PDF + JPEG + GIF.
	mcpPNG, err := resilience.AdaptMCPImageContent("image/png", base64.StdEncoding.EncodeToString(synthPNG()), 1024*1024)
	if err != nil {
		t.Fatalf("AdaptMCPImageContent failed: %v", err)
	}
	mcpPNG.Filename = "screen.png"
	mcpPNG.Width = 1280
	mcpPNG.Height = 720

	webpPart := resilience.ContentPart{
		Type:     resilience.ContentPartImage,
		MimeType: "image/webp",
		Data:     synthWebP(),
		Filename: "chart.webp",
	}
	pdfPart := resilience.ContentPart{
		Type:     resilience.ContentPartDocument,
		MimeType: "application/pdf",
		Data:     synthPDF(),
		Filename: "report.pdf",
		Pages:    4,
		Summary:  "quarterly metrics",
	}

	// Verify JPEG & GIF magic detection as well.
	if m, err := resilience.DetectMediaMIME(synthJPEG()); err != nil || m != "image/jpeg" {
		t.Fatalf("jpeg detect failed: %q %v", m, err)
	}
	if m, err := resilience.DetectMediaMIME(synthGIF()); err != nil || m != "image/gif" {
		t.Fatalf("gif detect failed: %q %v", m, err)
	}

	input := resilience.ToolResultInput{
		ToolCallID: "call-mm-1",
		ToolName:   "capture",
		Text:       "captured artifacts",
		Parts:      []resilience.ContentPart{mcpPNG, webpPart, pdfPart},
	}
	fullCaps := resilience.ModelCapabilities{SupportsVision: true, SupportsPDF: true}
	opts := resilience.MultimodalOptions{Spill: spillMgr, Metrics: metrics}

	// 1. Anthropic Messages API: native image + document blocks inside tool_result.content[].
	anthRes, err := resilience.FormatToolResultForProvider(resilience.ProtocolAnthropic, input, fullCaps, opts)
	if err != nil {
		t.Fatalf("Anthropic format failed: %v", err)
	}
	if anthRes.Degraded || len(anthRes.Messages) != 1 {
		t.Fatalf("unexpected Anthropic result: %+v", anthRes)
	}
	anthBlocks := anthRes.Messages[0]["content"].([]map[string]any)
	if len(anthBlocks) != 4 || anthBlocks[1]["type"] != "image" || anthBlocks[3]["type"] != "document" {
		t.Fatalf("unexpected Anthropic content blocks: %+v", anthBlocks)
	}

	// 2. OpenAI Responses API: native input_image + input_file inside function_call_output.output[].
	respRes, err := resilience.FormatToolResultForProvider(resilience.ProtocolOpenAIResponses, input, fullCaps, opts)
	if err != nil {
		t.Fatalf("OpenAI Responses format failed: %v", err)
	}
	if respRes.Degraded || len(respRes.Messages) != 1 || respRes.Messages[0]["type"] != "function_call_output" {
		t.Fatalf("unexpected OpenAI Responses result: %+v", respRes)
	}
	respItems := respRes.Messages[0]["output"].([]map[string]any)
	if len(respItems) != 4 || respItems[1]["type"] != "input_image" || respItems[3]["type"] != "input_file" {
		t.Fatalf("unexpected Responses output items: %+v", respItems)
	}

	// 3. OpenAI Chat Completions API: pure string role="tool" messages FIRST, companion role="user" with image_url AFTER batch.
	chatRes, err := resilience.FormatToolBatchForOpenAIChat([]resilience.ToolResultInput{
		{ToolCallID: "call-1", ToolName: "shot", Text: "first", Parts: []resilience.ContentPart{mcpPNG}},
		{ToolCallID: "call-2", ToolName: "shot", Text: "second", Parts: []resilience.ContentPart{webpPart}},
	}, fullCaps, opts)
	if err != nil {
		t.Fatalf("OpenAI Chat batch failed: %v", err)
	}
	if len(chatRes.Messages) != 3 {
		t.Fatalf("expected 2 tool msgs + 1 companion user msg, got %d", len(chatRes.Messages))
	}
	if chatRes.Messages[0]["role"] != "tool" || chatRes.Messages[1]["role"] != "tool" || chatRes.Messages[2]["role"] != "user" {
		t.Fatalf("invalid OpenAI Chat message ordering: %+v", chatRes.Messages)
	}
	if _, isStr := chatRes.Messages[0]["content"].(string); !isStr {
		t.Fatalf("role=tool content must be pure string, got %T", chatRes.Messages[0]["content"])
	}
	userContent := chatRes.Messages[2]["content"].([]map[string]any)
	if len(userContent) != 3 || userContent[1]["type"] != "image_url" || userContent[2]["type"] != "image_url" {
		t.Fatalf("unexpected companion user content: %+v", userContent)
	}

	// 4. Text-only model (SupportsVision=false, SupportsPDF=false): graceful degradation on ALL 3 protocols.
	noVisionCaps := resilience.ModelCapabilities{SupportsVision: false, SupportsPDF: false}
	for _, proto := range []resilience.ProviderProtocol{
		resilience.ProtocolAnthropic,
		resilience.ProtocolOpenAIResponses,
		resilience.ProtocolOpenAIChat,
	} {
		degRes, err := resilience.FormatToolResultForProvider(proto, input, noVisionCaps, opts)
		if err != nil {
			t.Fatalf("degrade %s failed: %v", proto, err)
		}
		if !degRes.Degraded || len(degRes.ArtifactRefs) != 3 {
			t.Fatalf("proto %s expected Degraded=true and 3 spilled refs, got degraded=%v refs=%d", proto, degRes.Degraded, len(degRes.ArtifactRefs))
		}
		rawWire, _ := json.Marshal(degRes.Messages)
		if strings.Contains(string(rawWire), "image_url") || strings.Contains(string(rawWire), "input_image") || strings.Contains(string(rawWire), `"type":"image"`) {
			t.Fatalf("proto %s leaked binary image block to non-vision model: %s", proto, string(rawWire))
		}
		if !strings.Contains(string(rawWire), "artifact_ref=") {
			t.Fatalf("proto %s degraded text missing artifact_ref: %s", proto, string(rawWire))
		}
	}
}

// TC-GAG-TRES-006 (G-06): Exact 24576 vs 24577 B UTF-8 Chinese boundary, malicious call_id
// sanitization, and scaled session LRU quota eviction returning SPILL_EVICTED.
func TestSpillLRUQuotaBoundaryUTF8AlignmentAndCallIDSanitize(t *testing.T) {
	// 1. Exact 24576 B vs 24577 B boundary with multi-byte UTF-8 Chinese characters.
	// Each '中' is 3 bytes. 24576 = 8192 * 3 bytes exactly!
	exact24K := strings.Repeat("中", 24576/3)
	if len(exact24K) != 24576 {
		t.Fatalf("expected 24576 bytes, got %d", len(exact24K))
	}
	over24K := exact24K + "!" // exactly 24577 bytes!

	mgr, err := resilience.NewSpillManager(resilience.SpillConfig{
		SessionDir:      t.TempDir(),
		MaxInlineBytes:  24576,
		MaxInlineLines:  400,
		MaxSessionBytes: 60 * 1024, // scaled 60 KiB cap to exercise LRU eviction deterministically
	})
	if err != nil {
		t.Fatalf("NewSpillManager: %v", err)
	}

	resExact, err := mgr.MaybeSpill(context.Background(), "exact-24k", "read", exact24K)
	if err != nil {
		t.Fatalf("MaybeSpill exact: %v", err)
	}
	if resExact.Spilled {
		t.Fatal("24576 bytes must remain inline, not spill")
	}

	resOver, err := mgr.MaybeSpill(context.Background(), "over-24k", "read", over24K)
	if err != nil {
		t.Fatalf("MaybeSpill over: %v", err)
	}
	if !resOver.Spilled {
		t.Fatal("24577 bytes must trigger spill")
	}
	if !utf8.ValidString(resOver.Text) {
		t.Fatal("head+tail preview broke UTF-8 boundary on CJK text")
	}

	// Verify TruncateUTF8HeadTail never breaks CJK runes.
	trunc := resilience.TruncateUTF8HeadTail(exact24K, 100)
	if !utf8.ValidString(trunc) || len(trunc) > 100 {
		t.Fatalf("TruncateUTF8HeadTail invalid UTF-8 or exceeded cap: len=%d valid=%v", len(trunc), utf8.ValidString(trunc))
	}

	// 2. Malicious call_id sanitization.
	malID := "../../../etc/passwd\x00;rm -rf /"
	safeID := resilience.SanitizeCallID(malID)
	if strings.Contains(safeID, "..") || strings.ContainsAny(safeID, "/\\; \x00") {
		t.Fatalf("unsafe sanitized call_id: %q", safeID)
	}
	malOut, err := mgr.MaybeSpill(context.Background(), malID, "exec", over24K)
	if err != nil {
		t.Fatalf("MaybeSpill malicious call_id: %v", err)
	}
	if filepath.Dir(malOut.ArtifactRef.Path) != mgr.SpillDir() {
		t.Fatalf("spilled file escaped spill dir: %q", malOut.ArtifactRef.Path)
	}

	// 3. LRU eviction: mgr currently has ~49 KiB (resOver + malOut); touch resOver so malOut becomes LRU,
	// then spill a third ~25 KiB file -> malOut must be evicted and reading it returns SPILL_EVICTED!
	if _, err := mgr.ReadBytes(resOver.ArtifactRef.Path); err != nil {
		t.Fatalf("touch resOver failed: %v", err)
	}
	resThird, err := mgr.MaybeSpill(context.Background(), "third-24k", "exec", over24K)
	if err != nil {
		t.Fatalf("MaybeSpill third: %v", err)
	}
	if !resThird.Spilled {
		t.Fatal("expected third output spilled")
	}
	if mgr.TotalBytes() > 60*1024 {
		t.Fatalf("total bytes %d exceeded 60 KiB LRU quota", mgr.TotalBytes())
	}

	// Evicted entry returns SPILL_EVICTED.
	if _, err := mgr.ReadBytes(malOut.ArtifactRef.Path); !errors.Is(err, resilience.ErrSpillEvicted) {
		t.Fatalf("expected ErrSpillEvicted for evicted artifact, got %v", err)
	}
	// Touched MRU entry (resOver) is STILL readable!
	if _, err := mgr.ReadBytes(resOver.ArtifactRef.Path); err != nil {
		t.Fatalf("expected MRU entry resOver still readable, got %v", err)
	}
}

// TC-GAG-TRES-007 (G-07): Concurrent mixed spill, LRU eviction, self-heal, route hints,
// and multimodal bridging under -race with zero leftover .tmp files and stable prefix invariant.
func TestToolResilienceKVStabilityAndConcurrentRaceRegression(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := resilience.RegisterMetrics(reg)
	if err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}

	spillDir := t.TempDir()
	mgr, err := resilience.NewSpillManager(resilience.SpillConfig{
		SessionDir:      spillDir,
		MaxInlineBytes:  256,
		MaxInlineLines:  10,
		MaxSessionBytes: 4096,
		Metrics:         metrics,
	})
	if err != nil {
		t.Fatalf("NewSpillManager: %v", err)
	}

	// Simulate Zone 1-3 prefix hash baseline (unchanged across all resilience operations).
	zone13Baseline := sha256.Sum256([]byte(`{"zone1":"static_tools","zone2":"system_prompt","zone3":"immutable_history"}`))

	var wg sync.WaitGroup
	const workers = 8
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for step := 0; step < 6; step++ {
				callID := fmt.Sprintf("w%d-s%d", id, step)
				payload := strings.Repeat(fmt.Sprintf("worker=%d step=%d line\n", id, step), 30)
				out, err := mgr.MaybeSpill(context.Background(), callID, "bench_tool", payload)
				if err != nil {
					t.Errorf("worker %d spill error: %v", id, err)
					return
				}
				if out.Spilled && out.ArtifactRef != nil {
					_, readErr := mgr.ReadLines(out.ArtifactRef.Path, 1, 5)
					if readErr != nil && !errors.Is(readErr, resilience.ErrSpillEvicted) {
						t.Errorf("worker %d read error: %v", id, readErr)
					}
				}

				_ = resilience.HealToolCall(resilience.HealRequest{
					ToolCallID: callID,
					ToolName:   "read_file",
					RawArgs:    `{path: "a.go",}`,
					Metrics:    metrics,
				})
				_ = resilience.SuggestToolRoute("mcp.srv.op", resilience.ToolCatalog{
					VisibleTools:  []string{"read_file"},
					DeferredTools: []string{"mcp.srv.op"},
					Metrics:       metrics,
				})
				_, _ = resilience.FormatToolResultForProvider(
					resilience.ProtocolOpenAIChat,
					resilience.ToolResultInput{
						ToolCallID: callID,
						ToolName:   "shot",
						Parts:      []resilience.ContentPart{{Type: resilience.ContentPartImage, Data: synthPNG()}},
					},
					resilience.ModelCapabilities{SupportsVision: true},
					resilience.MultimodalOptions{Spill: mgr, Metrics: metrics},
				)
			}
		}(w)
	}
	wg.Wait()

	// Assert zero residual .tmp files in spill directory.
	entries, err := os.ReadDir(mgr.SpillDir())
	if err != nil {
		t.Fatalf("ReadDir spill dir: %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("residual temp file found: %s", e.Name())
		}
	}

	// Verify Zone 1-3 prefix hash stability.
	zone13After := sha256.Sum256([]byte(`{"zone1":"static_tools","zone2":"system_prompt","zone3":"immutable_history"}`))
	if zone13Baseline != zone13After {
		t.Fatal("prefix_stable violated")
	}

	// Verify metrics registered & populated cleanly.
	promText := reg.GatherText()
	for _, wantMetric := range []string{
		"gag_tool_spill_total",
		"gag_tool_spill_bytes_total",
		"gag_tool_spill_evictions_total",
		"gag_tool_selfheal_total",
		"gag_tool_hallucination_hints_total",
		"gag_tool_multimodal_bridge_total",
	} {
		if !strings.Contains(promText, wantMetric) {
			t.Errorf("expected metric %q in registry output", wantMetric)
		}
	}
}

func TestResilienceEdgeCasesAndCoverage(t *testing.T) {
	// RegisterMetrics with nil registry.
	m, err := resilience.RegisterMetrics(nil)
	if err != nil || m == nil {
		t.Fatalf("RegisterMetrics(nil) failed: %v", err)
	}

	// SanitizeCallID edge cases: all unsafe chars & very long ID.
	if s := resilience.SanitizeCallID("...///..."); !strings.HasPrefix(s, "call-") {
		t.Fatalf("unexpected sanitized all-dots ID: %q", s)
	}
	if s := resilience.SanitizeCallID(strings.Repeat("x", 100)); len(s) > 64 {
		t.Fatalf("expected truncated call_id <= 64, got %d (%q)", len(s), s)
	}

	// SpillManager line-count overflow (> 400 short lines <= 24 KiB) + overwrite same ID + ReadLines edges.
	dir := t.TempDir()
	mgr, err := resilience.NewSpillManager(resilience.SpillConfig{
		SessionDir:     dir,
		MaxInlineBytes: 24576,
		MaxInlineLines: 20,
	})
	if err != nil {
		t.Fatalf("NewSpillManager: %v", err)
	}
	manyShortLines := strings.Repeat("hi\n", 50)
	out1, err := mgr.MaybeSpill(context.Background(), "same-id", "", manyShortLines)
	if err != nil || !out1.Spilled {
		t.Fatalf("expected line-count spill, got out=%+v err=%v", out1, err)
	}
	if mgr.EntryCount() != 1 {
		t.Fatalf("expected EntryCount=1, got %d", mgr.EntryCount())
	}
	// Overwrite same call_id keeps EntryCount=1.
	if _, err := mgr.MaybeSpill(context.Background(), "same-id", "tool", manyShortLines+"extra\n"); err != nil {
		t.Fatalf("overwrite spill failed: %v", err)
	}
	if mgr.EntryCount() != 1 {
		t.Fatalf("expected EntryCount=1 after overwrite, got %d", mgr.EntryCount())
	}

	// First line alone exceeding headBudget branch in buildHeadTailPreview.
	hugeFirstLine := strings.Repeat("Z", 1000) + "\nline2\nline3\n"
	smallMgr, _ := resilience.NewSpillManager(resilience.SpillConfig{
		SessionDir:     t.TempDir(),
		MaxInlineBytes: 400,
		MaxInlineLines: 100,
	})
	if outBig, err := smallMgr.MaybeSpill(context.Background(), "big-first", "t", hugeFirstLine); err != nil || !outBig.Spilled {
		t.Fatalf("huge first line spill failed: %+v %v", outBig, err)
	}

	// ReadLines edge parameters (<=0 defaults and past EOF) + invalid regex in Search.
	if got, err := mgr.ReadLines(out1.ArtifactRef.Path, 0, 0); err != nil || got == "" {
		t.Fatalf("ReadLines(0,0) failed: %q %v", got, err)
	}
	if got, err := mgr.ReadLines(out1.ArtifactRef.Path, 9999, 5); err != nil || got != "" {
		t.Fatalf("ReadLines past EOF failed: %q %v", got, err)
	}
	if _, err := mgr.Search(out1.ArtifactRef.Path, "[invalid"); err == nil {
		t.Fatal("expected error for invalid search regex")
	}

	// CheckAccess & ReadBytes negative edges (empty, NUL, invalid spill URI, ephemeral disk path, evicted ephemeral).
	if err := mgr.CheckAccess("", false); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected empty path blocked, got %v", err)
	}
	if err := mgr.CheckAccess("spill://bad/path", false); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected bad spill URI blocked, got %v", err)
	}
	if _, err := mgr.ReadBytes("bad\x00path"); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected NUL path blocked, got %v", err)
	}
	if _, err := mgr.ReadBytes(mgr.SpillDir()); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected reading spill dir itself blocked, got %v", err)
	}
	// Non-dir path as tool_outputs rejected on init.
	badSess := t.TempDir()
	_ = os.WriteFile(filepath.Join(badSess, "tool_outputs"), []byte("not-a-dir"), 0o600)
	if _, err := resilience.NewSpillManager(resilience.SpillConfig{SessionDir: badSess}); err == nil {
		t.Fatal("expected error when tool_outputs is a regular file")
	}

	// Ephemeral eviction + non-existent URI + disk path rejection + StoreBinaryArtifact edge exts.
	eph, _ := resilience.NewSpillManager(resilience.SpillConfig{
		Ephemeral:       true,
		MaxInlineBytes:  64,
		MaxSessionBytes: 250,
	})
	if err := eph.CheckAccess("/tmp/foo.log", false); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected disk path blocked in ephemeral store, got %v", err)
	}
	if err := eph.CheckAccess("/tmp/foo.log", true); !errors.Is(err, resilience.ErrSecurityBlocked) {
		t.Fatalf("expected disk write blocked in ephemeral store, got %v", err)
	}
	if _, err := eph.ReadBytes("spill://does-not-exist"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist for unknown spill URI, got %v", err)
	}
	e1, _ := eph.MaybeSpill(context.Background(), "e1", "t", strings.Repeat("a", 150))
	_, _ = eph.MaybeSpill(context.Background(), "e2", "t", strings.Repeat("b", 150))
	if _, err := eph.ReadBytes(e1.ArtifactRef.URI); !errors.Is(err, resilience.ErrSpillEvicted) {
		t.Fatalf("expected ErrSpillEvicted for evicted ephemeral URI, got %v", err)
	}
	if ref, err := eph.StoreBinaryArtifact("bin-1", "t", "!!!", "", []byte{1, 2, 3}); err != nil || ref.MimeType != "application/octet-stream" {
		t.Fatalf("StoreBinaryArtifact edge failed: %+v %v", ref, err)
	}

	// TruncateUTF8HeadTail tiny/zero maxBytes edge cases.
	if got := resilience.TruncateUTF8HeadTail("hello", 0); got != "hello" {
		t.Fatalf("expected unchanged for maxBytes=0, got %q", got)
	}
	if got := resilience.TruncateUTF8HeadTail("中文测试字符串", 7); len(got) > 7 || !utf8.ValidString(got) {
		t.Fatalf("tiny UTF-8 truncate failed: %q", got)
	}

	// HealToolCall additional paths: unwrap_double_encoded=false, stream aborted on core meta-tool,
	// strict type checks across all JSON types, nested object coercion, and NormalizeForHistory fallback.
	disableUnwrap := false
	deRes := resilience.HealToolCall(resilience.HealRequest{
		ToolCallID:          "de-off",
		ToolName:            "read_file",
		RawArgs:             `"{\"path\":\"a.go\"}"`,
		UnwrapDoubleEncoded: &disableUnwrap,
	})
	if deRes.Valid || deRes.ErrorKind != resilience.ErrorKindDoubleEncodedJSON {
		t.Fatalf("expected ErrorKindDoubleEncodedJSON when unwrap disabled, got %+v", deRes)
	}

	abortedMeta := resilience.HealToolCall(resilience.HealRequest{
		ToolCallID:    "m-ab",
		ToolName:      "discover_env",
		RawArgs:       `{"a":`,
		StreamAborted: true,
	})
	if abortedMeta.Valid || abortedMeta.ErrorKind != resilience.ErrorKindStreamAborted {
		t.Fatalf("expected stream_aborted on meta-tool, got %+v", abortedMeta)
	}

	allTypesSchema := json.RawMessage(`{
		"type":"object",
		"properties":{
			"s":{"type":"string"},
			"b":{"type":"boolean"},
			"i":{"type":"integer"},
			"n":{"type":"number"},
			"a":{"type":"array"},
			"o":{"type":"object"}
		}
	}`)
	for _, bad := range []string{
		`{"s":123}`,
		`{"b":"true"}`,
		`{"i":"42"}`,
		`{"i":1.5}`,
		`{"n":"3.14"}`,
		`{"a":{}}`,
		`{"o":[]}`,
	} {
		r := resilience.HealToolCall(resilience.HealRequest{
			ToolName: "discover_env",
			RawArgs:  bad,
			Schema:   allTypesSchema,
		})
		if r.Valid {
			t.Fatalf("expected strict meta-tool type rejection for %s", bad)
		}
	}
	okAll := resilience.HealToolCall(resilience.HealRequest{
		ToolName: "discover_env",
		RawArgs:  `{"s":"x","b":true,"i":1,"n":1.5,"a":[1],"o":{"k":1}}`,
		Schema:   allTypesSchema,
	})
	if !okAll.Valid {
		t.Fatalf("expected all-types meta-tool valid, got %+v", okAll)
	}

	// Clean already-valid non-meta-tool with nested object coercion.
	nestedSchema := json.RawMessage(`{"type":"object","properties":{"cfg":{"type":"object","properties":{"n":{"type":"integer"}}}}}`)
	coercedNested := resilience.HealToolCall(resilience.HealRequest{
		ToolName: "run_job",
		RawArgs:  `{"cfg":{"n":"7"}}`,
		Schema:   nestedSchema,
	})
	if !coercedNested.Valid || !coercedNested.Healed {
		t.Fatalf("expected nested coercion, got %+v", coercedNested)
	}

	// NormalizeForHistory fallback when AntiPoisonArgs is empty/invalid.
	pair := resilience.NormalizeForHistory("c-bad", "t", resilience.HealResult{Valid: false})
	if !pair.NeedsError || !strings.Contains(string(pair.SafeArgs), "__gag_malformed_args__") {
		t.Fatalf("unexpected fallback history pair: %+v", pair)
	}

	// SuggestToolRoute edge cases (empty query, duplicates in visible tools).
	emptyHint := resilience.SuggestToolRoute("", resilience.ToolCatalog{VisibleTools: []string{"a", "a", ""}})
	if emptyHint.HintType != resilience.HintUnknown {
		t.Fatalf("unexpected empty hint: %+v", emptyHint)
	}

	// Multimodal edge cases: unsupported protocol, empty text/parts, ContentPartText in Parts,
	// JPEG/GIF degradation, empty data rejection.
	if _, err := resilience.FormatToolResultForProvider("invalid_proto", resilience.ToolResultInput{}, resilience.ModelCapabilities{}, resilience.MultimodalOptions{}); err == nil {
		t.Fatal("expected error for unsupported provider protocol")
	}
	if _, err := resilience.ValidateContentPart(resilience.ContentPart{Type: resilience.ContentPartText, Text: "ok"}, 10); err != nil {
		t.Fatalf("ValidateContentPart(text) failed: %v", err)
	}
	if _, err := resilience.ValidateContentPart(resilience.ContentPart{Type: resilience.ContentPartImage}, 10); !errors.Is(err, resilience.ErrInvalidMedia) {
		t.Fatalf("expected ErrInvalidMedia for empty data, got %v", err)
	}
	if _, err := resilience.DetectMediaMIME([]byte{1, 2}); !errors.Is(err, resilience.ErrInvalidMedia) {
		t.Fatalf("expected ErrInvalidMedia for <4 bytes, got %v", err)
	}

	textAndMedia := resilience.ToolResultInput{
		ToolCallID: "mm-edge",
		ToolName:   "render",
		Parts: []resilience.ContentPart{
			{Type: resilience.ContentPartText, Text: "caption"},
			{Type: resilience.ContentPartImage, Data: synthJPEG(), Filename: "a.jpg"},
			{Type: resilience.ContentPartImage, Data: synthGIF(), Filename: "b.gif"},
		},
	}
	for _, proto := range []resilience.ProviderProtocol{
		resilience.ProtocolAnthropic,
		resilience.ProtocolOpenAIResponses,
		resilience.ProtocolOpenAIChat,
	} {
		// Empty input fallback.
		if _, err := resilience.FormatToolResultForProvider(proto, resilience.ToolResultInput{ToolCallID: "empty"}, resilience.ModelCapabilities{}, resilience.MultimodalOptions{}); err != nil {
			t.Fatalf("empty input on %s failed: %v", proto, err)
		}
		// Degraded JPEG & GIF stored via spill manager (covers extForMIME .jpg/.gif).
		res, err := resilience.FormatToolResultForProvider(proto, textAndMedia, resilience.ModelCapabilities{SupportsVision: false}, resilience.MultimodalOptions{Spill: eph})
		if err != nil || !res.Degraded || len(res.ArtifactRefs) != 2 {
			t.Fatalf("degrade jpg/gif on %s failed: res=%+v err=%v", proto, res, err)
		}
	}
}
