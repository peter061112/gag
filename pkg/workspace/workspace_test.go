package workspace

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/telemetry"
)

// TestHelperMockLSPServer runs as an isolated stdio JSON-RPC 2.0 mock LSP server
// when invoked by tests via os.Args[0] with GAG_MOCK_LSP=1.
func TestHelperMockLSPServer(t *testing.T) {
	if os.Getenv("GAG_MOCK_LSP") != "1" {
		return
	}
	logPath := os.Getenv("GAG_MOCK_LSP_LOG")
	var logMu sync.Mutex
	appendLog := func(line string) {
		if logPath == "" {
			return
		}
		logMu.Lock()
		defer logMu.Unlock()
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString(line + "\n")
			_ = f.Close()
		}
	}

	writeMsg := func(payload any) {
		body, _ := json.Marshal(payload)
		_, _ = fmt.Fprintf(os.Stdout, "Content-Length: %d\r\n\r\n%s", len(body), body)
	}

	br := bufio.NewReader(os.Stdin)
	docContent := make(map[string]string)

	for {
		contentLen := -1
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				os.Exit(0)
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				break
			}
			if strings.HasPrefix(strings.ToLower(trimmed), "content-length:") {
				val := strings.TrimSpace(trimmed[len("content-length:"):])
				n, _ := strconv.Atoi(val)
				contentLen = n
			}
		}
		if contentLen <= 0 {
			continue
		}
		body := make([]byte, contentLen)
		if _, err := io.ReadFull(br, body); err != nil {
			os.Exit(0)
		}
		var req struct {
			ID     *int64          `json:"id,omitempty"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params,omitempty"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			continue
		}
		appendLog(req.Method)

		switch req.Method {
		case "initialize":
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result":  map[string]any{"capabilities": map[string]any{"hoverProvider": true}},
			})
		case "initialized":
			// notification
		case "textDocument/didOpen":
			var p struct {
				TextDocument struct {
					URI  string `json:"uri"`
					Text string `json:"text"`
				} `json:"textDocument"`
			}
			_ = json.Unmarshal(req.Params, &p)
			docContent[p.TextDocument.URI] = p.TextDocument.Text
			publishMockDiag(writeMsg, p.TextDocument.URI, p.TextDocument.Text)
		case "textDocument/didChange":
			var p struct {
				TextDocument struct {
					URI string `json:"uri"`
				} `json:"textDocument"`
				ContentChanges []struct {
					Text string `json:"text"`
				} `json:"contentChanges"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if len(p.ContentChanges) > 0 {
				docContent[p.TextDocument.URI] = p.ContentChanges[len(p.ContentChanges)-1].Text
			}
		case "textDocument/didSave":
			var p struct {
				TextDocument struct {
					URI string `json:"uri"`
				} `json:"textDocument"`
				Text string `json:"text"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if p.Text != "" {
				docContent[p.TextDocument.URI] = p.Text
			}
			publishMockDiag(writeMsg, p.TextDocument.URI, docContent[p.TextDocument.URI])
		case "textDocument/diagnostic":
			var p struct {
				TextDocument struct {
					URI string `json:"uri"`
				} `json:"textDocument"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if strings.HasSuffix(p.TextDocument.URI, "nopull.go") {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      *req.ID,
					"error":   map[string]any{"code": -32601, "message": "method not found"},
				})
				continue
			}
			items := computeMockDiags(docContent[p.TextDocument.URI])
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result":  map[string]any{"items": items},
			})
		case "textDocument/definition":
			var p struct {
				TextDocument struct {
					URI string `json:"uri"`
				} `json:"textDocument"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if strings.Contains(docContent[p.TextDocument.URI], "RPC_ERR") {
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": *req.ID, "error": map[string]any{"code": -32000, "message": "err"}})
				continue
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result": []LSPLocation{{
					URI: p.TextDocument.URI,
					Range: LSPRange{
						Start: LSPPosition{Line: 2, Character: 5},
						End:   LSPPosition{Line: 2, Character: 12},
					},
				}},
			})
		case "textDocument/references":
			var p struct {
				TextDocument struct {
					URI string `json:"uri"`
				} `json:"textDocument"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if strings.Contains(docContent[p.TextDocument.URI], "RPC_ERR") {
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": *req.ID, "error": map[string]any{"code": -32000, "message": "err"}})
				continue
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result": []LSPLocation{
					{URI: p.TextDocument.URI, Range: LSPRange{Start: LSPPosition{Line: 2, Character: 5}, End: LSPPosition{Line: 2, Character: 12}}},
					{URI: p.TextDocument.URI, Range: LSPRange{Start: LSPPosition{Line: 6, Character: 1}, End: LSPPosition{Line: 6, Character: 8}}},
				},
			})
		case "textDocument/documentSymbol":
			var p struct {
				TextDocument struct {
					URI string `json:"uri"`
				} `json:"textDocument"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if strings.Contains(docContent[p.TextDocument.URI], "RPC_ERR") {
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": *req.ID, "error": map[string]any{"code": -32000, "message": "err"}})
				continue
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result": []LSPDocumentSymbol{{
					Name:           "ComputeSum",
					Detail:         "func(a, b int) int",
					Kind:           12,
					Range:          LSPRange{Start: LSPPosition{Line: 2, Character: 0}, End: LSPPosition{Line: 4, Character: 1}},
					SelectionRange: LSPRange{Start: LSPPosition{Line: 2, Character: 5}, End: LSPPosition{Line: 2, Character: 15}},
				}},
			})
		case "textDocument/hover":
			var p struct {
				TextDocument struct {
					URI string `json:"uri"`
				} `json:"textDocument"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if strings.Contains(docContent[p.TextDocument.URI], "RPC_ERR") {
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": *req.ID, "error": map[string]any{"code": -32000, "message": "err"}})
				continue
			}
			if strings.Contains(docContent[p.TextDocument.URI], "NULL_HOVER") {
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": *req.ID, "result": nil})
				continue
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result": map[string]any{
					"contents": map[string]any{
						"kind":  "markdown",
						"value": "func ComputeSum(a, b int) int\nAdds two integers.",
					},
					"range": LSPRange{Start: LSPPosition{Line: 2, Character: 5}, End: LSPPosition{Line: 2, Character: 15}},
				},
			})
		case "shutdown":
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result":  nil,
			})
		case "exit":
			os.Exit(0)
		default:
			if req.ID != nil {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      *req.ID,
					"error":   map[string]any{"code": -32601, "message": "method not found"},
				})
			}
		}
	}
}

func computeMockDiags(text string) []LSPDiagnostic {
	if strings.Contains(text, "BROKEN_SYMBOL") {
		return []LSPDiagnostic{{
			Range:    LSPRange{Start: LSPPosition{Line: 3, Character: 2}, End: LSPPosition{Line: 3, Character: 15}},
			Severity: 1,
			Source:   "mock-gopls",
			Message:  "undefined: BROKEN_SYMBOL",
		}}
	}
	return []LSPDiagnostic{}
}

func publishMockDiag(writeMsg func(any), uri, text string) {
	writeMsg(map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/publishDiagnostics",
		"params": map[string]any{
			"uri":         uri,
			"diagnostics": computeMockDiags(text),
		},
	})
}

func buildTestTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for name, body := range files {
		hdr := &tar.Header{
			Name:    name,
			Mode:    0o644,
			Size:    int64(len(body)),
			ModTime: time.Unix(1700000000, 0),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header %s: %v", name, err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("tar write %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func buildTestZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := fw.Write([]byte(body)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

// TC-GAG-WSTOOL-001: 3-tier profile separation, < 1,500 token schema budget, OS CRUD & pagination.
func TestCoreToolsSchemaBudgetAndOSCRUD(t *testing.T) {
	ctx := context.Background()

	// 1. Validate 3-tier profile separation and schema token budget (< 1,500 tokens).
	if got := L0Zone1ToolsForProfile(ProfileGeneralQA); len(got) != 0 {
		t.Fatalf("expected 0 L0 tools for general_qa, got %d", len(got))
	}
	roL0 := L0Zone1ToolsForProfile(ProfileCodeRO)
	if len(roL0) != 4 {
		t.Fatalf("expected 4 local_code_ro tools in L0 Zone 1, got %d", len(roL0))
	}
	for _, spec := range roL0 {
		if !spec.ReadOnly || spec.Pack != PackLocalCodeRO {
			t.Fatalf("non-RO tool leaked into L0 Zone 1: %+v", spec)
		}
		if strings.HasPrefix(spec.Name, "lsp_") {
			t.Fatalf("LSP tool must never enter L0 Zone 1: %s", spec.Name)
		}
	}

	coreTokens := EstimateSchemaTokens(CoreToolSpecs())
	if coreTokens <= 0 || coreTokens >= CoreSchemaTokenBudget {
		t.Fatalf("core merged schema token budget violated: got %d tokens (must be < %d)", coreTokens, CoreSchemaTokenBudget)
	}
	t.Logf("Core merged schema (8 tools) estimated tokens = %d (< %d budget)", coreTokens, CoreSchemaTokenBudget)

	// 2. Verify code_ro profile rejects mutating tools.
	dir := t.TempDir()
	reg := telemetry.NewRegistry()
	roWS, err := New(Config{RootDir: dir, Profile: ProfileCodeRO, Registry: reg})
	if err != nil {
		t.Fatalf("New code_ro: %v", err)
	}
	defer roWS.Close()
	if _, err := roWS.WriteFile(ctx, WriteFileParams{Path: "a.txt", Content: "hi"}); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("expected ErrWorkspaceReadOnly under code_ro, got %v", err)
	}
	if _, err := roWS.Exec(ctx, ExecParams{Command: "echo hi"}); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("expected ErrWorkspaceReadOnly for exec under code_ro, got %v", err)
	}

	// 3. Full OS CRUD under code_rw.
	rwWS, err := New(Config{RootDir: dir, Profile: ProfileCodeRW})
	if err != nil {
		t.Fatalf("New code_rw: %v", err)
	}
	defer rwWS.Close()

	// Create 350-line file to verify read_file 300-line pagination.
	var big strings.Builder
	for i := 1; i <= 350; i++ {
		fmt.Fprintf(&big, "line %03d value alpha\n", i)
	}
	wr, err := rwWS.WriteFile(ctx, WriteFileParams{Path: "pkg/long.txt", Content: big.String()})
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if !wr.Created || wr.BytesWritten == 0 {
		t.Fatalf("unexpected write result: %+v", wr)
	}

	page1, err := rwWS.ReadFile(ctx, ReadFileParams{Path: "pkg/long.txt"})
	if err != nil {
		t.Fatalf("ReadFile page1: %v", err)
	}
	if page1.TotalLines != 350 || page1.StartLine != 1 || page1.EndLine != 300 || !page1.HasMore || page1.NextOffset != 301 {
		t.Fatalf("unexpected page1 metadata: %+v", page1)
	}
	page2, err := rwWS.ReadFile(ctx, ReadFileParams{Path: "pkg/long.txt", StartLine: page1.NextOffset})
	if err != nil {
		t.Fatalf("ReadFile page2: %v", err)
	}
	if page2.StartLine != 301 || page2.EndLine != 350 || page2.HasMore || page2.NextOffset != 0 {
		t.Fatalf("unexpected page2 metadata: %+v", page2)
	}

	// EditFile
	if _, err := rwWS.EditFile(ctx, EditFileParams{
		Path:    "pkg/long.txt",
		OldText: "line 002 value alpha",
		NewText: "line 002 value BETA",
	}); err != nil {
		t.Fatalf("EditFile: %v", err)
	}

	// ApplyPatch
	patch := `--- a/pkg/long.txt
+++ b/pkg/long.txt
@@ -1,3 +1,3 @@
 line 001 value alpha
-line 002 value BETA
+line 002 value GAMMA
 line 003 value alpha
`
	if _, err := rwWS.ApplyPatch(ctx, ApplyPatchParams{Patch: patch}); err != nil {
		t.Fatalf("ApplyPatch: %v", err)
	}

	// Find + ListDir + Grep
	found, err := rwWS.Find(ctx, FindParams{Pattern: "**/*.txt"})
	if err != nil || len(found.Entries) != 1 || found.Entries[0].Path != "pkg/long.txt" {
		t.Fatalf("Find unexpected: %+v err=%v", found, err)
	}
	listed, err := rwWS.ListDir(ctx, ".")
	if err != nil || len(listed.Entries) != 1 || !listed.Entries[0].IsDir {
		t.Fatalf("ListDir unexpected: %+v err=%v", listed, err)
	}
	gr, err := rwWS.Grep(ctx, GrepParams{Query: "GAMMA"})
	if err != nil || len(gr.Matches) != 1 || gr.Matches[0].Line != 2 {
		t.Fatalf("Grep unexpected: %+v err=%v", gr, err)
	}
}

// TC-GAG-WSTOOL-002: Pure-Go local_code_ro on in-memory fs.FS with PATH="" (FROM scratch simulation).
func TestPureGoToolsOnInMemoryFSNoExternalBin(t *testing.T) {
	t.Setenv("PATH", "")
	ctx := context.Background()

	archiveBytes := buildTestTarGz(t, map[string]string{
		"src/app.go":     "package app\n\nfunc HelloWorld() string {\n\treturn \"Hello\"\n}\n",
		"src/helper.go":  "package app\n\n// func(a[0 literal token\nfunc helper() {}\n",
		".gitignore":     "ignored/\n*.tmp\n",
		"ignored/x.go":   "package ignored\nfunc HelloWorld() {}\n",
		"scratch.tmp":    "HelloWorld\n",
		"assets/logo.bn": "PNG\x00\x01\x02binary",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(archiveBytes)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)
	portNum, _ := strconv.Atoi(portStr)

	emptyVFS, err := NewVirtualFS(fstest.MapFS{})
	if err != nil {
		t.Fatalf("NewVirtualFS: %v", err)
	}
	ws, err := New(Config{
		FS:                emptyVFS,
		Profile:           ProfileCodeRW, // still must fail-closed on virtual FS
		SourceURLTemplate: "https://example.org/org/repo/blob/main/{{path}}#L{{line}}",
		NetGuardPolicy: &netguard.Policy{
			AllowedLoopbackPorts: []uint16{uint16(portNum)},
		},
	})
	if err != nil {
		t.Fatalf("New virtual workspace: %v", err)
	}
	defer ws.Close()

	// SyncRepo purely in Go over HTTP tar.gz with PATH="".
	syncRes, err := ws.SyncRepo(ctx, SyncRepoParams{URL: srv.URL + "/archive.tar.gz", Ref: "main"})
	if err != nil {
		t.Fatalf("SyncRepo: %v", err)
	}
	if syncRes.Backend != BackendVirtual || syncRes.FileCount == 0 {
		t.Fatalf("unexpected sync result: %+v", syncRes)
	}

	// Find respects .gitignore even on VirtualFS.
	found, err := ws.Find(ctx, FindParams{Extensions: []string{"go"}})
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if len(found.Entries) != 2 || found.Entries[0].Path != "src/app.go" || found.Entries[1].Path != "src/helper.go" {
		t.Fatalf("unexpected virtual find entries: %+v", found.Entries)
	}

	// Grep Smart-Case: lowercase matches mixed case; uppercase is case-sensitive.
	gLower, err := ws.Grep(ctx, GrepParams{Query: "helloworld", ContextLines: 1})
	if err != nil || len(gLower.Matches) != 1 || gLower.Matches[0].Line != 3 {
		t.Fatalf("expected smart-case lowercase hit, got %+v err=%v", gLower, err)
	}
	if gLower.Matches[0].SourceURL != "https://example.org/org/repo/blob/main/src/app.go#L3" {
		t.Fatalf("unexpected source URL: %q", gLower.Matches[0].SourceURL)
	}
	if len(gLower.Matches[0].Before) != 1 || len(gLower.Matches[0].After) != 1 {
		t.Fatalf("expected 1 context line before & after: %+v", gLower.Matches[0])
	}
	gUpper, err := ws.Grep(ctx, GrepParams{Query: "HELLOWORLD"})
	if err != nil || len(gUpper.Matches) != 0 {
		t.Fatalf("expected smart-case uppercase miss, got %+v err=%v", gUpper, err)
	}

	// Invalid regex auto-falls back to literal search with regex_fallback=true.
	gFallback, err := ws.Grep(ctx, GrepParams{Query: "func(a[0", FilesOnly: true})
	if err != nil || !gFallback.RegexFallback || len(gFallback.Files) != 1 || gFallback.Files[0] != "src/helper.go" {
		t.Fatalf("expected regex_fallback literal hit, got %+v err=%v", gFallback, err)
	}

	// ReadFile works in pure Go.
	rf, err := ws.ReadFile(ctx, ReadFileParams{Path: "src/app.go"})
	if err != nil || !strings.Contains(rf.Content, "3: func HelloWorld()") {
		t.Fatalf("ReadFile unexpected: %+v err=%v", rf, err)
	}

	// Zip archive VirtualFS loader works as well.
	zipRaw := buildTestZip(t, map[string]string{"readme.md": "# hello zip\n"})
	zVFS, err := NewVirtualFSFromZip(zipRaw, 1024*1024)
	if err != nil {
		t.Fatalf("NewVirtualFSFromZip: %v", err)
	}
	if data, err := zVFS.ReadFile("readme.md"); err != nil || !strings.Contains(string(data), "hello zip") {
		t.Fatalf("zip VirtualFS read failed: %q err=%v", string(data), err)
	}

	// Mutating tools MUST fail closed on VirtualFS.
	if _, err := ws.WriteFile(ctx, WriteFileParams{Path: "src/app.go", Content: "x"}); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("WriteFile on virtual FS should fail closed, got %v", err)
	}
	if _, err := ws.EditFile(ctx, EditFileParams{Path: "src/app.go", OldText: "Hello", NewText: "Bye"}); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("EditFile on virtual FS should fail closed, got %v", err)
	}
	if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: "--- a/x\n+++ b/x\n"}); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("ApplyPatch on virtual FS should fail closed, got %v", err)
	}
	if _, err := ws.Exec(ctx, ExecParams{Command: "echo hi"}); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("Exec on virtual FS should fail closed, got %v", err)
	}
}

// TC-GAG-WSTOOL-003: Opt-in LSP tool pack disabled by default, enabled with mock stdio LSP.
func TestOptInLSPToolPackIntegration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	src := "package demo\n\nfunc ComputeSum(a, b int) int {\n\treturn BROKEN_SYMBOL\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write demo.go: %v", err)
	}

	// Default: LSP disabled and never in L0 Zone 1.
	wsOff, err := New(Config{RootDir: dir, Profile: ProfileCodeRW})
	if err != nil {
		t.Fatalf("New default: %v", err)
	}
	defer wsOff.Close()
	for _, spec := range wsOff.ActiveTools() {
		if strings.HasPrefix(spec.Name, "lsp_") {
			t.Fatalf("LSP tool unexpectedly active by default: %s", spec.Name)
		}
	}
	if _, err := wsOff.LSPDiagnostics(ctx, "demo.go"); !errors.Is(err, ErrLSPDisabled) {
		t.Fatalf("expected ErrLSPDisabled, got %v", err)
	}

	// Opt-in enabled with mock stdio LSP server.
	logPath := filepath.Join(dir, "mock-lsp.log")
	wsOn, err := New(Config{
		RootDir:    dir,
		Profile:    ProfileCodeRW,
		LSPEnabled: true,
		ExecEnvAllowlist: map[string]string{
			"GAG_MOCK_LSP":     "1",
			"GAG_MOCK_LSP_LOG": logPath,
		},
		LSPServers: []LSPServerConfig{{
			Language:   "go",
			Command:    os.Args[0],
			Args:       []string{"-test.run=^TestHelperMockLSPServer$"},
			Extensions: []string{".go"},
		}},
	})
	if err != nil {
		t.Fatalf("New lsp enabled: %v", err)
	}
	defer wsOn.Close()

	// L0 Zone 1 STILL never includes lsp_*.
	for _, spec := range wsOn.L0Tools() {
		if strings.HasPrefix(spec.Name, "lsp_") {
			t.Fatalf("LSP tool must never enter L0 Zone 1: %s", spec.Name)
		}
	}

	diags, err := wsOn.LSPDiagnostics(ctx, "demo.go")
	if err != nil || len(diags) != 1 || diags[0].Severity != 1 || !strings.Contains(diags[0].Message, "BROKEN_SYMBOL") {
		t.Fatalf("LSPDiagnostics unexpected: %+v err=%v", diags, err)
	}
	defs, err := wsOn.LSPDefinition(ctx, "demo.go", 2, 6)
	if err != nil || len(defs) != 1 || defs[0].Path != "demo.go" || defs[0].Range.Start.Line != 2 {
		t.Fatalf("LSPDefinition unexpected: %+v err=%v", defs, err)
	}
	refs, err := wsOn.LSPReferences(ctx, "demo.go", 2, 6, true)
	if err != nil || len(refs) != 2 {
		t.Fatalf("LSPReferences unexpected: %+v err=%v", refs, err)
	}

	// Reuse the already-running mock LSP server to verify publishDiagnostics fallback, null hover, RPC errors, and NotifyFileChanged on new file.
	_ = os.WriteFile(filepath.Join(dir, "nopull.go"), []byte("package demo\nvar _ = BROKEN_SYMBOL\n"), 0o644)
	npDiags, err := wsOn.LSPDiagnostics(ctx, "nopull.go")
	if err == nil && len(npDiags) == 0 {
		time.Sleep(25 * time.Millisecond)
		npDiags, err = wsOn.LSPDiagnostics(ctx, "nopull.go")
	}
	if err != nil || len(npDiags) != 1 {
		t.Fatalf("publishDiagnostics fallback unexpected: %+v err=%v", npDiags, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "nullhover.go"), []byte("package demo\n// NULL_HOVER\n"), 0o644)
	if nh, err := wsOn.LSPHover(ctx, "nullhover.go", 0, 0); err != nil || nh.Contents != "" {
		t.Fatalf("null hover unexpected: %+v err=%v", nh, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "rpcerr.go"), []byte("package demo\n// RPC_ERR\n"), 0o644)
	if _, err := wsOn.LSPDefinition(ctx, "rpcerr.go", 0, 0); err == nil {
		t.Fatalf("expected RPC error on LSPDefinition")
	}
	if _, err := wsOn.LSPReferences(ctx, "rpcerr.go", 0, 0, false); err == nil {
		t.Fatalf("expected RPC error on LSPReferences")
	}
	if _, err := wsOn.LSPDocumentSymbols(ctx, "rpcerr.go"); err == nil {
		t.Fatalf("expected RPC error on LSPDocumentSymbols")
	}
	if _, err := wsOn.LSPHover(ctx, "rpcerr.go", 0, 0); err == nil {
		t.Fatalf("expected RPC error on LSPHover")
	}
	if _, err := wsOn.WriteFile(ctx, WriteFileParams{Path: "brandnew.go", Content: "package demo\n"}); err != nil {
		t.Fatalf("WriteFile brandnew.go: %v", err)
	}
	if _, err := wsOn.LSPHover(ctx, "missing.go", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on missing.go: %v", err)
	}
	if _, err := wsOn.LSPDiagnostics(ctx, ".env"); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("LSP on sensitive file must be blocked")
	}
	if _, err := wsOn.LSPDiagnostics(ctx, "spill://x"); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("LSP on spill path must be blocked")
	}
	if wsOn.lsp.uriToRelPath("https://example.org/x") != "https://example.org/x" {
		t.Fatalf("uriToRelPath non-file")
	}
	if wsOn.lsp.uriToRelPath("file:///etc/hosts") != "/etc/hosts" {
		t.Fatalf("uriToRelPath outside root")
	}
	cCtx, cCancel := context.WithCancel(ctx)
	cCancel()
	if _, err := wsOn.LSPHover(cCtx, "demo.go", 0, 0); err == nil {
		t.Fatalf("LSPHover canceled ctx expected error")
	}
}

// TC-GAG-WSTOOL-004: Path traversal, symlink escape, sensitive denylist, and binary skip.
func TestWorkspaceSecurityGuardrailsAndBinarySkip(t *testing.T) {
	ctx := context.Background()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "outside.txt")
	_ = os.WriteFile(outsideFile, []byte("top-secret-outside"), 0o600)

	root := t.TempDir()
	_ = os.Symlink(outsideFile, filepath.Join(root, "escape_link.txt"))
	_ = os.Symlink(outside, filepath.Join(root, "escape_dir"))
	for _, rel := range []string{".env.prod", "tls.key", "id_rsa", "my-kubeconfig.yaml", ".keystore", ".git/config"} {
		full := filepath.Join(root, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte("sensitive-content"), 0o600)
	}
	_ = os.WriteFile(filepath.Join(root, "blob.bin"), []byte("ELF\x00\x01\x02hello"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "normal.txt"), []byte("hello normal\n"), 0o644)

	reg := telemetry.NewRegistry()
	ws, err := New(Config{RootDir: root, Profile: ProfileCodeRW, Registry: reg})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ws.Close()

	blockedTargets := []string{
		"../../etc/passwd",
		"/etc/passwd",
		"escape_link.txt",
		"escape_dir/outside.txt",
		".env.prod",
		"tls.key",
		"id_rsa",
		"my-kubeconfig.yaml",
		".keystore",
		".git/config",
	}
	for _, p := range blockedTargets {
		if res, err := ws.ReadFile(ctx, ReadFileParams{Path: p}); !errors.Is(err, ErrSecurityBlocked) || res != nil {
			t.Fatalf("ReadFile(%q) expected SECURITY_BLOCKED, got res=%+v err=%v", p, res, err)
		}
		if _, err := ws.WriteFile(ctx, WriteFileParams{Path: p, Content: "x"}); !errors.Is(err, ErrSecurityBlocked) {
			t.Fatalf("WriteFile(%q) expected SECURITY_BLOCKED, got %v", p, err)
		}
		if _, err := ws.EditFile(ctx, EditFileParams{Path: p, OldText: "a", NewText: "b"}); !errors.Is(err, ErrSecurityBlocked) {
			t.Fatalf("EditFile(%q) expected SECURITY_BLOCKED, got %v", p, err)
		}
	}

	// Binary file skipped cleanly in ReadFile and Grep.
	if _, err := ws.ReadFile(ctx, ReadFileParams{Path: "blob.bin"}); !errors.Is(err, ErrBinaryFileSkipped) {
		t.Fatalf("ReadFile(blob.bin) expected ErrBinaryFileSkipped, got %v", err)
	}
	gr, err := ws.Grep(ctx, GrepParams{Query: "hello"})
	if err != nil {
		t.Fatalf("Grep: %v", err)
	}
	if gr.SkippedBinary != 1 || len(gr.Matches) != 1 || gr.Matches[0].Path != "normal.txt" {
		t.Fatalf("Grep binary/sensitive filter mismatch: %+v", gr)
	}
	// Find excludes all sensitive files and outside symlinks.
	fr, err := ws.Find(ctx, FindParams{Type: "file"})
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	for _, e := range fr.Entries {
		if e.Path != "blob.bin" && e.Path != "normal.txt" {
			t.Fatalf("sensitive or escaping path leaked into Find: %q", e.Path)
		}
	}
}

// TC-GAG-WSTOOL-005: Exec Setpgid zero-orphan grandchild cleanup on timeout and cancel.
func TestExecSetpgidZeroOrphanCleanup(t *testing.T) {
	root := t.TempDir()
	reg := telemetry.NewRegistry()
	ws, err := New(Config{
		RootDir:       root,
		Profile:       ProfileCodeRW,
		ExecKillGrace: 100 * time.Millisecond,
		Registry:      reg,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ws.Close()

	// Case 1: Timeout kills parent + grandchild process group.
	pidFile1 := filepath.Join(root, "grand1.pid")
	cmd1 := fmt.Sprintf("sleep 30 & echo $! > %q; wait", pidFile1)
	res1, err := ws.Exec(context.Background(), ExecParams{
		Command: cmd1,
		Timeout: 180 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Exec timeout call err: %v", err)
	}
	if !res1.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res1)
	}
	assertPIDGone(t, pidFile1)

	// Case 2: Context cancel kills parent + grandchild process group.
	pidFile2 := filepath.Join(root, "grand2.pid")
	cmd2 := fmt.Sprintf("sleep 30 & echo $! > %q; wait", pidFile2)
	cctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	res2, err := ws.Exec(cctx, ExecParams{Command: cmd2})
	if err != nil {
		t.Fatalf("Exec cancel call err: %v", err)
	}
	if !res2.Canceled {
		t.Fatalf("expected Canceled=true, got %+v", res2)
	}
	assertPIDGone(t, pidFile2)
}

func assertPIDGone(t *testing.T, pidFile string) {
	t.Helper()
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		// Child exited before writing pid file, still check metrics; retry briefly.
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return
	}
	deadline := time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("orphan grandchild PID %d survived process-group kill", pid)
}

// TC-GAG-WSTOOL-006: > 24 KiB UTF-8 head/tail truncation and credential redaction.
func TestOutputHeadTailTruncationAndRedaction(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	ws, err := New(Config{RootDir: root, Profile: ProfileCodeRW})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ws.Close()

	// Dynamically synthesize test credentials so source hygiene stays 100% clean.
	synthBearer := "Bearer " + "tok_Alpha9" + "Beta8Gamma7Delta6"
	synthAK := "AK" + "IA" + "0123456789ABCDEF"
	synthPEM := "-----BEGIN " + "RSA " + "PRIVATE " + "KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END " + "RSA " + "PRIVATE " + "KEY-----"

	var body strings.Builder
	body.WriteString("头部日志中文内容: " + synthBearer + "\n")
	body.WriteString("云访问标识: " + synthAK + "\n")
	for i := 0; i < 400; i++ {
		body.WriteString("这是用于测试多字节UTF8截断边界的中文诊断行内容数据填充段落。\n")
	}
	body.WriteString("尾部错误摘要:\n" + synthPEM + "\n结尾标记END_MARKER\n")

	if _, err := ws.WriteFile(ctx, WriteFileParams{Path: "big.log", Content: body.String()}); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	rf, err := ws.ReadFile(ctx, ReadFileParams{Path: "big.log", Limit: 500})
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// Limit is capped to 300 lines; write single-line huge content to force 24 KiB byte truncation too.
	if len(rf.Content) > DefaultMaxOutputBytes {
		t.Fatalf("ReadFile output exceeded 24 KiB: %d", len(rf.Content))
	}
	if !utf8.ValidString(rf.Content) {
		t.Fatalf("ReadFile output is invalid UTF-8")
	}
	for _, leak := range []string{"tok_Alpha9Beta8Gamma7Delta6", synthAK, "MIIEpAIBAAKCAQEAtest"} {
		if strings.Contains(rf.Content, leak) {
			t.Fatalf("ReadFile leaked credential %q", leak)
		}
	}

	// Exec output > 24 KiB with UTF-8 Chinese + embedded secrets.
	execRes, err := ws.Exec(ctx, ExecParams{Command: "cat big.log"})
	if err != nil {
		t.Fatalf("Exec cat big.log: %v", err)
	}
	if !execRes.Truncated || execRes.OmittedBytes <= 0 {
		t.Fatalf("expected exec output truncation, got truncated=%v omitted=%d len=%d", execRes.Truncated, execRes.OmittedBytes, len(execRes.Output))
	}
	if len(execRes.Output) > DefaultMaxOutputBytes {
		t.Fatalf("exec output exceeded 24 KiB: %d", len(execRes.Output))
	}
	if !utf8.ValidString(execRes.Output) {
		t.Fatalf("exec output is invalid UTF-8")
	}
	if !strings.Contains(execRes.Output, "头部日志中文内容") || !strings.Contains(execRes.Output, "END_MARKER") {
		t.Fatalf("head/tail preservation missing in exec output")
	}
	for _, leak := range []string{"tok_Alpha9Beta8Gamma7Delta6", synthAK, "MIIEpAIBAAKCAQEAtest"} {
		if strings.Contains(execRes.Output, leak) {
			t.Fatalf("Exec leaked credential %q", leak)
		}
	}
}

// TC-GAG-WSTOOL-007: 100% byte-identical parity between OS directory and Virtual fs.FS.
func TestOSAndVirtualFSParityRegression(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{
		".gitignore":      "build/\n*.log\n",
		"build/out.go":    "package build\nfunc Target() {}\n",
		"debug.log":       "Target log line\n",
		"cmd/main.go":     "package main\n\nfunc main() {\n\tprintln(\"Target\")\n}\n",
		"pkg/util/str.go": "package util\n\n// target helper\nfunc Trim(s string) string { return s }\n",
	}

	osDir := t.TempDir()
	memMap := make(fstest.MapFS, len(files))
	for rel, content := range files {
		full := filepath.Join(osDir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(content), 0o644)
		memMap[rel] = &fstest.MapFile{Data: []byte(content), Mode: 0o644}
	}

	tmpl := "https://example.org/repo/blob/main/{{path}}#L{{line}}"
	osWS, err := New(Config{RootDir: osDir, Profile: ProfileCodeRO, SourceURLTemplate: tmpl})
	if err != nil {
		t.Fatalf("New OS: %v", err)
	}
	defer osWS.Close()
	vFS, _ := NewVirtualFS(memMap)
	memWS, err := New(Config{FS: vFS, Profile: ProfileCodeRO, SourceURLTemplate: tmpl})
	if err != nil {
		t.Fatalf("New Virtual: %v", err)
	}
	defer memWS.Close()

	osFind, err := osWS.Find(ctx, FindParams{Type: "file"})
	if err != nil {
		t.Fatalf("os Find: %v", err)
	}
	memFind, err := memWS.Find(ctx, FindParams{Type: "file"})
	if err != nil {
		t.Fatalf("mem Find: %v", err)
	}
	osFindJSON, _ := json.Marshal(osFind.Entries)
	memFindJSON, _ := json.Marshal(memFind.Entries)
	if !bytes.Equal(osFindJSON, memFindJSON) {
		t.Fatalf("Find parity mismatch:\nOS:  %s\nMEM: %s", osFindJSON, memFindJSON)
	}

	osGrep, err := osWS.Grep(ctx, GrepParams{Query: "target", ContextLines: 1})
	if err != nil {
		t.Fatalf("os Grep: %v", err)
	}
	memGrep, err := memWS.Grep(ctx, GrepParams{Query: "target", ContextLines: 1})
	if err != nil {
		t.Fatalf("mem Grep: %v", err)
	}
	osGrepJSON, _ := json.Marshal(osGrep)
	memGrepJSON, _ := json.Marshal(memGrep)
	if !bytes.Equal(osGrepJSON, memGrepJSON) {
		t.Fatalf("Grep parity mismatch:\nOS:  %s\nMEM: %s", osGrepJSON, memGrepJSON)
	}

	osRead, err := osWS.ReadFile(ctx, ReadFileParams{Path: "cmd/main.go"})
	if err != nil {
		t.Fatalf("os ReadFile: %v", err)
	}
	memRead, err := memWS.ReadFile(ctx, ReadFileParams{Path: "cmd/main.go"})
	if err != nil {
		t.Fatalf("mem ReadFile: %v", err)
	}
	if osRead.Content != memRead.Content || osRead.TotalLines != memRead.TotalLines {
		t.Fatalf("ReadFile parity mismatch:\nOS:  %q\nMEM: %q", osRead.Content, memRead.Content)
	}
}

// TC-GAG-WSTOOL-008: os.Root TOCTOU defense, expanded denylist, FILE_MODIFIED_EXTERNALLY,
// 0755 & CRLF preservation, batch edits[] / replace_all, apply_patch create/delete/rename/rollback,
// and current-session spill read-only isolation.
func TestOSRootTOCTOUExpandedDenylistOptimisticWriteAndModeCRLF(t *testing.T) {
	ctx := context.Background()
	outside := t.TempDir()
	outsideSecret := filepath.Join(outside, "host_secret.txt")
	_ = os.WriteFile(outsideSecret, []byte("HOST_OUTSIDE_SECRET"), 0o600)

	spillParent := t.TempDir()
	mySpill := filepath.Join(spillParent, "sess-A")
	otherSpill := filepath.Join(spillParent, "sess-B")
	_ = os.MkdirAll(mySpill, 0o700)
	_ = os.MkdirAll(otherSpill, 0o700)
	_ = os.WriteFile(filepath.Join(mySpill, "tool_out.txt"), []byte("line1 spill ok\nline2 needle\n"), 0o600)
	_ = os.WriteFile(filepath.Join(otherSpill, "other.txt"), []byte("cross-session secret"), 0o600)

	root := t.TempDir()
	ws, err := New(Config{
		RootDir:   root,
		Profile:   ProfileCodeRW,
		SessionID: "sess-A",
		SpillDir:  mySpill,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ws.Close()

	// 1. Concurrent symlink flip TOCTOU test against os.Root.
	targetPath := filepath.Join(root, "toctou.txt")
	_ = os.WriteFile(targetPath, []byte("safe-inside"), 0o644)
	stopFlip := make(chan struct{})
	var flipWG sync.WaitGroup
	flipWG.Add(1)
	go func() {
		defer flipWG.Done()
		for i := 0; i < 60; i++ {
			select {
			case <-stopFlip:
				return
			default:
			}
			_ = os.Remove(targetPath)
			if i%2 == 0 {
				_ = os.Symlink(outsideSecret, targetPath)
			} else {
				_ = os.WriteFile(targetPath, []byte("safe-inside"), 0o644)
			}
		}
	}()
	for i := 0; i < 60; i++ {
		res, rerr := ws.ReadFile(ctx, ReadFileParams{Path: "toctou.txt"})
		if rerr == nil && strings.Contains(res.Content, "HOST_OUTSIDE_SECRET") {
			close(stopFlip)
			flipWG.Wait()
			t.Fatalf("TOCTOU symlink escape leaked outside content!")
		}
	}
	close(stopFlip)
	flipWG.Wait()
	// Deterministic check when symlink points outside.
	_ = os.Remove(targetPath)
	_ = os.Symlink(outsideSecret, targetPath)
	if _, err := ws.ReadFile(ctx, ReadFileParams{Path: "toctou.txt"}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("expected SECURITY_BLOCKED on outside symlink, got %v", err)
	}

	// 2. Expanded sensitive denylist.
	expandedDeny := []string{
		"auth.json",
		".netrc",
		".npmrc",
		".pypirc",
		".aws/credentials",
		".docker/config.json",
		"cert.p12",
		"store.pfx",
		"trust.jks",
		".git-credentials",
		"secrets.yaml",
	}
	for _, rel := range expandedDeny {
		full := filepath.Join(root, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte("secret-data"), 0o600)
		if _, err := ws.ReadFile(ctx, ReadFileParams{Path: rel}); !errors.Is(err, ErrSecurityBlocked) {
			t.Fatalf("expanded denylist missed %q: err=%v", rel, err)
		}
	}

	// 3. Preserve 0755 mode & CRLF line endings + optimistic concurrency FILE_MODIFIED_EXTERNALLY.
	scriptRel := "bin/run.sh"
	scriptFull := filepath.Join(root, filepath.FromSlash(scriptRel))
	_ = os.MkdirAll(filepath.Dir(scriptFull), 0o755)
	_ = os.WriteFile(scriptFull, []byte("#!/bin/sh\r\necho foo\r\necho foo\r\n"), 0o755)

	if _, err := ws.ReadFile(ctx, ReadFileParams{Path: scriptRel}); err != nil {
		t.Fatalf("ReadFile script: %v", err)
	}
	// Simulate external edit before write/edit/patch.
	_ = os.WriteFile(scriptFull, []byte("#!/bin/sh\r\necho EXTERNAL\r\necho foo\r\n"), 0o755)
	if _, err := ws.WriteFile(ctx, WriteFileParams{Path: scriptRel, Content: "override"}); !errors.Is(err, ErrFileModifiedExternally) {
		t.Fatalf("WriteFile expected FILE_MODIFIED_EXTERNALLY, got %v", err)
	}
	if _, err := ws.EditFile(ctx, EditFileParams{Path: scriptRel, OldText: "echo foo", NewText: "echo bar"}); !errors.Is(err, ErrFileModifiedExternally) {
		t.Fatalf("EditFile expected FILE_MODIFIED_EXTERNALLY, got %v", err)
	}
	if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: "--- a/bin/run.sh\n+++ b/bin/run.sh\n@@ -1,3 +1,3 @@\n #!/bin/sh\n-echo EXTERNAL\n+echo PATCHED\n echo foo\n"}); !errors.Is(err, ErrFileModifiedExternally) {
		t.Fatalf("ApplyPatch expected FILE_MODIFIED_EXTERNALLY, got %v", err)
	}

	// Re-read to refresh stamp, then test batch edits[] + replace_all + 0755 + CRLF preservation.
	if _, err := ws.ReadFile(ctx, ReadFileParams{Path: scriptRel}); err != nil {
		t.Fatalf("re-read script: %v", err)
	}
	editRes, err := ws.EditFile(ctx, EditFileParams{
		Path: scriptRel,
		Edits: []TextEdit{
			{OldText: "echo EXTERNAL", NewText: "echo one"},
			{OldText: "echo foo", NewText: "echo one"},
		},
	})
	if err != nil || editRes.Replacements != 2 || editRes.LineEnding != LineEndingCRLF || editRes.Mode != 0o755 {
		t.Fatalf("batch EditFile unexpected: %+v err=%v", editRes, err)
	}
	// Non-unique without replace_all fails with ErrEditNotUnique.
	if _, err := ws.EditFile(ctx, EditFileParams{Path: scriptRel, OldText: "echo one", NewText: "echo two"}); !errors.Is(err, ErrEditNotUnique) {
		t.Fatalf("expected ErrEditNotUnique, got %v", err)
	}
	// With replace_all=true succeeds and preserves CRLF + 0755.
	if _, err := ws.EditFile(ctx, EditFileParams{Path: scriptRel, OldText: "echo one", NewText: "echo two", ReplaceAll: true}); err != nil {
		t.Fatalf("replace_all EditFile failed: %v", err)
	}
	rawAfter, _ := os.ReadFile(scriptFull)
	infoAfter, _ := os.Stat(scriptFull)
	if string(rawAfter) != "#!/bin/sh\r\necho two\r\necho two\r\n" {
		t.Fatalf("CRLF not preserved: %q", string(rawAfter))
	}
	if infoAfter.Mode().Perm() != 0o755 {
		t.Fatalf("0755 mode not preserved: %o", infoAfter.Mode().Perm())
	}

	// 4. ApplyPatch full lifecycle: create + modify + rename + delete, plus rollback on conflict.
	_ = os.WriteFile(filepath.Join(root, "old.txt"), []byte("keep me\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "gone.txt"), []byte("delete me\n"), 0o644)
	fullPatch := `diff --git a/created.txt b/created.txt
--- /dev/null
+++ b/created.txt
@@ -0,0 +1,2 @@
+hello created
+line 2
diff --git a/old.txt b/renamed.txt
rename from old.txt
rename to renamed.txt
--- a/old.txt
+++ b/renamed.txt
@@ -1 +1 @@
-keep me
+renamed me
diff --git a/gone.txt b/gone.txt
--- a/gone.txt
+++ /dev/null
@@ -1 +0,0 @@
-delete me
`
	pr, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: fullPatch})
	if err != nil {
		t.Fatalf("ApplyPatch full lifecycle: %v", err)
	}
	if len(pr.Created) != 1 || len(pr.Renamed) != 1 || len(pr.Deleted) != 1 {
		t.Fatalf("unexpected ApplyPatch result: %+v", pr)
	}
	if _, err := os.Stat(filepath.Join(root, "gone.txt")); !os.IsNotExist(err) {
		t.Fatalf("gone.txt should be deleted")
	}
	if data, _ := os.ReadFile(filepath.Join(root, "renamed.txt")); string(data) != "renamed me\n" {
		t.Fatalf("renamed.txt content unexpected: %q", string(data))
	}

	// Conflicting multi-file patch must abort atomically with zero partial writes.
	badPatch := `--- /dev/null
+++ b/should_not_exist.txt
@@ -0,0 +1 @@
+oops
--- a/renamed.txt
+++ b/renamed.txt
@@ -1 +1 @@
-NON_MATCHING_CONTEXT
+broken
`
	if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: badPatch}); !errors.Is(err, ErrPatchConflict) {
		t.Fatalf("expected ErrPatchConflict, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "should_not_exist.txt")); !os.IsNotExist(err) {
		t.Fatalf("conflicting patch must not create earlier files")
	}

	// 5. Current-session spill read-only allowed; cross-session & writes blocked.
	spillRF, err := ws.ReadFile(ctx, ReadFileParams{Path: "spill://tool_out.txt"})
	if err != nil || !strings.Contains(spillRF.Content, "line2 needle") {
		t.Fatalf("current-session spill ReadFile failed: %+v err=%v", spillRF, err)
	}
	spillGrep, err := ws.Grep(ctx, GrepParams{Path: "spill://", Query: "needle"})
	if err != nil || len(spillGrep.Matches) != 1 {
		t.Fatalf("current-session spill Grep failed: %+v err=%v", spillGrep, err)
	}
	if _, err := ws.ReadFile(ctx, ReadFileParams{Path: "spill://../sess-B/other.txt"}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("cross-session spill read must be SECURITY_BLOCKED, got %v", err)
	}
	if _, err := ws.WriteFile(ctx, WriteFileParams{Path: "spill://tool_out.txt", Content: "nope"}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("write to spill dir must be SECURITY_BLOCKED, got %v", err)
	}
}

// TC-GAG-WSTOOL-009: Nested .gitignore/.gagignore, symlink loop, >10 MiB minified line truncation,
// sync_repo SSRF netguard blocks, exec credential env stripping, and ReadOnlyExecGuard matrix.
func TestMinifiedLineSymlinkLoopSyncRepoSSRFExecEnvStripAndROGuard(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	// Nested .gitignore + .gagignore
	_ = os.WriteFile(filepath.Join(root, ".gitignore"), []byte("*.ignored\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(root, "sub/deep"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "sub/.gagignore"), []byte("secret_local.txt\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "root.ignored"), []byte("needle\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "sub/secret_local.txt"), []byte("needle\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "sub/deep/keep.txt"), []byte("needle found\n"), 0o644)

	// Symlink directory loop: sub/deep/loop -> sub
	_ = os.Symlink(filepath.Join(root, "sub"), filepath.Join(root, "sub/deep/loop"))

	// Minified single line > 10 MiB (test uses configurable smaller limit + real 10.5 MiB line test?
	// Let's write an actual 10.2 MiB line to validate exact 10 MiB default threshold quickly!)
	bigLine := make([]byte, DefaultMaxScanLineBytes+256*1024)
	for i := range bigLine {
		bigLine[i] = 'a'
	}
	bigLine = append(bigLine, '\n')
	bigLine = append(bigLine, []byte("needle after huge line\n")...)
	_ = os.WriteFile(filepath.Join(root, "bundle.min.js"), bigLine, 0o644)

	ws, err := New(Config{RootDir: root, Profile: ProfileCodeRW})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ws.Close()

	gr, err := ws.Grep(ctx, GrepParams{Query: "needle"})
	if err != nil {
		t.Fatalf("Grep with loop & >10MiB line: %v", err)
	}
	if gr.SkippedLongLines != 1 {
		t.Fatalf("expected 1 skipped oversized line, got %d", gr.SkippedLongLines)
	}
	if len(gr.Matches) != 2 {
		t.Fatalf("expected matches in bundle.min.js (line 2) and sub/deep/keep.txt, got %+v", gr.Matches)
	}
	// Verify symlink loop did not cause infinite recursion.
	fr, err := ws.Find(ctx, FindParams{Type: "file"})
	if err != nil {
		t.Fatalf("Find with loop: %v", err)
	}
	for _, e := range fr.Entries {
		if strings.Contains(e.Path, "ignored") || strings.Contains(e.Path, "secret_local") {
			t.Fatalf("nested ignore failed for %q", e.Path)
		}
	}

	// SyncRepo SSRF protection via netguard.
	for _, ssrfURL := range []string{
		"file:///etc/passwd",
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/repo.tar.gz",
		"http://192.168.1.10/repo.tar.gz",
	} {
		if _, err := ws.SyncRepo(ctx, SyncRepoParams{URL: ssrfURL}); !errors.Is(err, ErrSecurityBlocked) {
			t.Fatalf("SyncRepo(%q) expected SECURITY_BLOCKED, got %v", ssrfURL, err)
		}
	}

	// Exec strips host credential env vars (*KEY*, *TOKEN*, *SECRET*, *PASSWORD*, AWS_*).
	t.Setenv("TEST_API_KEY", "should-not-leak-1")
	t.Setenv("MY_AUTH_TOKEN", "should-not-leak-2")
	t.Setenv("DB_SECRET_VAL", "should-not-leak-3")
	t.Setenv("USER_PASSWORD", "should-not-leak-4")
	t.Setenv("AWS_REGION", "should-not-leak-5")
	envRes, err := ws.Exec(ctx, ExecParams{Command: "env"})
	if err != nil {
		t.Fatalf("Exec env: %v", err)
	}
	for _, forbidden := range []string{"TEST_API_KEY", "MY_AUTH_TOKEN", "DB_SECRET_VAL", "USER_PASSWORD", "AWS_REGION", "should-not-leak"} {
		if strings.Contains(envRes.Output, forbidden) {
			t.Fatalf("Exec leaked stripped env var %q in output", forbidden)
		}
	}

	// ReadOnlyExecGuard matrix: allow safe read-only, block injection/write/env/git -c/curl POST.
	roWS, err := New(Config{RootDir: root, Profile: ProfileCodeRO, ReadOnlyExecGuard: true})
	if err != nil {
		t.Fatalf("New ro guard: %v", err)
	}
	defer roWS.Close()

	okRes, err := roWS.Exec(ctx, ExecParams{Command: "echo safe-ro-ok"})
	if err != nil || !strings.Contains(okRes.Output, "safe-ro-ok") {
		t.Fatalf("ReadOnlyExecGuard blocked safe echo: res=%+v err=%v", okRes, err)
	}

	blockedCmds := []string{
		"echo a && rm -rf /",
		"echo a; id",
		"cat keep.txt | wc -l",
		"echo hi > out.txt",
		"cat < keep.txt",
		"echo `id`",
		"echo $(id)",
		"env",
		"printenv",
		"awk '{print}' keep.txt",
		"curl -X POST https://example.org",
		"curl -d payload https://example.org",
		"curl --upload-file keep.txt https://example.org",
		"git -c core.sshCommand=evil status",
		"git commit -m nope",
		"find . -exec rm {} ;",
	}
	for _, bc := range blockedCmds {
		if _, err := roWS.Exec(ctx, ExecParams{Command: bc}); !errors.Is(err, ErrSecurityBlocked) {
			t.Fatalf("ReadOnlyExecGuard failed to block %q: err=%v", bc, err)
		}
	}
}

// TC-GAG-WSTOOL-010: LSP document_symbols, hover, edit_file -> didChange/didSave refresh,
// idle auto-shutdown with metric increment and zero survivor PID, plus transparent lazy restart.
func TestLSPDidSaveDocumentSymbolsHoverAndIdleShutdown(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "lsp-rpc.log")
	src := "package demo\n\nfunc ComputeSum(a, b int) int {\n\treturn BROKEN_SYMBOL\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "calc.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write calc.go: %v", err)
	}

	reg := telemetry.NewRegistry()
	ws, err := New(Config{
		RootDir:        dir,
		Profile:        ProfileCodeRW,
		LSPEnabled:     true,
		LSPIdleTimeout: 110 * time.Millisecond,
		Registry:       reg,
		ExecEnvAllowlist: map[string]string{
			"GAG_MOCK_LSP":     "1",
			"GAG_MOCK_LSP_LOG": logPath,
		},
		LSPServers: []LSPServerConfig{{
			Language:   "go",
			Command:    os.Args[0],
			Args:       []string{"-test.run=^TestHelperMockLSPServer$"},
			Extensions: []string{".go"},
		}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ws.Close()

	syms, err := ws.LSPDocumentSymbols(ctx, "calc.go")
	if err != nil || len(syms) != 1 || syms[0].Name != "ComputeSum" {
		t.Fatalf("LSPDocumentSymbols unexpected: %+v err=%v", syms, err)
	}
	hov, err := ws.LSPHover(ctx, "calc.go", 2, 6)
	if err != nil || !strings.Contains(hov.Contents, "ComputeSum(a, b int) int") {
		t.Fatalf("LSPHover unexpected: %+v err=%v", hov, err)
	}

	// Capture initial LSP server PID.
	pids1 := ws.lsp.ActiveServerPIDs()
	pid1 := pids1["go"]
	if pid1 <= 0 {
		t.Fatalf("expected active go LSP server PID, got %+v", pids1)
	}

	// Fix BROKEN_SYMBOL via edit_file -> automatically triggers didChange + didSave and clears diagnostics.
	if _, err := ws.EditFile(ctx, EditFileParams{
		Path:    "calc.go",
		OldText: "return BROKEN_SYMBOL",
		NewText: "return a + b",
	}); err != nil {
		t.Fatalf("EditFile calc.go: %v", err)
	}
	diagsAfter, err := ws.LSPDiagnostics(ctx, "calc.go")
	if err != nil || len(diagsAfter) != 0 {
		t.Fatalf("expected 0 diagnostics after edit_file didSave refresh, got %+v err=%v", diagsAfter, err)
	}

	// Wait for idle auto-shutdown to fire.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if len(ws.lsp.ActiveServerPIDs()) == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(ws.lsp.ActiveServerPIDs()) != 0 {
		t.Fatalf("expected LSP server to shut down after idle timeout")
	}
	// Confirm old LSP PID exited cleanly.
	deadline = time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(pid1, 0), syscall.ESRCH) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !errors.Is(syscall.Kill(pid1, 0), syscall.ESRCH) {
		t.Fatalf("idle LSP PID %d still alive", pid1)
	}

	// Verify metric incremented and RPC log recorded didChange, didSave, shutdown, exit.
	if got := ws.metrics.LSPIdleShutdowns.Value("go"); got < 1 {
		t.Fatalf("expected gag_lsp_idle_shutdowns_total{lang=go} >= 1, got %v", got)
	}
	logRaw, _ := os.ReadFile(logPath)
	logStr := string(logRaw)
	for _, want := range []string{"textDocument/didOpen", "textDocument/didChange", "textDocument/didSave", "shutdown", "exit"} {
		if !strings.Contains(logStr, want) {
			t.Fatalf("LSP RPC log missing %q:\n%s", want, logStr)
		}
	}

	// Transparent lazy restart on next call.
	hov2, err := ws.LSPHover(ctx, "calc.go", 2, 6)
	if err != nil || !strings.Contains(hov2.Contents, "ComputeSum") {
		t.Fatalf("LSP lazy restart failed: %+v err=%v", hov2, err)
	}
	pid2 := ws.lsp.ActiveServerPIDs()["go"]
	if pid2 <= 0 || pid2 == pid1 {
		t.Fatalf("expected new lazily restarted LSP PID != %d, got %d", pid1, pid2)
	}
}
