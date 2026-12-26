package workspace

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LSPServerConfig declares an opt-in stdio language server for matching file extensions.
type LSPServerConfig struct {
	Language   string   `json:"language"`
	Command    string   `json:"command"`
	Args       []string `json:"args,omitempty"`
	Extensions []string `json:"extensions"`
}

// LSPManagerConfig configures the workspace LSP manager.
type LSPManagerConfig struct {
	RootDir     string
	Servers     []LSPServerConfig
	IdleTimeout time.Duration
	EnvAllow    map[string]string
	Metrics     *Metrics
}

// LSPPosition is a 0-based line/character offset per LSP 3.17.
type LSPPosition struct {
	Line      int `json:"line"`
	Character int `json:"character"`
}

// LSPRange spans a start and end position.
type LSPRange struct {
	Start LSPPosition `json:"start"`
	End   LSPPosition `json:"end"`
}

// LSPLocation identifies a symbol location in a workspace file.
type LSPLocation struct {
	URI   string   `json:"uri"`
	Path  string   `json:"path,omitempty"`
	Range LSPRange `json:"range"`
}

// LSPDiagnostic represents a compiler/linter diagnostic.
type LSPDiagnostic struct {
	Path     string   `json:"path,omitempty"`
	Range    LSPRange `json:"range"`
	Severity int      `json:"severity"` // 1=Error, 2=Warning, 3=Info, 4=Hint
	Source   string   `json:"source,omitempty"`
	Message  string   `json:"message"`
}

// LSPDocumentSymbol represents a file symbol outline item.
type LSPDocumentSymbol struct {
	Name           string              `json:"name"`
	Detail         string              `json:"detail,omitempty"`
	Kind           int                 `json:"kind"`
	Range          LSPRange            `json:"range"`
	SelectionRange LSPRange            `json:"selectionRange"`
	Children       []LSPDocumentSymbol `json:"children,omitempty"`
}

// LSPHoverResult contains hover type signature & documentation text.
type LSPHoverResult struct {
	Contents string    `json:"contents"`
	Range    *LSPRange `json:"range,omitempty"`
}

// LSPManager manages lazy-started stdio JSON-RPC 2.0 language servers, automatic
// didOpen/didChange/didSave document synchronization, and idle auto-shutdown.
type LSPManager struct {
	mu          sync.Mutex
	rootDir     string
	configs     map[string]LSPServerConfig // keyed by language
	extToLang   map[string]string          // ".go" -> "go"
	clients     map[string]*lspClient      // keyed by language
	idleTimeout time.Duration
	envAllow    map[string]string
	metrics     *Metrics
	closed      bool
}

// NewLSPManager creates an LSPManager.
func NewLSPManager(cfg LSPManagerConfig) *LSPManager {
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	configs := make(map[string]LSPServerConfig, len(cfg.Servers))
	extToLang := make(map[string]string)
	for _, sc := range cfg.Servers {
		lang := strings.ToLower(strings.TrimSpace(sc.Language))
		if lang == "" || strings.TrimSpace(sc.Command) == "" {
			continue
		}
		sc.Language = lang
		configs[lang] = sc
		for _, ext := range sc.Extensions {
			e := strings.ToLower(strings.TrimSpace(ext))
			if e == "" {
				continue
			}
			if !strings.HasPrefix(e, ".") {
				e = "." + e
			}
			extToLang[e] = lang
		}
	}
	return &LSPManager{
		rootDir:     cfg.RootDir,
		configs:     configs,
		extToLang:   extToLang,
		clients:     make(map[string]*lspClient),
		idleTimeout: cfg.IdleTimeout,
		envAllow:    cfg.EnvAllow,
		metrics:     cfg.Metrics,
	}
}

// ActiveServerPIDs returns PIDs of currently running LSP server processes (for observability/tests).
func (m *LSPManager) ActiveServerPIDs() map[string]int {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int, len(m.clients))
	for lang, cl := range m.clients {
		if cl != nil && cl.pid > 0 {
			out[lang] = cl.pid
		}
	}
	return out
}

// Close gracefully shuts down all active LSP servers.
func (m *LSPManager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	m.closed = true
	clients := make([]*lspClient, 0, len(m.clients))
	for _, cl := range m.clients {
		clients = append(clients, cl)
	}
	m.clients = make(map[string]*lspClient)
	m.mu.Unlock()

	for _, cl := range clients {
		cl.shutdown()
	}
	return nil
}

func (m *LSPManager) langForPath(relPath string) (string, LSPServerConfig, error) {
	ext := strings.ToLower(path.Ext(relPath))
	lang, ok := m.extToLang[ext]
	if !ok {
		return "", LSPServerConfig{}, newCodeErr(CodeLSPDisabled, ErrLSPDisabled, relPath, "no LSP server configured for extension "+ext, nil)
	}
	return lang, m.configs[lang], nil
}

func (m *LSPManager) getOrStartClient(ctx context.Context, relPath string) (*lspClient, error) {
	lang, sc, err := m.langForPath(relPath)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, newCodeErr(CodeLSPDisabled, ErrLSPDisabled, relPath, "LSP manager is closed", nil)
	}
	if cl, ok := m.clients[lang]; ok && cl.alive() {
		cl.touch()
		m.mu.Unlock()
		return cl, nil
	}
	m.mu.Unlock()

	cl, err := startLSPClient(ctx, m, sc)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cl.shutdown()
		return nil, newCodeErr(CodeLSPDisabled, ErrLSPDisabled, relPath, "LSP manager is closed", nil)
	}
	if existing, ok := m.clients[lang]; ok && existing.alive() {
		m.mu.Unlock()
		cl.shutdown()
		existing.touch()
		return existing, nil
	}
	m.clients[lang] = cl
	m.mu.Unlock()
	return cl, nil
}

func (m *LSPManager) onClientIdleShutdown(lang string, cl *lspClient) {
	m.mu.Lock()
	if cur, ok := m.clients[lang]; ok && cur == cl {
		delete(m.clients, lang)
	}
	m.mu.Unlock()
	if m.metrics != nil && m.metrics.LSPIdleShutdowns != nil {
		m.metrics.LSPIdleShutdowns.Inc(lang)
	}
}

func (m *LSPManager) pathToURI(relPath string) string {
	abs := filepath.Join(m.rootDir, filepath.FromSlash(relPath))
	u := &url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}
	return u.String()
}

func (m *LSPManager) uriToRelPath(uri string) string {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "file" {
		return uri
	}
	p := filepath.FromSlash(u.Path)
	if rel, err := filepath.Rel(m.rootDir, p); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return u.Path
}

// NotifyFileChanged pushes textDocument/didChange + textDocument/didSave to an
// already-running server matching relPath so diagnostics and hover stay fresh.
func (m *LSPManager) NotifyFileChanged(ctx context.Context, relPath, text string) {
	if m == nil {
		return
	}
	lang, _, err := m.langForPath(relPath)
	if err != nil {
		return
	}
	m.mu.Lock()
	cl := m.clients[lang]
	m.mu.Unlock()
	if cl == nil || !cl.alive() {
		return
	}
	cl.touch()
	uri := m.pathToURI(relPath)
	_ = cl.syncDocument(uri, lang, text, true)
}

func (w *Workspace) requireLSP(tool, relPath string) (*LSPManager, string, error) {
	if !w.cfg.LSPEnabled || w.lsp == nil {
		w.recordToolCall(tool, "disabled")
		return nil, "", newCodeErr(CodeLSPDisabled, ErrLSPDisabled, relPath, "LSP tool pack is disabled (set workspace.lsp.enabled=true)", nil)
	}
	tfs, rel, isSpill, err := w.resolveTargetFS(relPath, false)
	if err != nil {
		w.recordToolCall(tool, "blocked")
		return nil, "", err
	}
	if isSpill {
		w.recordSecurityBlock("spill_lsp_blocked")
		w.recordToolCall(tool, "blocked")
		return nil, "", securityBlockedErr("spill_lsp_blocked", relPath, "LSP cannot target spill directory", nil)
	}
	if err := w.checkSensitive(rel); err != nil {
		w.recordToolCall(tool, "blocked")
		return nil, "", err
	}
	if tfs.Backend() != BackendOS {
		w.recordToolCall(tool, "error")
		return nil, "", newCodeErr(CodeLSPDisabled, ErrLSPDisabled, rel, "LSP requires OS workspace backend", nil)
	}
	return w.lsp, rel, nil
}

func (w *Workspace) ensureLSPDocumentOpen(ctx context.Context, cl *lspClient, rel string) (string, error) {
	uri := w.lsp.pathToURI(rel)
	if cl.isDocOpen(uri) {
		return uri, nil
	}
	raw, err := w.activeFS().ReadFile(rel)
	if err != nil {
		return "", err
	}
	if err := cl.syncDocument(uri, cl.lang, string(raw), false); err != nil {
		return "", err
	}
	return uri, nil
}

func (w *Workspace) notifyLSPFileChanged(ctx context.Context, rel, text string) {
	if w.lsp != nil {
		w.lsp.NotifyFileChanged(ctx, rel, text)
	}
}

func (w *Workspace) prepareLSPCall(ctx context.Context, tool, relPath string) (*LSPManager, *lspClient, string, string, error) {
	mgr, rel, err := w.requireLSP(tool, relPath)
	if err != nil {
		return nil, nil, "", "", err
	}
	cl, err := mgr.getOrStartClient(ctx, rel)
	if err != nil {
		w.recordToolCall(tool, "error")
		return nil, nil, "", "", err
	}
	uri, err := w.ensureLSPDocumentOpen(ctx, cl, rel)
	if err != nil {
		w.recordToolCall(tool, "error")
		return nil, nil, "", "", err
	}
	return mgr, cl, rel, uri, nil
}

// LSPDiagnostics returns compiler/type diagnostics for relPath (combining
// publishDiagnostics notifications with textDocument/diagnostic pull fallback).
func (w *Workspace) LSPDiagnostics(ctx context.Context, relPath string) ([]LSPDiagnostic, error) {
	_, cl, rel, uri, err := w.prepareLSPCall(ctx, "lsp_diagnostics", relPath)
	if err != nil {
		return nil, err
	}

	// Try LSP 3.17 pull diagnostics first; fall back to cached publishDiagnostics.
	var pullResp struct {
		Items []LSPDiagnostic `json:"items"`
	}
	raw, callErr := cl.call(ctx, "textDocument/diagnostic", map[string]any{
		"textDocument": map[string]any{"uri": uri},
	})
	var diags []LSPDiagnostic
	if callErr == nil && len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &pullResp); err == nil {
			diags = pullResp.Items
		}
	} else {
		diags = cl.getPublishedDiagnostics(uri)
	}
	for i := range diags {
		diags[i].Path = rel
	}
	w.recordToolCall("lsp_diagnostics", "ok")
	return diags, nil
}

// LSPDefinition returns symbol definition locations for (relPath, line, character).
func (w *Workspace) LSPDefinition(ctx context.Context, relPath string, line, character int) ([]LSPLocation, error) {
	mgr, cl, _, uri, err := w.prepareLSPCall(ctx, "lsp_definition", relPath)
	if err != nil {
		return nil, err
	}
	raw, err := cl.call(ctx, "textDocument/definition", map[string]any{
		"textDocument": map[string]any{"uri": uri},
		"position":     LSPPosition{Line: line, Character: character},
	})
	if err != nil {
		w.recordToolCall("lsp_definition", "error")
		return nil, err
	}
	locs := parseLSPLocations(mgr, raw)
	w.recordToolCall("lsp_definition", "ok")
	return locs, nil
}

// LSPReferences returns workspace symbol references for (relPath, line, character).
func (w *Workspace) LSPReferences(ctx context.Context, relPath string, line, character int, includeDeclaration bool) ([]LSPLocation, error) {
	mgr, cl, _, uri, err := w.prepareLSPCall(ctx, "lsp_references", relPath)
	if err != nil {
		return nil, err
	}
	raw, err := cl.call(ctx, "textDocument/references", map[string]any{
		"textDocument": map[string]any{"uri": uri},
		"position":     LSPPosition{Line: line, Character: character},
		"context":      map[string]any{"includeDeclaration": includeDeclaration},
	})
	if err != nil {
		w.recordToolCall("lsp_references", "error")
		return nil, err
	}
	locs := parseLSPLocations(mgr, raw)
	w.recordToolCall("lsp_references", "ok")
	return locs, nil
}

// LSPDocumentSymbols returns structured document symbols for relPath (lsp_document_symbols / lsp_symbols).
func (w *Workspace) LSPDocumentSymbols(ctx context.Context, relPath string) ([]LSPDocumentSymbol, error) {
	_, cl, _, uri, err := w.prepareLSPCall(ctx, "lsp_document_symbols", relPath)
	if err != nil {
		return nil, err
	}
	raw, err := cl.call(ctx, "textDocument/documentSymbol", map[string]any{
		"textDocument": map[string]any{"uri": uri},
	})
	if err != nil {
		w.recordToolCall("lsp_document_symbols", "error")
		return nil, err
	}
	var syms []LSPDocumentSymbol
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &syms); err != nil {
			w.recordToolCall("lsp_document_symbols", "error")
			return nil, err
		}
	}
	w.recordToolCall("lsp_document_symbols", "ok")
	return syms, nil
}

// LSPHover returns type signature and doc comments at (relPath, line, character).
func (w *Workspace) LSPHover(ctx context.Context, relPath string, line, character int) (*LSPHoverResult, error) {
	_, cl, _, uri, err := w.prepareLSPCall(ctx, "lsp_hover", relPath)
	if err != nil {
		return nil, err
	}
	raw, err := cl.call(ctx, "textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": uri},
		"position":     LSPPosition{Line: line, Character: character},
	})
	if err != nil {
		w.recordToolCall("lsp_hover", "error")
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		w.recordToolCall("lsp_hover", "ok")
		return &LSPHoverResult{}, nil
	}
	var wire struct {
		Contents json.RawMessage `json:"contents"`
		Range    *LSPRange       `json:"range,omitempty"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		w.recordToolCall("lsp_hover", "error")
		return nil, err
	}
	contents := extractHoverContents(wire.Contents)
	contents, _ = w.redactor.RedactString(contents)
	w.recordToolCall("lsp_hover", "ok")
	return &LSPHoverResult{
		Contents: contents,
		Range:    wire.Range,
	}, nil
}

func parseLSPLocations(mgr *LSPManager, raw json.RawMessage) []LSPLocation {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var locs []LSPLocation
	if err := json.Unmarshal(raw, &locs); err != nil {
		var single LSPLocation
		if err2 := json.Unmarshal(raw, &single); err2 == nil && single.URI != "" {
			locs = []LSPLocation{single}
		}
	}
	for i := range locs {
		locs[i].Path = mgr.uriToRelPath(locs[i].URI)
	}
	return locs
}

func extractHoverContents(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var markup struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(raw, &markup); err == nil && markup.Value != "" {
		return markup.Value
	}
	return string(raw)
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("lsp rpc error %d: %s", e.Code, e.Message)
}

type rpcResponse struct {
	result json.RawMessage
	err    error
}

type lspClient struct {
	mgr         *LSPManager
	lang        string
	cmd         *exec.Cmd
	pid         int
	stdin       io.WriteCloser
	writeMu     sync.Mutex
	nextID      atomic.Int64
	pendingMu   sync.Mutex
	pending     map[int64]chan rpcResponse
	docMu       sync.Mutex
	docVersions map[string]int
	diagMu      sync.RWMutex
	diagnostics map[string][]LSPDiagnostic
	lastUsed    atomic.Int64
	closed      atomic.Bool
	done        chan struct{}
	stopIdle    chan struct{}
}

func startLSPClient(ctx context.Context, mgr *LSPManager, sc LSPServerConfig) (*lspClient, error) {
	cmd := exec.Command(sc.Command, sc.Args...)
	cmd.Dir = mgr.rootDir
	cmd.Env = ScrubEnv(os.Environ(), mgr.envAllow)
	setProcessGroup(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, err
	}

	cl := &lspClient{
		mgr:         mgr,
		lang:        sc.Language,
		cmd:         cmd,
		pid:         cmd.Process.Pid,
		stdin:       stdin,
		pending:     make(map[int64]chan rpcResponse),
		docVersions: make(map[string]int),
		diagnostics: make(map[string][]LSPDiagnostic),
		done:        make(chan struct{}),
		stopIdle:    make(chan struct{}),
	}
	cl.touch()

	go cl.readLoop(stdout)
	go cl.waitLoop()
	go cl.idleLoop()

	initCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rootURI := (&url.URL{Scheme: "file", Path: filepath.ToSlash(mgr.rootDir)}).String()
	_, err = cl.call(initCtx, "initialize", map[string]any{
		"processId": os.Getpid(),
		"rootUri":   rootURI,
		"capabilities": map[string]any{
			"textDocument": map[string]any{
				"publishDiagnostics": map[string]any{},
			},
		},
	})
	if err != nil {
		cl.shutdown()
		return nil, fmt.Errorf("lsp initialize failed: %w", err)
	}
	if err := cl.notify("initialized", map[string]any{}); err != nil {
		cl.shutdown()
		return nil, err
	}
	return cl, nil
}

func (c *lspClient) touch() {
	c.lastUsed.Store(time.Now().UnixNano())
}

func (c *lspClient) alive() bool {
	if c.closed.Load() {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

func (c *lspClient) isDocOpen(uri string) bool {
	c.docMu.Lock()
	defer c.docMu.Unlock()
	_, ok := c.docVersions[uri]
	return ok
}

func (c *lspClient) syncDocument(uri, lang, text string, save bool) error {
	c.docMu.Lock()
	ver, opened := c.docVersions[uri]
	if !opened {
		c.docVersions[uri] = 1
		c.docMu.Unlock()
		if err := c.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        uri,
				"languageId": lang,
				"version":    1,
				"text":       text,
			},
		}); err != nil {
			return err
		}
		if save {
			return c.notify("textDocument/didSave", map[string]any{
				"textDocument": map[string]any{"uri": uri},
				"text":         text,
			})
		}
		return nil
	}
	ver++
	c.docVersions[uri] = ver
	c.docMu.Unlock()

	if err := c.notify("textDocument/didChange", map[string]any{
		"textDocument": map[string]any{
			"uri":     uri,
			"version": ver,
		},
		"contentChanges": []map[string]any{
			{"text": text},
		},
	}); err != nil {
		return err
	}
	if save {
		return c.notify("textDocument/didSave", map[string]any{
			"textDocument": map[string]any{"uri": uri},
			"text":         text,
		})
	}
	return nil
}

func (c *lspClient) getPublishedDiagnostics(uri string) []LSPDiagnostic {
	c.diagMu.RLock()
	defer c.diagMu.RUnlock()
	ds := c.diagnostics[uri]
	out := make([]LSPDiagnostic, len(ds))
	copy(out, ds)
	return out
}

func (c *lspClient) writeFrame(payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	header := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body))
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if _, err := io.WriteString(c.stdin, header); err != nil {
		return err
	}
	_, err = c.stdin.Write(body)
	return err
}

func (c *lspClient) notify(method string, params any) error {
	c.touch()
	return c.writeFrame(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
}

func (c *lspClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.touch()
	id := c.nextID.Add(1)
	ch := make(chan rpcResponse, 1)

	c.pendingMu.Lock()
	if c.closed.Load() {
		c.pendingMu.Unlock()
		return nil, errors.New("lsp client closed")
	}
	c.pending[id] = ch
	c.pendingMu.Unlock()

	if err := c.writeFrame(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, err
	}

	select {
	case resp := <-ch:
		return resp.result, resp.err
	case <-ctx.Done():
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, ctx.Err()
	case <-c.done:
		return nil, errors.New("lsp server exited unexpectedly")
	}
}

func (c *lspClient) readLoop(r io.Reader) {
	br := bufio.NewReader(r)
	for {
		contentLen := -1
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				c.failAllPending(err)
				return
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				break
			}
			if strings.HasPrefix(strings.ToLower(trimmed), "content-length:") {
				val := strings.TrimSpace(trimmed[len("content-length:"):])
				if n, perr := strconv.Atoi(val); perr == nil {
					contentLen = n
				}
			}
		}
		if contentLen <= 0 {
			continue
		}
		body := make([]byte, contentLen)
		if _, err := io.ReadFull(br, body); err != nil {
			c.failAllPending(err)
			return
		}
		var msg rpcMessage
		if err := json.Unmarshal(body, &msg); err != nil {
			continue
		}
		if msg.ID != nil {
			c.pendingMu.Lock()
			ch := c.pending[*msg.ID]
			delete(c.pending, *msg.ID)
			c.pendingMu.Unlock()
			if ch != nil {
				if msg.Error != nil {
					ch <- rpcResponse{err: msg.Error}
				} else {
					ch <- rpcResponse{result: msg.Result}
				}
			}
			continue
		}
		if msg.Method == "textDocument/publishDiagnostics" && len(msg.Params) > 0 {
			var p struct {
				URI         string          `json:"uri"`
				Diagnostics []LSPDiagnostic `json:"diagnostics"`
			}
			if err := json.Unmarshal(msg.Params, &p); err == nil && p.URI != "" {
				c.diagMu.Lock()
				c.diagnostics[p.URI] = p.Diagnostics
				c.diagMu.Unlock()
			}
		}
	}
}

func (c *lspClient) failAllPending(err error) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	for id, ch := range c.pending {
		ch <- rpcResponse{err: err}
		delete(c.pending, id)
	}
}

func (c *lspClient) waitLoop() {
	_ = c.cmd.Wait()
	close(c.done)
}

func (c *lspClient) idleLoop() {
	interval := c.mgr.idleTimeout / 4
	if interval < 15*time.Millisecond {
		interval = 15 * time.Millisecond
	}
	if interval > time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopIdle:
			return
		case <-c.done:
			return
		case <-ticker.C:
			last := time.Unix(0, c.lastUsed.Load())
			if time.Since(last) >= c.mgr.idleTimeout {
				c.mgr.onClientIdleShutdown(c.lang, c)
				c.shutdown()
				return
			}
		}
	}
}

func (c *lspClient) shutdown() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	close(c.stopIdle)

	// Standard graceful LSP shutdown -> exit sequence with bounded timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	id := c.nextID.Add(1)
	ch := make(chan rpcResponse, 1)
	c.pendingMu.Lock()
	c.pending[id] = ch
	c.pendingMu.Unlock()
	_ = c.writeFrame(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "shutdown",
	})
	select {
	case <-ch:
	case <-ctx.Done():
	case <-c.done:
	}
	_ = c.writeFrame(map[string]any{
		"jsonrpc": "2.0",
		"method":  "exit",
	})
	_ = c.stdin.Close()

	select {
	case <-c.done:
	case <-time.After(500 * time.Millisecond):
		if c.pid > 0 {
			signalProcessGroupTerm(c.pid)
			select {
			case <-c.done:
			case <-time.After(300 * time.Millisecond):
				signalProcessGroupKill(c.pid)
				<-c.done
			}
		}
	}
}
