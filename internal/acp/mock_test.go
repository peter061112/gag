package acp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/coder/acp-go-sdk"
	"github.com/coder/websocket"

	"github.com/peter061112/gag/pkg/mcp"
)

// mockBackend is a thread-safe in-memory SessionBackend for unit and integration tests.
type mockBackend struct {
	mu               sync.Mutex
	seq              atomic.Uint64
	sessions         map[string]*SessionRecord
	order            []string
	history          map[string][]HistoryReplayEvent
	closedSessions   map[string]bool
	deletedSessions  map[string]bool
	steers           map[string][]string
	compactions      map[string]int
	mcpPromptCalls   []string
	sideEffectCount  atomic.Int64
	runPromptFn      func(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error)
	compactFn        func(ctx context.Context, sessionID, focus string) (*CompactionResult, error)
	invokeMCPFn      func(ctx context.Context, sessionID, server, prompt, args string) (*MCPPromptResult, error)
}

func newMockBackend() *mockBackend {
	return &mockBackend{
		sessions:        make(map[string]*SessionRecord),
		history:         make(map[string][]HistoryReplayEvent),
		closedSessions:  make(map[string]bool),
		deletedSessions: make(map[string]bool),
		steers:          make(map[string][]string),
		compactions:     make(map[string]int),
	}
}

func (m *mockBackend) CreateSession(_ context.Context, p CreateSessionParams) (*SessionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := fmt.Sprintf("sess-%d", m.seq.Add(1))
	rec := &SessionRecord{
		SessionID:             id,
		Cwd:                   p.Cwd,
		AdditionalDirectories: append([]string(nil), p.AdditionalDirectories...),
		Title:                 "Session " + id,
		Branch:                "main",
		UpdatedAt:             time.Now().UTC(),
		Mode:                  p.Mode,
		Model:                 p.Model,
		ModelConfig:           p.ModelConfig,
		ThoughtLevel:          p.ThoughtLevel,
		UltraConcurrent:       p.UltraConcurrent,
		Speed:                 p.Speed,
		MCPServers:            append([]mcp.ServerConfig(nil), p.MCPServers...),
		SystemPrompt:          p.SystemPrompt,
		BasePrefixHash:        "prefix-" + id,
	}
	m.sessions[id] = rec
	m.order = append(m.order, id)
	return rec.Clone(), nil
}

func (m *mockBackend) LoadSession(_ context.Context, sessionID, cwd string, mcpServers []mcp.ServerConfig) (*SessionRecord, []HistoryReplayEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.sessions[sessionID]
	if !ok {
		return nil, nil, ErrSessionNotFound
	}
	if cwd != "" {
		rec.Cwd = cwd
	}
	if len(mcpServers) > 0 {
		rec.MCPServers = append([]mcp.ServerConfig(nil), mcpServers...)
	}
	hist := append([]HistoryReplayEvent(nil), m.history[sessionID]...)
	return rec.Clone(), hist, nil
}

func (m *mockBackend) ResumeSession(_ context.Context, sessionID, cwd string, mcpServers []mcp.ServerConfig) (*SessionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.sessions[sessionID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	if cwd != "" {
		rec.Cwd = cwd
	}
	if len(mcpServers) > 0 {
		rec.MCPServers = append([]mcp.ServerConfig(nil), mcpServers...)
	}
	return rec.Clone(), nil
}

func (m *mockBackend) ListSessions(_ context.Context, cwd, cursor string, limit int) (*SessionListPage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 50
	}
	var filtered []SessionRecord
	for _, id := range m.order {
		rec, ok := m.sessions[id]
		if !ok || m.deletedSessions[id] {
			continue
		}
		if cwd != "" && rec.Cwd != cwd {
			continue
		}
		filtered = append(filtered, *rec.Clone())
	}
	start := 0
	if cursor != "" {
		idx, err := strconv.Atoi(strings.TrimPrefix(cursor, "cur:"))
		if err != nil || idx < 0 || idx > len(filtered) {
			return nil, ErrInvalidOption
		}
		start = idx
	}
	end := start + limit
	var next string
	if end < len(filtered) {
		next = fmt.Sprintf("cur:%d", end)
	} else {
		end = len(filtered)
	}
	return &SessionListPage{
		Sessions:   filtered[start:end],
		NextCursor: next,
	}, nil
}

func (m *mockBackend) ForkSession(_ context.Context, p ForkSessionParams) (*SessionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	src, ok := m.sessions[p.SourceSessionID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	id := fmt.Sprintf("sess-%d", m.seq.Add(1))
	forked := src.Clone()
	forked.SessionID = id
	forked.Title = src.Title + " (fork)"
	forked.Branch = "fork-" + id
	if p.EntryID != "" {
		forked.Branch = "fork-" + p.EntryID
	}
	if p.Cwd != "" {
		forked.Cwd = p.Cwd
	}
	if len(p.AdditionalDirectories) > 0 {
		forked.AdditionalDirectories = append([]string(nil), p.AdditionalDirectories...)
	}
	if len(p.MCPServers) > 0 {
		forked.MCPServers = append([]mcp.ServerConfig(nil), p.MCPServers...)
	}
	forked.UpdatedAt = time.Now().UTC()
	// Preserves BasePrefixHash from source session for KV-cache reuse!
	m.sessions[id] = forked
	m.order = append(m.order, id)
	m.history[id] = append([]HistoryReplayEvent(nil), m.history[p.SourceSessionID]...)
	return forked.Clone(), nil
}

func (m *mockBackend) CloseSession(_ context.Context, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[sessionID]; !ok {
		return ErrSessionNotFound
	}
	m.closedSessions[sessionID] = true
	return nil
}

func (m *mockBackend) DeleteSession(_ context.Context, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[sessionID]; !ok {
		return ErrSessionNotFound
	}
	m.deletedSessions[sessionID] = true
	delete(m.sessions, sessionID)
	return nil
}

func (m *mockBackend) UpdateSessionConfig(_ context.Context, sessionID string, patch SessionConfigPatch) (*SessionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.sessions[sessionID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	if patch.Mode != nil {
		rec.Mode = *patch.Mode
	}
	if patch.Model != nil {
		rec.Model = *patch.Model
	}
	if patch.ModelConfig != nil {
		rec.ModelConfig = *patch.ModelConfig
	}
	if patch.ThoughtLevel != nil {
		rec.ThoughtLevel = *patch.ThoughtLevel
	}
	if patch.UltraConcurrent != nil {
		rec.UltraConcurrent = *patch.UltraConcurrent
	}
	if patch.Speed != nil {
		rec.Speed = *patch.Speed
	}
	if patch.ConcurrencyMode != nil {
		rec.ConcurrencyMode = *patch.ConcurrencyMode
	}
	if patch.Title != nil {
		rec.Title = *patch.Title
	}
	rec.UpdatedAt = time.Now().UTC()
	return rec.Clone(), nil
}

func (m *mockBackend) RunPrompt(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error) {
	m.sideEffectCount.Add(1)
	if m.runPromptFn != nil {
		return m.runPromptFn(ctx, session, input, cb)
	}
	if err := cb.EmitUpdate(ctx, sdk.UpdateAgentMessageText("echo: "+input.Text)); err != nil {
		return PromptOutcome{}, err
	}
	return PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
}

func (m *mockBackend) Steer(_ context.Context, sessionID string, text string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[sessionID]; !ok {
		return ErrSessionNotFound
	}
	m.steers[sessionID] = append(m.steers[sessionID], text)
	return nil
}

func (m *mockBackend) Compact(ctx context.Context, sessionID string, focus string) (*CompactionResult, error) {
	if m.compactFn != nil {
		return m.compactFn(ctx, sessionID, focus)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[sessionID]; !ok {
		return nil, ErrSessionNotFound
	}
	m.compactions[sessionID]++
	return &CompactionResult{
		Summary:         "compacted focus=" + focus,
		TokensBefore:    12000,
		TokensAfter:     2400,
		TokensSaved:     9600,
		CompactionEpoch: m.compactions[sessionID],
	}, nil
}

func (m *mockBackend) InvokeMCPPrompt(ctx context.Context, sessionID, serverName, promptName, args string) (*MCPPromptResult, error) {
	if m.invokeMCPFn != nil {
		return m.invokeMCPFn(ctx, sessionID, serverName, promptName, args)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[sessionID]; !ok {
		return nil, ErrSessionNotFound
	}
	call := fmt.Sprintf("%s:%s(%s)", serverName, promptName, args)
	m.mcpPromptCalls = append(m.mcpPromptCalls, call)
	return &MCPPromptResult{
		Description: "MCP prompt " + call,
		Messages:    []string{"rendered " + call},
	}, nil
}

// mockIDEClient implements sdk.Client to test full bidirectional IDE callbacks.
type mockIDEClient struct {
	mu            sync.Mutex
	dirtyFiles    map[string]string
	writtenFiles  map[string]string
	updates       []sdk.SessionNotification
	permRequests  []sdk.RequestPermissionRequest
	permHandler   func(ctx context.Context, req sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error)
	termSeq       atomic.Uint64
	termOutputs   map[sdk.TerminalId]string
	termWaitFn    func(ctx context.Context, id sdk.TerminalId) (sdk.WaitForTerminalExitResponse, error)
	killedTerms   []sdk.TerminalId
	releasedTerms []sdk.TerminalId
	readCalls     int
	writeCalls    int
	createCalls   int
}

func newMockIDEClient() *mockIDEClient {
	return &mockIDEClient{
		dirtyFiles:   make(map[string]string),
		writtenFiles: make(map[string]string),
		termOutputs:  make(map[sdk.TerminalId]string),
	}
}

func (c *mockIDEClient) CompleteElicitation(context.Context, sdk.CompleteElicitationNotification) error {
	return nil
}

func (c *mockIDEClient) CreateElicitation(context.Context, sdk.CreateElicitationRequest) (sdk.CreateElicitationResponse, error) {
	return sdk.CreateElicitationResponse{}, nil
}

func (c *mockIDEClient) ReadTextFile(_ context.Context, req sdk.ReadTextFileRequest) (sdk.ReadTextFileResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readCalls++
	if content, ok := c.dirtyFiles[req.Path]; ok {
		return sdk.ReadTextFileResponse{Content: content}, nil
	}
	return sdk.ReadTextFileResponse{}, NewResourceNotFound("file", req.Path)
}

func (c *mockIDEClient) WriteTextFile(_ context.Context, req sdk.WriteTextFileRequest) (sdk.WriteTextFileResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeCalls++
	c.writtenFiles[req.Path] = req.Content
	c.dirtyFiles[req.Path] = req.Content
	return sdk.WriteTextFileResponse{}, nil
}

func (c *mockIDEClient) RequestPermission(ctx context.Context, req sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
	c.mu.Lock()
	c.permRequests = append(c.permRequests, req)
	fn := c.permHandler
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return sdk.RequestPermissionResponse{
		Outcome: sdk.NewRequestPermissionOutcomeSelected("allow_once"),
	}, nil
}

func (c *mockIDEClient) SessionUpdate(_ context.Context, params sdk.SessionNotification) error {
	c.mu.Lock()
	c.updates = append(c.updates, params)
	c.mu.Unlock()
	return nil
}

func (c *mockIDEClient) CreateTerminal(_ context.Context, req sdk.CreateTerminalRequest) (sdk.CreateTerminalResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.createCalls++
	id := sdk.TerminalId(fmt.Sprintf("term-%d", c.termSeq.Add(1)))
	c.termOutputs[id] = fmt.Sprintf("ran %s %s", req.Command, strings.Join(req.Args, " "))
	return sdk.CreateTerminalResponse{TerminalId: id}, nil
}

func (c *mockIDEClient) KillTerminal(_ context.Context, req sdk.KillTerminalRequest) (sdk.KillTerminalResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.killedTerms = append(c.killedTerms, req.TerminalId)
	return sdk.KillTerminalResponse{}, nil
}

func (c *mockIDEClient) TerminalOutput(_ context.Context, req sdk.TerminalOutputRequest) (sdk.TerminalOutputResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return sdk.TerminalOutputResponse{Output: c.termOutputs[req.TerminalId]}, nil
}

func (c *mockIDEClient) ReleaseTerminal(_ context.Context, req sdk.ReleaseTerminalRequest) (sdk.ReleaseTerminalResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.releasedTerms = append(c.releasedTerms, req.TerminalId)
	return sdk.ReleaseTerminalResponse{}, nil
}

func (c *mockIDEClient) WaitForTerminalExit(ctx context.Context, req sdk.WaitForTerminalExitRequest) (sdk.WaitForTerminalExitResponse, error) {
	c.mu.Lock()
	fn := c.termWaitFn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, req.TerminalId)
	}
	code := int64(0)
	return sdk.WaitForTerminalExitResponse{ExitCode: &code}, nil
}

func (c *mockIDEClient) snapshotUpdates() []sdk.SessionNotification {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.updates)
}

func (c *mockIDEClient) clearUpdates() {
	c.mu.Lock()
	c.updates = nil
	c.mu.Unlock()
}

// ndjsonPipeHarness drives Server.ServeStdio over io.Pipe while recording raw stdout lines.
type ndjsonPipeHarness struct {
	t           *testing.T
	stdinW      *io.PipeWriter
	stdoutR     *io.PipeReader
	done        chan error
	mu          sync.Mutex
	rawLines    []string
	pending     map[string]chan wireMessage
	notifs      []wireMessage
	notifCh     chan wireMessage
	reqHandler  func(msg wireMessage) (any, *sdk.RequestError)
	nextID      atomic.Uint64
	readDone    chan struct{}
}

func startStdioHarness(t *testing.T, srv *Server) *ndjsonPipeHarness {
	t.Helper()
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	h := &ndjsonPipeHarness{
		t:        t,
		stdinW:   stdinW,
		stdoutR:  stdoutR,
		done:     make(chan error, 1),
		pending:  make(map[string]chan wireMessage),
		notifCh:  make(chan wireMessage, 256),
		readDone: make(chan struct{}),
	}

	go func() {
		h.done <- srv.ServeStdio(ctx, stdinR, stdoutW)
		_ = stdoutW.Close()
	}()

	go func() {
		defer close(h.readDone)
		sc := bufio.NewScanner(stdoutR)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := sc.Text()
			h.mu.Lock()
			h.rawLines = append(h.rawLines, line)
			h.mu.Unlock()

			var msg wireMessage
			if err := json.Unmarshal([]byte(line), &msg); err != nil {
				t.Errorf("non-JSON noise on stdout: %q (%v)", line, err)
				continue
			}
			switch {
			case msg.ID != nil && msg.Method == "":
				key := strings.TrimSpace(string(*msg.ID))
				h.mu.Lock()
				ch := h.pending[key]
				delete(h.pending, key)
				h.mu.Unlock()
				if ch != nil {
					ch <- msg
				} else {
					h.mu.Lock()
					h.notifs = append(h.notifs, msg)
					h.mu.Unlock()
					select {
					case h.notifCh <- msg:
					default:
					}
				}
			case msg.ID != nil && msg.Method != "":
				h.mu.Lock()
				handler := h.reqHandler
				h.mu.Unlock()
				go func(m wireMessage) {
					resp := wireMessage{JSONRPC: "2.0", ID: m.ID}
					if handler == nil {
						resp.Error = sdk.NewMethodNotFound(m.Method)
					} else {
						res, rErr := handler(m)
						if rErr != nil {
							resp.Error = rErr
						} else {
							b, _ := json.Marshal(res)
							resp.Result = b
						}
					}
					b, _ := json.Marshal(resp)
					b = append(b, '\n')
					_, _ = h.stdinW.Write(b)
				}(msg)
			default:
				h.mu.Lock()
				h.notifs = append(h.notifs, msg)
				h.mu.Unlock()
				select {
				case h.notifCh <- msg:
				default:
				}
			}
		}
	}()

	t.Cleanup(func() {
		cancel()
		_ = stdinW.Close()
		<-h.done
		_ = stdoutR.Close()
		<-h.readDone
	})
	return h
}

func (h *ndjsonPipeHarness) sendRaw(line string) {
	h.t.Helper()
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	if _, err := io.WriteString(h.stdinW, line); err != nil {
		h.t.Fatalf("write raw line: %v", err)
	}
}

func (h *ndjsonPipeHarness) call(method string, params any) wireMessage {
	h.t.Helper()
	id := h.nextID.Add(1)
	idRaw := json.RawMessage(strconv.FormatUint(id, 10))
	key := string(idRaw)

	ch := make(chan wireMessage, 1)
	h.mu.Lock()
	h.pending[key] = ch
	h.mu.Unlock()

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			h.t.Fatalf("marshal params: %v", err)
		}
		rawParams = b
	}
	reqBytes, _ := json.Marshal(wireMessage{
		JSONRPC: "2.0",
		ID:      &idRaw,
		Method:  method,
		Params:  rawParams,
	})
	h.sendRaw(string(reqBytes))

	select {
	case resp := <-ch:
		return resp
	case <-time.After(3 * time.Second):
		h.t.Fatalf("timed out waiting for response to %s (id=%s)", method, key)
		return wireMessage{}
	}
}

func (h *ndjsonPipeHarness) notify(method string, params any) {
	h.t.Helper()
	var rawParams json.RawMessage
	if params != nil {
		b, _ := json.Marshal(params)
		rawParams = b
	}
	b, _ := json.Marshal(wireMessage{
		JSONRPC: "2.0",
		Method:  method,
		Params:  rawParams,
	})
	h.sendRaw(string(b))
}

func (h *ndjsonPipeHarness) closeStdin() {
	_ = h.stdinW.Close()
}

// wsTestClient simplifies JSON-RPC over WebSocket in tests.
type wsTestClient struct {
	t          *testing.T
	conn       *websocket.Conn
	mu         sync.Mutex
	pending    map[string]chan wireMessage
	notifs     []wireMessage
	notifCh    chan wireMessage
	permCh     chan wireMessage
	reqHandler func(msg wireMessage) (any, *sdk.RequestError)
	nextID     atomic.Uint64
	done       chan struct{}
}

func dialWSTestClient(t *testing.T, urlStr string, headers map[string]string) (*wsTestClient, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	opts := &websocket.DialOptions{}
	if len(headers) > 0 {
		opts.HTTPHeader = make(map[string][]string, len(headers))
		for k, v := range headers {
			opts.HTTPHeader.Set(k, v)
		}
	}
	c, _, err := websocket.Dial(ctx, urlStr, opts)
	if err != nil {
		return nil, err
	}
	cli := &wsTestClient{
		t:       t,
		conn:    c,
		pending: make(map[string]chan wireMessage),
		notifCh: make(chan wireMessage, 256),
		permCh:  make(chan wireMessage, 16),
		done:    make(chan struct{}),
	}
	go func() {
		defer close(cli.done)
		for {
			_, data, err := c.Read(context.Background())
			if err != nil {
				cli.mu.Lock()
				for k, ch := range cli.pending {
					close(ch)
					delete(cli.pending, k)
				}
				cli.mu.Unlock()
				return
			}
			var msg wireMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				continue
			}
			switch {
			case msg.ID != nil && msg.Method == "":
				key := strings.TrimSpace(string(*msg.ID))
				cli.mu.Lock()
				ch := cli.pending[key]
				delete(cli.pending, key)
				cli.mu.Unlock()
				if ch != nil {
					ch <- msg
				}
			case msg.ID != nil && msg.Method != "":
				if msg.Method == sdk.ClientMethodSessionRequestPermission {
					select {
					case cli.permCh <- msg:
					default:
					}
				}
				cli.mu.Lock()
				handler := cli.reqHandler
				cli.mu.Unlock()
				if handler != nil {
					go func(m wireMessage) {
						res, rErr := handler(m)
						resp := wireMessage{JSONRPC: "2.0", ID: m.ID}
						if rErr != nil {
							resp.Error = rErr
						} else {
							b, _ := json.Marshal(res)
							resp.Result = b
						}
						b, _ := json.Marshal(resp)
						_ = c.Write(context.Background(), websocket.MessageText, b)
					}(msg)
				}
			default:
				cli.mu.Lock()
				cli.notifs = append(cli.notifs, msg)
				cli.mu.Unlock()
				select {
				case cli.notifCh <- msg:
				default:
				}
			}
		}
	}()
	return cli, nil
}

func (c *wsTestClient) call(method string, params any) (wireMessage, error) {
	id := c.nextID.Add(1)
	idRaw := json.RawMessage(strconv.FormatUint(id, 10))
	key := string(idRaw)

	ch := make(chan wireMessage, 1)
	c.mu.Lock()
	c.pending[key] = ch
	c.mu.Unlock()

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return wireMessage{}, err
		}
		rawParams = b
	}
	b, _ := json.Marshal(wireMessage{
		JSONRPC: "2.0",
		ID:      &idRaw,
		Method:  method,
		Params:  rawParams,
	})
	if err := c.conn.Write(context.Background(), websocket.MessageText, b); err != nil {
		return wireMessage{}, err
	}
	select {
	case resp, ok := <-ch:
		if !ok {
			return wireMessage{}, errors.New("ws closed")
		}
		return resp, nil
	case <-time.After(3 * time.Second):
		return wireMessage{}, fmt.Errorf("ws timeout waiting for %s", method)
	}
}

func (c *wsTestClient) reply(id *json.RawMessage, result any) error {
	raw, _ := json.Marshal(result)
	b, _ := json.Marshal(wireMessage{
		JSONRPC: "2.0",
		ID:      id,
		Result:  raw,
	})
	return c.conn.Write(context.Background(), websocket.MessageText, b)
}

func (c *wsTestClient) close() {
	_ = c.conn.CloseNow()
	<-c.done
}
