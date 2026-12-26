package acp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/coder/acp-go-sdk"

	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/spi"
)

// TestACPDispatchRPCFullMatrix exercises every RPC method branch and validation
// error path through Adapter.DispatchRPC and HTTP JSON-RPC transport.
func TestACPDispatchRPCFullMatrix(t *testing.T) {
	ctx := context.Background()
	cwd := t.TempDir()
	backend := newMockBackend()
	auth := NewTokenAuthenticator("demo-token-rpc")
	adapter, err := NewAdapter(AdapterConfig{
		Backend:       backend,
		Authenticator: auth,
		DefaultModel:  "gpt-5",
	})
	if err != nil {
		t.Fatal(err)
	}

	// NegotiatedVersion before and after Initialize (v1 with v2 preview in _meta).
	ver, isV2 := adapter.NegotiatedVersion()
	if ver != ProtocolVersionV1 || isV2 {
		t.Fatalf("unexpected initial NegotiatedVersion: %d %v", ver, isV2)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodInitialize, marshalRawJSON(sdk.InitializeRequest{
		ProtocolVersion: 0,
	})); reqErr == nil || reqErr.Code != CodeInvalidParams {
		t.Fatalf("expected -32602 for protocolVersion=0, got %v", reqErr)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodInitialize, marshalRawJSON(sdk.InitializeRequest{
		ProtocolVersion: ProtocolVersionV1,
		Meta:            makeMeta(map[string]any{"protocolPreview": "v2-preview"}),
	})); reqErr != nil {
		t.Fatalf("Initialize via DispatchRPC failed: %v", reqErr)
	}
	ver, isV2 = adapter.NegotiatedVersion()
	if ver != ProtocolVersionV1 || !isV2 {
		t.Fatalf("expected v1 + v2Preview meta flag, got %d %v", ver, isV2)
	}

	// Authenticate & Logout via DispatchRPC.
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodAuthenticate, marshalRawJSON(sdk.AuthenticateRequest{
		MethodId: "bearer_token",
		Meta:     makeMeta(map[string]any{"token": "demo-token-rpc"}),
	})); reqErr != nil {
		t.Fatalf("Authenticate failed: %v", reqErr)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodLogout, json.RawMessage(`{}`)); reqErr != nil {
		t.Fatalf("Logout failed: %v", reqErr)
	}
	// Unauthenticated calls across session methods return -32000.
	for _, tc := range []struct {
		method string
		params any
	}{
		{sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}}},
		{sdk.AgentMethodSessionLoad, sdk.LoadSessionRequest{SessionId: "s1", Cwd: cwd, McpServers: []sdk.McpServer{}}},
		{sdk.AgentMethodSessionResume, sdk.ResumeSessionRequest{SessionId: "s1", Cwd: cwd}},
		{sdk.AgentMethodSessionList, sdk.ListSessionsRequest{}},
		{sdk.AgentMethodSessionFork, sdk.UnstableForkSessionRequest{SessionId: "s1", Cwd: cwd}},
		{sdk.AgentMethodSessionClose, sdk.CloseSessionRequest{SessionId: "s1"}},
		{sdk.AgentMethodSessionDelete, sdk.DeleteSessionRequest{SessionId: "s1"}},
		{sdk.AgentMethodSessionSetConfigOption, sdk.SetSessionConfigOptionRequest{
			ValueId: &sdk.SetSessionConfigOptionValueId{SessionId: "s1", ConfigId: ConfigIDSpeed, Value: "fast"},
		}},
	} {
		if _, reqErr := adapter.DispatchRPC(ctx, tc.method, marshalRawJSON(tc.params)); reqErr == nil || reqErr.Code != CodeAuthRequired {
			t.Fatalf("%s unauthenticated: expected -32000, got %v", tc.method, reqErr)
		}
	}

	// Re-authenticate for positive DispatchRPC calls.
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodAuthenticate, marshalRawJSON(sdk.AuthenticateRequest{
		MethodId: "bearer_token",
		Meta:     makeMeta(map[string]any{"token": "demo-token-rpc"}),
	})); reqErr != nil {
		t.Fatal(reqErr)
	}

	// Malformed JSON params for each method return -32602.
	badParams := json.RawMessage(`{invalid`)
	for _, method := range []string{
		sdk.AgentMethodInitialize,
		sdk.AgentMethodAuthenticate,
		sdk.AgentMethodLogout,
		sdk.AgentMethodSessionNew,
		sdk.AgentMethodSessionLoad,
		sdk.AgentMethodSessionResume,
		sdk.AgentMethodSessionList,
		sdk.AgentMethodSessionFork,
		sdk.AgentMethodSessionClose,
		sdk.AgentMethodSessionDelete,
		sdk.AgentMethodSessionPrompt,
		sdk.AgentMethodSessionCancel,
		sdk.AgentMethodSessionSetConfigOption,
		sdk.AgentMethodSessionSetMode,
		AgentMethodSessionSetModel,
	} {
		if _, reqErr := adapter.DispatchRPC(ctx, method, badParams); reqErr == nil || reqErr.Code != CodeInvalidParams {
			t.Fatalf("%s bad params: expected -32602, got %v", method, reqErr)
		}
	}

	// Empty fields validation checks.
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionNew, marshalRawJSON(sdk.NewSessionRequest{
		Cwd:        "",
		McpServers: []sdk.McpServer{},
	})); reqErr == nil || reqErr.Code != CodeInvalidParams {
		t.Fatalf("empty cwd expected -32602, got %v", reqErr)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, AgentMethodSessionSetModel, marshalRawJSON(SetSessionModelRequest{})); reqErr == nil || reqErr.Code != CodeInvalidParams {
		t.Fatalf("empty set_model expected -32602, got %v", reqErr)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionSetConfigOption, marshalRawJSON(sdk.SetSessionConfigOptionRequest{
		Boolean: &sdk.SetSessionConfigOptionBoolean{SessionId: "s1", ConfigId: "flag", Type: "boolean", Value: true},
	})); reqErr == nil || reqErr.Code != CodeInvalidParams {
		t.Fatalf("boolean config option expected -32602, got %v", reqErr)
	}

	// Create session with SystemPrompt, AdditionalDirectories, and InitialSessionConfigOption
	// including ignored boolean and unknown options per ACP spec.
	sp := &sdk.SystemPrompt{}
	_ = json.Unmarshal([]byte(`{"append":"be concise"}`), sp)
	rawNew, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionNew, marshalRawJSON(sdk.NewSessionRequest{
		Cwd:                   cwd,
		AdditionalDirectories: []string{cwd},
		McpServers:            []sdk.McpServer{},
		SystemPrompt:          sp,
		ConfigOptions: []sdk.InitialSessionConfigOption{
			{Boolean: &sdk.InitialSessionConfigOptionBoolean{ConfigId: "ignored_bool", Type: "boolean", Value: true}},
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: "unknown_opt", Value: "x"}},
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: ConfigIDModelConfig, Value: "fast"}},
		},
	}))
	if reqErr != nil {
		t.Fatalf("session/new via DispatchRPC failed: %v", reqErr)
	}
	nr := rawNew.(sdk.NewSessionResponse)

	// session/list with meta.limit, session/resume with initial config options,
	// session/fork with initial config options, session/load with initial config options,
	// session/close, session/delete all via DispatchRPC!
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionList, marshalRawJSON(sdk.ListSessionsRequest{
		Meta: makeMeta(map[string]any{"limit": 10}),
	})); reqErr != nil {
		t.Fatalf("session/list via DispatchRPC failed: %v", reqErr)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionLoad, marshalRawJSON(sdk.LoadSessionRequest{
		SessionId:  nr.SessionId,
		Cwd:        cwd,
		McpServers: []sdk.McpServer{},
		ConfigOptions: []sdk.InitialSessionConfigOption{
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: ConfigIDSpeed, Value: "standard"}},
		},
	})); reqErr != nil {
		t.Fatalf("session/load via DispatchRPC failed: %v", reqErr)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionResume, marshalRawJSON(sdk.ResumeSessionRequest{
		SessionId: nr.SessionId,
		Cwd:       cwd,
		ConfigOptions: []sdk.InitialSessionConfigOption{
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: ConfigIDThoughtLevel, Value: "low"}},
		},
	})); reqErr != nil {
		t.Fatalf("session/resume via DispatchRPC failed: %v", reqErr)
	}
	forkAny, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionFork, marshalRawJSON(sdk.UnstableForkSessionRequest{
		SessionId: nr.SessionId,
		Cwd:       cwd,
		ConfigOptions: []sdk.InitialSessionConfigOption{
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: ConfigIDMode, Value: "auto"}},
		},
	}))
	if reqErr != nil {
		t.Fatalf("session/fork via DispatchRPC failed: %v", reqErr)
	}
	forkResp := forkAny.(sdk.UnstableForkSessionResponse)

	// BindSessionCallbacks set & clear.
	adapter.BindSessionCallbacks(string(forkResp.SessionId), newMockIDEClient())
	adapter.BindSessionCallbacks(string(forkResp.SessionId), nil)

	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionClose, marshalRawJSON(sdk.CloseSessionRequest{
		SessionId: forkResp.SessionId,
	})); reqErr != nil {
		t.Fatalf("session/close via DispatchRPC failed: %v", reqErr)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionDelete, marshalRawJSON(sdk.DeleteSessionRequest{
		SessionId: forkResp.SessionId,
	})); reqErr != nil {
		t.Fatalf("session/delete via DispatchRPC failed: %v", reqErr)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionCancel, marshalRawJSON(sdk.CancelNotification{
		SessionId: nr.SessionId,
	})); reqErr != nil {
		t.Fatalf("session/cancel via DispatchRPC failed: %v", reqErr)
	}

	// HTTP JSON-RPC positive call, 405 Method Not Allowed, 401 Unauthorized, and Host allowlist.
	srv, err := NewServer(ServerConfig{
		Adapter:       adapter,
		Authenticator: auth,
		AllowedHosts:  []string{"ide.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Unauthenticated HTTP -> 401.
	r401 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/acp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"session/list"}`))
	r401.Host = "127.0.0.1"
	w401 := httptest.NewRecorder()
	h.ServeHTTP(w401, r401)
	if w401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w401.Code)
	}

	// Authenticated HTTP GET /acp -> 405.
	r405 := httptest.NewRequest(http.MethodGet, "http://ide.example/acp", nil)
	r405.Host = "ide.example"
	r405.Header.Set("Authorization", "Bearer demo-token-rpc")
	w405 := httptest.NewRecorder()
	h.ServeHTTP(w405, r405)
	if w405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w405.Code)
	}

	// Authenticated HTTP POST /acp -> 200 valid JSON-RPC result.
	rOK := httptest.NewRequest(http.MethodPost, "http://ide.example/acp",
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"session/prompt","params":{"sessionId":"`+string(nr.SessionId)+`","prompt":[{"type":"text","text":"http-ok"}]}}`))
	rOK.Host = "ide.example"
	rOK.Header.Set("Authorization", "Bearer demo-token-rpc")
	wOK := httptest.NewRecorder()
	h.ServeHTTP(wOK, rOK)
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", wOK.Code)
	}
	var wireResp wireMessage
	if err := json.Unmarshal(wOK.Body.Bytes(), &wireResp); err != nil || wireResp.Error != nil {
		t.Fatalf("HTTP JSON-RPC prompt failed: err=%v wire=%+v", err, wireResp)
	}
}

// TestACPBidirectionalRPCConnAndWSCallbacks exercises every outbound ClientCallbacks
// RPC method over RPCConn (stdio) and SessionStreamRouter/wsConnRouterCallbacks (WS),
// plus $/cancel_request, missing-method -32600, and httpNotificationCollector defaults.
func TestACPBidirectionalRPCConnAndWSCallbacks(t *testing.T) {
	ctx := context.Background()
	cwd := t.TempDir()
	backend := newMockBackend()
	adapter, err := NewAdapter(AdapterConfig{Backend: backend})
	if err != nil {
		t.Fatal(err)
	}

	// Wire bidirectional stdio RPCConn with simulated IDE client responding to ALL client RPCs.
	srv, err := NewServer(ServerConfig{
		Adapter:         adapter,
		ListenAddr:      "127.0.0.1:0",
		DisconnectGrace: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := startStdioHarness(t, srv)
	h.reqHandler = func(msg wireMessage) (any, *sdk.RequestError) {
		switch msg.Method {
		case sdk.ClientMethodFsReadTextFile:
			return sdk.ReadTextFileResponse{Content: "from-rpc-conn"}, nil
		case sdk.ClientMethodFsWriteTextFile:
			return sdk.WriteTextFileResponse{}, nil
		case sdk.ClientMethodTerminalCreate:
			return sdk.CreateTerminalResponse{TerminalId: "rpc-term-1"}, nil
		case sdk.ClientMethodTerminalOutput:
			return sdk.TerminalOutputResponse{Output: "rpc-out"}, nil
		case sdk.ClientMethodTerminalWaitForExit:
			code := int64(0)
			return sdk.WaitForTerminalExitResponse{ExitCode: &code}, nil
		case sdk.ClientMethodTerminalKill:
			return sdk.KillTerminalResponse{}, nil
		case sdk.ClientMethodTerminalRelease:
			return sdk.ReleaseTerminalResponse{}, nil
		case sdk.ClientMethodSessionRequestPermission:
			return sdk.RequestPermissionResponse{
				Outcome: sdk.NewRequestPermissionOutcomeSelected("allow_once"),
			}, nil
		default:
			return nil, sdk.NewMethodNotFound(msg.Method)
		}
	}

	// Send invalid request missing method -> -32600.
	h.sendRaw(`{"jsonrpc":"2.0","id":42}`)
	select {
	case msg := <-h.notifCh:
		if msg.Error == nil || msg.Error.Code != CodeInvalidRequest {
			t.Fatalf("expected -32600, got %+v", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for -32600")
	}

	// Initialize with full client capabilities and exercise all outbound RPCs via stdio RPCConn.
	_ = h.call(sdk.AgentMethodInitialize, sdk.InitializeRequest{
		ProtocolVersion: ProtocolVersionV2Preview,
		ClientCapabilities: sdk.ClientCapabilities{
			Fs:       sdk.FileSystemCapabilities{ReadTextFile: true, WriteTextFile: true},
			Terminal: true,
		},
	})
	nrRaw := h.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	var nr sdk.NewSessionResponse
	_ = json.Unmarshal(nrRaw.Result, &nr)

	bridge, ok := adapter.SessionBridge(string(nr.SessionId))
	if !ok {
		t.Fatal("bridge missing")
	}
	if txt, used, err := bridge.ReadTextFile(ctx, "x.txt", 1, 10); err != nil || !used || txt != "from-rpc-conn" {
		t.Fatalf("RPCConn ReadTextFile: txt=%q used=%v err=%v", txt, used, err)
	}
	if used, err := bridge.WriteTextFile(ctx, "x.txt", "hello"); err != nil || !used {
		t.Fatalf("RPCConn WriteTextFile: used=%v err=%v", used, err)
	}
	if tr, err := bridge.RunTerminal(ctx, TerminalRunRequest{
		ToolCallID:      "tc-rpc-term",
		Command:         "echo",
		Args:            []string{"hi"},
		Env:             map[string]string{"A": "1"},
		OutputByteLimit: 1024,
	}); err != nil || !tr.UsedClient || !tr.Released || tr.Output != "rpc-out" {
		t.Fatalf("RPCConn RunTerminal: %+v err=%v", tr, err)
	}
	if dec, err := bridge.RequestPermission(ctx, PermissionRequestInput{
		ToolCallID: "tc-rpc-perm",
		ToolName:   "exec",
		Target:     "echo hi",
		RawInput:   map[string]any{"cmd": "echo"},
	}); err != nil || !dec.Allowed {
		t.Fatalf("RPCConn RequestPermission: %+v err=%v", dec, err)
	}

	// Test $/cancel_request on an active prompt over stdio RPCConn.
	cancelHit := make(chan struct{})
	backend.runPromptFn = func(ctx context.Context, _ *SessionRecord, _ PromptInput, _ RunCallbacks) (PromptOutcome, error) {
		<-ctx.Done()
		close(cancelHit)
		return PromptOutcome{}, ctx.Err()
	}
	go func() {
		idRaw := json.RawMessage("777")
		pBytes, _ := json.Marshal(sdk.PromptRequest{
			SessionId: nr.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("cancel-me")},
		})
		b, _ := json.Marshal(wireMessage{JSONRPC: "2.0", ID: &idRaw, Method: sdk.AgentMethodSessionPrompt, Params: pBytes})
		h.sendRaw(string(b))
	}()
	time.Sleep(25 * time.Millisecond)
	h.notify(sdk.ProtocolMethodCancelRequest, map[string]any{"requestId": 777})
	select {
	case <-cancelHit:
	case <-time.After(2 * time.Second):
		t.Fatal("$/cancel_request did not cancel prompt")
	}

	// Test all SessionStreamRouter & wsConnRouterCallbacks outbound client RPC methods over real WS!
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	addr, err := srv.Start(srvCtx)
	if err != nil {
		t.Fatal(err)
	}
	wsCli, err := dialWSTestClient(t, "ws://"+addr.String()+"/acp/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wsCli.close()
	wsCli.reqHandler = h.reqHandler

	wsNewRaw, err := wsCli.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil || wsNewRaw.Error != nil {
		t.Fatalf("ws session/new: %v %v", err, wsNewRaw.Error)
	}
	var wsNew sdk.NewSessionResponse
	_ = json.Unmarshal(wsNewRaw.Result, &wsNew)

	router := srv.SessionRouter(string(wsNew.SessionId))
	if _, err := router.ReadTextFile(ctx, sdk.ReadTextFileRequest{SessionId: wsNew.SessionId, Path: "/a"}); err != nil {
		t.Fatalf("router ReadTextFile: %v", err)
	}
	if _, err := router.WriteTextFile(ctx, sdk.WriteTextFileRequest{SessionId: wsNew.SessionId, Path: "/a", Content: "c"}); err != nil {
		t.Fatalf("router WriteTextFile: %v", err)
	}
	if _, err := router.CreateTerminal(ctx, sdk.CreateTerminalRequest{SessionId: wsNew.SessionId, Command: "ls"}); err != nil {
		t.Fatalf("router CreateTerminal: %v", err)
	}
	if _, err := router.TerminalOutput(ctx, sdk.TerminalOutputRequest{SessionId: wsNew.SessionId, TerminalId: "rpc-term-1"}); err != nil {
		t.Fatalf("router TerminalOutput: %v", err)
	}
	if _, err := router.WaitForTerminalExit(ctx, sdk.WaitForTerminalExitRequest{SessionId: wsNew.SessionId, TerminalId: "rpc-term-1"}); err != nil {
		t.Fatalf("router WaitForTerminalExit: %v", err)
	}
	if _, err := router.KillTerminal(ctx, sdk.KillTerminalRequest{SessionId: wsNew.SessionId, TerminalId: "rpc-term-1"}); err != nil {
		t.Fatalf("router KillTerminal: %v", err)
	}
	if _, err := router.ReleaseTerminal(ctx, sdk.ReleaseTerminalRequest{SessionId: wsNew.SessionId, TerminalId: "rpc-term-1"}); err != nil {
		t.Fatalf("router ReleaseTerminal: %v", err)
	}

	// Detached router returns ErrPeerDisconnected cleanly for all RPCs.
	detached := NewSessionStreamRouter("detached-s", 0, nil)
	defer detached.Stop()
	if _, err := detached.ReadTextFile(ctx, sdk.ReadTextFileRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("detached ReadTextFile: %v", err)
	}
	if _, err := detached.WriteTextFile(ctx, sdk.WriteTextFileRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("detached WriteTextFile: %v", err)
	}
	if _, err := detached.CreateTerminal(ctx, sdk.CreateTerminalRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("detached CreateTerminal: %v", err)
	}
	if _, err := detached.TerminalOutput(ctx, sdk.TerminalOutputRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("detached TerminalOutput: %v", err)
	}
	if _, err := detached.WaitForTerminalExit(ctx, sdk.WaitForTerminalExitRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("detached WaitForTerminalExit: %v", err)
	}
	if _, err := detached.KillTerminal(ctx, sdk.KillTerminalRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("detached KillTerminal: %v", err)
	}
	if _, err := detached.ReleaseTerminal(ctx, sdk.ReleaseTerminalRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("detached ReleaseTerminal: %v", err)
	}
	if _, err := detached.RequestPermission(ctx, sdk.RequestPermissionRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("detached RequestPermission: %v", err)
	}

	// Exercise wsConnRouterCallbacks wrapper directly across all 9 methods.
	wrapper := &wsConnRouterCallbacks{
		conn:          router.currentConn(),
		attachSession: func(string) *SessionStreamRouter { return router },
	}
	_, _ = wrapper.ReadTextFile(ctx, sdk.ReadTextFileRequest{SessionId: wsNew.SessionId, Path: "/a"})
	_, _ = wrapper.WriteTextFile(ctx, sdk.WriteTextFileRequest{SessionId: wsNew.SessionId, Path: "/a", Content: "c"})
	_, _ = wrapper.CreateTerminal(ctx, sdk.CreateTerminalRequest{SessionId: wsNew.SessionId, Command: "ls"})
	_, _ = wrapper.TerminalOutput(ctx, sdk.TerminalOutputRequest{SessionId: wsNew.SessionId, TerminalId: "rpc-term-1"})
	_, _ = wrapper.WaitForTerminalExit(ctx, sdk.WaitForTerminalExitRequest{SessionId: wsNew.SessionId, TerminalId: "rpc-term-1"})
	_, _ = wrapper.KillTerminal(ctx, sdk.KillTerminalRequest{SessionId: wsNew.SessionId, TerminalId: "rpc-term-1"})
	_, _ = wrapper.ReleaseTerminal(ctx, sdk.ReleaseTerminalRequest{SessionId: wsNew.SessionId, TerminalId: "rpc-term-1"})
	_, _ = wrapper.RequestPermission(ctx, sdk.RequestPermissionRequest{SessionId: wsNew.SessionId})
	_ = wrapper.CanReconnect()
	_ = wrapper.WaitReconnect(ctx)

	// Exercise httpNotificationCollector defaults.
	col := &httpNotificationCollector{}
	_ = col.SessionUpdate(ctx, sdk.SessionNotification{})
	_, _ = col.ReadTextFile(ctx, sdk.ReadTextFileRequest{})
	_, _ = col.WriteTextFile(ctx, sdk.WriteTextFileRequest{})
	_, _ = col.CreateTerminal(ctx, sdk.CreateTerminalRequest{})
	_, _ = col.TerminalOutput(ctx, sdk.TerminalOutputRequest{})
	_, _ = col.WaitForTerminalExit(ctx, sdk.WaitForTerminalExitRequest{})
	_, _ = col.KillTerminal(ctx, sdk.KillTerminalRequest{})
	_, _ = col.ReleaseTerminal(ctx, sdk.ReleaseTerminalRequest{})
	_, _ = col.RequestPermission(ctx, sdk.RequestPermissionRequest{})
}

// TestACPBridgeConfigAndSlashEdges covers remaining branch edges across ClientBridge,
// config option validation, slash command errors, EventMapper, and NoopAuthenticator.
func TestACPBridgeConfigAndSlashEdges(t *testing.T) {
	ctx := context.Background()
	cwd := t.TempDir()

	// NoopAuthenticator methods.
	noop := NoopAuthenticator{}
	if _, err := noop.Authenticate(ctx, sdk.AuthenticateRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := noop.VerifyHTTP(httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBindSecurity("0.0.0.0:8080", &noop); !errors.Is(err, ErrAuthRequired) {
		t.Fatalf("expected ErrAuthRequired for *NoopAuthenticator, got %v", err)
	}
	if IsLoopbackHost("") || !IsLoopbackHost("localhost:9000") || !IsLoopbackHost("[::1]:9000") {
		t.Fatal("unexpected IsLoopbackHost behavior")
	}

	// Config validation error branches.
	if _, err := ParseSpeed("warp"); err == nil {
		t.Fatal("expected invalid speed error")
	}
	if _, _, reqErr := ValidateConfigOption(ConfigIDMode, "invalid-mode", nil, nil); reqErr == nil {
		t.Fatal("expected invalid mode error")
	}
	if _, _, reqErr := ValidateConfigOption(ConfigIDModel, "", nil, nil); reqErr == nil {
		t.Fatal("expected empty model error")
	}
	if _, _, reqErr := ValidateConfigOption(ConfigIDModelConfig, "missing-profile", nil, nil); reqErr == nil {
		t.Fatal("expected unknown model_config error")
	}
	if _, _, reqErr := ValidateConfigOption(ConfigIDSpeed, "invalid-speed", nil, nil); reqErr == nil {
		t.Fatal("expected invalid speed error")
	}
	if _, _, reqErr := ValidateConfigOption("unknown", "val", nil, nil); reqErr == nil {
		t.Fatal("expected unknown configId error")
	}
	if _, reqErr := ApplyInitialConfigOptions([]sdk.InitialSessionConfigOption{{}}, nil, nil); reqErr == nil {
		t.Fatal("expected malformed initial config option error")
	}
	if _, reqErr := ApplyInitialConfigOptions([]sdk.InitialSessionConfigOption{
		{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: "", Value: "x"}},
	}, nil, nil); reqErr == nil {
		t.Fatal("expected empty configId error")
	}

	// ClientBridge direct OS fallback (nil workspace & nil supervisor), ReleaseAllTerminals,
	// SetClientCapabilities, PendingPermissions, and PreviewAndApplyDiff added/deleted/applyFn/cancel.
	directFile := filepath.Join(cwd, "sub", "direct.txt")
	osBridge := NewClientBridge("s-os", cwd, sdk.ClientCapabilities{}, nil, policy.NewApprovalStore(nil), nil, nil)
	if _, err := osBridge.WriteTextFile(ctx, directFile, "line1\nline2\nline3\n"); err != nil {
		t.Fatalf("direct fallback write: %v", err)
	}
	got, used, err := osBridge.ReadTextFile(ctx, directFile, 2, 1)
	if err != nil || used || got != "line2" {
		t.Fatalf("direct fallback paginated read: got=%q used=%v err=%v", got, used, err)
	}
	if _, err := osBridge.RunTerminal(ctx, TerminalRunRequest{Command: "echo hi"}); err != nil {
		t.Fatalf("direct temp-workspace fallback terminal: %v", err)
	}
	osBridge.SetClientCapabilities(sdk.ClientCapabilities{Terminal: true})
	if len(osBridge.PendingPermissions()) != 0 {
		t.Fatal("expected 0 pending permissions")
	}

	// ReleaseAllTerminals when client has active tracked terminals.
	ide := newMockIDEClient()
	osBridge.SetCallbacks(ide)
	osBridge.mu.Lock()
	osBridge.activeTerminals["orphan-1"] = struct{}{}
	osBridge.mu.Unlock()
	osBridge.ReleaseAllTerminals()
	if len(ide.killedTerms) != 1 || len(ide.releasedTerms) != 1 {
		t.Fatalf("ReleaseAllTerminals failed: killed=%v released=%v", ide.killedTerms, ide.releasedTerms)
	}

	// PreviewAndApplyDiff with added + deleted files and custom applyFn + reject_always + cancelled.
	delPath := filepath.Join(cwd, "to_delete.txt")
	_ = os.WriteFile(delPath, []byte("bye"), 0o644)
	ide.permHandler = func(_ context.Context, _ sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
		return sdk.RequestPermissionResponse{Outcome: sdk.NewRequestPermissionOutcomeSelected("allow_once")}, nil
	}
	resDiff, err := osBridge.PreviewAndApplyDiff(
		ctx,
		"tc-add-del",
		"",
		&spi.WorkspaceDiff{
			HeadTreeHash: "h-add-del",
			Files: []spi.DiffFile{
				{Path: "added.txt", FileKind: spi.DiffFileAdded},
				{Path: "to_delete.txt", FileKind: spi.DiffFileDeleted},
			},
		},
		nil,
		func(p string) (string, error) { return "new-" + p, nil },
		nil,
	)
	if err != nil || !resDiff.Applied {
		t.Fatalf("PreviewAndApplyDiff add/del: %+v err=%v", resDiff, err)
	}
	if _, err := os.Stat(delPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected deleted file to be removed, err=%v", err)
	}
	// Custom applyFn error path.
	resErr, err := osBridge.PreviewAndApplyDiff(
		ctx,
		"tc-apply-err",
		"Custom apply fail",
		&spi.WorkspaceDiff{HeadTreeHash: "h-err", Files: []spi.DiffFile{{Path: "added.txt", FileKind: spi.DiffFileModified}}},
		nil,
		func(string) (string, error) { return "x", nil },
		func(context.Context) error { return errors.New("disk full") },
	)
	if err == nil || resErr.Applied {
		t.Fatalf("expected custom applyFn error, got res=%+v err=%v", resErr, err)
	}
	// Cancelled permission outcome.
	ide.permHandler = func(_ context.Context, _ sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
		return sdk.RequestPermissionResponse{Outcome: sdk.NewRequestPermissionOutcomeCancelled()}, nil
	}
	resCan, err := osBridge.PreviewAndApplyDiff(
		ctx,
		"tc-cancel-perm",
		"Cancel perm",
		&spi.WorkspaceDiff{HeadTreeHash: "h-can", Files: []spi.DiffFile{{Path: "added.txt", FileKind: spi.DiffFileModified}}},
		nil,
		func(string) (string, error) { return "y", nil },
		nil,
	)
	if err != nil || !resCan.Cancelled || resCan.Approved {
		t.Fatalf("expected cancelled diff permission: %+v err=%v", resCan, err)
	}

	// Slash command invalid argument branches.
	backend := newMockBackend()
	adapter, _ := NewAdapter(AdapterConfig{Backend: backend})
	nr, _ := adapter.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	for _, badCmd := range []string{"/model", "/effort", "/mcp:missingcolon"} {
		if _, err := adapter.Prompt(ctx, sdk.PromptRequest{
			SessionId: nr.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock(badCmd)},
		}); err == nil || ToRequestError(err).Code != CodeInvalidParams {
			t.Fatalf("expected -32602 for bad slash %q, got %v", badCmd, err)
		}
	}

	// MapHistoryReplayEvent extra kinds (plan, session_info, unknown) & EventMapper invalid JSON.
	if _, ok := MapHistoryReplayEvent(HistoryReplayEvent{Kind: "plan", PlanEntries: []sdk.PlanEntry{{Content: "p1", Status: sdk.PlanEntryStatusPending, Priority: sdk.PlanEntryPriorityLow}}}); !ok {
		t.Fatal("expected plan replay event")
	}
	if _, ok := MapHistoryReplayEvent(HistoryReplayEvent{Kind: "session_info", Title: "T", UpdatedAt: time.Now().UTC()}); !ok {
		t.Fatal("expected session_info replay event")
	}
	if _, ok := MapHistoryReplayEvent(HistoryReplayEvent{Kind: "unknown"}); ok {
		t.Fatal("expected unknown replay event to be skipped")
	}
	mapper := NewEventMapper(sdk.ClientCapabilities{}, nil, nil)
	if ups, err := mapper.MapFrame(nil); err != nil || ups != nil {
		t.Fatalf("nil frame: %v %v", ups, err)
	}
	if _, err := mapper.MapFrame(&events.EncodedFrame{Type: events.EventContentDelta, RawJSON: []byte("{bad")}); err == nil {
		t.Fatal("expected unmarshal error on invalid frame JSON")
	}
}

// TestACPEdgeBranchesAndErrorPaths targets remaining error, fallback, and helper branches.
func TestACPEdgeBranchesAndErrorPaths(t *testing.T) {
	ctx := context.Background()
	cwd := t.TempDir()

	// Constructors reject missing required dependencies.
	if _, err := NewAdapter(AdapterConfig{}); err == nil {
		t.Fatal("expected error for nil Backend")
	}
	if _, err := NewServer(ServerConfig{}); err == nil {
		t.Fatal("expected error for nil Adapter")
	}

	// TokenAuthenticator wrong token on HTTP & Authenticate.
	auth := NewTokenAuthenticator("demo-token-edge")
	badReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/acp", nil)
	badReq.Header.Set("Authorization", "Bearer wrong-tok")
	if err := auth.VerifyHTTP(badReq); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong token, got %v", err)
	}
	if _, err := auth.Authenticate(ctx, sdk.AuthenticateRequest{
		MethodId: "bearer_token",
		Meta:     makeMeta(map[string]any{"token": "wrong-tok"}),
	}); err == nil {
		t.Fatal("expected auth error for wrong token")
	}

	// Config & helper edges.
	if caps := ComputePromptCapabilities(nil, "gpt-5"); caps.Image || !caps.EmbeddedContext {
		t.Fatalf("nil catalog caps: %+v", caps)
	}
	if caps := ComputePromptCapabilities(newMockCatalog(), "missing-model"); caps.Image {
		t.Fatalf("unknown model caps: %+v", caps)
	}
	if st := BuildSessionModeState(""); st.CurrentModeId != sdk.SessionModeId(spi.PermissionWorkspaceWrite) {
		t.Fatalf("default mode state: %+v", st)
	}
	if opts := BuildConfigOptions(nil, nil, nil); opts != nil {
		t.Fatalf("expected nil options for nil session")
	}
	if opts := BuildConfigOptions(&SessionRecord{Model: "custom-m"}, nil, nil); len(opts) != 5 {
		t.Fatalf("expected 5 options for default-filled record, got %d", len(opts))
	}
	if FormatSessionSummary(nil) != "<nil>" {
		t.Fatal("FormatSessionSummary(nil)")
	}
	if (*SessionRecord)(nil).Clone() != nil {
		t.Fatal("nil Clone")
	}
	if got := (&SessionRecord{
		AvailableCommands:  []sdk.AvailableCommand{{Name: "a"}},
		ActiveCapabilities: []string{"cap1"},
	}).Clone(); len(got.AvailableCommands) != 1 || len(got.ActiveCapabilities) != 1 {
		t.Fatal("Clone slice copy failed")
	}
	if makeMeta(nil) != nil || metaGetString(nil, "k") != "" || metaGetInt(nil, "k") != 0 {
		t.Fatal("nil meta helpers failed")
	}
	if metaGetInt(makeMeta(map[string]any{"n": 42.0}), "n") != 42 {
		t.Fatal("metaGetInt float64 failed")
	}
	if MapToolStatus("failed") != sdk.ToolCallStatusFailed || MapToolStatus("weird") != sdk.ToolCallStatusInProgress {
		t.Fatal("MapToolStatus edge failed")
	}
	if cmds := DefaultAvailableCommands([]MCPPromptDescriptor{{Server: "s", Prompt: "p"}}, []string{"", "sk"}); len(cmds) < 6 {
		t.Fatalf("DefaultAvailableCommands: %+v", cmds)
	}
	if s := formatResourceLink("n", "file:///a", "text/plain", "desc"); !strings.Contains(s, "mime=") || !strings.Contains(s, "description=") {
		t.Fatalf("formatResourceLink: %q", s)
	}

	// Adapter error paths for missing/empty session IDs and defaults.
	backend := newMockBackend()
	adapter, err := NewAdapter(AdapterConfig{Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := adapter.SessionBridge("nonexistent"); ok {
		t.Fatal("expected false for missing SessionBridge")
	}
	if _, err := adapter.SetSessionMode(ctx, sdk.SetSessionModeRequest{SessionId: "missing", ModeId: "code"}); err == nil {
		t.Fatal("expected error on SetSessionMode missing session")
	}
	if _, err := adapter.SetSessionModel(ctx, SetSessionModelRequest{SessionId: "missing", ModelId: "gpt-5"}); err == nil {
		t.Fatal("expected error on SetSessionModel missing session")
	}
	if _, err := adapter.LoadSession(ctx, sdk.LoadSessionRequest{SessionId: "", Cwd: cwd}); err == nil {
		t.Fatal("expected error for empty LoadSession sessionId")
	}
	if _, err := adapter.ResumeSession(ctx, sdk.ResumeSessionRequest{SessionId: "", Cwd: cwd}); err == nil {
		t.Fatal("expected error for empty ResumeSession sessionId")
	}
	if _, err := adapter.ResumeSession(ctx, sdk.ResumeSessionRequest{SessionId: "missing", Cwd: cwd}); err == nil {
		t.Fatal("expected error for missing ResumeSession sessionId")
	}
	if _, err := adapter.UnstableForkSession(ctx, sdk.UnstableForkSessionRequest{SessionId: "", Cwd: cwd}); err == nil {
		t.Fatal("expected error for empty ForkSession sessionId")
	}
	if _, err := adapter.UnstableForkSession(ctx, sdk.UnstableForkSessionRequest{SessionId: "missing", Cwd: cwd}); err == nil {
		t.Fatal("expected error for missing ForkSession sessionId")
	}
	if _, err := adapter.CloseSession(ctx, sdk.CloseSessionRequest{SessionId: ""}); err == nil {
		t.Fatal("expected error for empty CloseSession sessionId")
	}
	if _, err := adapter.CloseSession(ctx, sdk.CloseSessionRequest{SessionId: "missing"}); err == nil {
		t.Fatal("expected error for missing CloseSession sessionId")
	}

	nr, _ := adapter.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	// Re-bind callbacks while an active session exists.
	adapter.BindClientCallbacks(newMockIDEClient())
	recEmpty := &SessionRecord{SessionID: "empty-rec"}
	adapter.fillRecordDefaults(recEmpty)
	if !recEmpty.Mode.Valid() || recEmpty.Model == "" || !recEmpty.ThoughtLevel.Valid() || recEmpty.Speed == "" {
		t.Fatalf("fillRecordDefaults incomplete: %+v", recEmpty)
	}

	// ClientBridge ReadTextFile/WriteTextFile fallback when client returns -32601 MethodNotFound.
	if err := os.WriteFile(filepath.Join(cwd, "m.txt"), []byte("local-data"), 0o644); err != nil {
		t.Fatal(err)
	}
	cbErrBridge := NewClientBridge(
		string(nr.SessionId),
		cwd,
		sdk.ClientCapabilities{Fs: sdk.FileSystemCapabilities{ReadTextFile: true, WriteTextFile: true}},
		&httpNotificationCollector{}, // returns -32601 for ReadTextFile/WriteTextFile!
		nil,
		nil,
		nil,
	)
	if got, used, err := cbErrBridge.ReadTextFile(ctx, "m.txt", 0, 0); err != nil || used || got != "local-data" {
		t.Fatalf("expected silent fallback on -32601 ReadTextFile: got=%q used=%v err=%v", got, used, err)
	}
	if used, err := cbErrBridge.WriteTextFile(ctx, "m2.txt", "local-written"); err != nil || used {
		t.Fatalf("expected silent fallback on -32601 WriteTextFile: used=%v err=%v", used, err)
	}
	if cbErrBridge.relWorkDir(filepath.Join(cwd, "nested")) != "nested" || cbErrBridge.relWorkDir("/outside/path") != "" {
		t.Fatal("relWorkDir edge failed")
	}
	cbErrBridge.mu.Lock()
	cbErrBridge.activeTerminals["t-active"] = struct{}{}
	cbErrBridge.pendingPerms["p-1"] = sdk.RequestPermissionRequest{}
	cbErrBridge.mu.Unlock()
	if len(cbErrBridge.ActiveTerminalIDs()) != 1 || len(cbErrBridge.PendingPermissions()) != 1 {
		t.Fatal("ActiveTerminalIDs / PendingPermissions snapshot failed")
	}

	// RPCConn closed/write-error/cancelled-ctx paths + Done().
	errConn := NewRPCConn(adapter, func([]byte) error { return errors.New("broken pipe") }, nil)
	if _, err := errConn.ReadTextFile(ctx, sdk.ReadTextFileRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("write error expected ErrPeerDisconnected, got %v", err)
	}
	canceledCtx, cCancel := context.WithCancel(ctx)
	cCancel()
	if err := errConn.SessionUpdate(canceledCtx, sdk.SessionNotification{}); err == nil {
		t.Fatal("expected error for canceled SessionUpdate")
	}
	errConn.Close()
	<-errConn.Done()
	if _, err := errConn.ReadTextFile(ctx, sdk.ReadTextFileRequest{}); !errors.Is(err, ErrPeerDisconnected) {
		t.Fatalf("closed conn expected ErrPeerDisconnected, got %v", err)
	}

	// SessionStreamRouter WaitReconnect canceled + ring buffer eviction + wsConnRouterCallbacks empty sessionId fallback.
	r := NewSessionStreamRouter("s-ring", 50*time.Millisecond, nil)
	r.bufCap = 2
	for i := 0; i < 4; i++ {
		_ = r.SessionUpdate(ctx, sdk.SessionNotification{SessionId: "s-ring"})
	}
	if len(r.buf) != 2 {
		t.Fatalf("ring buffer did not evict: len=%d", len(r.buf))
	}
	if err := r.WaitReconnect(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitReconnect canceled: %v", err)
	}
	r.Stop()
	if err := r.WaitReconnect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitReconnect stopped: %v", err)
	}

	wWrap := &wsConnRouterCallbacks{conn: errConn, attachSession: func(string) *SessionStreamRouter { return r }}
	if wWrap.target("") != errConn {
		t.Fatal("empty sessionId should target underlying RPCConn")
	}
	if sid := extractSessionIDFromRPC(sdk.AgentMethodSessionFork, nil, sdk.UnstableForkSessionResponse{SessionId: "f-1"}); sid != "f-1" {
		t.Fatalf("extractSessionIDFromRPC fork: %q", sid)
	}
	if sid := extractSessionIDFromRPC(sdk.AgentMethodSessionPrompt, json.RawMessage(`{"sessionId":"p-1"}`), nil); sid != "p-1" {
		t.Fatalf("extractSessionIDFromRPC prompt: %q", sid)
	}

	// Server Origin validation edges (loopback origin + scheme prefix + invalid URL).
	srv, _ := NewServer(ServerConfig{
		Adapter:        adapter,
		AllowedOrigins: []string{"jetbrains://"},
	})
	if !srv.isAllowedOrigin("http://localhost:3000") || !srv.isAllowedOrigin("jetbrains://idea/window") || srv.isAllowedOrigin("://bad-url") {
		t.Fatal("isAllowedOrigin edge checks failed")
	}
}

func newMockCatalog() *config.ModelCatalog {
	return config.NewModelCatalog()
}
