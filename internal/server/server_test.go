package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coder/websocket"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/peter061112/gag/internal/cluster"
	"github.com/peter061112/gag/pkg/assist"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/sandbox"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/sdk/gagtest"
)

func testPrincipal(tenantID, subject string, roles ...spi.Role) spi.Principal {
	if len(roles) == 0 {
		roles = []spi.Role{spi.RoleUser}
	}
	return spi.Principal{
		TenantID: tenantID,
		Subject:  subject,
		Roles:    roles,
		AuthType: spi.AuthTypePAT,
	}
}

func assertSecurityHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") || !strings.Contains(cc, "private") {
		t.Errorf("expected Cache-Control private, no-store; got %q", cc)
	}
	if xcto := resp.Header.Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Errorf("expected X-Content-Type-Options nosniff; got %q", xcto)
	}
	if xfo := resp.Header.Get("X-Frame-Options"); xfo != "DENY" {
		t.Errorf("expected X-Frame-Options DENY; got %q", xfo)
	}
	if rp := resp.Header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Errorf("expected Referrer-Policy no-referrer; got %q", rp)
	}
	if tid := resp.Header.Get("X-Trace-Id"); len(tid) != 32 {
		t.Errorf("expected 32-hex X-Trace-Id; got %q", tid)
	}
}

func doJSONReq(t *testing.T, handler http.Handler, method, path, bearer string, body any, extraHeaders ...[2]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		if raw, ok := body.([]byte); ok {
			reader = bytes.NewReader(raw)
		} else if str, ok := body.(string); ok {
			reader = strings.NewReader(str)
		} else {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			reader = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for _, kvp := range extraHeaders {
		req.Header.Set(kvp[0], kvp[1])
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func waitForRunTerminal(t *testing.T, handler http.Handler, bearer, runID string) gag.RunSnapshot {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rec := doJSONReq(t, handler, http.MethodGet, "/v1/runs/"+runID, bearer, nil)
		if rec.Code == http.StatusOK {
			var snap gag.RunSnapshot
			if json.Unmarshal(rec.Body.Bytes(), &snap) == nil {
				if snap.Status == gag.RunStatusCompleted || snap.Status == gag.RunStatusCancelled || snap.Status == gag.RunStatusFailed {
					return snap
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for run %s to reach terminal state", runID)
	return gag.RunSnapshot{}
}

func waitForRunStatus(t *testing.T, handler http.Handler, bearer, runID string, want gag.RunStatus) gag.RunSnapshot {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rec := doJSONReq(t, handler, http.MethodGet, "/v1/runs/"+runID, bearer, nil)
		if rec.Code == http.StatusOK {
			var snap gag.RunSnapshot
			if json.Unmarshal(rec.Body.Bytes(), &snap) == nil && snap.Status == want {
				return snap
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for run %s to reach status %s", runID, want)
	return gag.RunSnapshot{}
}

func newTestServer(t *testing.T, mutate func(*Config)) *Server {
	t.Helper()
	mf := gagtest.NewModeFake()
	rt, _ := gagtest.NewRuntime(t, gagtest.WithModeFake(mf))
	cfg := Config{
		Runtime: rt,
		Auth: AuthConfig{
			StaticTokens: map[string]spi.Principal{
				"tok-alice":    testPrincipal("t1", "alice", spi.RoleUser),
				"tok-bob":      testPrincipal("t1", "bob", spi.RoleUser),
				"tok-readonly": testPrincipal("t1", "viewer", spi.RoleGlobalReadOnly),
				"tok-admin":    testPrincipal("t1", "admin", spi.RoleGlobalAdmin),
			},
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("server.New failed: %v", err)
	}
	t.Cleanup(func() {
		http.DefaultClient.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv
}

func signTestES384JWT(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]any{"alg": "ES384", "typ": "JWT", "kid": kid})
	payBytes, _ := json.Marshal(claims)
	hEnc := base64.RawURLEncoding.EncodeToString(hdrBytes)
	pEnc := base64.RawURLEncoding.EncodeToString(payBytes)
	signingInput := hEnc + "." + pEnc
	digest := sha512.Sum384([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func jwksJSONForP384(t *testing.T, kid string, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	xb := make([]byte, 48)
	yb := make([]byte, 48)
	pub.X.FillBytes(xb)
	pub.Y.FillBytes(yb)
	doc := map[string]any{
		"keys": []map[string]any{{
			"kty": "EC",
			"crv": "P-384",
			"kid": kid,
			"use": "sig",
			"alg": "ES384",
			"x":   base64.RawURLEncoding.EncodeToString(xb),
			"y":   base64.RawURLEncoding.EncodeToString(yb),
		}},
	}
	b, _ := json.Marshal(doc)
	return b
}

// --- TC-GAG-SERVE-001 (G-01): CLI Aliases, Full Control Plane Lifecycle, OpenAPI 3.1 Zero-Drift, /usage.md ---

func TestServeControlPlaneFullLifecycleAndOpenAPI(t *testing.T) {
	// 1. Verify `gag serve` & `gag server` first-class alias equivalence.
	aliases := CommandAliases()
	if len(aliases) != 2 || aliases[0] != "serve" || aliases[1] != "server" {
		t.Fatalf("unexpected aliases: %v", aliases)
	}
	args := []string{"--listen", "127.0.0.1:8088", "--metrics-addr", "127.0.0.1:9099", "--drain-timeout", "12s", "--mount-prefix", "/ui", "--max-body-bytes", "2048", "--enable-grpc"}
	fServe, err := ParseServeFlags("serve", args, io.Discard)
	if err != nil {
		t.Fatalf("ParseServeFlags(serve): %v", err)
	}
	fServer, err := ParseServeFlags("server", args, io.Discard)
	if err != nil {
		t.Fatalf("ParseServeFlags(server): %v", err)
	}
	if fServe != fServer {
		t.Fatalf("serve and server flags diverged: %+v vs %+v", fServe, fServer)
	}
	if _, err := ParseServeFlags("serve", []string{"--listen", ""}, io.Discard); err == nil {
		t.Fatal("expected error for empty --listen")
	}
	if _, err := ParseServeFlags("serve", []string{"--drain-timeout", "-1s"}, io.Discard); err == nil {
		t.Fatal("expected error for negative --drain-timeout")
	}
	if _, err := ParseServeFlags("serve", []string{"--max-body-bytes", "0"}, io.Discard); err == nil {
		t.Fatal("expected error for zero --max-body-bytes")
	}
	if _, err := ParseServeFlags("serve", []string{"extra-arg"}, io.Discard); err == nil {
		t.Fatal("expected error for unexpected positional args")
	}

	srv := newTestServer(t, nil)
	h := srv.Handler()

	// 2. OpenAPI 3.1.0 zero-drift validation + /usage.md + /healthz + /readyz.
	if err := srv.ValidateOpenAPISync(); err != nil {
		t.Fatalf("ValidateOpenAPISync failed: %v", err)
	}
	oaRec := doJSONReq(t, h, http.MethodGet, "/openapi.json", "", nil)
	if oaRec.Code != http.StatusOK {
		t.Fatalf("GET /openapi.json status=%d", oaRec.Code)
	}
	assertSecurityHeaders(t, oaRec.Result())
	var spec struct {
		OpenAPI string                    `json:"openapi"`
		Paths   map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(oaRec.Body.Bytes(), &spec); err != nil {
		t.Fatalf("unmarshal openapi: %v", err)
	}
	if spec.OpenAPI != "3.1.0" {
		t.Fatalf("expected OpenAPI 3.1.0, got %q", spec.OpenAPI)
	}
	for _, reqPath := range []string{
		"/v1/sessions", "/v1/sessions/{id}", "/v1/sessions/{id}/tree", "/v1/sessions/{id}/resources",
		"/v1/sessions/{id}/turns", "/v1/sessions/{id}/approvals/{req_id}", "/v1/sessions/{id}/ask-user/{req_id}",
		"/v1/sessions/{id}/tools", "/v1/sessions/{id}/compact", "/v1/sessions/{id}/cancel",
		"/v1/sessions/{id}/events", "/v1/sessions/{id}/ws", "/v1/sessions/{id}/stream-token",
		"/v1/sessions/{id}/sandboxes/{lid}/diff", "/v1/warmup", "/v1/assist/voice/status", "/v1/auth/login", "/mcp",
	} {
		if _, ok := spec.Paths[reqPath]; !ok {
			t.Errorf("openapi.json missing required path %s", reqPath)
		}
	}

	usageRec := doJSONReq(t, h, http.MethodGet, "/usage.md", "", nil)
	if usageRec.Code != http.StatusOK || !strings.Contains(usageRec.Body.String(), "OpenAPI 3.1.0") {
		t.Fatalf("GET /usage.md failed: code=%d body=%s", usageRec.Code, usageRec.Body.String())
	}
	for _, p := range []string{"/healthz", "/readyz", "/openapi.json", "/usage.md"} {
		headRec := doJSONReq(t, h, http.MethodHead, p, "", nil)
		if headRec.Code != http.StatusOK {
			t.Errorf("HEAD %s status=%d", p, headRec.Code)
		}
	}

	// 3. Full session CRUD + turns + steer + follow_up + approval + ask_user + tools + compact + cancel + export + delete.
	cr := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "Lifecycle Demo"})
	if cr.Code != http.StatusCreated {
		t.Fatalf("create session status=%d body=%s", cr.Code, cr.Body.String())
	}
	var created gag.SessionMeta
	_ = json.Unmarshal(cr.Body.Bytes(), &created)
	sid := created.ID

	if lr := doJSONReq(t, h, http.MethodGet, "/v1/sessions", "tok-alice", nil); lr.Code != http.StatusOK || !strings.Contains(lr.Body.String(), sid) {
		t.Fatalf("list sessions failed: code=%d body=%s", lr.Code, lr.Body.String())
	}
	if gr := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid, "tok-alice", nil); gr.Code != http.StatusOK {
		t.Fatalf("get session failed: code=%d", gr.Code)
	}

	// Immediate turn.
	tr := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/turns", "tok-alice", map[string]any{
		"delivery_mode": "immediate",
		"text":          "hello world",
	})
	if tr.Code != http.StatusAccepted {
		t.Fatalf("start turn failed: code=%d body=%s", tr.Code, tr.Body.String())
	}
	var turnResp struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(tr.Body.Bytes(), &turnResp)
	snap := waitForRunTerminal(t, h, "tok-alice", turnResp.RunID)
	if snap.Status != gag.RunStatusCompleted {
		t.Fatalf("expected completed run, got %s", snap.Status)
	}

	// Tree & Resources.
	if treeRec := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/tree", "tok-alice", nil); treeRec.Code != http.StatusOK || !strings.Contains(treeRec.Body.String(), "hello world") {
		t.Fatalf("get tree failed: code=%d body=%s", treeRec.Code, treeRec.Body.String())
	}
	if resRec := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/resources", "tok-alice", nil); resRec.Code != http.StatusOK {
		t.Fatalf("get resources failed: code=%d", resRec.Code)
	}

	// Interactive approval callback.
	apprTurn := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/turns", "tok-alice", map[string]any{"text": "trigger approval"})
	var apprRun struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(apprTurn.Body.Bytes(), &apprRun)
	apprSnap := waitForRunStatus(t, h, "tok-alice", apprRun.RunID, gag.RunStatusWaitingApproval)
	if apprSnap.PendingApproval == nil {
		t.Fatal("expected PendingApproval")
	}
	resAppr := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/approvals/"+apprSnap.PendingApproval.RequestID, "tok-alice", map[string]any{
		"decision": policy.ApprovalAllowOnce,
	})
	if resAppr.Code != http.StatusOK {
		t.Fatalf("resolve approval failed: code=%d body=%s", resAppr.Code, resAppr.Body.String())
	}
	if fin := waitForRunTerminal(t, h, "tok-alice", apprRun.RunID); fin.Status != gag.RunStatusCompleted {
		t.Fatalf("expected approval run completed, got %s", fin.Status)
	}

	// Interactive live ask_user callback.
	askTurn := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/turns", "tok-alice", map[string]any{"text": "trigger ask_user"})
	var askRun struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(askTurn.Body.Bytes(), &askRun)
	askSnap := waitForRunStatus(t, h, "tok-alice", askRun.RunID, gag.RunStatusWaitingUser)
	resAsk := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/ask-user/"+askSnap.PendingAskUser.RequestID, "tok-alice", map[string]any{
		"answers": map[string][]string{"q1": {"staging"}},
		"text":    "staging",
	})
	if resAsk.Code != http.StatusOK {
		t.Fatalf("resolve ask_user failed: code=%d body=%s", resAsk.Code, resAsk.Body.String())
	}
	if fin := waitForRunTerminal(t, h, "tok-alice", askRun.RunID); fin.Status != gag.RunStatusCompleted {
		t.Fatalf("expected ask_user run completed, got %s", fin.Status)
	}

	// Dynamic tools mount / unmount + manual compact.
	if addT := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/tools", "tok-alice", map[string]any{
		"name":        "custom_ping",
		"description": "ping tool",
		"read_only":   true,
	}); addT.Code != http.StatusCreated {
		t.Fatalf("add tool failed: code=%d body=%s", addT.Code, addT.Body.String())
	}
	if delT := doJSONReq(t, h, http.MethodDelete, "/v1/sessions/"+sid+"/tools/custom_ping", "tok-alice", nil); delT.Code != http.StatusOK {
		t.Fatalf("remove tool failed: code=%d body=%s", delT.Code, delT.Body.String())
	}
	if cmpRec := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/compact", "tok-alice", map[string]any{"focus": "summary"}); cmpRec.Code != http.StatusOK {
		t.Fatalf("compact failed: code=%d body=%s", cmpRec.Code, cmpRec.Body.String())
	}

	// Slow turn -> steer + follow_up + cancel.
	slowTurn := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/turns", "tok-alice", map[string]any{"text": "slow-cancel test"})
	var slowRun struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(slowTurn.Body.Bytes(), &slowRun)
	if st := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/turns", "tok-alice", map[string]any{
		"delivery_mode": "steer",
		"text":          "change direction",
	}); st.Code != http.StatusAccepted {
		t.Fatalf("steer failed: code=%d body=%s", st.Code, st.Body.String())
	}
	if fu := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/turns", "tok-alice", map[string]any{
		"delivery_mode": "follow_up",
		"text":          "queued next",
	}); fu.Code != http.StatusAccepted {
		t.Fatalf("follow_up failed: code=%d body=%s", fu.Code, fu.Body.String())
	}
	if cn := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/cancel", "tok-alice", nil); cn.Code != http.StatusOK {
		t.Fatalf("cancel failed: code=%d body=%s", cn.Code, cn.Body.String())
	}
	waitForRunTerminal(t, h, "tok-alice", slowRun.RunID)

	// Export & Delete session.
	if expRec := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/export?format=markdown", "tok-alice", nil); expRec.Code != http.StatusOK {
		t.Fatalf("export failed: code=%d", expRec.Code)
	}
	if delRec := doJSONReq(t, h, http.MethodDelete, "/v1/sessions/"+sid, "tok-alice", nil); delRec.Code != http.StatusOK {
		t.Fatalf("delete session failed: code=%d body=%s", delRec.Code, delRec.Body.String())
	}
}

// --- TC-GAG-SERVE-002 (G-02): Shared Engine across REST, SSE (+Last-Event-ID), WebSocket, and /mcp ---

func TestServeMultiSurfaceSharedEngineSSEWSMCP(t *testing.T) {
	srv := newTestServer(t, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Create session via REST.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/sessions", strings.NewReader(`{"title":"Shared Engine"}`))
	req.Header.Set("Authorization", "Bearer tok-alice")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create session failed: err=%v status=%v", err, resp)
	}
	var meta gag.SessionMeta
	_ = json.NewDecoder(resp.Body).Decode(&meta)
	resp.Body.Close()

	// 2. Connect WebSocket client simultaneously to session stream.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/sessions/" + meta.ID + "/ws?stop_on_terminal=true"
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer tok-alice"}},
	})
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer wsConn.CloseNow()

	// 3. Connect SSE client simultaneously to session stream.
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/sessions/"+meta.ID+"/events?stop_on_terminal=true", nil)
	sseReq.Header.Set("Authorization", "Bearer tok-alice")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("sse connect failed: err=%v resp=%v", err, sseResp)
	}
	defer sseResp.Body.Close()

	// 4. Start a turn via REST; BOTH SSE and WS receive the exact same live stream!
	tReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/sessions/"+meta.ID+"/turns", strings.NewReader(`{"text":"multi-surface hello"}`))
	tReq.Header.Set("Authorization", "Bearer tok-alice")
	tReq.Header.Set("Content-Type", "application/json")
	tResp, err := http.DefaultClient.Do(tReq)
	if err != nil || tResp.StatusCode != http.StatusAccepted {
		t.Fatalf("start turn failed: err=%v resp=%v", err, tResp)
	}
	tResp.Body.Close()

	// Read WS frames until run.done / normal close.
	var wsFrames []string
	for {
		_, data, rerr := wsConn.Read(ctx)
		if rerr != nil {
			break
		}
		wsFrames = append(wsFrames, string(data))
		if strings.Contains(string(data), "stop_reason") {
			break
		}
	}
	if len(wsFrames) < 2 {
		t.Fatalf("expected >=2 WS frames, got %d: %v", len(wsFrames), wsFrames)
	}

	// Read SSE stream and verify Last-Event-ID replay!
	sseRaw, _ := io.ReadAll(sseResp.Body)
	if !strings.Contains(string(sseRaw), "event: run.done") || !strings.Contains(string(sseRaw), "multi-surface hello") {
		t.Fatalf("unexpected SSE stream: %s", string(sseRaw))
	}

	// Reconnect SSE with Last-Event-ID: 1 to prove atomic missed-frame replay.
	replayReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/sessions/"+meta.ID+"/events?stop_on_terminal=true", nil)
	replayReq.Header.Set("Authorization", "Bearer tok-alice")
	replayReq.Header.Set("Last-Event-ID", "1")
	replayResp, err := http.DefaultClient.Do(replayReq)
	if err != nil || replayResp.StatusCode != http.StatusOK {
		t.Fatalf("sse replay failed: err=%v resp=%v", err, replayResp)
	}
	replayRaw, _ := io.ReadAll(replayResp.Body)
	replayResp.Body.Close()
	if strings.Contains(string(replayRaw), "id: 1\n") || !strings.Contains(string(replayRaw), "event: run.done") {
		t.Fatalf("Last-Event-ID replay mismatch: %s", string(replayRaw))
	}

	// 5. Connect real MCP Streamable HTTP client to /mcp and inspect the exact same shared session!
	mcpClient := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-mcp-client", Version: "1.0.0"}, nil)
	mcpTransport := &sdkmcp.StreamableClientTransport{
		Endpoint: ts.URL + "/mcp",
		HTTPClient: &http.Client{
			Transport: authRoundTripper{base: http.DefaultTransport, token: "tok-alice"},
		},
	}
	mcpSess, err := mcpClient.Connect(ctx, mcpTransport, nil)
	if err != nil {
		t.Fatalf("mcp Connect failed: %v", err)
	}
	defer mcpSess.Close()

	toolsRes, err := mcpSess.ListTools(ctx, &sdkmcp.ListToolsParams{})
	if err != nil || len(toolsRes.Tools) == 0 {
		t.Fatalf("mcp ListTools failed: err=%v tools=%v", err, toolsRes)
	}

	callRes, err := mcpSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "agent_session_status",
		Arguments: map[string]any{"session_id": meta.ID},
	})
	if err != nil || callRes.IsError {
		t.Fatalf("mcp agent_session_status failed: err=%v res=%+v", err, callRes)
	}
	rawCall, _ := json.Marshal(callRes)
	if !strings.Contains(string(rawCall), meta.ID) {
		t.Fatalf("expected MCP agent_session_status to observe shared session %s, got %s", meta.ID, string(rawCall))
	}
}

type authRoundTripper struct {
	base  http.RoundTripper
	token string
}

func (a authRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+a.token)
	return a.base.RoundTrip(clone)
}

// --- TC-GAG-SERVE-003 (G-03): Multi-mode Auth (Bearer, OIDC ES384 JWKS, mTLS, Cookie), Anti-Enum 404 vs 403, Security Headers, /metrics 404 ---

func TestServeAuthSecurityHeadersAndMetricsGate(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p384 key: %v", err)
	}
	otherKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksJSONForP384(t, "k-es384-1", &privKey.PublicKey))
	}))
	defer jwksSrv.Close()

	// Self-signed mTLS client cert generated dynamically at runtime.
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mtls-alice"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &privKey.PublicKey, privKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	clientCert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	srv := newTestServer(t, func(cfg *Config) {
		cfg.Auth.OIDC = &OIDCConfig{
			Issuer:        "https://idp.example",
			Audience:      "gag-api",
			JWKSURL:       jwksSrv.URL,
			AllowLoopback: true,
		}
		cfg.Auth.MTLS = &MTLSConfig{
			Enabled:       true,
			DefaultTenant: "t1",
		}
		cfg.Auth.EnablePasswordTestLogin = false // fail-closed default!
	})
	h := srv.Handler()

	// 1. Fail-closed TC-PW-LOGIN disabled in prod mode -> 403.
	pwDisabled := doJSONReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]any{"username": "u", "password": "p"})
	if pwDisabled.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when EnablePasswordTestLogin=false, got %d", pwDisabled.Code)
	}
	assertSecurityHeaders(t, pwDisabled.Result())

	// 2. Unauthenticated -> 401.
	noAuth := doJSONReq(t, h, http.MethodGet, "/v1/sessions", "", nil)
	if noAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", noAuth.Code)
	}
	assertSecurityHeaders(t, noAuth.Result())

	// 3. OIDC ES384 JWT: expired -> 401, bad signature -> 401, valid -> 200.
	expiredJWT := signTestES384JWT(t, privKey, "k-es384-1", map[string]any{
		"sub": "jwt-alice", "iss": "https://idp.example", "aud": "gag-api", "tenant_id": "t1",
		"exp": time.Now().Add(-5 * time.Minute).Unix(),
	})
	if r := doJSONReq(t, h, http.MethodGet, "/v1/auth/me", expiredJWT, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired JWT, got %d", r.Code)
	}
	badSigJWT := signTestES384JWT(t, otherKey, "k-es384-1", map[string]any{
		"sub": "jwt-alice", "iss": "https://idp.example", "aud": "gag-api", "tenant_id": "t1",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	if r := doJSONReq(t, h, http.MethodGet, "/v1/auth/me", badSigJWT, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature JWT, got %d", r.Code)
	}
	validJWT := signTestES384JWT(t, privKey, "k-es384-1", map[string]any{
		"sub": "jwt-alice", "iss": "https://idp.example", "aud": []string{"gag-api"}, "tenant_id": "t1",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	if r := doJSONReq(t, h, http.MethodGet, "/v1/auth/me", validJWT, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "jwt-alice") {
		t.Fatalf("expected 200 for valid ES384 JWT, got %d body=%s", r.Code, r.Body.String())
	}

	// 4. mTLS client certificate authentication -> 200.
	mtlsReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/auth/me", nil)
	mtlsReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
	mtlsRec := httptest.NewRecorder()
	h.ServeHTTP(mtlsRec, mtlsReq)
	if mtlsRec.Code != http.StatusOK || !strings.Contains(mtlsRec.Body.String(), "mtls-alice") {
		t.Fatalf("expected 200 for mTLS cert auth, got %d body=%s", mtlsRec.Code, mtlsRec.Body.String())
	}

	// 5. Dynamic bearer rotation & revocation.
	srv.SetBearerToken("tok-rot-new", testPrincipal("t1", "rotated-user"))
	if r := doJSONReq(t, h, http.MethodGet, "/v1/auth/me", "tok-rot-new", nil); r.Code != http.StatusOK {
		t.Fatalf("rotated token failed: %d", r.Code)
	}
	srv.RevokeBearerToken("tok-rot-new")
	if r := doJSONReq(t, h, http.MethodGet, "/v1/auth/me", "tok-rot-new", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token should be 401, got %d", r.Code)
	}

	// 6. Anti-enumeration 404 (private cross-user == nonexistent ID byte-for-byte!) vs explicit 403 (readonly / public write).
	privCr := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "Alice Private"})
	var privMeta gag.SessionMeta
	_ = json.Unmarshal(privCr.Body.Bytes(), &privMeta)

	bobForeign := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+privMeta.ID, "tok-bob", nil)
	bobMissing := doJSONReq(t, h, http.MethodGet, "/v1/sessions/sess-does-not-exist", "tok-bob", nil)
	if bobForeign.Code != http.StatusNotFound || bobMissing.Code != http.StatusNotFound {
		t.Fatalf("expected anti-enum 404, got foreign=%d missing=%d", bobForeign.Code, bobMissing.Code)
	}
	if bobForeign.Body.String() != bobMissing.Body.String() {
		t.Fatalf("anti-enum body mismatch: foreign=%q missing=%q", bobForeign.Body.String(), bobMissing.Body.String())
	}
	assertSecurityHeaders(t, bobForeign.Result())

	// Make session public -> Bob can read (200), but writing returns explicit 403!
	if vis := doJSONReq(t, h, http.MethodPut, "/v1/sessions/"+privMeta.ID+"/visibility", "tok-alice", map[string]any{"visibility": "public"}); vis.Code != http.StatusOK {
		t.Fatalf("set public failed: %d", vis.Code)
	}
	if bobReadPub := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+privMeta.ID, "tok-bob", nil); bobReadPub.Code != http.StatusOK {
		t.Fatalf("bob reading public session failed: %d", bobReadPub.Code)
	}
	bobWritePub := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+privMeta.ID+"/turns", "tok-bob", map[string]any{"text": "hi"})
	if bobWritePub.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when writing foreign public session, got %d body=%s", bobWritePub.Code, bobWritePub.Body.String())
	}
	assertSecurityHeaders(t, bobWritePub.Result())

	// Read-only role writing -> 403.
	roWrite := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-readonly", map[string]any{"title": "Denied"})
	if roWrite.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for global_readonly write, got %d", roWrite.Code)
	}
	assertSecurityHeaders(t, roWrite.Result())

	// cookieOnly=true on /v1/auth/tokens blocks PAT -> 403!
	patTok := doJSONReq(t, h, http.MethodGet, "/v1/auth/tokens", "tok-alice", nil)
	if patTok.Code != http.StatusForbidden || !strings.Contains(patTok.Body.String(), "cookie_only") {
		t.Fatalf("expected 403 cookie_only for PAT on /v1/auth/tokens, got %d body=%s", patTok.Code, patTok.Body.String())
	}

	// 7. Business port /metrics MUST return 404 + Cache-Control: private, no-store!
	metRec := doJSONReq(t, h, http.MethodGet, "/metrics", "", nil)
	if metRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /metrics on business port, got %d", metRec.Code)
	}
	assertSecurityHeaders(t, metRec.Result())
}

// --- TC-GAG-SERVE-004 (G-04): Per-User QPS & Concurrency Limits (429 + Retry-After) ---

func TestServePerUserRateAndConcurrencyLimits(t *testing.T) {
	srv := newTestServer(t, func(cfg *Config) {
		cfg.RateLimit = RateLimitConfig{
			PerUserQPS:                5,
			PerUserBurst:              5,
			MaxConcurrentTurnsPerUser: 2,
		}
	})
	h := srv.Handler()

	// Create 4 sessions for Alice and 1 for Bob (Alice uses a few QPS tokens, so use a fresh clock/separate sessions).
	var aliceSessIDs []string
	// Use a dedicated server with clean bucket right before burst to test exact 10-turn burst deterministically!
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clk := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}

	srv2 := newTestServer(t, func(cfg *Config) {
		cfg.Clock = clk
		cfg.RateLimit = RateLimitConfig{
			PerUserQPS:                5,
			PerUserBurst:              5,
			MaxConcurrentTurnsPerUser: 2,
		}
	})
	h2 := srv2.Handler()

	for i := 0; i < 10; i++ {
		clkMu.Lock()
		now = now.Add(time.Second)
		clkMu.Unlock()
		cr := doJSONReq(t, h2, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": fmt.Sprintf("S-%d", i)})
		if cr.Code != http.StatusCreated {
			t.Fatalf("create alice session %d: code=%d", i, cr.Code)
		}
		var m gag.SessionMeta
		_ = json.Unmarshal(cr.Body.Bytes(), &m)
		aliceSessIDs = append(aliceSessIDs, m.ID)
	}
	bobCr := doJSONReq(t, h2, http.MethodPost, "/v1/sessions", "tok-bob", map[string]any{"title": "Bob-0"})
	var bobMeta gag.SessionMeta
	_ = json.Unmarshal(bobCr.Body.Bytes(), &bobMeta)

	// Refill Alice's bucket cleanly, then freeze clock and launch 10 concurrent slow turns!
	clkMu.Lock()
	now = now.Add(10 * time.Second)
	clkMu.Unlock()

	var (
		wg          sync.WaitGroup
		accepted    atomic.Int32
		rateLimited atomic.Int32
	)
	for i := 0; i < 10; i++ {
		sid := aliceSessIDs[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := doJSONReq(t, h2, http.MethodPost, "/v1/sessions/"+sid+"/turns", "tok-alice", map[string]any{"text": "slow-cancel burst"})
			switch rec.Code {
			case http.StatusAccepted:
				accepted.Add(1)
			case http.StatusTooManyRequests:
				rateLimited.Add(1)
				if rec.Header().Get("Retry-After") == "" {
					t.Errorf("429 missing Retry-After header")
				}
			default:
				t.Errorf("unexpected status %d body=%s", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()

	if accepted.Load() != 2 || rateLimited.Load() != 8 {
		t.Fatalf("expected 2 accepted + 8 rate-limited (429), got accepted=%d 429=%d", accepted.Load(), rateLimited.Load())
	}

	// Bob is completely isolated and unaffected by Alice's 429 saturation!
	bobTurn := doJSONReq(t, h2, http.MethodPost, "/v1/sessions/"+bobMeta.ID+"/turns", "tok-bob", map[string]any{"text": "bob hello"})
	if bobTurn.Code != http.StatusAccepted {
		t.Fatalf("expected bob isolated 202, got %d body=%s", bobTurn.Code, bobTurn.Body.String())
	}
	_ = h
}

// --- TC-GAG-SERVE-005 (G-05): Graceful Drain, SIGTERM/BeginDrain -> /readyz 503 & Lease Cleanup ---

func TestServeGracefulDrainSIGTERMAndLeaseCleanup(t *testing.T) {
	dataDir := t.TempDir()
	mf := gagtest.NewModeFake()
	rt, _ := gagtest.NewRuntime(t, gagtest.WithModeFake(mf), gagtest.WithRuntimeOptions(gag.WithConfig(gag.Config{
		Model:   "fake-model",
		DataDir: dataDir,
		Surface: "server",
	})))

	var leasesCleaned atomic.Int32
	srv, err := New(Config{
		Listen:       "127.0.0.1:0",
		MetricsAddr:  "127.0.0.1:0",
		DrainTimeout: 2 * time.Second,
		DataDir:      dataDir,
		Runtime:      rt,
		Auth: AuthConfig{
			StaticTokens: map[string]spi.Principal{
				"tok-alice": testPrincipal("t1", "alice"),
			},
		},
		LeaseCleanupHooks: []func(context.Context) error{
			func(context.Context) error { leasesCleaned.Add(1); return nil },
			func(context.Context) error { leasesCleaned.Add(1); return nil },
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	bizURL := "http://" + srv.BusinessAddr()
	// Use a dedicated non-keep-alive HTTP client so speculative idle TCP connections
	// in Go's http.DefaultTransport (Go issue #22682) cannot leave StateNew sockets
	// stalling bizSrv.Shutdown past the 2s drain timeout.
	httpClient := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
	}

	// Verify /readyz is 200 before drain.
	r1, err := httpClient.Get(bizURL + "/readyz")
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("expected /readyz 200, err=%v resp=%v", err, r1)
	}
	_, _ = io.Copy(io.Discard, r1.Body)
	r1.Body.Close()

	// Start 3 active turns across 3 sessions.
	var sids []string
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest(http.MethodPost, bizURL+"/v1/sessions", strings.NewReader(`{"title":"Drain Session"}`))
		req.Header.Set("Authorization", "Bearer tok-alice")
		res, err := httpClient.Do(req)
		if err != nil || res.StatusCode != http.StatusCreated {
			t.Fatalf("create session %d failed: err=%v", i, err)
		}
		var m gag.SessionMeta
		_ = json.NewDecoder(res.Body).Decode(&m)
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		sids = append(sids, m.ID)

		tReq, _ := http.NewRequest(http.MethodPost, bizURL+"/v1/sessions/"+m.ID+"/turns", strings.NewReader(`{"text":"slow-cancel drain"}`))
		tReq.Header.Set("Authorization", "Bearer tok-alice")
		tRes, err := httpClient.Do(tReq)
		if err != nil || tRes.StatusCode != http.StatusAccepted {
			t.Fatalf("start turn %d failed: err=%v", i, err)
		}
		_, _ = io.Copy(io.Discard, tRes.Body)
		tRes.Body.Close()
	}

	// Simulate SIGTERM preStop drain: flip draining immediately!
	srv.BeginDrain()

	// /readyz MUST immediately return 503 with draining=true!
	r2, err := httpClient.Get(bizURL + "/readyz")
	if err != nil || r2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 during drain, err=%v resp=%v", err, r2)
	}
	var readyBody map[string]any
	_ = json.NewDecoder(r2.Body).Decode(&readyBody)
	_, _ = io.Copy(io.Discard, r2.Body)
	r2.Body.Close()
	if readyBody["draining"] != true || readyBody["ready"] != false {
		t.Fatalf("unexpected /readyz drain payload: %+v", readyBody)
	}

	// New write turns MUST be rejected with 503 draining!
	rejReq, _ := http.NewRequest(http.MethodPost, bizURL+"/v1/sessions/"+sids[0]+"/turns", strings.NewReader(`{"text":"should reject"}`))
	rejReq.Header.Set("Authorization", "Bearer tok-alice")
	rejRes, err := httpClient.Do(rejReq)
	if err != nil || rejRes.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on new turn during drain, err=%v resp=%v", err, rejRes)
	}
	_, _ = io.Copy(io.Discard, rejRes.Body)
	rejRes.Body.Close()

	// Complete Shutdown -> active runs drop to 0 & all lease cleanup hooks run!
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if rt.ActiveRunCount() != 0 {
		t.Fatalf("expected 0 active runs after shutdown, got %d", rt.ActiveRunCount())
	}
	if leasesCleaned.Load() != 2 {
		t.Fatalf("expected 2 lease cleanup hooks executed, got %d", leasesCleaned.Load())
	}
}

// --- TC-GAG-SERVE-006 (G-06): Mock fs.FS Static Cache Verification (Works under -tags noembedui!) & gRPC Adapter ---

func TestServeGRPCAdapterAndWebUICacheHeaders(t *testing.T) {
	mockFS := fstest.MapFS{
		"index.html": {
			Data: []byte("<!doctype html><html><body>gag ui</body></html>"),
		},
		"assets/app-a1b2c3d4.js": {
			Data: []byte("console.log('gag');"),
		},
		"assets/app-a1b2c3d4.js.gz": {
			Data: []byte("fake-gzip-bytes"),
		},
		"assets/app-a1b2c3d4.js.zst": {
			Data: []byte("fake-zstd-bytes"),
		},
		"web/releases/rel001/assets/main-deadbeef.css": {
			Data: []byte("body{margin:0}"),
		},
	}

	srv := newTestServer(t, func(cfg *Config) {
		cfg.StaticFS = mockFS
		cfg.EnableGRPC = true
	})
	h := srv.Handler()

	// 1. Hashed asset: immutable + strong ETag + 304 + HEAD parity + .zst/.gz negotiation.
	assetRec := doJSONReq(t, h, http.MethodGet, "/assets/app-a1b2c3d4.js", "", nil)
	if assetRec.Code != http.StatusOK {
		t.Fatalf("asset status=%d", assetRec.Code)
	}
	if cc := assetRec.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
		t.Fatalf("expected immutable cache-control, got %q", cc)
	}
	etag := assetRec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected strong ETag")
	}

	// 304 Not Modified on If-None-Match hit.
	notMod := doJSONReq(t, h, http.MethodGet, "/assets/app-a1b2c3d4.js", "", nil, [2]string{"If-None-Match", etag})
	if notMod.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", notMod.Code)
	}

	// HEAD parity.
	headRec := doJSONReq(t, h, http.MethodHead, "/assets/app-a1b2c3d4.js", "", nil)
	if headRec.Code != http.StatusOK || headRec.Header().Get("ETag") != etag || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD parity mismatch: code=%d etag=%q len=%d", headRec.Code, headRec.Header().Get("ETag"), headRec.Body.Len())
	}

	// Precompressed zstd & gzip negotiation.
	zstRec := doJSONReq(t, h, http.MethodGet, "/assets/app-a1b2c3d4.js", "", nil, [2]string{"Accept-Encoding", "zstd, gzip"})
	if zstRec.Header().Get("Content-Encoding") != "zstd" {
		t.Fatalf("expected zstd content-encoding, got %q", zstRec.Header().Get("Content-Encoding"))
	}
	gzRec := doJSONReq(t, h, http.MethodGet, "/assets/app-a1b2c3d4.js", "", nil, [2]string{"Accept-Encoding", "gzip"})
	if gzRec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip content-encoding, got %q", gzRec.Header().Get("Content-Encoding"))
	}

	// Versioned release prefix asset.
	relRec := doJSONReq(t, h, http.MethodGet, "/web/releases/rel001/assets/main-deadbeef.css", "", nil)
	if relRec.Code != http.StatusOK || relRec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("versioned release asset failed: code=%d cc=%q", relRec.Code, relRec.Header().Get("Cache-Control"))
	}

	// 2. HTML entry & SPA fallback -> no-cache.
	for _, p := range []string{"/", "/sessions/view-123"} {
		htmlRec := doJSONReq(t, h, http.MethodGet, p, "", nil)
		if htmlRec.Code != http.StatusOK || htmlRec.Header().Get("Cache-Control") != "no-cache" {
			t.Fatalf("HTML %s failed: code=%d cc=%q", p, htmlRec.Code, htmlRec.Header().Get("Cache-Control"))
		}
	}

	// 3. Missing hashed asset -> 404 + Cache-Control: no-store (NEVER SPA HTML!).
	missAsset := doJSONReq(t, h, http.MethodGet, "/assets/missing-999.js", "", nil)
	if missAsset.Code != http.StatusNotFound || missAsset.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing asset failed: code=%d cc=%q", missAsset.Code, missAsset.Header().Get("Cache-Control"))
	}

	// 4. Both /v1/* and /api/v1/* return private, no-store (and unknown /api/* returns JSON 404, never HTML!).
	apiRec := doJSONReq(t, h, http.MethodGet, "/api/v1/sessions", "tok-alice", nil)
	if apiRec.Code != http.StatusOK {
		t.Fatalf("/api/v1/sessions failed: code=%d", apiRec.Code)
	}
	assertSecurityHeaders(t, apiRec.Result())
	api404 := doJSONReq(t, h, http.MethodGet, "/api/unknown", "tok-alice", nil)
	if api404.Code != http.StatusNotFound || !strings.Contains(api404.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("/api/unknown should be JSON 404, got code=%d ct=%q", api404.Code, api404.Header().Get("Content-Type"))
	}

	// 5. gRPC Adapter shares exact same Engine with REST!
	grpcCreate := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession", "tok-alice", map[string]any{"title": "Created via gRPC"})
	if grpcCreate.Code != http.StatusOK || grpcCreate.Header().Get("Grpc-Status") != "0" {
		t.Fatalf("gRPC CreateSession failed: code=%d body=%s", grpcCreate.Code, grpcCreate.Body.String())
	}
	var grpcMeta gag.SessionMeta
	_ = json.Unmarshal(grpcCreate.Body.Bytes(), &grpcMeta)

	// Read back via REST -> exact same session on shared Engine!
	restGet := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+grpcMeta.ID, "tok-alice", nil)
	if restGet.Code != http.StatusOK || !strings.Contains(restGet.Body.String(), "Created via gRPC") {
		t.Fatalf("REST failed to read gRPC-created session: code=%d body=%s", restGet.Code, restGet.Body.String())
	}

	// Exercise remaining gRPC RPC methods over HTTP.
	for _, tc := range []struct {
		method string
		body   any
	}{
		{"GetSession", map[string]any{"session_id": grpcMeta.ID}},
		{"ListSessions", map[string]any{}},
		{"StartTurn", map[string]any{"session_id": grpcMeta.ID, "text": "grpc turn"}},
		{"GetTree", map[string]any{"session_id": grpcMeta.ID}},
		{"GetResources", map[string]any{"session_id": grpcMeta.ID}},
		{"DeleteSession", map[string]any{"session_id": grpcMeta.ID}},
	} {
		rec := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+tc.method, "tok-alice", tc.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("gRPC %s failed: code=%d body=%s", tc.method, rec.Code, rec.Body.String())
		}
	}
}

// --- TC-GAG-SERVE-007 (G-07): 20 Concurrent Multi-Client Race Regression ---

func TestServeHighConcurrencyMultiClientRegression(t *testing.T) {
	srv := newTestServer(t, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	const clients = 20
	var wg sync.WaitGroup
	errCh := make(chan error, clients*4)

	for i := 0; i < clients; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok := "tok-alice"
			if i%2 == 1 {
				tok = "tok-bob"
			}
			// Create session.
			cReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/sessions", strings.NewReader(fmt.Sprintf(`{"title":"conc-%d"}`, i)))
			cReq.Header.Set("Authorization", "Bearer "+tok)
			cReq.Header.Set("Content-Type", "application/json")
			cRes, err := http.DefaultClient.Do(cReq)
			if err != nil || cRes.StatusCode != http.StatusCreated {
				errCh <- fmt.Errorf("client %d create failed: %v", i, err)
				return
			}
			var m gag.SessionMeta
			_ = json.NewDecoder(cRes.Body).Decode(&m)
			cRes.Body.Close()

			// Open SSE stream BEFORE starting the turn so run.done closes it deterministically.
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			sReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/sessions/"+m.ID+"/events?stop_on_terminal=true", nil)
			sReq.Header.Set("Authorization", "Bearer "+tok)
			sRes, err := http.DefaultClient.Do(sReq)
			if err != nil {
				errCh <- fmt.Errorf("client %d sse failed: %v", i, err)
				return
			}

			// Start turn.
			tReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/sessions/"+m.ID+"/turns", strings.NewReader(`{"text":"concurrent work"}`))
			tReq.Header.Set("Authorization", "Bearer "+tok)
			tReq.Header.Set("Content-Type", "application/json")
			tRes, err := http.DefaultClient.Do(tReq)
			if err != nil || tRes.StatusCode != http.StatusAccepted {
				sRes.Body.Close()
				errCh <- fmt.Errorf("client %d turn failed: %v", i, err)
				return
			}
			tRes.Body.Close()

			_, _ = io.Copy(io.Discard, sRes.Body)
			sRes.Body.Close()

			// Query tree & readyz.
			qReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/sessions/"+m.ID+"/tree", nil)
			qReq.Header.Set("Authorization", "Bearer "+tok)
			qRes, err := http.DefaultClient.Do(qReq)
			if err != nil || qRes.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("client %d tree failed: %v", i, err)
				return
			}
			qRes.Body.Close()
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// --- TC-GAG-SERVE-008 (G-08): One-Time Stream-Token, CSWSH/CSRF 403, Dual-Port /metrics, Structured /readyz, Traceparent, UDS 0600 + SO_PEERCRED ---

func TestServeStreamTokenCSWSHSeparateMetricsListenerStructuredReadyzAndUDS(t *testing.T) {
	storeHealthy := atomic.Bool{}
	storeHealthy.Store(true)

	srv := newTestServer(t, func(cfg *Config) {
		cfg.Listen = "127.0.0.1:0"
		cfg.MetricsAddr = "127.0.0.1:0"
		cfg.StoreHealthCheck = func(context.Context) (int, bool) {
			return 3, storeHealthy.Load()
		}
		cfg.Auth.AllowedOrigins = []string{"https://app.example"}
		cfg.Auth.EnablePasswordTestLogin = true
		cfg.Auth.TestLoginUsers = map[string]TestLoginAccount{
			"qa-user": {
				Username:  "qa-user",
				Password:  "qa-pass",
				Principal: testPrincipal("t1", "qa-user", spi.RoleUser),
			},
		}
	})
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	bizURL := "http://" + srv.BusinessAddr()
	metURL := "http://" + srv.MetricsAddr()

	// 1. TC-PW-LOGIN + Cookie CSRF enforcement + PAT cookieOnly=true.
	loginRes, err := http.Post(bizURL+"/v1/auth/login", "application/json", strings.NewReader(`{"username":"qa-user","password":"qa-pass"}`))
	if err != nil || loginRes.StatusCode != http.StatusOK {
		t.Fatalf("TC-PW-LOGIN failed: err=%v resp=%v", err, loginRes)
	}
	cookies := loginRes.Cookies()
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(loginRes.Body).Decode(&loginBody)
	loginRes.Body.Close()

	// Cookie POST without X-CSRF-Token -> 403 csrf_invalid!
	noCSRFReq, _ := http.NewRequest(http.MethodPost, bizURL+"/v1/sessions", strings.NewReader(`{"title":"NoCSRF"}`))
	for _, ck := range cookies {
		noCSRFReq.AddCookie(ck)
	}
	noCSRFReq.Header.Set("Origin", "https://app.example")
	noCSRFRes, _ := http.DefaultClient.Do(noCSRFReq)
	if noCSRFRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 missing CSRF, got %d", noCSRFRes.StatusCode)
	}
	noCSRFRes.Body.Close()

	// Cookie POST with valid X-CSRF-Token + allowed Origin -> 201!
	okCookieReq, _ := http.NewRequest(http.MethodPost, bizURL+"/v1/sessions", strings.NewReader(`{"title":"Cookie Session"}`))
	for _, ck := range cookies {
		okCookieReq.AddCookie(ck)
	}
	okCookieReq.Header.Set("X-CSRF-Token", loginBody.CSRFToken)
	okCookieReq.Header.Set("Origin", "https://app.example")
	okCookieRes, _ := http.DefaultClient.Do(okCookieReq)
	if okCookieRes.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 with valid cookie+CSRF, got %d", okCookieRes.StatusCode)
	}
	var sessMeta gag.SessionMeta
	_ = json.NewDecoder(okCookieRes.Body).Decode(&sessMeta)
	okCookieRes.Body.Close()

	// Cookie user creates a read-only scoped PAT on cookieOnly=true /v1/auth/tokens -> 201!
	patReq, _ := http.NewRequest(http.MethodPost, bizURL+"/v1/auth/tokens", strings.NewReader(`{"name":"ro-pat","scopes":["session:read"]}`))
	for _, ck := range cookies {
		patReq.AddCookie(ck)
	}
	patReq.Header.Set("X-CSRF-Token", loginBody.CSRFToken)
	patReq.Header.Set("Origin", "https://app.example")
	patRes, _ := http.DefaultClient.Do(patReq)
	if patRes.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating PAT via cookie, got %d", patRes.StatusCode)
	}
	var patBody struct {
		Token  issuedPATRecord `json:"token"`
		Secret string          `json:"secret"`
	}
	_ = json.NewDecoder(patRes.Body).Decode(&patBody)
	patRes.Body.Close()

	// Narrow-scope PAT succeeds on GET /v1/sessions, rejected with 403 on POST /v1/sessions!
	patGet, _ := http.NewRequest(http.MethodGet, bizURL+"/v1/sessions", nil)
	patGet.Header.Set("Authorization", "Bearer "+patBody.Secret)
	pgRes, _ := http.DefaultClient.Do(patGet)
	if pgRes.StatusCode != http.StatusOK {
		t.Fatalf("scoped PAT GET failed: %d", pgRes.StatusCode)
	}
	pgRes.Body.Close()

	patPost, _ := http.NewRequest(http.MethodPost, bizURL+"/v1/sessions", strings.NewReader(`{"title":"denied"}`))
	patPost.Header.Set("Authorization", "Bearer "+patBody.Secret)
	ppRes, _ := http.DefaultClient.Do(patPost)
	if ppRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 insufficient_scope for read-only PAT write, got %d", ppRes.StatusCode)
	}
	ppRes.Body.Close()

	// 2. Single-use stream-token: first connect succeeds, replay immediately returns 401!
	stReq, _ := http.NewRequest(http.MethodPost, bizURL+"/v1/sessions/"+sessMeta.ID+"/stream-token", nil)
	for _, ck := range cookies {
		stReq.AddCookie(ck)
	}
	stReq.Header.Set("X-CSRF-Token", loginBody.CSRFToken)
	stReq.Header.Set("Origin", "https://app.example")
	stRes, _ := http.DefaultClient.Do(stReq)
	if stRes.StatusCode != http.StatusCreated {
		t.Fatalf("issue stream-token failed: %d", stRes.StatusCode)
	}
	var stBody struct {
		StreamToken string `json:"stream_token"`
	}
	_ = json.NewDecoder(stRes.Body).Decode(&stBody)
	stRes.Body.Close()

	// First use on SSE succeeds!
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	firstSSE, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, bizURL+"/v1/sessions/"+sessMeta.ID+"/events?stream_token="+stBody.StreamToken, nil)
	firstRes, err := http.DefaultClient.Do(firstSSE)
	if err != nil || firstRes.StatusCode != http.StatusOK {
		sseCancel()
		t.Fatalf("first stream-token use failed: err=%v resp=%v", err, firstRes)
	}
	firstRes.Body.Close()
	sseCancel()

	// Second replay MUST immediately return 401!
	replayRes, err := http.Get(bizURL + "/v1/sessions/" + sessMeta.ID + "/events?stream_token=" + stBody.StreamToken)
	if err != nil || replayRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed stream-token, err=%v resp=%v", err, replayRes)
	}
	replayRes.Body.Close()

	// Passing long-lived Bearer token in URL query param MUST be rejected with 401!
	urlTokRes, _ := http.Get(bizURL + "/v1/sessions/" + sessMeta.ID + "/events?token=tok-alice")
	if urlTokRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for URL query token, got %d", urlTokRes.StatusCode)
	}
	urlTokRes.Body.Close()

	// 3. CSWSH: WebSocket upgrade with disallowed Origin -> 403!
	wsBadReq, _ := http.NewRequest(http.MethodGet, bizURL+"/v1/sessions/"+sessMeta.ID+"/ws", nil)
	wsBadReq.Header.Set("Authorization", "Bearer "+patBody.Secret)
	wsBadReq.Header.Set("Origin", "https://evil.example")
	wsBadRes, _ := http.DefaultClient.Do(wsBadReq)
	if wsBadRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on CSWSH disallowed origin, got %d", wsBadRes.StatusCode)
	}
	wsBadRes.Body.Close()

	// 4. Physical port split: business port /metrics -> 404, metrics port /metrics -> 200 Prometheus!
	bizMet, _ := http.Get(bizURL + "/metrics")
	if bizMet.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on business /metrics, got %d", bizMet.StatusCode)
	}
	assertSecurityHeaders(t, bizMet)
	bizMet.Body.Close()

	isoMet, err := http.Get(metURL + "/metrics")
	if err != nil || isoMet.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on isolated --metrics-addr /metrics, err=%v resp=%v", err, isoMet)
	}
	metBytes, _ := io.ReadAll(isoMet.Body)
	isoMet.Body.Close()
	if !strings.Contains(string(metBytes), "gag_server_requests_total") || !strings.Contains(string(metBytes), "gag_build_info") {
		t.Fatalf("metrics output missing expected families: %s", string(metBytes))
	}
	if metHealth, err := http.Get(metURL + "/healthz"); err != nil || metHealth.StatusCode != http.StatusOK {
		if metHealth != nil {
			metHealth.Body.Close()
		}
		t.Fatalf("metrics /healthz failed: err=%v resp=%v", err, metHealth)
	} else {
		_, _ = io.Copy(io.Discard, metHealth.Body)
		metHealth.Body.Close()
	}
	if metOther, err := http.Get(metURL + "/v1/sessions"); err != nil || metOther.StatusCode != http.StatusNotFound {
		if metOther != nil {
			metOther.Body.Close()
		}
		t.Fatalf("metrics port should NOT expose /v1/*, err=%v resp=%v", err, metOther)
	} else {
		_, _ = io.Copy(io.Discard, metOther.Body)
		metOther.Body.Close()
	}

	// 5. Structured /readyz + W3C traceparent extraction + Referrer-Policy!
	inTP := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	rReq, _ := http.NewRequest(http.MethodGet, bizURL+"/readyz", nil)
	rReq.Header.Set("traceparent", inTP)
	rRes, _ := http.DefaultClient.Do(rReq)
	if rRes.StatusCode != http.StatusOK {
		t.Fatalf("/readyz failed: %d", rRes.StatusCode)
	}
	if rRes.Header.Get("X-Trace-Id") != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("expected propagated X-Trace-Id, got %q", rRes.Header.Get("X-Trace-Id"))
	}
	assertSecurityHeaders(t, rRes)
	var readyDoc map[string]any
	_ = json.NewDecoder(rRes.Body).Decode(&readyDoc)
	rRes.Body.Close()
	if readyDoc["schema_version"] != float64(3) || readyDoc["store_ok"] != true || readyDoc["ready"] != true {
		t.Fatalf("unexpected /readyz structure: %+v", readyDoc)
	}
	storeHealthy.Store(false)
	unhealthyRes, _ := http.Get(bizURL + "/readyz")
	if unhealthyRes.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when store unhealthy, got %d", unhealthyRes.StatusCode)
	}
	unhealthyRes.Body.Close()

	// 6. Logout revokes cookie session.
	logoutReq, _ := http.NewRequest(http.MethodPost, bizURL+"/v1/auth/logout", nil)
	for _, ck := range cookies {
		logoutReq.AddCookie(ck)
	}
	logoutReq.Header.Set("X-CSRF-Token", loginBody.CSRFToken)
	logoutReq.Header.Set("Origin", "https://app.example")
	logoutRes, _ := http.DefaultClient.Do(logoutReq)
	if logoutRes.StatusCode != http.StatusOK {
		t.Fatalf("logout failed: %d", logoutRes.StatusCode)
	}
	logoutRes.Body.Close()

	meAfterLogout, _ := http.NewRequest(http.MethodGet, bizURL+"/v1/auth/me", nil)
	for _, ck := range cookies {
		meAfterLogout.AddCookie(ck)
	}
	meRes, _ := http.DefaultClient.Do(meAfterLogout)
	if meRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", meRes.StatusCode)
	}
	meRes.Body.Close()

	// 7. Unix Domain Socket (--listen unix:///.../gag.sock): 0600 perms + SO_PEERCRED UID verification!
	sockPath := filepath.Join(t.TempDir(), "gag.sock")
	udsSrv := newTestServer(t, func(cfg *Config) {
		cfg.Listen = "unix://" + sockPath
		cfg.MetricsAddr = ""
	})
	if err := udsSrv.Start(context.Background()); err != nil {
		t.Fatalf("UDS Start failed: %v", err)
	}
	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat uds socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected UDS mode 0600, got %04o", perm)
	}
	udsTr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
	}
	defer udsTr.CloseIdleConnections()
	udsClient := &http.Client{Transport: udsTr}
	udsResp, err := udsClient.Get("http://unix/healthz")
	if err != nil || udsResp.StatusCode != http.StatusOK {
		t.Fatalf("same-UID UDS GET /healthz failed: err=%v resp=%v", err, udsResp)
	}
	_, _ = io.Copy(io.Discard, udsResp.Body)
	udsResp.Body.Close()

	// On Linux, verify SO_PEERCRED rejects connections whose UID != expectedUID!
	if runtime.GOOS == "linux" {
		wrongUID := uint32(os.Getuid()) + 1
		sockPath2 := filepath.Join(t.TempDir(), "gag-foreign.sock")
		udsForeignSrv := newTestServer(t, func(cfg *Config) {
			cfg.Listen = "unix://" + sockPath2
			cfg.MetricsAddr = ""
			cfg.UDSExpectedUID = &wrongUID
		})
		if err := udsForeignSrv.Start(context.Background()); err != nil {
			t.Fatalf("UDS foreign Start failed: %v", err)
		}
		foreignTr := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath2)
			},
		}
		defer foreignTr.CloseIdleConnections()
		foreignClient := &http.Client{
			Timeout:   500 * time.Millisecond,
			Transport: foreignTr,
		}
		if resp, err := foreignClient.Get("http://unix/healthz"); err == nil {
			resp.Body.Close()
			t.Fatalf("expected SO_PEERCRED to reject mismatched UID, but got HTTP %d", resp.StatusCode)
		}
	}
	http.DefaultClient.CloseIdleConnections()
}

// --- TC-GAG-SERVE-009 (G-09): All Extended Governance, DAG, Share, Attachments/Artifacts CSP, Sandboxes, Stop, Warmup, Assist, MCP-Config, Cluster ---

func TestServeSessionGovernanceDAGForkShareAttachmentsCSPAndAntiEnum404(t *testing.T) {
	// Set up SandboxManager with a deterministic in-tempdir backend so diff/apply/discard run end-to-end!
	sbReg := sandbox.NewRegistry()
	_ = sbReg.SetBackend(sandbox.BackendLocalOS, func() (spi.SandboxBackend, error) {
		return &testSandboxBackend{root: t.TempDir()}, nil
	})
	sbMgr := sandbox.NewManager(sbReg, sandbox.Config{
		Backend:  sandbox.BackendLocalOS,
		StateDir: t.TempDir(),
	})

	// Set up WarmupManager, AssistHandler, and ClusterCoordinator.
	layout, _ := kv.BuildFourZoneLayout(kv.FourZoneInput{BaseSystemPrompt: "system prompt"})
	warmupMgr := kv.NewWarmupManager(&fakeWarmupCaller{}, layout, kv.WarmupConfig{
		Enabled:     true,
		TargetModel: "test-model",
	})
	assistHandler := assist.NewHandler(assist.HandlerConfig{
		RequireAuth: true,
		Suggest:     assist.NewSuggestService(assist.SuggestServiceConfig{}),
	})
	coord, err := cluster.NewCoordinator(cluster.CoordinatorConfig{
		AdminToken: "cluster-admin-tok",
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	srv := newTestServer(t, func(cfg *Config) {
		cfg.SandboxManager = sbMgr
		cfg.WarmupManager = warmupMgr
		cfg.AssistHandler = assistHandler
		cfg.ClusterCoordinator = coord
	})
	h := srv.Handler()

	// Create 3 sessions for Alice + run 1 turn on s1 so DAG has real nodes.
	var sids []string
	for i := 0; i < 3; i++ {
		cr := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": fmt.Sprintf("Gov-%d", i)})
		var m gag.SessionMeta
		_ = json.Unmarshal(cr.Body.Bytes(), &m)
		sids = append(sids, m.ID)
	}
	s1 := sids[0]

	tr := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/turns", "tok-alice", map[string]any{"text": "spawn_subagent check"})
	var runResp struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(tr.Body.Bytes(), &runResp)
	waitForRunTerminal(t, h, "tok-alice", runResp.RunID)

	// 1. PUT /meta & PUT /visibility & PUT /order (including >500 rejection!).
	if r := doJSONReq(t, h, http.MethodPut, "/v1/sessions/"+s1+"/meta", "tok-alice", map[string]any{
		"title": "Updated Title", "pinned": true, "tags": []string{"ops", "v1"},
	}); r.Code != http.StatusOK {
		t.Fatalf("PUT /meta failed: %d body=%s", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h, http.MethodPut, "/v1/sessions/order", "tok-alice", map[string]any{"session_ids": sids}); r.Code != http.StatusOK {
		t.Fatalf("PUT /order failed: %d", r.Code)
	}
	tooMany := make([]string, 501)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("s-%d", i)
	}
	if r := doJSONReq(t, h, http.MethodPut, "/v1/sessions/order", "tok-alice", map[string]any{"session_ids": tooMany}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >500 order items, got %d", r.Code)
	}

	// 2. Archive write-lock (409 conversation_archived) & unarchive + archive-policy + auto-archive dry_run.
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/archive", "tok-alice", map[string]any{
		"session_ids": []string{sids[1]}, "archived": true,
	}); r.Code != http.StatusOK {
		t.Fatalf("POST /archive failed: %d", r.Code)
	}
	archWrite := doJSONReq(t, h, http.MethodPut, "/v1/sessions/"+sids[1]+"/meta", "tok-alice", map[string]any{"title": "Blocked"})
	if archWrite.Code != http.StatusConflict || !strings.Contains(archWrite.Body.String(), "conversation_archived") {
		t.Fatalf("expected 409 conversation_archived, got %d body=%s", archWrite.Code, archWrite.Body.String())
	}
	archTurn := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sids[1]+"/turns", "tok-alice", map[string]any{"text": "blocked"})
	if archTurn.Code != http.StatusConflict || !strings.Contains(archTurn.Body.String(), "conversation_archived") {
		t.Fatalf("expected 409 conversation_archived on turns, got %d", archTurn.Code)
	}
	// Unarchive.
	_ = doJSONReq(t, h, http.MethodPost, "/v1/sessions/archive", "tok-alice", map[string]any{"session_ids": []string{sids[1]}, "archived": false})

	if r := doJSONReq(t, h, http.MethodPut, "/v1/archive-policy", "tok-alice", map[string]any{"max_active_count": -1}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative archive policy, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPut, "/v1/archive-policy", "tok-alice", map[string]any{"max_active_count": 1, "inactive_days": 30}); r.Code != http.StatusOK {
		t.Fatalf("PUT /archive-policy failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/archive-policy", "tok-alice", nil); r.Code != http.StatusOK {
		t.Fatalf("GET /archive-policy failed: %d", r.Code)
	}
	dryRes := doJSONReq(t, h, http.MethodPost, "/v1/sessions/auto-archive", "tok-alice", map[string]any{"dry_run": true})
	if dryRes.Code != http.StatusOK || !strings.Contains(dryRes.Body.String(), `"dry_run":true`) {
		t.Fatalf("auto-archive dry_run failed: %d body=%s", dryRes.Code, dryRes.Body.String())
	}
	// s1 is pinned so it MUST NOT be archived even when max_active_count=1!
	if strings.Contains(dryRes.Body.String(), s1) {
		t.Fatalf("pinned session %s must be exempt from auto-archive: %s", s1, dryRes.Body.String())
	}

	// 3. DAG Fork, Head Switch & Message Feedback.
	treeRec := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+s1+"/tree", "tok-alice", nil)
	var dag gag.SessionDAG
	_ = json.Unmarshal(treeRec.Body.Bytes(), &dag)
	if len(dag.Nodes) < 2 {
		t.Fatalf("expected >=2 DAG nodes, got %d", len(dag.Nodes))
	}
	firstNodeID := dag.Nodes[0].ID

	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/fork", "tok-alice", map[string]any{
		"entry_id": firstNodeID, "branch_label": "alt-branch",
	}); r.Code != http.StatusOK {
		t.Fatalf("POST /fork failed: %d body=%s", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/fork", "tok-alice", map[string]any{"entry_id": "unknown-node"}); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown fork node, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPut, "/v1/sessions/"+s1+"/head", "tok-alice", map[string]any{"leaf_id": firstNodeID}); r.Code != http.StatusOK {
		t.Fatalf("PUT /head failed: %d body=%s", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/messages/"+firstNodeID+"/feedback", "tok-alice", map[string]any{
		"rating": "up", "comment": "helpful",
	}); r.Code != http.StatusOK {
		t.Fatalf("POST /feedback failed: %d body=%s", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/messages/missing-eid/feedback", "tok-alice", map[string]any{"rating": "down"}); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown message feedback, got %d", r.Code)
	}

	// 4. Share Snapshot: strips owner_subject/owner_id/tenant_id; share token is strictly read-only (403 on write)!
	shareCr := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/share", "tok-alice", nil)
	if shareCr.Code != http.StatusCreated {
		t.Fatalf("POST /share failed: %d body=%s", shareCr.Code, shareCr.Body.String())
	}
	var shareResp struct {
		ShareID    string `json:"share_id"`
		ShareToken string `json:"share_token"`
	}
	_ = json.Unmarshal(shareCr.Body.Bytes(), &shareResp)
	for _, forbidden := range []string{"owner_subject", "owner_id", "tenant_id"} {
		if strings.Contains(shareCr.Body.String(), forbidden) {
			t.Fatalf("share response leaked %s: %s", forbidden, shareCr.Body.String())
		}
	}

	// Share token can GET share snapshot (200), CANNOT write (403)!
	shareGet := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+s1+"/share/"+shareResp.ShareID, shareResp.ShareToken, nil)
	if shareGet.Code != http.StatusOK {
		t.Fatalf("GET /share/{sid} with share token failed: %d", shareGet.Code)
	}
	shareWrite := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/turns", shareResp.ShareToken, map[string]any{"text": "hijack"})
	if shareWrite.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on write with read-only share token, got %d", shareWrite.Code)
	}
	// Revoke share -> subsequent access returns 401/404.
	if delSh := doJSONReq(t, h, http.MethodDelete, "/v1/sessions/"+s1+"/share/"+shareResp.ShareID, "tok-alice", nil); delSh.Code != http.StatusOK {
		t.Fatalf("DELETE /share/{sid} failed: %d", delSh.Code)
	}

	// 5. Attachments & Artifacts: CSP sandbox + path traversal guard + cross-user anti-enum 404!
	attUp := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/attachments?filename=notes.txt", "tok-alice", []byte("hello attachment"))
	if attUp.Code != http.StatusCreated {
		t.Fatalf("upload attachment failed: %d body=%s", attUp.Code, attUp.Body.String())
	}
	var attBody struct {
		ID string `json:"attachment_id"`
	}
	_ = json.Unmarshal(attUp.Body.Bytes(), &attBody)

	attGet := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+s1+"/attachments/"+attBody.ID, "tok-alice", nil)
	if attGet.Code != http.StatusOK || attGet.Header().Get("Content-Security-Policy") != "sandbox" || attGet.Body.String() != "hello attachment" {
		t.Fatalf("GET attachment failed: code=%d csp=%q body=%q", attGet.Code, attGet.Header().Get("Content-Security-Policy"), attGet.Body.String())
	}
	if bobAtt := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+s1+"/attachments/"+attBody.ID, "tok-bob", nil); bobAtt.Code != http.StatusNotFound {
		t.Fatalf("expected anti-enum 404 on foreign attachment, got %d", bobAtt.Code)
	}

	srv.RegisterArtifactContent("t1:alice", s1, "report.md", "text/markdown", []byte("# Report"))
	if artList := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+s1+"/artifacts", "tok-alice", nil); artList.Code != http.StatusOK {
		t.Fatalf("list artifacts failed: %d", artList.Code)
	}
	artGet := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+s1+"/artifacts/report.md", "tok-alice", nil)
	if artGet.Code != http.StatusOK || artGet.Header().Get("Content-Security-Policy") != "sandbox" || artGet.Body.String() != "# Report" {
		t.Fatalf("GET artifact failed: code=%d csp=%q", artGet.Code, artGet.Header().Get("Content-Security-Policy"))
	}
	if trav := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+s1+"/artifacts/..%2fetc%2fpasswd", "tok-alice", nil); trav.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on artifact path traversal, got %d", trav.Code)
	}

	// 6. Sandboxes: diff / apply / discard + anti-enum 404!
	parentDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(parentDir, "hello.txt"), []byte("v1\n"), 0o600)
	sbHandle, err := sbMgr.Provision(context.Background(), spi.SandboxSpec{
		LeaseID:          "lease-srv-1",
		OwnerID:          "t1:alice",
		SessionID:        s1,
		WorkspaceDir:     parentDir,
		IsolationBackend: sandbox.BackendLocalOS,
		NetworkPolicy:    spi.NetworkPolicyNone,
	})
	if err != nil {
		t.Fatalf("sandbox provision failed: %v", err)
	}
	_ = os.WriteFile(filepath.Join(sbHandle.WorkspacePath, "hello.txt"), []byte("v2\n"), 0o600)

	sbDiff := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+s1+"/sandboxes/"+sbHandle.LeaseID+"/diff", "tok-alice", nil)
	if sbDiff.Code != http.StatusOK {
		t.Fatalf("sandbox diff failed: code=%d body=%s", sbDiff.Code, sbDiff.Body.String())
	}
	assertSecurityHeaders(t, sbDiff.Result())
	if bobSB := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+s1+"/sandboxes/"+sbHandle.LeaseID+"/diff", "tok-bob", nil); bobSB.Code != http.StatusNotFound {
		t.Fatalf("expected anti-enum 404 on foreign sandbox diff, got %d", bobSB.Code)
	}
	sbApply := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/sandboxes/"+sbHandle.LeaseID+"/apply", "tok-alice",
		map[string]any{"mode": "patch_only"}, [2]string{"Idempotency-Key", "sb-apply-1"})
	if sbApply.Code != http.StatusOK {
		t.Fatalf("sandbox apply failed: code=%d body=%s", sbApply.Code, sbApply.Body.String())
	}
	sbDiscard := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+s1+"/sandboxes/"+sbHandle.LeaseID+"/discard", "tok-alice", nil)
	if sbDiscard.Code != http.StatusOK {
		t.Fatalf("sandbox discard failed: code=%d body=%s", sbDiscard.Code, sbDiscard.Body.String())
	}

	// 7. Runs inspection (/v1/runs/{rid}/runtime, /subagents) + anti-enum 404 + Global /v1/stop isolation!
	if rr := doJSONReq(t, h, http.MethodGet, "/v1/runs/"+runResp.RunID+"/runtime", "tok-alice", nil); rr.Code != http.StatusOK {
		t.Fatalf("GET /runs/{rid}/runtime failed: %d", rr.Code)
	}
	if rs := doJSONReq(t, h, http.MethodGet, "/v1/runs/"+runResp.RunID+"/subagents", "tok-alice", nil); rs.Code != http.StatusOK || !strings.Contains(rs.Body.String(), "research-worker") {
		t.Fatalf("GET /runs/{rid}/subagents failed: %d body=%s", rs.Code, rs.Body.String())
	}
	if bobRun := doJSONReq(t, h, http.MethodGet, "/v1/runs/"+runResp.RunID+"/runtime", "tok-bob", nil); bobRun.Code != http.StatusNotFound {
		t.Fatalf("expected anti-enum 404 on foreign run, got %d", bobRun.Code)
	}

	// Start active run for Alice AND active run for Bob; Alice's POST /v1/stop MUST stop ONLY Alice's run!
	bobCr := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-bob", map[string]any{"title": "Bob Active"})
	var bobMeta gag.SessionMeta
	_ = json.Unmarshal(bobCr.Body.Bytes(), &bobMeta)
	aTurn := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sids[2]+"/turns", "tok-alice", map[string]any{"text": "slow-cancel alice"})
	var aRun struct{ RunID string `json:"run_id"` }
	_ = json.Unmarshal(aTurn.Body.Bytes(), &aRun)
	bTurn := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+bobMeta.ID+"/turns", "tok-bob", map[string]any{"text": "slow-cancel bob"})
	var bRun struct{ RunID string `json:"run_id"` }
	_ = json.Unmarshal(bTurn.Body.Bytes(), &bRun)

	stopRec := doJSONReq(t, h, http.MethodPost, "/v1/stop", "tok-alice", nil)
	if stopRec.Code != http.StatusOK || !strings.Contains(stopRec.Body.String(), aRun.RunID) {
		t.Fatalf("POST /v1/stop failed: %d body=%s", stopRec.Code, stopRec.Body.String())
	}
	if aFin := waitForRunTerminal(t, h, "tok-alice", aRun.RunID); aFin.Status != gag.RunStatusCancelled {
		t.Fatalf("expected alice run cancelled, got %s", aFin.Status)
	}
	// Bob's run MUST still be running!
	bCheck := doJSONReq(t, h, http.MethodGet, "/v1/runs/"+bRun.RunID, "tok-bob", nil)
	var bSnap gag.RunSnapshot
	_ = json.Unmarshal(bCheck.Body.Bytes(), &bSnap)
	if bSnap.Status != gag.RunStatusRunning {
		t.Fatalf("expected bob run unaffected (running), got %s", bSnap.Status)
	}
	_ = doJSONReq(t, h, http.MethodPost, "/v1/stop", "tok-bob", nil)
	waitForRunTerminal(t, h, "tok-bob", bRun.RunID)

	// 8. Warmup, Assist, MCP-Config (credential redaction!), and Cluster routes.
	if wGet := doJSONReq(t, h, http.MethodGet, "/v1/warmup", "tok-alice", nil); wGet.Code != http.StatusOK {
		t.Fatalf("GET /v1/warmup failed: %d", wGet.Code)
	}
	if wPost := doJSONReq(t, h, http.MethodPost, "/v1/warmup", "tok-alice", map[string]any{"force": true}); wPost.Code != http.StatusOK || !strings.Contains(wPost.Body.String(), `"warm"`) {
		t.Fatalf("POST /v1/warmup failed: %d body=%s", wPost.Code, wPost.Body.String())
	}

	if vStat := doJSONReq(t, h, http.MethodGet, "/v1/assist/voice/status", "tok-alice", nil); vStat.Code != http.StatusOK {
		t.Fatalf("GET /v1/assist/voice/status failed: %d", vStat.Code)
	}
	if sug := doJSONReq(t, h, http.MethodPost, "/v1/assist/suggest", "tok-alice", map[string]any{"input": "deploy"}); sug.Code != http.StatusOK {
		t.Fatalf("POST /v1/assist/suggest failed: %d", sug.Code)
	}

	mcpAdd := doJSONReq(t, h, http.MethodPost, "/v1/mcp-config", "tok-alice", map[string]any{
		"name":         "docs-mcp",
		"url":          "https://mcp.example/mcp",
		"headers":      map[string]string{"Authorization": "Bearer super-secret-val"},
		"env":          map[string]string{"MY_PASS": "hidden-env-val"},
		"bearer_token": "hidden-bearer-val",
	})
	if mcpAdd.Code != http.StatusCreated {
		t.Fatalf("POST /v1/mcp-config failed: %d body=%s", mcpAdd.Code, mcpAdd.Body.String())
	}
	for _, secret := range []string{"super-secret-val", "hidden-env-val", "hidden-bearer-val"} {
		if strings.Contains(mcpAdd.Body.String(), secret) {
			t.Fatalf("mcp-config echoed secret %q in response: %s", secret, mcpAdd.Body.String())
		}
	}
	if mcpList := doJSONReq(t, h, http.MethodGet, "/v1/mcp-config", "tok-alice", nil); mcpList.Code != http.StatusOK || !strings.Contains(mcpList.Body.String(), "docs-mcp") {
		t.Fatalf("GET /v1/mcp-config failed: %d", mcpList.Code)
	}
	if mcpDel := doJSONReq(t, h, http.MethodDelete, "/v1/mcp-config?name=docs-mcp", "tok-alice", nil); mcpDel.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/mcp-config failed: %d", mcpDel.Code)
	}

	// Cluster coordinator mounted at /v1/cluster/*.
	if clJoin := doJSONReq(t, h, http.MethodPost, "/v1/cluster/join-token", "cluster-admin-tok", map[string]any{"ttl_seconds": 60}); clJoin.Code != http.StatusCreated {
		t.Fatalf("POST /v1/cluster/join-token failed: %d body=%s", clJoin.Code, clJoin.Body.String())
	}
	if clWorkers := doJSONReq(t, h, http.MethodGet, "/v1/cluster/workers", "cluster-admin-tok", nil); clWorkers.Code != http.StatusOK {
		t.Fatalf("GET /v1/cluster/workers failed: %d", clWorkers.Code)
	}
}

type fakeWarmupCaller struct{}

func (fakeWarmupCaller) Warmup(_ context.Context, _ kv.WarmupRequest) error { return nil }

type testSandboxBackend struct {
	root string
}

func (b *testSandboxBackend) Probe(context.Context) (spi.ProbeResult, error) {
	return spi.ProbeResult{Backend: sandbox.BackendLocalOS, Available: true}, nil
}

func (b *testSandboxBackend) Provision(_ context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	workDir := filepath.Join(b.root, spec.LeaseID)
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return spi.SandboxHandle{}, err
	}
	if entries, err := os.ReadDir(spec.WorkspaceDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				if data, rErr := os.ReadFile(filepath.Join(spec.WorkspaceDir, e.Name())); rErr == nil {
					_ = os.WriteFile(filepath.Join(workDir, e.Name()), data, 0o600)
				}
			}
		}
	}
	return spi.SandboxHandle{
		LeaseID:       spec.LeaseID,
		Backend:       sandbox.BackendLocalOS,
		WorkspacePath: workDir,
		Metadata:      map[string]string{"parent_dir": spec.WorkspaceDir},
	}, nil
}

func (b *testSandboxBackend) Exec(context.Context, spi.SandboxHandle, spi.ExecRequest) (spi.ExecResult, error) {
	return spi.ExecResult{}, nil
}

func (b *testSandboxBackend) SyncIn(context.Context, spi.SandboxHandle, spi.WorkspaceSource) error {
	return nil
}

func (b *testSandboxBackend) DiffOut(_ context.Context, handle spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	return sandbox.ComputeDiff(handle.Metadata["parent_dir"], handle.WorkspacePath, sandbox.DiffOptions{})
}

func (b *testSandboxBackend) Teardown(_ context.Context, handle spi.SandboxHandle) error {
	return os.RemoveAll(handle.WorkspacePath)
}

func (b *testSandboxBackend) ReapOrphans(context.Context, spi.ReapPolicy) (spi.ReapReport, error) {
	return spi.ReapReport{}, nil
}

// --- TC-GAG-SERVE-010 (G-10): Active-Run 409, Cross-Restart ask_user Recovery, Idempotency-Key, MaxBytesReader 413, Quota 429 ---

func TestServeActiveRun409CrossRestartAskUserIdempotencyAndMaxBytes413(t *testing.T) {
	// 1. Active run mutual exclusion (409 run_already_active) + Idempotency-Key + MaxBytesReader 413 + Quota 429.
	ledger, err := quota.NewHierarchicalLedger(quota.LedgerConfig{})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}
	_ = ledger.SetLimits(spi.QuotaScope{TenantID: "t1", OwnerID: "t1:bob"}, quota.Limits{
		MaxTokens:  10,
		RetryAfter: 30 * time.Second,
	})
	// Exhaust Bob's token quota so next turn hits FUN-133 429!
	_, _ = ledger.CommitUsage(context.Background(), spi.QuotaScope{TenantID: "t1", OwnerID: "t1:bob"}, quota.UsageDelta{
		InputTokens: 10,
	})

	srv := newTestServer(t, func(cfg *Config) {
		cfg.MaxBodyBytes = 256
		cfg.QuotaLedger = ledger
	})
	h := srv.Handler()

	// Idempotency-Key: same key + canonical equivalent payload replays exact response; different payload -> 409!
	idem1 := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", `{"title":"Idem","intent":"test"}`, [2]string{"Idempotency-Key", "k-sess-1"})
	if idem1.Code != http.StatusCreated {
		t.Fatalf("idem1 failed: %d", idem1.Code)
	}
	idem2 := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", `{ "intent": "test", "title": "Idem" }`, [2]string{"Idempotency-Key", "k-sess-1"})
	if idem2.Code != http.StatusCreated || idem2.Header().Get("Idempotency-Replayed") != "true" || idem2.Body.String() != idem1.Body.String() {
		t.Fatalf("idem2 replay mismatch: code=%d replayed=%q body1=%s body2=%s", idem2.Code, idem2.Header().Get("Idempotency-Replayed"), idem1.Body.String(), idem2.Body.String())
	}
	idemConflict := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", `{"title":"Different"}`, [2]string{"Idempotency-Key", "k-sess-1"})
	if idemConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d body=%s", idemConflict.Code, idemConflict.Body.String())
	}
	assertSecurityHeaders(t, idemConflict.Result())

	// MaxBytesReader -> 413 Payload Too Large (both Content-Length and chunked ContentLength == -1!).
	bigPayload := bytes.Repeat([]byte("a"), 512)
	bigRec := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", bigPayload)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized Content-Length body, got %d body=%s", bigRec.Code, bigRec.Body.String())
	}
	assertSecurityHeaders(t, bigRec.Result())

	chunkedReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/sessions", io.NopCloser(bytes.NewReader(bigPayload)))
	chunkedReq.ContentLength = -1
	chunkedReq.Header.Set("Authorization", "Bearer tok-alice")
	chunkedRec := httptest.NewRecorder()
	h.ServeHTTP(chunkedRec, chunkedReq)
	if chunkedRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized chunked body, got %d body=%s", chunkedRec.Code, chunkedRec.Body.String())
	}

	// Active run mutual exclusion -> 409 {"error":"run_already_active","active_run_id":"..."}!
	var sessMeta gag.SessionMeta
	_ = json.Unmarshal(idem1.Body.Bytes(), &sessMeta)
	r1 := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sessMeta.ID+"/turns", "tok-alice", map[string]any{"text": "slow-cancel mutex"})
	if r1.Code != http.StatusAccepted {
		t.Fatalf("first turn failed: %d", r1.Code)
	}
	var r1Body struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(r1.Body.Bytes(), &r1Body)

	r2 := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sessMeta.ID+"/turns", "tok-alice", map[string]any{
		"delivery_mode": "immediate",
		"text":          "second concurrent immediate",
	})
	if r2.Code != http.StatusConflict || !strings.Contains(r2.Body.String(), "run_already_active") || !strings.Contains(r2.Body.String(), r1Body.RunID) {
		t.Fatalf("expected 409 run_already_active with active_run_id=%s, got code=%d body=%s", r1Body.RunID, r2.Code, r2.Body.String())
	}
	_ = doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sessMeta.ID+"/cancel", "tok-alice", nil)
	waitForRunTerminal(t, h, "tok-alice", r1Body.RunID)

	// FUN-133 Quota exhausted -> 429 + Retry-After!
	bobCr := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-bob", map[string]any{"title": "Bob Quota"})
	var bobMeta gag.SessionMeta
	_ = json.Unmarshal(bobCr.Body.Bytes(), &bobMeta)
	qRec := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+bobMeta.ID+"/turns", "tok-bob", map[string]any{"text": "over budget"})
	if qRec.Code != http.StatusTooManyRequests || qRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 + Retry-After on quota exhaustion, got code=%d retry=%q body=%s", qRec.Code, qRec.Header().Get("Retry-After"), qRec.Body.String())
	}
	assertSecurityHeaders(t, qRec.Result())

	// 2. Cross-Restart ask_user Persistence & Recovery (BOTH POST /ask-user/{req_id} AND POST /turns with answers[]!).
	dataDir := t.TempDir()
	mf1 := gagtest.NewModeFake()
	rt1, _ := gagtest.NewRuntime(t, gagtest.WithModeFake(mf1), gagtest.WithRuntimeOptions(gag.WithConfig(gag.Config{
		Model:   "fake-model",
		DataDir: dataDir,
		Surface: "server",
	})))
	srv1, err := New(Config{
		DataDir: dataDir,
		Runtime: rt1,
		Auth: AuthConfig{
			StaticTokens: map[string]spi.Principal{"tok-alice": testPrincipal("t1", "alice")},
		},
	})
	if err != nil {
		t.Fatalf("srv1 New: %v", err)
	}

	// Suspend two sessions on ask_user before server restart.
	createAndSuspend := func(title string) (string, string) {
		cr := doJSONReq(t, srv1.Handler(), http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": title})
		var m gag.SessionMeta
		_ = json.Unmarshal(cr.Body.Bytes(), &m)
		tr := doJSONReq(t, srv1.Handler(), http.MethodPost, "/v1/sessions/"+m.ID+"/turns", "tok-alice", map[string]any{"text": "please ask_user"})
		var rb struct{ RunID string `json:"run_id"` }
		_ = json.Unmarshal(tr.Body.Bytes(), &rb)
		snap := waitForRunStatus(t, srv1.Handler(), "tok-alice", rb.RunID, gag.RunStatusWaitingUser)
		return m.ID, snap.PendingAskUser.RequestID
	}
	sessA, reqA := createAndSuspend("Restart-AskUser-A")
	sessB, _ := createAndSuspend("Restart-AskUser-B")

	// Simulate full process shutdown & restart with brand-new Runtime + Server on the same DataDir!
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv1.Shutdown(shutCtx); err != nil {
		t.Fatalf("srv1 Shutdown: %v", err)
	}

	mf2 := gagtest.NewModeFake()
	rt2, _ := gagtest.NewRuntime(t, gagtest.WithModeFake(mf2), gagtest.WithRuntimeOptions(gag.WithConfig(gag.Config{
		Model:   "fake-model",
		DataDir: dataDir,
		Surface: "server",
	})))
	srv2, err := New(Config{
		DataDir: dataDir,
		Runtime: rt2,
		Auth: AuthConfig{
			StaticTokens: map[string]spi.Principal{"tok-alice": testPrincipal("t1", "alice")},
		},
	})
	if err != nil {
		t.Fatalf("srv2 New: %v", err)
	}
	defer func() { _ = srv2.Shutdown(context.Background()) }()
	h2 := srv2.Handler()

	// Flow A: Resume sessA via POST /v1/sessions/{id}/ask-user/{req_id} with answers[]!
	resA := doJSONReq(t, h2, http.MethodPost, "/v1/sessions/"+sessA+"/ask-user/"+reqA, "tok-alice", map[string]any{
		"answers": []map[string]any{{"question_id": "q1", "values": []string{"staging"}}},
	})
	if resA.Code != http.StatusOK {
		t.Fatalf("cross-restart POST /ask-user/{req_id} failed: code=%d body=%s", resA.Code, resA.Body.String())
	}
	var resABody struct {
		Resolved bool   `json:"resolved"`
		Resumed  bool   `json:"resumed"`
		RunID    string `json:"run_id"`
	}
	_ = json.Unmarshal(resA.Body.Bytes(), &resABody)
	if !resABody.Resolved || !resABody.Resumed || resABody.RunID == "" {
		t.Fatalf("expected resolved+resumed run_id, got %+v", resABody)
	}
	finA := waitForRunTerminal(t, h2, "tok-alice", resABody.RunID)
	if finA.Status != gag.RunStatusCompleted || !strings.Contains(finA.FinalText, "staging") {
		t.Fatalf("expected resumed run A completed with staging answer, got status=%s text=%q", finA.Status, finA.FinalText)
	}

	// Flow B: Resume sessB via POST /v1/sessions/{id}/turns carrying answers[]!
	resB := doJSONReq(t, h2, http.MethodPost, "/v1/sessions/"+sessB+"/turns", "tok-alice", map[string]any{
		"answers": []map[string]any{{"question_id": "q1", "values": []string{"production"}}},
	})
	if resB.Code != http.StatusAccepted {
		t.Fatalf("cross-restart POST /turns with answers[] failed: code=%d body=%s", resB.Code, resB.Body.String())
	}
	var resBBody struct {
		RunID              string `json:"run_id"`
		ResumedFromAskUser bool   `json:"resumed_from_ask_user"`
	}
	_ = json.Unmarshal(resB.Body.Bytes(), &resBBody)
	if !resBBody.ResumedFromAskUser || resBBody.RunID == "" {
		t.Fatalf("expected resumed_from_ask_user=true, got %+v", resBBody)
	}
	finB := waitForRunTerminal(t, h2, "tok-alice", resBBody.RunID)
	if finB.Status != gag.RunStatusCompleted || !strings.Contains(finB.FinalText, "production") {
		t.Fatalf("expected resumed run B completed with production answer, got status=%s text=%q", finB.Status, finB.FinalText)
	}
}

// --- Additional Edge-Case & Lifecycle Coverage Tests ---

func TestServeRunLifecycleAndMetricsAuth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := New(Config{
		Listen:       "127.0.0.1:0",
		MetricsAddr:  "127.0.0.1:0",
		DrainTimeout: time.Second,
		Auth: AuthConfig{
			AllowAnonymous:   true,
			DefaultPrincipal: ptrPrincipal(testPrincipal("t1", "anon")),
			MetricsAuth: func(r *http.Request) bool {
				return r.Header.Get("X-Metrics-Key") == "ops-ok"
			},
		},
		MetricsRegistry: telemetry.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("New default runtime failed: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx)
	}()

	// Wait until listeners are bound.
	deadline := time.Now().Add(2 * time.Second)
	for srv.MetricsAddr() == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.MetricsAddr() == "" || srv.BusinessAddr() == "" {
		t.Fatal("server failed to bind listeners")
	}

	cli := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	// Metrics auth gate: unauthenticated -> 401, valid header -> 200, HEAD -> 200.
	unauthMet, err := cli.Get("http://" + srv.MetricsAddr() + "/metrics")
	if err != nil || unauthMet.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on guarded /metrics, err=%v resp=%v", err, unauthMet)
	}
	_, _ = io.Copy(io.Discard, unauthMet.Body)
	unauthMet.Body.Close()

	authReq, _ := http.NewRequest(http.MethodHead, "http://"+srv.MetricsAddr()+"/metrics", nil)
	authReq.Header.Set("X-Metrics-Key", "ops-ok")
	authMet, err := cli.Do(authReq)
	if err != nil || authMet.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated HEAD /metrics, err=%v resp=%v", err, authMet)
	}
	authMet.Body.Close()

	// Verify AllowAnonymous works on business port.
	meResp, err := cli.Get("http://" + srv.BusinessAddr() + "/v1/auth/me")
	if err != nil || meResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for anonymous fallback /v1/auth/me, err=%v resp=%v", err, meResp)
	}
	_, _ = io.Copy(io.Discard, meResp.Body)
	meResp.Body.Close()

	// Cancel Run context -> graceful shutdown exits cleanly!
	cancel()
	if runErr := <-done; runErr != nil {
		t.Fatalf("Run returned error: %v", runErr)
	}

	// Suppress unused import warning on bufio in case not used directly above.
	var _ *bufio.Scanner
}

func ptrPrincipal(p spi.Principal) *spi.Principal { return &p }
