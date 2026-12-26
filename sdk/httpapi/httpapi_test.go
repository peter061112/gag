package httpapi_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/blob"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/sdk/gagtest"
	"github.com/peter061112/gag/sdk/httpapi"
)

func testAuthenticator() httpapi.Authenticator {
	return func(r *http.Request) (spi.Principal, error) {
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(auth, "Bearer ") {
			tok := strings.TrimPrefix(auth, "Bearer ")
			switch tok {
			case "tenant-a":
				return spi.Principal{TenantID: "tA", Subject: "alice", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeOIDCJWT}, nil
			case "tenant-b":
				return spi.Principal{TenantID: "tB", Subject: "bob", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeOIDCJWT}, nil
			case "readonly":
				return spi.Principal{TenantID: "tA", Subject: "viewer", Roles: []spi.Role{spi.RoleGlobalReadOnly}, AuthType: spi.AuthTypeOIDCJWT}, nil
			case "shared-tok":
				return spi.Principal{TenantID: "tA", Subject: "share", Roles: []spi.Role{spi.RoleSharedToken}, AuthType: spi.AuthTypeSharedToken}, nil
			case "no-approve":
				return spi.Principal{
					TenantID: "tA", Subject: "limited", Roles: []spi.Role{spi.RoleUser},
					Scopes:   []string{string(httpapi.PermSessionRead), string(httpapi.PermSessionWrite)},
					AuthType: spi.AuthTypeOIDCJWT,
				}, nil
			case "admin":
				return spi.Principal{TenantID: "tA", Subject: "admin", Roles: []spi.Role{spi.RoleGlobalAdmin}, AuthType: spi.AuthTypeOIDCJWT}, nil
			}
		}
		if c, err := r.Cookie("gag_sess"); err == nil && c.Value == "cookie-a" {
			return spi.Principal{TenantID: "tA", Subject: "alice", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeCookie}, nil
		}
		return spi.Principal{}, errors.New("missing credentials")
	}
}

func testCSRFVerifier() httpapi.CSRFVerifier {
	return func(r *http.Request, _ spi.Principal) error {
		if r.Header.Get("X-CSRF-Token") != "valid-csrf" {
			return errors.New("bad csrf")
		}
		return nil
	}
}

func assertSecurityHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	if got := resp.Header.Get("Cache-Control"); got != "private, no-store" {
		t.Errorf("expected Cache-Control=private, no-store, got %q", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("expected X-Content-Type-Options=nosniff, got %q", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("expected X-Frame-Options=DENY, got %q", got)
	}
}

func doReq(t *testing.T, method, url, bearer string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rdr = strings.NewReader(v)
		case []byte:
			rdr = bytes.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(b)
		}
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, url, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assertSecurityHeaders(t, resp)
	return resp, raw
}

// TC-GAG-SDKEXT-001 & 006: <= 10-line embedding, SPA fallback isolation, full REST+SSE+Tools+DAG+Blob+CustomEvent flow.
func TestHTTPAPIEmbeddableMountFullFlowAndSPAIsolation(t *testing.T) {
	reg := telemetry.NewRegistry()
	fsBackend, err := blob.NewLocalFSBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBackend: %v", err)
	}
	bs, err := blob.NewBlobStore(blob.BlobStoreConfig{Backend: fsBackend})
	if err != nil {
		t.Fatalf("NewBlobStore: %v", err)
	}
	mf := gagtest.NewModeFake()
	rt, _ := gagtest.NewRuntime(t,
		gagtest.WithModeFake(mf),
		gagtest.WithRuntimeOptions(
			gag.WithMetricsRegistry(reg),
			gag.WithBlobStore(bs),
		),
	)

	// Host embeds sdk/httpapi in <= 10 lines alongside an SPA "/" fallback!
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>SPA_INDEX</body></html>"))
	})
	h := httpapi.NewHandler(rt,
		httpapi.WithAuthenticator(testAuthenticator()),
		httpapi.WithAuthorizer(httpapi.DefaultRBACAuthorizer()),
		httpapi.WithCSRFVerifier(testCSRFVerifier()),
		httpapi.WithMetricsRegistry(reg),
		httpapi.WithAllowedOrigins("http://127.0.0.1"),
		httpapi.WithRequireWSOrigin(false),
	)
	h.Mount(mux, "/api/v1/agent/") // trailing slash normalized cleanly!

	srv := httptest.NewServer(mux)
	defer srv.Close()
	base := srv.URL + "/api/v1/agent"

	// 1. Verify unmatched subpath under mount prefix returns structured JSON 404 (NEVER SPA HTML!).
	resp, body := doReq(t, http.MethodGet, base+"/does-not-exist", "tenant-a", nil)
	if resp.StatusCode != http.StatusNotFound || string(body) != `{"error":"not_found"}` || strings.Contains(string(body), "SPA_INDEX") {
		t.Fatalf("expected anti-enum JSON 404 without SPA bleed, got status=%d body=%q", resp.StatusCode, body)
	}
	// Verify root SPA still works outside mount prefix.
	spaResp, err := http.Get(srv.URL + "/dashboard")
	if err != nil {
		t.Fatalf("GET SPA: %v", err)
	}
	spaBody, _ := io.ReadAll(spaResp.Body)
	_ = spaResp.Body.Close()
	if !strings.Contains(string(spaBody), "SPA_INDEX") {
		t.Fatalf("expected SPA fallback outside mount prefix, got %q", spaBody)
	}

	// 2. Create session
	resp, body = doReq(t, http.MethodPost, base+"/sessions", "tenant-a", map[string]any{
		"id":    "sess-http-1",
		"title": "HTTP API Session",
		"tags":  []string{"http"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("CreateSession status=%d body=%s", resp.StatusCode, body)
	}

	// List & Get session
	resp, body = doReq(t, http.MethodGet, base+"/sessions?tag=http&limit=10&offset=0", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "sess-http-1") {
		t.Fatalf("ListSessions failed: %d %s", resp.StatusCode, body)
	}
	resp, body = doReq(t, http.MethodGet, base+"/sessions/sess-http-1", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "HTTP API Session") {
		t.Fatalf("GetSession failed: %d %s", resp.StatusCode, body)
	}

	// Update Title, Patch, Share
	resp, _ = doReq(t, http.MethodPut, base+"/sessions/sess-http-1/title", "tenant-a", map[string]any{"title": "Renamed Title", "manual": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SetTitle status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPatch, base+"/sessions/sess-http-1", "tenant-a", map[string]any{"pinned": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PatchSession status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/share", "tenant-a", map[string]any{"visibility": "shared"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ShareSession status=%d", resp.StatusCode)
	}

	// Dynamic Tools Add & Remove
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/tools", "tenant-a", map[string]any{
		"name":        "dyn_tool",
		"description": "dynamic tool",
		"read_only":   true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("AddTools status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodDelete, base+"/sessions/sess-http-1/tools/dyn_tool", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("RemoveTool status=%d", resp.StatusCode)
	}

	// 3. Connect SSE first, then start turn with "subagent" keyword -> receive full live stream!
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, base+"/sessions/sess-http-1/events?stop_on_terminal=1", nil)
	sseReq.Header.Set("Authorization", "Bearer tenant-a")
	sseCh := make(chan string, 1)
	sseReady := make(chan struct{})
	go func() {
		sseResp, sErr := http.DefaultClient.Do(sseReq)
		if sErr != nil {
			sseCh <- "ERR:" + sErr.Error()
			close(sseReady)
			return
		}
		assertSecurityHeaders(t, sseResp)
		close(sseReady)
		b, _ := io.ReadAll(sseResp.Body)
		_ = sseResp.Body.Close()
		sseCh <- string(b)
	}()
	<-sseReady

	resp, body = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/runs", "tenant-a", map[string]any{
		"run_id": "run-http-1",
		"prompt": "please spawn_subagent now",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("StartTurn status=%d body=%s", resp.StatusCode, body)
	}

	sseBody := <-sseCh
	if !strings.Contains(sseBody, "event: run.done") || !strings.Contains(sseBody, "event: subagent.update") {
		t.Fatalf("expected run.done & subagent.update in SSE stream, got:\n%s", sseBody)
	}

	// Get run snapshot via both /runs/{runID} and /sessions/{id}/runs/{runID}
	resp, _ = doReq(t, http.MethodGet, base+"/runs/run-http-1", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /runs/run-http-1 status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodGet, base+"/sessions/sess-http-1/runs/run-http-1", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sessions/{id}/runs/{runID} status=%d", resp.StatusCode)
	}

	// Resources & Subagents endpoints
	resp, _ = doReq(t, http.MethodGet, base+"/sessions/sess-http-1/resources", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET resources status=%d", resp.StatusCode)
	}
	resp, body = doReq(t, http.MethodGet, base+"/sessions/sess-http-1/subagents", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "sub-run-http-1") {
		t.Fatalf("GET subagents failed: %d %s", resp.StatusCode, body)
	}
	resp, _ = doReq(t, http.MethodGet, base+"/sessions/sess-http-1/subagents/sub-run-http-1", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET subagent/{subID} status=%d", resp.StatusCode)
	}

	// Tree, Fork, Switch, Edit, Compact, Export
	resp, body = doReq(t, http.MethodGet, base+"/sessions/sess-http-1/tree", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET tree status=%d", resp.StatusCode)
	}
	var dag gag.SessionDAG
	_ = json.Unmarshal(body, &dag)
	userNodeID := dag.Nodes[0].ID

	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/fork", "tenant-a", map[string]any{
		"entry_id":     userNodeID,
		"branch_label": "http-branch",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST fork status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/switch", "tenant-a", map[string]any{
		"leaf_id": dag.HeadID,
		"summary": "back to head",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST switch status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/compact", "tenant-a", map[string]any{"focus": "keep summary"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST compact status=%d", resp.StatusCode)
	}
	for _, f := range []string{"json", "jsonl", "markdown"} {
		resp, expBody := doReq(t, http.MethodGet, base+"/sessions/sess-http-1/export?format="+f, "tenant-a", nil)
		if resp.StatusCode != http.StatusOK || len(expBody) == 0 {
			t.Fatalf("GET export(%s) failed: %d", f, resp.StatusCode)
		}
	}

	// 4. Interactive approval + steer + follow-up + cancel + ask_user over HTTP
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/runs", "tenant-a", map[string]any{
		"run_id": "run-appr",
		"prompt": "trigger approval",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("StartTurn approval status=%d", resp.StatusCode)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		r2, b2 := doReq(t, http.MethodGet, base+"/runs/run-appr", "tenant-a", nil)
		if r2.StatusCode == http.StatusOK && strings.Contains(string(b2), "waiting_approval") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/steer", "tenant-a", map[string]any{"text": "be careful"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST steer status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/approvals/appr-run-appr", "tenant-a", map[string]any{
		"decision": string(policy.ApprovalAllowOnce),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST approvals status=%d", resp.StatusCode)
	}
	// Wait for run-appr completion
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_, b2 := doReq(t, http.MethodGet, base+"/runs/run-appr", "tenant-a", nil)
		if strings.Contains(string(b2), `"status":"completed"`) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// AskUser over HTTP
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/runs", "tenant-a", map[string]any{
		"run_id": "run-ask",
		"prompt": "trigger ask_user",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("StartTurn ask_user status=%d", resp.StatusCode)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_, b2 := doReq(t, http.MethodGet, base+"/runs/run-ask", "tenant-a", nil)
		if strings.Contains(string(b2), "waiting_user") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/ask-user/ask-run-ask", "tenant-a", map[string]any{
		"answers": map[string][]string{"q1": {"staging"}},
		"text":    "staging",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST ask-user status=%d", resp.StatusCode)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_, b2 := doReq(t, http.MethodGet, base+"/runs/run-ask", "tenant-a", nil)
		if strings.Contains(string(b2), `"status":"completed"`) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Slow-cancel over HTTP + cancel endpoint
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/runs", "tenant-a", map[string]any{
		"run_id": "run-cancel",
		"prompt": "slow-cancel",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("StartTurn slow-cancel status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/cancel", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST cancel status=%d", resp.StatusCode)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_, b2 := doReq(t, http.MethodGet, base+"/runs/run-cancel", "tenant-a", nil)
		if strings.Contains(string(b2), `"status":"cancelled"`) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Blob upload & download
	resp, body = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/blobs?filename=hello.txt", "tenant-a", []byte("blob-payload"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST blob status=%d body=%s", resp.StatusCode, body)
	}
	var blobMeta struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &blobMeta)
	resp, body = doReq(t, http.MethodGet, base+"/blobs/"+blobMeta.ID, "tenant-a", nil)
	if resp.StatusCode != http.StatusOK || string(body) != "blob-payload" || resp.Header.Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("GET blob failed: status=%d body=%q csp=%q", resp.StatusCode, body, resp.Header.Get("Content-Security-Policy"))
	}

	// Custom events over HTTP + Go helper
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/custom-events", "tenant-a", map[string]any{
		"type":    "custom.myhost.widget",
		"payload": map[string]any{"ok": true},
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST custom-events status=%d", resp.StatusCode)
	}

	// Edit & regenerate over HTTP
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/sess-http-1/edit", "tenant-a", map[string]any{
		"entry_id": userNodeID,
		"prompt":   "edited via http",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST edit status=%d", resp.StatusCode)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && rt.ActiveRunCount() > 0 {
		time.Sleep(5 * time.Millisecond)
	}

	// Delete session
	resp, _ = doReq(t, http.MethodDelete, base+"/sessions/sess-http-1", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE session status=%d", resp.StatusCode)
	}

	// Verify Prometheus metrics recorded
	metricsText := reg.GatherText()
	if !strings.Contains(metricsText, "gag_httpapi_requests_total") {
		t.Fatalf("expected gag_httpapi_requests_total in Prometheus output")
	}
}

// TC-GAG-SDKEXT-002: All 5 negative security checks (401 auth, 403 RBAC, 403 Cookie CSRF vs Bearer bypass, cross-tenant byte-identical 404 anti-enum, custom event rejection).
func TestHTTPAPISecurityAuthzCSRFAntiEnumAndCustomEventValidation(t *testing.T) {
	reg := telemetry.NewRegistry()
	mf := gagtest.NewModeFake()
	rt, _ := gagtest.NewRuntime(t, gagtest.WithModeFake(mf), gagtest.WithRuntimeOptions(gag.WithMetricsRegistry(reg)))

	var validatorBlocked bool
	h := httpapi.NewHandler(rt,
		httpapi.WithAuthenticator(testAuthenticator()),
		httpapi.WithAuthorizer(httpapi.DefaultRBACAuthorizer()),
		httpapi.WithCSRFVerifier(testCSRFVerifier()),
		httpapi.WithMountPrefix("/agent"),
		httpapi.WithMetricsRegistry(reg),
		httpapi.WithCustomEventValidator(func(ev events.EventType, _ any) error {
			if ev == "custom.blocked.event" {
				validatorBlocked = true
				return gag.ErrInvalidCustomEvent
			}
			return nil
		}),
	)

	srv := httptest.NewServer(h)
	defer srv.Close()
	base := srv.URL + "/agent"

	// Seed Tenant A session + run + blob (in-memory blob fallback since no BlobStore attached!)
	resp, _ := doReq(t, http.MethodPost, base+"/sessions", "tenant-a", map[string]any{"id": "priv-a", "title": "Private A"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed session failed: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/priv-a/runs", "tenant-a", map[string]any{"run_id": "run-a-1", "prompt": "tool"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("seed run failed: %d", resp.StatusCode)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && rt.ActiveRunCount() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	resp, blobBody := doReq(t, http.MethodPost, base+"/sessions/priv-a/blobs?filename=secret.txt", "tenant-a", []byte("private-bytes"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed mem blob failed: %d %s", resp.StatusCode, blobBody)
	}
	var att gag.AttachmentRef
	_ = json.Unmarshal(blobBody, &att)

	// 1. Missing/invalid auth -> 401 JSON
	resp, body := doReq(t, http.MethodGet, base+"/sessions", "", nil)
	if resp.StatusCode != http.StatusUnauthorized || string(body) != `{"error":"unauthorized"}` {
		t.Fatalf("expected 401 unauthorized, got %d %q", resp.StatusCode, body)
	}

	// 2. RBAC 403 checks:
	// 2a. Read-only account cannot mutate
	resp, _ = doReq(t, http.MethodPost, base+"/sessions", "readonly", map[string]any{"title": "nope"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for readonly POST /sessions, got %d", resp.StatusCode)
	}
	// 2b. Shared token can read but cannot write
	resp, _ = doReq(t, http.MethodGet, base+"/sessions", "shared-tok", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for shared-tok GET /sessions, got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions", "shared-tok", map[string]any{"title": "nope"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for shared-tok POST /sessions, got %d", resp.StatusCode)
	}
	// 2c. Scoped user lacking approval:decide, tool:mutate, share:manage gets 403!
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/priv-a/approvals/req-1", "no-approve", map[string]any{"decision": "allow_once"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 lacking approval:decide, got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/priv-a/tools", "no-approve", map[string]any{"name": "t1"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 lacking tool:mutate, got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/priv-a/share", "no-approve", map[string]any{"visibility": "public"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 lacking share:manage, got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPatch, base+"/sessions/priv-a", "no-approve", map[string]any{"visibility": "public"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 lacking share:manage on PATCH visibility, got %d", resp.StatusCode)
	}

	// 3. Cookie CSRF check vs Bearer bypass
	// 3a. Cookie POST without CSRF header -> 403 csrf_invalid
	cReq, _ := http.NewRequest(http.MethodPost, base+"/sessions", strings.NewReader(`{"title":"cookie"}`))
	cReq.AddCookie(&http.Cookie{Name: "gag_sess", Value: "cookie-a"})
	cResp, err := http.DefaultClient.Do(cReq)
	if err != nil {
		t.Fatalf("cookie POST: %v", err)
	}
	cBody, _ := io.ReadAll(cResp.Body)
	_ = cResp.Body.Close()
	assertSecurityHeaders(t, cResp)
	if cResp.StatusCode != http.StatusForbidden || string(cBody) != `{"error":"csrf_invalid"}` {
		t.Fatalf("expected 403 csrf_invalid for cookie POST without CSRF, got %d %q", cResp.StatusCode, cBody)
	}
	// 3b. Cookie GET (safe method) succeeds without CSRF!
	cGet, _ := http.NewRequest(http.MethodGet, base+"/sessions", nil)
	cGet.AddCookie(&http.Cookie{Name: "gag_sess", Value: "cookie-a"})
	cgResp, err := http.DefaultClient.Do(cGet)
	if err != nil {
		t.Fatalf("cookie GET: %v", err)
	}
	_ = cgResp.Body.Close()
	if cgResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for cookie GET without CSRF, got %d", cgResp.StatusCode)
	}
	// 3c. Cookie POST WITH valid CSRF succeeds!
	cReqOk, _ := http.NewRequest(http.MethodPost, base+"/sessions", strings.NewReader(`{"title":"cookie-ok"}`))
	cReqOk.AddCookie(&http.Cookie{Name: "gag_sess", Value: "cookie-a"})
	cReqOk.Header.Set("X-CSRF-Token", "valid-csrf")
	cRespOk, err := http.DefaultClient.Do(cReqOk)
	if err != nil {
		t.Fatalf("cookie POST valid csrf: %v", err)
	}
	_ = cRespOk.Body.Close()
	if cRespOk.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for cookie POST with valid CSRF, got %d", cRespOk.StatusCode)
	}

	// 4. Cross-tenant anti-enumeration: Tenant B accessing Tenant A's session, run, blob MUST return byte-for-byte identical 404 as non-existent IDs!
	respNonExistSess, bodyNonExistSess := doReq(t, http.MethodGet, base+"/sessions/nonexistent-id", "tenant-b", nil)
	respCrossSess, bodyCrossSess := doReq(t, http.MethodGet, base+"/sessions/priv-a", "tenant-b", nil)
	if respNonExistSess.StatusCode != http.StatusNotFound || respCrossSess.StatusCode != http.StatusNotFound || !bytes.Equal(bodyNonExistSess, bodyCrossSess) {
		t.Fatalf("session anti-enum mismatch: nonexist=(%d,%q) cross=(%d,%q)", respNonExistSess.StatusCode, bodyNonExistSess, respCrossSess.StatusCode, bodyCrossSess)
	}

	respNonExistRun, bodyNonExistRun := doReq(t, http.MethodGet, base+"/runs/nonexistent-run", "tenant-b", nil)
	respCrossRun, bodyCrossRun := doReq(t, http.MethodGet, base+"/runs/run-a-1", "tenant-b", nil)
	if respNonExistRun.StatusCode != http.StatusNotFound || respCrossRun.StatusCode != http.StatusNotFound || !bytes.Equal(bodyNonExistRun, bodyCrossRun) {
		t.Fatalf("run anti-enum mismatch: nonexist=(%d,%q) cross=(%d,%q)", respNonExistRun.StatusCode, bodyNonExistRun, respCrossRun.StatusCode, bodyCrossRun)
	}

	respNonExistBlob, bodyNonExistBlob := doReq(t, http.MethodGet, base+"/blobs/nonexistent-blob", "tenant-b", nil)
	respCrossBlob, bodyCrossBlob := doReq(t, http.MethodGet, base+"/blobs/"+att.BlobID, "tenant-b", nil)
	if respNonExistBlob.StatusCode != http.StatusNotFound || respCrossBlob.StatusCode != http.StatusNotFound || !bytes.Equal(bodyNonExistBlob, bodyCrossBlob) {
		t.Fatalf("blob anti-enum mismatch: nonexist=(%d,%q) cross=(%d,%q)", respNonExistBlob.StatusCode, bodyNonExistBlob, respCrossBlob.StatusCode, bodyCrossBlob)
	}
	// Owner CAN download the in-memory blob!
	respOwnerBlob, bodyOwnerBlob := doReq(t, http.MethodGet, base+"/blobs/"+att.BlobID, "tenant-a", nil)
	if respOwnerBlob.StatusCode != http.StatusOK || string(bodyOwnerBlob) != "private-bytes" {
		t.Fatalf("owner mem blob download failed: %d %q", respOwnerBlob.StatusCode, bodyOwnerBlob)
	}

	// 5. Custom event validation rejects invalid names & canonical hijack attempts!
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/priv-a/custom-events", "tenant-a", map[string]any{"type": "custom.BAD", "payload": map[string]any{}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for custom.BAD, got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/priv-a/custom-events", "tenant-a", map[string]any{"type": "run.done", "payload": map[string]any{}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for canonical hijack run.done, got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/priv-a/custom-events", "tenant-a", map[string]any{"type": "custom.blocked.event", "payload": map[string]any{}})
	if resp.StatusCode != http.StatusBadRequest || !validatorBlocked {
		t.Fatalf("expected custom validator to reject custom.blocked.event, got %d", resp.StatusCode)
	}

	// Package-level httpapi.EmitCustomEvent validation
	ctxA := spi.ContextWithPrincipal(context.Background(), spi.Principal{TenantID: "tA", Subject: "alice", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeOIDCJWT})
	if err := httpapi.EmitCustomEvent(ctxA, nil, "custom.ok.ev", nil); !errors.Is(err, gag.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil runHandle, got %v", err)
	}
	sessA, err := rt.OpenSession(ctxA, "priv-a")
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	rh, err := sessA.StartRun(ctxA, gag.PromptInput{Text: "tool"})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	if err := httpapi.EmitCustomEvent(ctxA, rh, "custom.BAD", nil); !errors.Is(err, gag.ErrInvalidCustomEvent) {
		t.Fatalf("expected ErrInvalidCustomEvent, got %v", err)
	}
	if err := httpapi.EmitCustomEvent(ctxA, rh, "custom.host.notice", map[string]any{"k": 1}); err != nil {
		t.Fatalf("EmitCustomEvent valid failed: %v", err)
	}
	_, _ = rh.Wait(ctxA)

	// Method-not-allowed & bad-JSON coverage
	resp, _ = doReq(t, http.MethodDelete, base+"/sessions", "tenant-a", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE /sessions, got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions", "tenant-a", "{invalid-json")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad json, got %d", resp.StatusCode)
	}

	// Verify authz denied metric incremented!
	if !strings.Contains(reg.GatherText(), "gag_httpapi_authz_denied_total") {
		t.Fatalf("expected gag_httpapi_authz_denied_total counter")
	}
}

func TestHTTPAPIRoutesEdgeCasesWSAndErrors(t *testing.T) {
	reg := telemetry.NewRegistry()
	if m, err := httpapi.RegisterMetrics(nil); err != nil || m != nil {
		t.Fatalf("RegisterMetrics(nil) failed: %v %v", m, err)
	}

	// Nil runtime handler returns 503 + EmitCustomEvent errors
	nilH := httpapi.NewHandler(nil)
	nilH.Mount(nil, "/ignored")
	recNil := httptest.NewRecorder()
	nilH.ServeHTTP(recNil, httptest.NewRequest(http.MethodGet, "/sessions", nil))
	if recNil.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on nil runtime, got %d", recNil.Code)
	}
	if err := nilH.EmitCustomEvent(context.Background(), "s1", "custom.ok.ev", nil); !errors.Is(err, gag.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on nil runtime EmitCustomEvent, got %v", err)
	}

	// Root Mount("") + context-based auth (no WithAuthenticator) + nil CSRFVerifier cookie rejection
	mf := gagtest.NewModeFake().WithSlowCancelInterval(4 * time.Millisecond)
	rt, _ := gagtest.NewRuntime(t, gagtest.WithModeFake(mf), gagtest.WithRuntimeOptions(gag.WithMetricsRegistry(reg)), gagtest.WithoutGoroutineLeakCheck())

	rootMux := http.NewServeMux()
	hNoAuth := httpapi.NewHandler(rt)
	hNoAuth.Mount(rootMux, "")
	ctxReq := httptest.NewRequest(http.MethodGet, "/sessions", nil).WithContext(
		spi.ContextWithPrincipal(context.Background(), spi.Principal{
			TenantID: "tA", Subject: "admin", Roles: []spi.Role{spi.RoleGlobalAdmin}, AuthType: spi.AuthTypeOIDCJWT,
		}),
	)
	recRoot := httptest.NewRecorder()
	rootMux.ServeHTTP(recRoot, ctxReq)
	if recRoot.Code != http.StatusOK {
		t.Fatalf("expected 200 on context-principal admin GET /sessions, got %d", recRoot.Code)
	}
	// Cookie POST with nil CSRFVerifier returns 403 csrf_invalid
	cookieNoCSRF := httptest.NewRequest(http.MethodPost, "/sessions", strings.NewReader(`{}`)).WithContext(
		spi.ContextWithPrincipal(context.Background(), spi.Principal{
			TenantID: "tA", Subject: "alice", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeCookie,
		}),
	)
	recCSRF := httptest.NewRecorder()
	rootMux.ServeHTTP(recCSRF, cookieNoCSRF)
	if recCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cookie POST without CSRFVerifier, got %d", recCSRF.Code)
	}

	// DefaultRBACAuthorizer additional role/scope branches
	rbac := httpapi.DefaultRBACAuthorizer()
	if err := rbac(context.Background(), spi.Principal{}, httpapi.PermSessionRead, httpapi.AuthzResource{}); err == nil {
		t.Fatalf("expected error for invalid principal")
	}
	if err := rbac(context.Background(), spi.Principal{TenantID: "t", Subject: "a", Roles: []spi.Role{spi.RoleGlobalAdmin}, AuthType: spi.AuthTypeOIDCJWT}, httpapi.PermShareManage, httpapi.AuthzResource{}); err != nil {
		t.Fatalf("expected admin allowed, got %v", err)
	}
	if err := rbac(context.Background(), spi.Principal{TenantID: "t", Subject: "w", Roles: []spi.Role{spi.RoleUser}, Scopes: []string{"*"}, AuthType: spi.AuthTypeOIDCJWT}, httpapi.PermToolMutate, httpapi.AuthzResource{}); err != nil {
		t.Fatalf("expected wildcard scope allowed, got %v", err)
	}
	if err := rbac(context.Background(), spi.Principal{TenantID: "t", Subject: "ro", Roles: []spi.Role{spi.RoleGlobalReadOnly}, AuthType: spi.AuthTypeOIDCJWT}, httpapi.PermSessionRead, httpapi.AuthzResource{}); err != nil {
		t.Fatalf("expected readonly read allowed, got %v", err)
	}
	if err := rbac(context.Background(), spi.Principal{TenantID: "t", Subject: "no-role", Roles: []spi.Role{"custom_unknown"}, AuthType: spi.AuthTypeOIDCJWT}, httpapi.PermSessionRead, httpapi.AuthzResource{}); err == nil {
		t.Fatalf("expected unknown role denied")
	}

	// Full handler with auth + all edge routes, errors, modes, cancel subagent, follow-up, WS upgrade!
	h := httpapi.NewHandler(rt,
		httpapi.WithAuthenticator(testAuthenticator()),
		httpapi.WithAuthorizer(httpapi.DefaultRBACAuthorizer()),
		httpapi.WithCSRFVerifier(testCSRFVerifier()),
		httpapi.WithMetricsRegistry(reg),
	)
	mux := http.NewServeMux()
	h.Mount(mux, "/api")
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base := srv.URL + "/api"

	// Create session and test all filter query params on GET /sessions
	resp, _ := doReq(t, http.MethodPost, base+"/sessions", "tenant-a", map[string]any{"id": "edge-s1", "title": "Edge", "tags": []string{"t1"}, "intent": "ops"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create edge-s1: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodGet, base+"/sessions?pinned=false&archived=false&is_public=false&taxonomy=t1&intent=ops&q=Edge&limit=5&offset=0", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list sessions filtered: %d", resp.StatusCode)
	}

	// Method-not-allowed (405) & unmatched subpaths (404) matrix
	checks := []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "", http.StatusNotFound},
		{http.MethodPut, "/sessions/edge-s1", http.StatusMethodNotAllowed},
		{http.MethodGet, "/sessions/edge-s1/title", http.StatusMethodNotAllowed},
		{http.MethodPut, "/sessions/edge-s1/title/extra", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/share", http.StatusMethodNotAllowed},
		{http.MethodPost, "/sessions/edge-s1/share/extra", http.StatusNotFound},
		{http.MethodPost, "/sessions/edge-s1/tree", http.StatusMethodNotAllowed},
		{http.MethodGet, "/sessions/edge-s1/tree/extra", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/fork", http.StatusMethodNotAllowed},
		{http.MethodPost, "/sessions/edge-s1/fork/extra", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/switch", http.StatusMethodNotAllowed},
		{http.MethodPost, "/sessions/edge-s1/switch/extra", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/edit", http.StatusMethodNotAllowed},
		{http.MethodPost, "/sessions/edge-s1/edit/extra", http.StatusNotFound},
		{http.MethodPost, "/sessions/edge-s1/resources", http.StatusMethodNotAllowed},
		{http.MethodGet, "/sessions/edge-s1/resources/extra", http.StatusNotFound},
		{http.MethodPost, "/sessions/edge-s1/subagents/x/y/z", http.StatusNotFound},
		{http.MethodDelete, "/sessions/edge-s1/runs/r1", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/steer", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/follow-up", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/cancel", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/approvals/r1", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/ask-user/r1", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/tools", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/compact", http.StatusNotFound},
		{http.MethodPost, "/sessions/edge-s1/export", http.StatusNotFound},
		{http.MethodPost, "/sessions/edge-s1/events", http.StatusNotFound},
		{http.MethodPost, "/sessions/edge-s1/ws", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/blobs", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/custom-events", http.StatusNotFound},
		{http.MethodGet, "/sessions/edge-s1/unknown-sub", http.StatusNotFound},
		{http.MethodPost, "/runs/r1", http.StatusNotFound},
		{http.MethodPost, "/blobs/b1", http.StatusNotFound},
	}
	for _, tc := range checks {
		r, _ := doReq(t, tc.method, base+tc.path, "tenant-a", nil)
		if r.StatusCode != tc.want {
			t.Errorf("%s %s: want %d got %d", tc.method, tc.path, tc.want, r.StatusCode)
		}
	}

	// Bad JSON (400) & missing session/resource (404) across handlers
	badJSONPaths := []struct {
		method string
		path   string
	}{
		{http.MethodPatch, "/sessions/edge-s1"},
		{http.MethodPut, "/sessions/edge-s1/title"},
		{http.MethodPost, "/sessions/edge-s1/share"},
		{http.MethodPost, "/sessions/edge-s1/fork"},
		{http.MethodPost, "/sessions/edge-s1/switch"},
		{http.MethodPost, "/sessions/edge-s1/edit"},
		{http.MethodPost, "/sessions/edge-s1/runs"},
		{http.MethodPost, "/sessions/edge-s1/steer"},
		{http.MethodPost, "/sessions/edge-s1/follow-up"},
		{http.MethodPost, "/sessions/edge-s1/approvals/r1"},
		{http.MethodPost, "/sessions/edge-s1/ask-user/r1"},
		{http.MethodPost, "/sessions/edge-s1/tools"},
		{http.MethodPost, "/sessions/edge-s1/compact"},
		{http.MethodPost, "/sessions/edge-s1/custom-events"},
	}
	for _, bp := range badJSONPaths {
		r, _ := doReq(t, bp.method, base+bp.path, "tenant-a", "{bad")
		if r.StatusCode != http.StatusBadRequest {
			t.Errorf("bad json %s %s: want 400 got %d", bp.method, bp.path, r.StatusCode)
		}
	}

	// Missing session 404 across endpoints
	missingPaths := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPatch, "/sessions/no-such", map[string]any{"pinned": true}},
		{http.MethodDelete, "/sessions/no-such", nil},
		{http.MethodPut, "/sessions/no-such/title", map[string]any{"title": "X"}},
		{http.MethodPost, "/sessions/no-such/share", map[string]any{"is_public": true}},
		{http.MethodGet, "/sessions/no-such/tree", nil},
		{http.MethodPost, "/sessions/no-such/fork", map[string]any{"entry_id": "e1"}},
		{http.MethodPost, "/sessions/no-such/switch", map[string]any{"entry_id": "e1"}},
		{http.MethodPost, "/sessions/no-such/edit", map[string]any{"entry_id": "e1", "prompt": "p"}},
		{http.MethodGet, "/sessions/no-such/resources", nil},
		{http.MethodGet, "/sessions/no-such/subagents", nil},
		{http.MethodGet, "/sessions/no-such/subagents/s1", nil},
		{http.MethodPost, "/sessions/no-such/subagents/s1/cancel", nil},
		{http.MethodPost, "/sessions/no-such/runs", map[string]any{"prompt": "hi"}},
		{http.MethodGet, "/sessions/no-such/runs/r1", nil},
		{http.MethodPost, "/sessions/no-such/steer", map[string]any{"message": "m"}},
		{http.MethodPost, "/sessions/no-such/follow-up", map[string]any{"message": "m"}},
		{http.MethodPost, "/sessions/no-such/cancel", nil},
		{http.MethodPost, "/sessions/no-such/approvals/a1", map[string]any{}},
		{http.MethodPost, "/sessions/no-such/ask-user/a1", map[string]any{"text": "hi"}},
		{http.MethodPost, "/sessions/no-such/tools", map[string]any{"name": "t1"}},
		{http.MethodDelete, "/sessions/no-such/tools/t1", nil},
		{http.MethodPost, "/sessions/no-such/compact", map[string]any{}},
		{http.MethodGet, "/sessions/no-such/export", nil},
		{http.MethodGet, "/sessions/no-such/events", nil},
		{http.MethodGet, "/sessions/no-such/ws", nil},
		{http.MethodPost, "/sessions/no-such/blobs", []byte("x")},
	}
	for _, mp := range missingPaths {
		r, _ := doReq(t, mp.method, base+mp.path, "tenant-a", mp.body)
		if r.StatusCode != http.StatusNotFound {
			t.Errorf("missing %s %s: want 404 got %d", mp.method, mp.path, r.StatusCode)
		}
	}

	// Edge cases on existing session:
	// - steer with no active run -> 404
	// - cancel with no active run -> 200 cancelled=false
	// - follow-up standalone + via /runs mode="follow_up" + mode="steer"
	// - subagent unknown get/cancel -> 404
	// - add tool invalid name -> 400
	// - archived session -> 409 Conflict
	// - HEAD /blobs/{id}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/steer", "tenant-a", map[string]any{"message": "no active"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("steer with no active run: want 404 got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/runs", "tenant-a", map[string]any{"mode": "steer", "prompt": "no active"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("runs mode=steer with no active run: want 404 got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/cancel", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cancel with no active run: want 200 got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/follow-up", "tenant-a", map[string]any{"message": "queued msg"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST follow-up: want 202 got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/runs", "tenant-a", map[string]any{"mode": "follow_up", "prompt": "queued via runs"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST runs mode=follow_up: want 202 got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodGet, base+"/sessions/edge-s1/subagents/missing", "tenant-a", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("get missing subagent: want 404 got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/subagents/missing/cancel", "tenant-a", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cancel missing subagent: want 404 got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/tools", "tenant-a", map[string]any{"name": ""})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("add invalid tool: want 400 got %d", resp.StatusCode)
	}

	// Start a subagent turn, then cancel subagent + fork derived session + HEAD blob
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/runs", "tenant-a", map[string]any{"run_id": "r-sub", "prompt": "spawn_subagent"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start subagent run: %d", resp.StatusCode)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && rt.ActiveRunCount() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/subagents/sub-r-sub/cancel", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cancel known subagent: want 200 got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodGet, base+"/sessions/edge-s1/runs/nonexistent", "tenant-a", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("get missing session run: want 404 got %d", resp.StatusCode)
	}

	// Upload blob with default filename & HEAD download
	reqUp, _ := http.NewRequest(http.MethodPost, base+"/sessions/edge-s1/blobs", bytes.NewReader([]byte("head-test")))
	reqUp.Header.Set("Authorization", "Bearer tenant-a")
	respUp, err := http.DefaultClient.Do(reqUp)
	if err != nil {
		t.Fatalf("upload blob default: %v", err)
	}
	upBody, _ := io.ReadAll(respUp.Body)
	_ = respUp.Body.Close()
	var att gag.AttachmentRef
	_ = json.Unmarshal(upBody, &att)
	resp, _ = doReq(t, http.MethodHead, base+"/blobs/"+att.BlobID, "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD blob: want 200 got %d", resp.StatusCode)
	}

	// Real RFC 6455 WebSocket upgrade over raw TCP to exercise handleWS + secHeaderWriter.Hijack()!
	conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	wsReq := "GET /api/sessions/edge-s1/ws?snapshot=1&after_seq=1&stop_on_terminal=1 HTTP/1.1\r\n" +
		"Host: " + srv.Listener.Addr().String() + "\r\n" +
		"Authorization: Bearer tenant-a\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	if _, err := conn.Write([]byte(wsReq)); err != nil {
		t.Fatalf("write ws upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 Switching Protocols on /ws, got %q err=%v", statusLine, err)
	}

	// Fork derived session & archived 409 Conflict
	_, treeBody := doReq(t, http.MethodGet, base+"/sessions/edge-s1/tree", "tenant-a", nil)
	var dag gag.SessionDAG
	_ = json.Unmarshal(treeBody, &dag)
	if len(dag.Nodes) > 0 {
		resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/fork", "tenant-a", map[string]any{
			"entry_id":       dag.Nodes[0].ID,
			"create_session": true,
			"new_session_id": "edge-s1-derived",
			"new_title":      "Derived Edge",
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("fork derived: want 200 got %d", resp.StatusCode)
		}
	}
	resp, _ = doReq(t, http.MethodPatch, base+"/sessions/edge-s1", "tenant-a", map[string]any{"archived": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("archive edge-s1: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/runs", "tenant-a", map[string]any{"prompt": "blocked"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on archived session StartRun, got %d", resp.StatusCode)
	}

	// Cover handler error branches on archived/invalid inputs (409/400/404)
	errChecks := []struct {
		method string
		path   string
		body   any
		want   int
	}{
		{http.MethodPatch, "/sessions/edge-s1", map[string]any{"visibility": "invalid_vis"}, http.StatusBadRequest},
		{http.MethodPut, "/sessions/edge-s1/title", map[string]any{"title": "   "}, http.StatusBadRequest},
		{http.MethodPost, "/sessions/edge-s1/share", map[string]any{"visibility": "invalid_vis"}, http.StatusBadRequest},
		{http.MethodPost, "/sessions/edge-s1/fork", map[string]any{"entry_id": "bad"}, http.StatusConflict},
		{http.MethodPost, "/sessions/edge-s1/switch", map[string]any{"leaf_id": "bad"}, http.StatusConflict},
		{http.MethodPost, "/sessions/edge-s1/edit", map[string]any{"entry_id": "bad", "prompt": "p"}, http.StatusConflict},
		{http.MethodPost, "/sessions/edge-s1/follow-up", map[string]any{"text": "hi"}, http.StatusConflict},
		{http.MethodPost, "/sessions/edge-s1/runs", map[string]any{"mode": "follow_up", "prompt": "hi"}, http.StatusConflict},
		{http.MethodPost, "/sessions/edge-s1/approvals/unknown-req", map[string]any{}, http.StatusNotFound},
		{http.MethodPost, "/sessions/edge-s1/ask-user/unknown-req", map[string]any{"text": "a"}, http.StatusNotFound},
		{http.MethodPost, "/sessions/edge-s1/tools", map[string]any{"name": "t_arch"}, http.StatusConflict},
		{http.MethodDelete, "/sessions/edge-s1/tools/t_arch", nil, http.StatusConflict},
		{http.MethodPost, "/sessions/edge-s1/compact", map[string]any{}, http.StatusConflict},
		{http.MethodGet, "/sessions/edge-s1/export?format=xml", nil, http.StatusBadRequest},
		{http.MethodPost, "/sessions/edge-s1/custom-events", map[string]any{"type": "bad.type", "payload": nil}, http.StatusBadRequest},
	}
	for _, ec := range errChecks {
		r, _ := doReq(t, ec.method, base+ec.path, "tenant-a", ec.body)
		if r.StatusCode != ec.want {
			t.Errorf("errCheck %s %s: want %d got %d", ec.method, ec.path, ec.want, r.StatusCode)
		}
	}

	// Unarchive + live active run: test mode=steer valid & empty, steer empty, SSE/WS with ?run_id=<active>, GET /sessions/{id} with active_run
	resp, _ = doReq(t, http.MethodPatch, base+"/sessions/edge-s1", "tenant-a", map[string]any{"archived": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unarchive: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/runs", "tenant-a", map[string]any{"run_id": "r-active-edge", "prompt": "slow-cancel"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start slow-cancel: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodGet, base+"/sessions/edge-s1", "tenant-a", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get session with active run: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/runs", "tenant-a", map[string]any{"mode": "steer", "prompt": "redirect"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("runs mode=steer valid: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/runs", "tenant-a", map[string]any{"mode": "steer", "prompt": "   "})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("runs mode=steer empty: want 400 got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/steer", "tenant-a", map[string]any{"text": "   "})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("steer empty: want 400 got %d", resp.StatusCode)
	}

	// Hit SSE & WS with ?run_id=r-active-edge then cancel so they return cleanly!
	sseCtx2, sseCancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer sseCancel2()
	sseReq2, _ := http.NewRequestWithContext(sseCtx2, http.MethodGet, base+"/sessions/edge-s1/events?run_id=r-active-edge&snapshot=1&stop_on_terminal=1", nil)
	sseReq2.Header.Set("Authorization", "Bearer tenant-a")
	sseDone := make(chan struct{})
	go func() {
		defer close(sseDone)
		if r2, err := http.DefaultClient.Do(sseReq2); err == nil {
			_, _ = io.ReadAll(r2.Body)
			_ = r2.Body.Close()
		}
	}()
	time.Sleep(15 * time.Millisecond)
	_, _ = doReq(t, http.MethodPost, base+"/sessions/edge-s1/cancel", "tenant-a", nil)
	<-sseDone

	// BlobStore missing blob returns anti-enum 404
	fsB, err := blob.NewLocalFSBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBackend: %v", err)
	}
	bs2, err := blob.NewBlobStore(blob.BlobStoreConfig{Backend: fsB})
	if err != nil {
		t.Fatalf("NewBlobStore: %v", err)
	}
	rtBS, _ := gagtest.NewRuntime(t, gagtest.WithRuntimeOptions(gag.WithBlobStore(bs2)), gagtest.WithoutGoroutineLeakCheck())
	hBS := httpapi.NewHandler(rtBS, httpapi.WithAuthenticator(testAuthenticator()))
	srvBS := httptest.NewServer(hBS)
	defer srvBS.Close()
	resp, _ = doReq(t, http.MethodGet, srvBS.URL+"/blobs/missing-blob-id", "tenant-a", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for missing blob in BlobStore, got %d", resp.StatusCode)
	}

	// Duplicate RegisterMetrics returns error cleanly
	dupReg := telemetry.NewRegistry()
	if _, err := httpapi.RegisterMetrics(dupReg); err != nil {
		t.Fatalf("first RegisterMetrics: %v", err)
	}
	if _, err := httpapi.RegisterMetrics(dupReg); err == nil {
		t.Fatalf("expected duplicate RegisterMetrics error")
	}

	// Requests against a shut-down runtime cover internal error mapping (500)
	_ = rtBS.Shutdown(context.Background())
	resp, _ = doReq(t, http.MethodGet, srvBS.URL+"/sessions", "tenant-a", nil)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on closed runtime list, got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodPost, srvBS.URL+"/sessions", "tenant-a", map[string]any{"title": "after-close"})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on closed runtime create, got %d", resp.StatusCode)
	}
	resp, _ = doReq(t, http.MethodDelete, srvBS.URL+"/sessions/s1", "tenant-a", nil)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on closed runtime delete, got %d", resp.StatusCode)
	}
}
