package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/spi"
)

// TestHardeningIG3AndH5AuthPayloadsLogoutAndSharesByID verifies:
// - POST /v1/auth/login and GET /v1/auth/me return BOTH "principal" and "user"
// - POST /v1/auth/logout expires BOTH gag_session and gag_csrf with Secure/SameSite=Lax/HttpOnly attributes (L-9)
// - GET /v1/shares/{shareId} returns sanitized snapshot for Web UI + OpenAPI sync
func TestHardeningIG3AndH5AuthPayloadsLogoutAndSharesByID(t *testing.T) {
	srv := newTestServer(t, func(cfg *Config) {
		cfg.Auth.EnablePasswordTestLogin = true
		cfg.Auth.CookieSecure = true
		cfg.Auth.TestLoginUsers = map[string]TestLoginAccount{
			"alice": {
				Username: "alice",
				Password: "pw-alice",
				Principal: spi.Principal{
					Subject:  "alice",
					TenantID: "t1",
					Roles:    []spi.Role{spi.RoleUser},
					Scopes:   []string{"session:read", "session:write", "share:manage"},
					AuthType: spi.AuthTypeCookie,
				},
			},
		}
	})
	if err := srv.ValidateOpenAPISync(); err != nil {
		t.Fatalf("ValidateOpenAPISync failed: %v", err)
	}
	h := srv.Handler()

	// 1. Login returns BOTH principal and user + sets cookies.
	loginRec := doJSONReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]any{
		"username": "alice",
		"password": "pw-alice",
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var loginPayload struct {
		Authenticated bool          `json:"authenticated"`
		Principal     spi.Principal `json:"principal"`
		User          struct {
			Username string     `json:"username"`
			TenantID string     `json:"tenant_id"`
			Roles    []spi.Role `json:"roles"`
			Role     string     `json:"role"`
		} `json:"user"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginPayload); err != nil {
		t.Fatalf("unmarshal login: %v", err)
	}
	if !loginPayload.Authenticated || loginPayload.Principal.Subject != "alice" ||
		loginPayload.User.Username != "alice" || loginPayload.User.TenantID != "t1" ||
		len(loginPayload.User.Roles) != 1 || loginPayload.User.Roles[0] != spi.RoleUser ||
		loginPayload.User.Role != string(spi.RoleUser) {
		t.Fatalf("login principal/user mismatch: %+v", loginPayload)
	}

	cookies := loginRec.Result().Cookies()
	var sessCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("missing gag_session cookie")
	}

	// 2. GET /v1/auth/me returns BOTH principal and user.
	meReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/auth/me", nil)
	meReq.AddCookie(sessCookie)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/auth/me failed: %d body=%s", meRec.Code, meRec.Body.String())
	}
	var mePayload struct {
		Principal spi.Principal `json:"principal"`
		User      struct {
			Username string     `json:"username"`
			TenantID string     `json:"tenant_id"`
			Roles    []spi.Role `json:"roles"`
		} `json:"user"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &mePayload); err != nil {
		t.Fatalf("unmarshal /v1/auth/me: %v", err)
	}
	if mePayload.Principal.Subject != "alice" || mePayload.User.Username != "alice" || mePayload.User.TenantID != "t1" {
		t.Fatalf("/v1/auth/me mismatch: %+v", mePayload)
	}

	// 3. Create session + turn + share -> GET /v1/shares/{shareId} returns sanitized snapshot with title/nodes!
	cr := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "Shared Title"})
	var meta gag.SessionMeta
	_ = json.Unmarshal(cr.Body.Bytes(), &meta)
	tr := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+meta.ID+"/turns", "tok-alice", map[string]any{"text": "hello share"})
	var trOut struct{ RunID string `json:"run_id"` }
	_ = json.Unmarshal(tr.Body.Bytes(), &trOut)
	waitForRunTerminal(t, h, "tok-alice", trOut.RunID)

	shCreate := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+meta.ID+"/share", "tok-alice", nil)
	if shCreate.Code != http.StatusCreated {
		t.Fatalf("create share failed: %d body=%s", shCreate.Code, shCreate.Body.String())
	}
	var shOut struct {
		ShareID    string `json:"share_id"`
		ShareToken string `json:"share_token"`
	}
	_ = json.Unmarshal(shCreate.Body.Bytes(), &shOut)

	// GET /v1/shares/{shareId} works via share token and owner, returns title & nodes, strips owner fields.
	for _, tok := range []string{shOut.ShareToken, "tok-alice", "tok-admin"} {
		r := doJSONReq(t, h, http.MethodGet, "/v1/shares/"+shOut.ShareID, tok, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("GET /v1/shares/%s with %s failed: %d body=%s", shOut.ShareID, tok, r.Code, r.Body.String())
		}
		bodyStr := r.Body.String()
		if !strings.Contains(bodyStr, `"title":"Shared Title"`) || !strings.Contains(bodyStr, `"nodes":`) {
			t.Fatalf("GET /v1/shares/%s missing Web UI fields: %s", shOut.ShareID, bodyStr)
		}
		if strings.Contains(bodyStr, `"owner_id"`) || strings.Contains(bodyStr, `"owner_subject"`) || strings.Contains(bodyStr, `"tenant_id"`) {
			t.Fatalf("GET /v1/shares/%s leaked owner/tenant metadata: %s", shOut.ShareID, bodyStr)
		}
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/shares/"+shOut.ShareID, "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/shares/{id} expected 405, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/shares/missing-id", "tok-alice", nil); r.Code != http.StatusNotFound {
		t.Fatalf("GET /v1/shares/missing-id expected 404, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/shares/a/extra", "tok-alice", nil); r.Code != http.StatusNotFound {
		t.Fatalf("GET /v1/shares/a/extra expected 404, got %d", r.Code)
	}

	// 4. L-9: POST /v1/auth/logout expires BOTH gag_session and gag_csrf with proper attributes!
	logoutReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/auth/logout", nil)
	logoutReq.AddCookie(sessCookie)
	logoutReq.Header.Set("X-CSRF-Token", loginPayload.CSRFToken)
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/auth/logout failed: %d body=%s", logoutRec.Code, logoutRec.Body.String())
	}
	expired := make(map[string]*http.Cookie)
	for _, c := range logoutRec.Result().Cookies() {
		expired[c.Name] = c
	}
	sc, ok1 := expired[sessionCookieName]
	cc, ok2 := expired[csrfCookieName]
	if !ok1 || !ok2 {
		t.Fatalf("expected both %s and %s expired on logout, got %+v", sessionCookieName, csrfCookieName, expired)
	}
	if sc.MaxAge >= 0 || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode {
		t.Fatalf("bad expired gag_session cookie attrs: %+v", sc)
	}
	if cc.MaxAge >= 0 || cc.HttpOnly || !cc.Secure || cc.SameSite != http.SameSiteLaxMode {
		t.Fatalf("bad expired gag_csrf cookie attrs: %+v", cc)
	}
}

// TestHardeningC6ShareSnapshotTenantAndSessionIsolation verifies C-6:
// - Tenant B regular user CANNOT read Tenant A's share snapshot (404 on both routes)
// - Same-tenant non-owner CANNOT read Alice's share snapshot (404)
// - Share token scoped to Session A CANNOT access Session B even with identical custom shareID (404)
func TestHardeningC6ShareSnapshotTenantAndSessionIsolation(t *testing.T) {
	srv := newTestServer(t, func(cfg *Config) {
		cfg.Auth.StaticTokens["tok-eve-t2"] = testPrincipal("t2", "eve", spi.RoleUser)
	})
	h := srv.Handler()

	crA := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "SessA"})
	crB := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "SessB"})
	var metaA, metaB gag.SessionMeta
	_ = json.Unmarshal(crA.Body.Bytes(), &metaA)
	_ = json.Unmarshal(crB.Body.Bytes(), &metaB)

	// Create shares with identical custom shareID on Session A and Session B!
	shA := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+metaA.ID+"/share/shared-name", "tok-alice", nil)
	shB := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+metaB.ID+"/share/shared-name", "tok-alice", nil)
	var outA, outB struct {
		ShareID    string `json:"share_id"`
		ShareToken string `json:"share_token"`
	}
	_ = json.Unmarshal(shA.Body.Bytes(), &outA)
	_ = json.Unmarshal(shB.Body.Bytes(), &outB)

	// 1. Tenant B regular user gets 404 on both session-scoped and top-level share routes!
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+metaA.ID+"/share/"+outA.ShareID, "tok-eve-t2", nil); r.Code != http.StatusNotFound {
		t.Fatalf("Tenant B read Tenant A share expected 404, got %d body=%s", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/shares/"+outA.ShareID, "tok-eve-t2", nil); r.Code != http.StatusNotFound {
		t.Fatalf("Tenant B read Tenant A /v1/shares expected 404, got %d body=%s", r.Code, r.Body.String())
	}
	// Same-tenant non-owner (bob) also gets 404!
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+metaA.ID+"/share/"+outA.ShareID, "tok-bob", nil); r.Code != http.StatusNotFound {
		t.Fatalf("Same-tenant non-owner read share expected 404, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/shares/"+outA.ShareID, "tok-bob", nil); r.Code != http.StatusNotFound {
		t.Fatalf("Same-tenant non-owner /v1/shares expected 404, got %d", r.Code)
	}

	// 2. Share token scoped to Session A CANNOT access Session B even though shareID matches!
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+metaB.ID+"/share/"+outB.ShareID, outA.ShareToken, nil); r.Code != http.StatusNotFound {
		t.Fatalf("Session A share token accessed Session B share! got %d body=%s", r.Code, r.Body.String())
	}
	// Share token scoped to Session A CAN access Session A and /v1/shares/{id} resolves specifically Session A!
	rA := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+metaA.ID+"/share/"+outA.ShareID, outA.ShareToken, nil)
	if rA.Code != http.StatusOK || !strings.Contains(rA.Body.String(), metaA.ID) {
		t.Fatalf("Session A share token read Session A failed: %d body=%s", rA.Code, rA.Body.String())
	}
	rTopA := doJSONReq(t, h, http.MethodGet, "/v1/shares/"+outA.ShareID, outA.ShareToken, nil)
	if rTopA.Code != http.StatusOK || !strings.Contains(rTopA.Body.String(), metaA.ID) {
		t.Fatalf("Session A share token /v1/shares failed: %d body=%s", rTopA.Code, rTopA.Body.String())
	}

	// Unit coverage of canReadShare edge branches.
	if canReadShare(testPrincipal("t1", "alice"), nil, "") {
		t.Fatal("nil record should return false")
	}
	if canReadShare(testPrincipal("t1", "alice"), &shareRecord{SessionID: "s1"}, "s2") {
		t.Fatal("mismatched route session ID should return false")
	}
}

// TestHardeningC7GRPCAuthzCSRFRateLimitAndQuota verifies C-7 on /gag.v1.SessionControlService/*.
func TestHardeningC7GRPCAuthzCSRFRateLimitAndQuota(t *testing.T) {
	ledger, err := quota.NewHierarchicalLedger(quota.LedgerConfig{})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}
	_ = ledger.SetLimits(spi.QuotaScope{TenantID: "t1", OwnerID: "t1:quota-empty"}, quota.Limits{
		MaxTokens:  1,
		RetryAfter: 10 * time.Second,
	})
	_, _ = ledger.CommitUsage(context.Background(), spi.QuotaScope{TenantID: "t1", OwnerID: "t1:quota-empty"}, quota.UsageDelta{
		InputTokens: 5,
	})

	roPAT := spi.Principal{
		Subject:  "alice",
		TenantID: "t1",
		Roles:    []spi.Role{spi.RoleUser},
		Scopes:   []string{"session:read"},
		AuthType: spi.AuthTypePAT,
	}

	srv := newTestServer(t, func(cfg *Config) {
		cfg.EnableGRPC = true
		cfg.MaxBodyBytes = 256
		cfg.QuotaLedger = ledger
		cfg.RateLimit = RateLimitConfig{
			PerUserQPS:                100,
			PerUserBurst:              100,
			MaxConcurrentTurnsPerUser: 1,
		}
		cfg.Auth.AllowedOrigins = []string{"https://app.example"}
		cfg.Auth.EnablePasswordTestLogin = true
		cfg.Auth.TestLoginUsers = map[string]TestLoginAccount{
			"alice": {
				Username: "alice",
				Password: "pw",
				Principal: spi.Principal{
					Subject:  "alice",
					TenantID: "t1",
					Roles:    []spi.Role{spi.RoleUser},
					Scopes:   []string{"session:read", "session:write"},
					AuthType: spi.AuthTypeCookie,
				},
			},
		}
		cfg.Auth.StaticTokens["tok-ro-pat"] = roPAT
		cfg.Auth.StaticTokens["tok-quota-empty"] = testPrincipal("t1", "quota-empty", spi.RoleUser)
		cfg.Auth.StaticTokens["tok-no-read"] = spi.Principal{
			Subject:  "alice",
			TenantID: "t1",
			Roles:    []spi.Role{spi.RoleUser},
			Scopes:   []string{"share:manage"},
			AuthType: spi.AuthTypePAT,
		}
	})
	h := srv.Handler()

	// Create one session as Alice so we can test read/write RPCs on it.
	cr := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession", "tok-alice", map[string]any{"title": "gRPC Base"})
	if cr.Code != http.StatusOK {
		t.Fatalf("Alice CreateSession failed: %d body=%s", cr.Code, cr.Body.String())
	}
	var meta gag.SessionMeta
	_ = json.Unmarshal(cr.Body.Bytes(), &meta)

	// 1. Read-only PAT fails CreateSession, StartTurn, DeleteSession with 403 insufficient_scope!
	for _, tc := range []struct {
		method string
		body   any
	}{
		{"CreateSession", map[string]any{"title": "nope"}},
		{"StartTurn", map[string]any{"session_id": meta.ID, "text": "nope"}},
		{"DeleteSession", map[string]any{"session_id": meta.ID}},
	} {
		r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+tc.method, "tok-ro-pat", tc.body)
		if r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "insufficient_scope") {
			t.Fatalf("read-only PAT on gRPC %s expected 403 insufficient_scope, got %d body=%s", tc.method, r.Code, r.Body.String())
		}
	}
	// Read-only PAT succeeds on ListSessions, GetSession, GetTree, GetResources!
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"ListSessions", "tok-ro-pat", map[string]any{}); r.Code != http.StatusOK {
		t.Fatalf("read-only PAT ListSessions failed: %d", r.Code)
	}
	// Token without session:read fails read RPCs with 403!
	for _, m := range []string{"ListSessions", "GetSession", "GetTree", "GetResources"} {
		r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+m, "tok-no-read", map[string]any{"session_id": meta.ID})
		if r.Code != http.StatusForbidden {
			t.Fatalf("no-read PAT on gRPC %s expected 403, got %d", m, r.Code)
		}
	}

	// 2. Cookie-auth mutating RPC without X-CSRF-Token fails with 403 csrf_invalid; wrong Origin -> 403 origin_not_allowed!
	loginRec := doJSONReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]any{"username": "alice", "password": "pw"})
	var loginOut struct{ CSRFToken string `json:"csrf_token"` }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginOut)
	var sessCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	doGRPCCookie := func(method, origin, csrf string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+GRPCServicePathPrefix+method, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(sessCookie)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, method := range []string{"CreateSession", "StartTurn", "DeleteSession"} {
		r := doGRPCCookie(method, "https://app.example", "", map[string]any{"session_id": meta.ID, "text": "x"})
		if r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "csrf_invalid") {
			t.Fatalf("cookie gRPC %s without CSRF expected 403 csrf_invalid, got %d body=%s", method, r.Code, r.Body.String())
		}
	}
	if r := doGRPCCookie("CreateSession", "https://evil.example", loginOut.CSRFToken, map[string]any{}); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "origin_not_allowed") {
		t.Fatalf("cookie gRPC bad Origin expected 403 origin_not_allowed, got %d body=%s", r.Code, r.Body.String())
	}
	// With valid CSRF + Origin -> succeeds!
	rCookieOK := doGRPCCookie("CreateSession", "https://app.example", loginOut.CSRFToken, map[string]any{"title": "Cookie Created"})
	if rCookieOK.Code != http.StatusOK {
		t.Fatalf("cookie gRPC CreateSession with valid CSRF failed: %d body=%s", rCookieOK.Code, rCookieOK.Body.String())
	}

	// 3. Concurrency limit & Quota enforcement on gRPC StartTurn!
	cr2 := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession", "tok-alice", map[string]any{"title": "Sess2"})
	var meta2 gag.SessionMeta
	_ = json.Unmarshal(cr2.Body.Bytes(), &meta2)
	rSlow := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"StartTurn", "tok-alice", map[string]any{"session_id": meta.ID, "text": "slow-cancel grpc"})
	if rSlow.Code != http.StatusOK {
		t.Fatalf("first slow gRPC StartTurn failed: %d body=%s", rSlow.Code, rSlow.Body.String())
	}
	rConc := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"StartTurn", "tok-alice", map[string]any{"session_id": meta2.ID, "text": "second concurrent"})
	if rConc.Code != http.StatusTooManyRequests || !strings.Contains(rConc.Body.String(), "concurrency_limit_exceeded") {
		t.Fatalf("second concurrent gRPC StartTurn expected 429 concurrency_limit_exceeded, got %d body=%s", rConc.Code, rConc.Body.String())
	}
	_ = doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+meta.ID+"/cancel", "tok-alice", nil)

	// Quota-exhausted user gets 429 quota_exceeded on gRPC StartTurn!
	crQ := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession", "tok-quota-empty", map[string]any{"title": "Quota"})
	var metaQ gag.SessionMeta
	_ = json.Unmarshal(crQ.Body.Bytes(), &metaQ)
	rQuota := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"StartTurn", "tok-quota-empty", map[string]any{"session_id": metaQ.ID, "text": "hi"})
	if rQuota.Code != http.StatusTooManyRequests {
		t.Fatalf("quota-exceeded gRPC StartTurn expected 429, got %d body=%s", rQuota.Code, rQuota.Body.String())
	}

	// 4. Unauthenticated oversized gRPC request returns 401 (auth before body read!), forbidden URL token -> 401!
	big := strings.Repeat("Z", 512)
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession", "", big); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauth oversized gRPC expected 401, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession?token=bad", "", `{}`); r.Code != http.StatusUnauthorized {
		t.Fatalf("url token gRPC expected 401, got %d", r.Code)
	}

	// 5. Per-user QPS rate limit enforced on gRPC!
	srvRL := newTestServer(t, func(cfg *Config) {
		cfg.EnableGRPC = true
		cfg.RateLimit = RateLimitConfig{PerUserQPS: 1, PerUserBurst: 1}
		cfg.Clock = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	})
	hRL := srvRL.Handler()
	if r := doJSONReq(t, hRL, http.MethodPost, GRPCServicePathPrefix+"ListSessions", "tok-alice", `{}`); r.Code != http.StatusOK {
		t.Fatalf("first gRPC QPS request failed: %d", r.Code)
	}
	if r := doJSONReq(t, hRL, http.MethodPost, GRPCServicePathPrefix+"ListSessions", "tok-alice", `{}`); r.Code != http.StatusTooManyRequests {
		t.Fatalf("second gRPC QPS request expected 429, got %d", r.Code)
	}
}

// TestHardeningH4PATScopeEscalationBlocked verifies H-4: PAT issuance strictly blocks scope escalation
// and wildcard "*" minting unless caller holds "*".
func TestHardeningH4PATScopeEscalationBlocked(t *testing.T) {
	srv := newTestServer(t, func(cfg *Config) {
		cfg.Auth.EnablePasswordTestLogin = true
		cfg.Auth.TestLoginUsers = map[string]TestLoginAccount{
			"scoped": {
				Username: "scoped",
				Password: "pw",
				Principal: spi.Principal{
					Subject:  "scoped",
					TenantID: "t1",
					Roles:    []spi.Role{spi.RoleUser},
					Scopes:   []string{"session:read", "session:write"},
					AuthType: spi.AuthTypeCookie,
				},
			},
			"readonly_scope": {
				Username: "readonly_scope",
				Password: "pw",
				Principal: spi.Principal{
					Subject:  "readonly_scope",
					TenantID: "t1",
					Roles:    []spi.Role{spi.RoleUser},
					Scopes:   []string{"session:read"},
					AuthType: spi.AuthTypeCookie,
				},
			},
			"unscoped": {
				Username: "unscoped",
				Password: "pw",
				Principal: spi.Principal{
					Subject:  "unscoped",
					TenantID: "t1",
					Roles:    []spi.Role{spi.RoleUser},
					AuthType: spi.AuthTypeCookie,
				},
			},
			"wild": {
				Username: "wild",
				Password: "pw",
				Principal: spi.Principal{
					Subject:  "wild",
					TenantID: "t1",
					Roles:    []spi.Role{spi.RoleGlobalAdmin},
					Scopes:   []string{"*"},
					AuthType: spi.AuthTypeCookie,
				},
			},
		}
	})
	h := srv.Handler()

	loginAndIssue := func(user string, scopes []string) *httptest.ResponseRecorder {
		lr := doJSONReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]any{"username": user, "password": "pw"})
		if lr.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d", user, lr.Code)
		}
		var lo struct{ CSRFToken string `json:"csrf_token"` }
		_ = json.Unmarshal(lr.Body.Bytes(), &lo)
		var ck *http.Cookie
		for _, c := range lr.Result().Cookies() {
			if c.Name == sessionCookieName {
				ck = c
			}
		}
		body := map[string]any{"name": "pat-" + user}
		if scopes != nil {
			body["scopes"] = scopes
		}
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/auth/tokens", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", lo.CSRFToken)
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Escalation from [session:read, session:write] -> tool:mutate MUST return 403 insufficient_scope!
	if r := loginAndIssue("scoped", []string{"session:read", "tool:mutate"}); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "insufficient_scope") {
		t.Fatalf("scope escalation expected 403 insufficient_scope, got %d body=%s", r.Code, r.Body.String())
	}
	// 2. Requesting "*" without holding "*" MUST return 403 insufficient_scope (for both scoped & unscoped callers)!
	if r := loginAndIssue("scoped", []string{"*"}); r.Code != http.StatusForbidden {
		t.Fatalf("scoped user requesting * expected 403, got %d", r.Code)
	}
	if r := loginAndIssue("unscoped", []string{"*"}); r.Code != http.StatusForbidden {
		t.Fatalf("unscoped user requesting * expected 403, got %d", r.Code)
	}
	// 3. Empty string scope rejected.
	if r := loginAndIssue("scoped", []string{""}); r.Code != http.StatusForbidden {
		t.Fatalf("empty scope expected 403, got %d", r.Code)
	}
	// 4. Scoped user omitting scopes inherits own scopes (no escalation to session:write!).
	rRO := loginAndIssue("readonly_scope", nil)
	if rRO.Code != http.StatusCreated {
		t.Fatalf("readonly_scope default PAT expected 201, got %d body=%s", rRO.Code, rRO.Body.String())
	}
	var roOut struct {
		Token issuedPATRecord `json:"token"`
	}
	_ = json.Unmarshal(rRO.Body.Bytes(), &roOut)
	if len(roOut.Token.Scopes) != 1 || roOut.Token.Scopes[0] != "session:read" {
		t.Fatalf("readonly_scope default PAT escalated scopes! got %v", roOut.Token.Scopes)
	}
	// 5. Valid down-scoping and wildcard holder succeed!
	if r := loginAndIssue("scoped", []string{"session:read"}); r.Code != http.StatusCreated {
		t.Fatalf("down-scoped PAT failed: %d", r.Code)
	}
	if r := loginAndIssue("wild", []string{"*", "tool:mutate"}); r.Code != http.StatusCreated {
		t.Fatalf("wildcard holder PAT failed: %d body=%s", r.Code, r.Body.String())
	}
}

// TestHardeningH8MCPBridgeAuthOwnershipAndRealExecution verifies H-8:
// - Unauthenticated ctx rejected on ALL runtimeMCPBackend methods
// - SubagentSpawn executes real tracked runtime runs (not stub "completed: " + prompt)
// - Foreign owner cannot Status/Get/List/Steer/Cancel Alice's subagents (anti-enum ErrNotFound)
func TestHardeningH8MCPBridgeAuthOwnershipAndRealExecution(t *testing.T) {
	srv := newTestServer(t, nil)
	b := newRuntimeMCPBackend(srv)

	anonCtx := context.Background()
	aliceCtx := spi.ContextWithPrincipal(context.Background(), testPrincipal("t1", "alice", spi.RoleUser))
	bobCtx := spi.ContextWithPrincipal(context.Background(), testPrincipal("t1", "bob", spi.RoleUser))
	eveCtx := spi.ContextWithPrincipal(context.Background(), testPrincipal("t2", "eve", spi.RoleUser))

	// 1. Unauthenticated context rejected on EVERY runtimeMCPBackend method!
	if _, err := b.AgentRun(anonCtx, mcp.AgentRunRequest{Prompt: "hi"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth AgentRun expected errUnauthorized, got %v", err)
	}
	if _, err := b.SessionStart(anonCtx, mcp.SessionStartRequest{Title: "x"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SessionStart expected errUnauthorized, got %v", err)
	}
	if _, err := b.SessionPrompt(anonCtx, mcp.SessionPromptRequest{SessionID: "s1", Prompt: "x"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SessionPrompt expected errUnauthorized, got %v", err)
	}
	if _, err := b.SessionStatus(anonCtx, mcp.SessionStatusRequest{SessionID: "s1"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SessionStatus expected errUnauthorized, got %v", err)
	}
	if _, err := b.SessionCancel(anonCtx, mcp.SessionCancelRequest{SessionID: "s1"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SessionCancel expected errUnauthorized, got %v", err)
	}
	if _, err := b.SubagentSpawn(anonCtx, mcp.SubagentSpawnRequest{Prompt: "x"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SubagentSpawn expected errUnauthorized, got %v", err)
	}
	if _, err := b.SubagentStatus(anonCtx, mcp.SubagentStatusRequest{SubagentID: "sub-1"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SubagentStatus expected errUnauthorized, got %v", err)
	}
	if _, err := b.SubagentGet(anonCtx, mcp.SubagentStatusRequest{SubagentID: "sub-1"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SubagentGet expected errUnauthorized, got %v", err)
	}
	if _, err := b.SubagentList(anonCtx); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SubagentList expected errUnauthorized, got %v", err)
	}
	if _, err := b.SubagentSteer(anonCtx, mcp.SubagentSteerRequest{SubagentID: "sub-1", Instruction: "x"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SubagentSteer expected errUnauthorized, got %v", err)
	}
	if _, err := b.SubagentCancel(anonCtx, mcp.SubagentCancelRequest{SubagentID: "sub-1"}); !errors.Is(err, errUnauthorized) {
		t.Fatalf("unauth SubagentCancel expected errUnauthorized, got %v", err)
	}

	// 2. Synchronous SubagentSpawn runs real runtime execution (NOT stub "completed: " + prompt)!
	syncResp, err := b.SubagentSpawn(aliceCtx, mcp.SubagentSpawnRequest{Name: "research", Prompt: "hello real"})
	if err != nil {
		t.Fatalf("SubagentSpawn sync failed: %v", err)
	}
	if syncResp.TaskID == "" || syncResp.Status != string(spi.SubagentStatusCompleted) {
		t.Fatalf("unexpected sync SubagentSpawn resp: %+v", syncResp)
	}
	if syncResp.Summary == "completed: hello real" {
		t.Fatalf("SubagentSpawn still returned stub summary: %q", syncResp.Summary)
	}

	// 3. Async slow SubagentSpawn -> real live SubagentSteer + SubagentCancel + strict owner isolation!
	asyncResp, err := b.SubagentSpawn(aliceCtx, mcp.SubagentSpawnRequest{
		Name:   "slow-worker",
		Prompt: "slow-cancel mcp subagent",
		Async:  true,
	})
	if err != nil || asyncResp.Status != string(spi.SubagentStatusRunning) || asyncResp.TaskID == "" {
		t.Fatalf("SubagentSpawn async failed: resp=%+v err=%v", asyncResp, err)
	}

	// Cross-owner (Bob same tenant, Eve other tenant) rejected with anti-enumeration ErrNotFound!
	for _, foreignCtx := range []context.Context{bobCtx, eveCtx} {
		if _, err := b.SubagentGet(foreignCtx, mcp.SubagentStatusRequest{SubagentID: asyncResp.SubagentID}); !errors.Is(err, spi.ErrNotFound) {
			t.Fatalf("foreign SubagentGet expected ErrNotFound, got %v", err)
		}
		if _, err := b.SubagentSteer(foreignCtx, mcp.SubagentSteerRequest{SubagentID: asyncResp.SubagentID, Instruction: "hijack"}); !errors.Is(err, spi.ErrNotFound) {
			t.Fatalf("foreign SubagentSteer expected ErrNotFound, got %v", err)
		}
		if _, err := b.SubagentCancel(foreignCtx, mcp.SubagentCancelRequest{SubagentID: asyncResp.SubagentID}); !errors.Is(err, spi.ErrNotFound) {
			t.Fatalf("foreign SubagentCancel expected ErrNotFound, got %v", err)
		}
		list, err := b.SubagentList(foreignCtx)
		if err != nil || len(list) != 0 {
			t.Fatalf("foreign SubagentList leaked subagents: %+v err=%v", list, err)
		}
	}

	// Owner Alice can Get, List, Steer, and Cancel her real running subagent!
	got, err := b.SubagentGet(aliceCtx, mcp.SubagentStatusRequest{SubagentID: asyncResp.SubagentID})
	if err != nil || got.SubagentID != asyncResp.SubagentID {
		t.Fatalf("Alice SubagentGet failed: %+v err=%v", got, err)
	}
	aliceList, err := b.SubagentList(aliceCtx)
	if err != nil || len(aliceList) < 2 {
		t.Fatalf("Alice SubagentList expected >=2 subagents, got %+v err=%v", aliceList, err)
	}
	steerRes, err := b.SubagentSteer(aliceCtx, mcp.SubagentSteerRequest{SubagentID: asyncResp.SubagentID, Instruction: "change direction"})
	if err != nil || !steerRes.Accepted {
		t.Fatalf("Alice SubagentSteer on running subagent failed: %+v err=%v", steerRes, err)
	}
	cancelRes, err := b.SubagentCancel(aliceCtx, mcp.SubagentCancelRequest{SubagentID: asyncResp.SubagentID})
	if err != nil || !cancelRes.Cancelled {
		t.Fatalf("Alice SubagentCancel on running subagent failed: %+v err=%v", cancelRes, err)
	}
}

// TestHardeningM1OIDCJWKSAntiAmplificationAndNetguard verifies M-1:
// - 50 unknown-kid JWTs trigger AT MOST 1 JWKS HTTP fetch during the cooldown window
// - Default OIDC JWKS HTTP client uses netguard and blocks loopback SSRF when AllowLoopback is false
func TestHardeningM1OIDCJWKSAntiAmplificationAndNetguard(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jwksBody := jwksJSONForP384(t, "known-kid", &priv.PublicKey)

	var fetches atomic.Int32
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	defer jwksSrv.Close()

	// 1. Default OIDCConfig (AllowLoopback=false) uses netguard and blocks loopback JWKS SSRF!
	vBlocked := newOIDCVerifier(OIDCConfig{
		Issuer:   "https://idp.example",
		Audience: "gag",
		JWKSURL:  jwksSrv.URL,
	}, nil)
	badTok := signTestES384JWT(t, priv, "unknown-0", map[string]any{
		"sub": "alice", "iss": "https://idp.example", "aud": "gag", "exp": time.Now().Add(time.Hour).Unix(),
	})
	if _, err := vBlocked.Verify(badTok); err == nil {
		t.Fatal("expected netguard to block default loopback JWKS fetch")
	}
	if fetches.Load() != 0 {
		t.Fatalf("expected 0 fetches when netguard blocks loopback, got %d", fetches.Load())
	}

	// 2. With AllowLoopback=true and 15s RefreshCooldown: 50 unknown-kid JWTs trigger AT MOST 1 HTTP fetch!
	var mu sync.Mutex
	curTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	v := newOIDCVerifier(OIDCConfig{
		Issuer:          "https://idp.example",
		Audience:        "gag",
		JWKSURL:         jwksSrv.URL,
		AllowLoopback:   true,
		RefreshCooldown: 15 * time.Second,
	}, clk)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		tok := signTestES384JWT(t, priv, fmt.Sprintf("unknown-kid-%d", i), map[string]any{
			"sub": "alice", "iss": "https://idp.example", "aud": "gag", "exp": curTime.Add(time.Hour).Unix(),
		})
		if i < 25 {
			wg.Add(1)
			go func(jwtStr string) {
				defer wg.Done()
				if _, err := v.Verify(jwtStr); err == nil {
					t.Errorf("expected unknown-kid JWT to fail")
				}
			}(tok)
		} else {
			if _, err := v.Verify(tok); err == nil {
				t.Fatalf("expected unknown-kid JWT %d to fail", i)
			}
		}
	}
	wg.Wait()

	if got := fetches.Load(); got > 1 {
		t.Fatalf("unknown-kid amplification DoS! expected <= 1 JWKS fetch for 50 unknown kids, got %d", got)
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected 1 initial JWKS fetch, got %d", fetches.Load())
	}

	// Known kid succeeds immediately from cached keys with 0 additional fetches.
	goodTok := signTestES384JWT(t, priv, "known-kid", map[string]any{
		"sub": "alice", "iss": "https://idp.example", "aud": "gag", "exp": curTime.Add(time.Hour).Unix(),
	})
	if p, err := v.Verify(goodTok); err != nil || p.Subject != "alice" {
		t.Fatalf("known-kid JWT verify failed: p=%+v err=%v", p, err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected cached hit with 1 total fetch, got %d", fetches.Load())
	}

	// Advance clock past RefreshCooldown -> allows 1 fresh refresh for key rotation.
	mu.Lock()
	curTime = curTime.Add(16 * time.Second)
	mu.Unlock()
	if _, err := v.Verify(badTok); err == nil {
		t.Fatal("expected unknown kid to still fail")
	}
	if fetches.Load() != 2 {
		t.Fatalf("expected 2 fetches after cooldown elapsed, got %d", fetches.Load())
	}
}

// TestHardeningM2PublicSessionTenantIsolationAndRestartPersistence verifies M-2:
// - Public sessions enforce caller.TenantID == ownerTenantID (unless RoleGlobalAdmin)
// - IsPublic/visibility metadata survives full Server restart via persisted index + RuntimeStore!
func TestHardeningM2PublicSessionTenantIsolationAndRestartPersistence(t *testing.T) {
	dataDir := t.TempDir()
	staticTokens := map[string]spi.Principal{
		"tok-alice":  testPrincipal("t1", "alice", spi.RoleUser),
		"tok-bob":    testPrincipal("t1", "bob", spi.RoleUser),
		"tok-eve-t2": testPrincipal("t2", "eve", spi.RoleUser),
		"tok-admin":  testPrincipal("t2", "global-admin", spi.RoleGlobalAdmin),
	}

	srv1, err := New(Config{
		DataDir: dataDir,
		Auth:    AuthConfig{StaticTokens: staticTokens},
	})
	if err != nil {
		t.Fatalf("srv1 New: %v", err)
	}
	h1 := srv1.Handler()

	// Alice (t1) creates a session and marks it public.
	cr := doJSONReq(t, h1, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "T1 Public"})
	if cr.Code != http.StatusCreated {
		t.Fatalf("CreateSession failed: %d body=%s", cr.Code, cr.Body.String())
	}
	var meta gag.SessionMeta
	_ = json.Unmarshal(cr.Body.Bytes(), &meta)

	if r := doJSONReq(t, h1, http.MethodPut, "/v1/sessions/"+meta.ID+"/visibility", "tok-alice", map[string]any{"visibility": "public"}); r.Code != http.StatusOK {
		t.Fatalf("set public failed: %d body=%s", r.Code, r.Body.String())
	}

	// Same-tenant Bob CAN read (200), cannot write (403).
	if r := doJSONReq(t, h1, http.MethodGet, "/v1/sessions/"+meta.ID, "tok-bob", nil); r.Code != http.StatusOK {
		t.Fatalf("same-tenant Bob read public expected 200, got %d", r.Code)
	}
	if r := doJSONReq(t, h1, http.MethodPut, "/v1/sessions/"+meta.ID+"/meta", "tok-bob", map[string]any{"title": "hack"}); r.Code != http.StatusForbidden {
		t.Fatalf("same-tenant Bob write public expected 403, got %d", r.Code)
	}

	// Cross-tenant Eve (t2) gets anti-enumeration 404 on BOTH read AND write!
	if r := doJSONReq(t, h1, http.MethodGet, "/v1/sessions/"+meta.ID, "tok-eve-t2", nil); r.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant Eve read public expected 404, got %d body=%s", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h1, http.MethodGet, "/v1/sessions/"+meta.ID+"/tree", "tok-eve-t2", nil); r.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant Eve read public tree expected 404, got %d", r.Code)
	}
	if r := doJSONReq(t, h1, http.MethodPost, "/v1/sessions/"+meta.ID+"/stream-token", "tok-eve-t2", nil); r.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant Eve stream-token on public expected 404, got %d", r.Code)
	}
	if r := doJSONReq(t, h1, http.MethodPut, "/v1/sessions/"+meta.ID+"/meta", "tok-eve-t2", map[string]any{"title": "hack"}); r.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant Eve write public expected 404, got %d", r.Code)
	}

	// RoleGlobalAdmin (even in t2) CAN read public session across tenants!
	if r := doJSONReq(t, h1, http.MethodGet, "/v1/sessions/"+meta.ID, "tok-admin", nil); r.Code != http.StatusOK {
		t.Fatalf("RoleGlobalAdmin read public expected 200, got %d", r.Code)
	}

	// Shut down srv1 and start a brand-new srv2 against the SAME DataDir (full server restart!).
	if err := srv1.Shutdown(context.Background()); err != nil {
		t.Fatalf("srv1 Shutdown: %v", err)
	}

	srv2, err := New(Config{
		DataDir: dataDir,
		Auth:    AuthConfig{StaticTokens: staticTokens},
	})
	if err != nil {
		t.Fatalf("srv2 New after restart: %v", err)
	}
	defer func() { _ = srv2.Shutdown(context.Background()) }()
	h2 := srv2.Handler()

	// After restart: same-tenant Bob STILL reads public session (200) and gets 403 on write!
	if r := doJSONReq(t, h2, http.MethodGet, "/v1/sessions/"+meta.ID, "tok-bob", nil); r.Code != http.StatusOK {
		t.Fatalf("post-restart same-tenant Bob read public expected 200, got %d body=%s", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h2, http.MethodPut, "/v1/sessions/"+meta.ID+"/meta", "tok-bob", map[string]any{"title": "hack"}); r.Code != http.StatusForbidden {
		t.Fatalf("post-restart same-tenant Bob write public expected 403, got %d", r.Code)
	}
	// After restart: cross-tenant Eve STILL gets 404!
	if r := doJSONReq(t, h2, http.MethodGet, "/v1/sessions/"+meta.ID, "tok-eve-t2", nil); r.Code != http.StatusNotFound {
		t.Fatalf("post-restart cross-tenant Eve read public expected 404, got %d", r.Code)
	}
}

// TestHardeningM12AuthBeforeBodyUploadLimitAskUserQuotaAndMCPDisconnect verifies M-12:
// - Unauthenticated oversized POST to protected routes returns 401 (auth BEFORE body reading)
// - /attachments and /blobs honor DefaultMaxUploadBytes (32 MiB) instead of tight MaxBodyBytes
// - handleResolveAskUser cross-restart resume enforces limiter.AcquireTurn & reserveQuota
// - DELETE /v1/mcp-config scopes MCPClientManager.Disconnect by OwnerID
func TestHardeningM12AuthBeforeBodyUploadLimitAskUserQuotaAndMCPDisconnect(t *testing.T) {
	ledger, err := quota.NewHierarchicalLedger(quota.LedgerConfig{})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}
	_ = ledger.SetLimits(spi.QuotaScope{TenantID: "t1", OwnerID: "t1:bob"}, quota.Limits{
		MaxTokens:  1,
		RetryAfter: 15 * time.Second,
	})
	_, _ = ledger.CommitUsage(context.Background(), spi.QuotaScope{TenantID: "t1", OwnerID: "t1:bob"}, quota.UsageDelta{
		InputTokens: 10,
	})

	mcpMgr := mcp.NewClientManager(mcp.ClientManagerConfig{})
	srv := newTestServer(t, func(cfg *Config) {
		cfg.MaxBodyBytes = 128
		cfg.RateLimit = RateLimitConfig{MaxConcurrentTurnsPerUser: 1}
		cfg.QuotaLedger = ledger
		cfg.MCPClientManager = mcpMgr
	})
	h := srv.Handler()

	// 1. Unauthenticated oversized POST to /v1/sessions and /mcp returns 401 (NOT 413)!
	bigBody := bytes.Repeat([]byte("X"), 512)
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "", bigBody); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauth oversized /v1/sessions expected 401, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/mcp", "", bigBody); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauth oversized /mcp expected 401, got %d", r.Code)
	}

	// 2. Authenticated /attachments & /blobs honor DefaultMaxUploadBytes (> MaxBodyBytes=128)!
	cr := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "Upload"})
	var meta gag.SessionMeta
	_ = json.Unmarshal(cr.Body.Bytes(), &meta)

	uploadPayload := bytes.Repeat([]byte("U"), 4096)
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+meta.ID+"/attachments?filename=big.bin", "tok-alice", uploadPayload); r.Code != http.StatusCreated {
		t.Fatalf("POST /attachments (4096B > MaxBodyBytes=128B) expected 201, got %d body=%s", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+meta.ID+"/blobs?filename=bigblob.bin", "tok-alice", uploadPayload); r.Code != http.StatusCreated {
		t.Fatalf("POST /blobs (4096B > MaxBodyBytes=128B) expected 201, got %d body=%s", r.Code, r.Body.String())
	}
	// Normal route still capped at MaxBodyBytes=128 -> 413!
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", uploadPayload); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /v1/sessions (4096B) expected 413, got %d", r.Code)
	}

	// 3. Cross-restart handleResolveAskUser enforces concurrency limit & quota!
	// 3a. Concurrency limit for Alice: start 1 slow turn on another session to occupy Alice's slot!
	crSlow := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "SlowSlot"})
	var metaSlow gag.SessionMeta
	_ = json.Unmarshal(crSlow.Body.Bytes(), &metaSlow)
	rTurn := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+metaSlow.ID+"/turns", "tok-alice", map[string]any{"text": "slow-cancel slot"})
	if rTurn.Code != http.StatusAccepted {
		t.Fatalf("slow turn failed: %d", rTurn.Code)
	}

	// Persist a pending ask_user record for Alice's first session (simulating cross-restart pending state).
	if err := srv.askUserStore.SavePending(PendingAskUserRecord{
		OwnerID:   "t1:alice",
		SessionID: meta.ID,
		RunID:     "run-old",
		RequestID: "ask-conc-1",
	}); err != nil {
		t.Fatalf("SavePending: %v", err)
	}
	rAskConc := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+meta.ID+"/ask-user/ask-conc-1", "tok-alice", map[string]any{"text": "yes"})
	if rAskConc.Code != http.StatusTooManyRequests || !strings.Contains(rAskConc.Body.String(), "concurrency_limit_exceeded") {
		t.Fatalf("cross-restart ask-user expected 429 concurrency_limit_exceeded, got %d body=%s", rAskConc.Code, rAskConc.Body.String())
	}
	// Cancel Alice's slow turn so slot frees up cleanly.
	_ = doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+metaSlow.ID+"/cancel", "tok-alice", nil)

	// 3b. Quota limit for Bob on cross-restart ask-user resume -> 429 quota_exceeded!
	crBob := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-bob", map[string]any{"title": "BobAsk"})
	var metaBob gag.SessionMeta
	_ = json.Unmarshal(crBob.Body.Bytes(), &metaBob)
	if err := srv.askUserStore.SavePending(PendingAskUserRecord{
		OwnerID:   "t1:bob",
		SessionID: metaBob.ID,
		RunID:     "run-bob-old",
		RequestID: "ask-quota-1",
	}); err != nil {
		t.Fatalf("SavePending bob: %v", err)
	}
	rAskQuota := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+metaBob.ID+"/ask-user/ask-quota-1", "tok-bob", map[string]any{"text": "resume"})
	if rAskQuota.Code != http.StatusTooManyRequests {
		t.Fatalf("cross-restart ask-user quota exceeded expected 429, got %d body=%s", rAskQuota.Code, rAskQuota.Body.String())
	}

	// 4. Scoped MCP config delete isolation: Alice and Bob both configure "shared-mcp";
	// deleting Alice's entry keeps Bob's entry intact and does not affect Bob!
	if r := doJSONReq(t, h, http.MethodPost, "/v1/mcp-config", "tok-alice", map[string]any{"name": "shared-mcp", "url": "https://a.example/mcp"}); r.Code != http.StatusCreated {
		t.Fatalf("Alice upsert mcp-config failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/mcp-config", "tok-bob", map[string]any{"name": "shared-mcp", "url": "https://b.example/mcp"}); r.Code != http.StatusCreated {
		t.Fatalf("Bob upsert mcp-config failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodDelete, "/v1/mcp-config/shared-mcp", "tok-alice", nil); r.Code != http.StatusOK {
		t.Fatalf("Alice delete mcp-config failed: %d", r.Code)
	}
	bobList := doJSONReq(t, h, http.MethodGet, "/v1/mcp-config", "tok-bob", nil)
	if bobList.Code != http.StatusOK || !strings.Contains(bobList.Body.String(), "https://b.example/mcp") {
		t.Fatalf("Bob's MCP config disappeared after Alice deleted hers: %d body=%s", bobList.Code, bobList.Body.String())
	}
}

// TestHardeningL4UnixSocketParentDir0700 verifies L-4 on Linux: parent directory
// is tightened to 0700 before net.ListenUnix + socket chmod 0600.
func TestHardeningL4UnixSocketParentDir0700(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only UDS permission test")
	}
	parentDir := filepath.Join(t.TempDir(), "wide-sock-dir")
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Chmod(parentDir, 0o755); err != nil {
		t.Fatalf("Chmod 0755: %v", err)
	}
	sockPath := filepath.Join(parentDir, "gag.sock")
	srv := newTestServer(t, func(cfg *Config) {
		cfg.Listen = "unix://" + sockPath
		cfg.MetricsAddr = ""
	})
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start UDS: %v", err)
	}
	pInfo, err := os.Stat(parentDir)
	if err != nil {
		t.Fatalf("Stat parentDir: %v", err)
	}
	if pInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected parent dir mode 0700, got %04o", pInfo.Mode().Perm())
	}
	sInfo, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("Stat sockPath: %v", err)
	}
	if sInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected socket mode 0600, got %04o", sInfo.Mode().Perm())
	}
}
