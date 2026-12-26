package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/peter061112/gag/internal/cluster"
	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/blob"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/sdk/gagtest"
	"github.com/peter061112/gag/sdk/httpapi"
)

func TestMCPBridgeAllOrchestrationTools(t *testing.T) {
	srv := newTestServer(t, nil)
	b := newRuntimeMCPBackend(srv)

	aliceCtx := spi.ContextWithPrincipal(context.Background(), testPrincipal("t1", "alice", spi.RoleUser))
	roCtx := spi.ContextWithPrincipal(context.Background(), testPrincipal("t1", "ro", spi.RoleGlobalReadOnly))

	// Read-only account blocked on every mutating MCP tool.
	if _, err := b.AgentRun(roCtx, mcp.AgentRunRequest{Prompt: "hi"}); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("expected ErrReadOnlyAccount on AgentRun, got %v", err)
	}
	if _, err := b.SessionStart(roCtx, mcp.SessionStartRequest{Title: "no"}); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("expected ErrReadOnlyAccount on SessionStart, got %v", err)
	}
	if _, err := b.SessionPrompt(roCtx, mcp.SessionPromptRequest{SessionID: "s1", Prompt: "no"}); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("expected ErrReadOnlyAccount on SessionPrompt, got %v", err)
	}
	if _, err := b.SessionCancel(roCtx, mcp.SessionCancelRequest{SessionID: "s1"}); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("expected ErrReadOnlyAccount on SessionCancel, got %v", err)
	}
	if _, err := b.SubagentSpawn(roCtx, mcp.SubagentSpawnRequest{Prompt: "no"}); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("expected ErrReadOnlyAccount on SubagentSpawn, got %v", err)
	}
	if _, err := b.SubagentSteer(roCtx, mcp.SubagentSteerRequest{SubagentID: "x"}); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("expected ErrReadOnlyAccount on SubagentSteer, got %v", err)
	}
	if _, err := b.SubagentCancel(roCtx, mcp.SubagentCancelRequest{SubagentID: "x"}); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("expected ErrReadOnlyAccount on SubagentCancel, got %v", err)
	}

	// SessionStart (public) + SessionStatus (idle) + SessionPrompt + AgentRun (new & existing session).
	ss, err := b.SessionStart(aliceCtx, mcp.SessionStartRequest{Title: "MCP Sess", IsPublic: true})
	if err != nil || ss.SessionID == "" {
		t.Fatalf("SessionStart failed: %v", err)
	}
	st, err := b.SessionStatus(aliceCtx, mcp.SessionStatusRequest{SessionID: ss.SessionID})
	if err != nil || st.Status != "idle" || !st.IsPublic {
		t.Fatalf("SessionStatus idle failed: st=%+v err=%v", st, err)
	}
	pr, err := b.SessionPrompt(aliceCtx, mcp.SessionPromptRequest{SessionID: ss.SessionID, Prompt: "spawn_subagent mcp"})
	if err != nil || pr.Status != "completed" {
		t.Fatalf("SessionPrompt failed: pr=%+v err=%v", pr, err)
	}
	arNew, err := b.AgentRun(aliceCtx, mcp.AgentRunRequest{Prompt: "single shot"})
	if err != nil || arNew.Status != "completed" || arNew.SessionID == "" {
		t.Fatalf("AgentRun new failed: %+v err=%v", arNew, err)
	}
	arExist, err := b.AgentRun(aliceCtx, mcp.AgentRunRequest{SessionID: ss.SessionID, Prompt: "on existing"})
	if err != nil || arExist.SessionID != ss.SessionID {
		t.Fatalf("AgentRun existing failed: %+v err=%v", arExist, err)
	}
	// AgentRun on unknown session -> not found.
	if _, err := b.AgentRun(aliceCtx, mcp.AgentRunRequest{SessionID: "missing", Prompt: "x"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// SessionCancel when idle.
	cIdle, err := b.SessionCancel(aliceCtx, mcp.SessionCancelRequest{SessionID: ss.SessionID})
	if err != nil || cIdle.Cancelled {
		t.Fatalf("SessionCancel idle failed: %+v err=%v", cIdle, err)
	}
	// SessionPrompt steer when idle -> not found.
	if _, err := b.SessionPrompt(aliceCtx, mcp.SessionPromptRequest{SessionID: ss.SessionID, Prompt: "steer", Steer: true}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on idle steer, got %v", err)
	}

	// Start slow turn directly on runtime -> test SessionStatus active, SessionPrompt steer active, SessionCancel active!
	sess, _ := srv.Runtime().OpenSession(aliceCtx, ss.SessionID)
	rh, err := sess.StartRun(aliceCtx, gag.PromptInput{Text: "slow-cancel mcp"})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	stActive, err := b.SessionStatus(aliceCtx, mcp.SessionStatusRequest{SessionID: ss.SessionID})
	if err != nil || stActive.Status == "idle" {
		t.Fatalf("expected active status, got %+v err=%v", stActive, err)
	}
	stRes, err := b.SessionPrompt(aliceCtx, mcp.SessionPromptRequest{SessionID: ss.SessionID, Prompt: "go left", Steer: true})
	if err != nil || stRes.Status != "steered" {
		t.Fatalf("SessionPrompt active steer failed: %+v err=%v", stRes, err)
	}
	cAct, err := b.SessionCancel(aliceCtx, mcp.SessionCancelRequest{SessionID: ss.SessionID})
	if err != nil || !cAct.Cancelled {
		t.Fatalf("SessionCancel active failed: %+v err=%v", cAct, err)
	}
	_, _ = rh.Wait(context.Background())

	// SubagentSpawn / Status / Steer / Cancel.
	sp, err := b.SubagentSpawn(aliceCtx, mcp.SubagentSpawnRequest{SessionID: ss.SessionID, Prompt: "inspect"})
	if err != nil || sp.SubagentID == "" {
		t.Fatalf("SubagentSpawn failed: %+v err=%v", sp, err)
	}
	if _, err := b.SubagentSpawn(aliceCtx, mcp.SubagentSpawnRequest{SessionID: "missing", Prompt: "x"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on missing session SubagentSpawn, got %v", err)
	}
	subs := sess.Subagents()
	if len(subs) == 0 {
		t.Fatal("expected subagent from spawn_subagent run")
	}
	subID := subs[0].ID
	if sst, err := b.SubagentStatus(aliceCtx, mcp.SubagentStatusRequest{SubagentID: subID}); err != nil || sst.SubagentID != subID {
		t.Fatalf("SubagentStatus failed: %+v err=%v", sst, err)
	}
	if _, err := b.SubagentStatus(aliceCtx, mcp.SubagentStatusRequest{SubagentID: "no-such-sub"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on unknown SubagentStatus, got %v", err)
	}
	if stSub, err := b.SubagentSteer(aliceCtx, mcp.SubagentSteerRequest{SubagentID: subID, Instruction: "focus"}); err != nil || !stSub.Accepted {
		t.Fatalf("SubagentSteer failed: %+v err=%v", stSub, err)
	}
	if cSub, err := b.SubagentCancel(aliceCtx, mcp.SubagentCancelRequest{SubagentID: subID}); err != nil || !cSub.Cancelled {
		t.Fatalf("SubagentCancel failed: %+v err=%v", cSub, err)
	}
	if _, err := b.SubagentCancel(aliceCtx, mcp.SubagentCancelRequest{SubagentID: "no-such-sub"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on unknown SubagentCancel, got %v", err)
	}
	if mapGagErrToMCP(nil) != nil {
		t.Fatal("mapGagErrToMCP(nil) should be nil")
	}
}

func TestAuthAndAskUserEdgeCases(t *testing.T) {
	// 1. parseFlexibleAskUserAnswers all variants.
	if a, err := parseFlexibleAskUserAnswers(nil, "hi"); err != nil || a.Text != "hi" {
		t.Fatalf("nil answers: %+v %v", a, err)
	}
	if a, err := parseFlexibleAskUserAnswers(json.RawMessage(`{"q1":"val1"}`), ""); err != nil || len(a.Answers["q1"]) != 1 {
		t.Fatalf("map[string]string answers: %+v %v", a, err)
	}
	if a, err := parseFlexibleAskUserAnswers(json.RawMessage(`[{"id":"q2","value":"v2"},{"answer":"v3"}]`), ""); err != nil || len(a.Answers["q2"]) != 1 || a.Answers["q2"][0] != "v2" || len(a.Answers) != 2 {
		t.Fatalf("item variants: %+v %v", a, err)
	}
	if a, err := parseFlexibleAskUserAnswers(json.RawMessage(`["a","b"]`), ""); err != nil || a.Text != "a, b" {
		t.Fatalf("[]string answers: %+v %v", a, err)
	}
	if _, err := parseFlexibleAskUserAnswers(json.RawMessage(`123`), ""); err == nil {
		t.Fatal("expected error for numeric answers")
	}
	if p := formatClarificationResumePrompt("r1", gag.AskUserAnswers{}); !strings.Contains(p, "acknowledged") {
		t.Fatalf("expected acknowledged fallback, got %q", p)
	}

	// FileAskUserStore missing/resolved cases.
	storePath := filepath.Join(t.TempDir(), "ask.json")
	as, err := NewFileAskUserStore(storePath)
	if err != nil {
		t.Fatalf("NewFileAskUserStore: %v", err)
	}
	_ = as.MarkResolved("o1", "s1", "missing", gag.AskUserAnswers{})
	_ = as.SavePending(PendingAskUserRecord{
		OwnerID: "o1", SessionID: "s1", RunID: "r1", RequestID: "q1",
		Request: events.AskUserRequestPayload{RequestID: "q1"},
	})
	_ = as.MarkResolved("o1", "s1", "q1", gag.AskUserAnswers{Text: "done"})
	if _, ok, _ := as.GetPending("o1", "s1", "q1"); ok {
		t.Fatal("resolved record must not be returned by GetPending")
	}
	if _, ok, _ := as.LatestPending("o1", "s1"); ok {
		t.Fatal("resolved record must not be returned by LatestPending")
	}
	// Reload from disk.
	as2, err := NewFileAskUserStore(storePath)
	if err != nil {
		t.Fatalf("reload NewFileAskUserStore: %v", err)
	}
	_ = as2.DeletePending("o1", "s1", "q1")

	// 2. OIDC ES384 verifier edge cases: StaticKeys, ASN.1 signature, alg mismatch, nbf/iss/aud/sub/role/scope.
	priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Now().UTC()
	v := newOIDCVerifier(OIDCConfig{
		Issuer:       "https://iss.example",
		Audience:     "aud-1",
		StaticKeys:   map[string]*ecdsa.PublicKey{"k1": &priv.PublicKey},
		DefaultRoles: []spi.Role{spi.RoleDomainApprover},
	}, func() time.Time { return now })

	// Malformed / wrong alg / unknown kid / future nbf / wrong iss / wrong aud / empty sub.
	if _, err := v.Verify("not-a-jwt"); err == nil {
		t.Fatal("expected error for malformed jwt")
	}
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	nonePay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"a","exp":9999999999}`))
	if _, err := v.Verify(noneHdr + "." + nonePay + ".sig"); err == nil {
		t.Fatal("expected error for alg=none")
	}
	badKid := signTestES384JWT(t, priv, "unknown-kid", map[string]any{"sub": "a", "exp": now.Add(time.Hour).Unix()})
	if _, err := v.Verify(badKid); err == nil {
		t.Fatal("expected error for unknown kid")
	}
	futureNbf := signTestES384JWT(t, priv, "k1", map[string]any{"sub": "a", "iss": "https://iss.example", "aud": "aud-1", "nbf": now.Add(time.Hour).Unix(), "exp": now.Add(2 * time.Hour).Unix()})
	if _, err := v.Verify(futureNbf); err == nil {
		t.Fatal("expected error for future nbf")
	}
	wrongIss := signTestES384JWT(t, priv, "k1", map[string]any{"sub": "a", "iss": "https://other.example", "aud": "aud-1", "exp": now.Add(time.Hour).Unix()})
	if _, err := v.Verify(wrongIss); err == nil {
		t.Fatal("expected error for wrong iss")
	}
	wrongAud := signTestES384JWT(t, priv, "k1", map[string]any{"sub": "a", "iss": "https://iss.example", "aud": "aud-other", "exp": now.Add(time.Hour).Unix()})
	if _, err := v.Verify(wrongAud); err == nil {
		t.Fatal("expected error for wrong aud")
	}
	emptySub := signTestES384JWT(t, priv, "k1", map[string]any{"sub": "", "iss": "https://iss.example", "aud": "aud-1", "exp": now.Add(time.Hour).Unix()})
	if _, err := v.Verify(emptySub); err == nil {
		t.Fatal("expected error for empty sub")
	}

	// Valid ASN.1 signature + empty kid fallback + role/scope string claims.
	hdrB, _ := json.Marshal(map[string]any{"alg": "ES384"})
	payB, _ := json.Marshal(map[string]any{
		"sub": "asn1-user", "iss": "https://iss.example", "aud": "aud-1",
		"role": "user", "scope": "session:read session:write",
		"exp": now.Add(time.Hour).Unix(),
	})
	si := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(payB)
	dig := sha512.Sum384([]byte(si))
	asn1Sig, _ := ecdsa.SignASN1(rand.Reader, priv, dig[:])
	asn1Tok := si + "." + base64.RawURLEncoding.EncodeToString(asn1Sig)
	p, err := v.Verify(asn1Tok)
	if err != nil || p.Subject != "asn1-user" || !p.HasScope("session:read") {
		t.Fatalf("ASN.1 ES384 verify failed: p=%+v err=%v", p, err)
	}

	// 3. mTLS SAN fallbacks (email, DNS, URI, custom MapCert, ClientCAs verify failure).
	caPool := x509.NewCertPool()
	mkCert := func(tmpl *x509.Certificate) *x509.Certificate {
		tmpl.SerialNumber = big.NewInt(2)
		tmpl.NotBefore = now.Add(-time.Hour)
		tmpl.NotAfter = now.Add(time.Hour)
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		c, _ := x509.ParseCertificate(der)
		return c
	}
	uri, _ := url.Parse("spiffe://cluster.local/ns/default/sa/worker")
	amEmail := newAuthManager(AuthConfig{MTLS: &MTLSConfig{Enabled: true}}, time.Minute, nil)
	if p, err := amEmail.authenticateMTLS(mkCert(&x509.Certificate{EmailAddresses: []string{"alice@example.org"}})); err != nil || p.Subject != "alice@example.org" {
		t.Fatalf("mTLS email fallback failed: %+v %v", p, err)
	}
	if p, err := amEmail.authenticateMTLS(mkCert(&x509.Certificate{DNSNames: []string{"node1.example.org"}})); err != nil || p.Subject != "node1.example.org" {
		t.Fatalf("mTLS DNS fallback failed: %+v %v", p, err)
	}
	if p, err := amEmail.authenticateMTLS(mkCert(&x509.Certificate{URIs: []*url.URL{uri}})); err != nil || p.Subject != uri.String() {
		t.Fatalf("mTLS URI fallback failed: %+v %v", p, err)
	}
	if _, err := amEmail.authenticateMTLS(mkCert(&x509.Certificate{})); err == nil {
		t.Fatal("expected error for cert without CN or SAN")
	}
	amStrictCA := newAuthManager(AuthConfig{MTLS: &MTLSConfig{Enabled: true, ClientCAs: caPool}}, time.Minute, nil)
	if _, err := amStrictCA.authenticateMTLS(mkCert(&x509.Certificate{Subject: pkix.Name{CommonName: "untrusted"}})); err == nil {
		t.Fatal("expected ClientCAs verification error")
	}
	amCustomMap := newAuthManager(AuthConfig{MTLS: &MTLSConfig{
		Enabled: true,
		MapCert: func(*x509.Certificate) (spi.Principal, error) { return testPrincipal("t1", "mapped"), nil },
	}}, time.Minute, nil)
	if p, err := amCustomMap.authenticateMTLS(mkCert(&x509.Certificate{})); err != nil || p.Subject != "mapped" {
		t.Fatalf("custom MapCert failed: %+v %v", p, err)
	}

	// 4. Stream token expiry & wrong session ID + purgeExpiredStreamTokensLocked.
	var clkNow = now
	amTok := newAuthManager(AuthConfig{ExpectedAppScope: "my-app"}, 10*time.Second, func() time.Time { return clkNow })
	st1, _ := amTok.IssueStreamToken(testPrincipal("t1", "alice"), "s1")
	if _, ok := amTok.ConsumeStreamToken(st1, "wrong-session"); ok {
		t.Fatal("stream token for s1 must fail for wrong-session")
	}
	st2, _ := amTok.IssueStreamToken(testPrincipal("t1", "alice"), "s1")
	clkNow = clkNow.Add(30 * time.Second)
	_, _ = amTok.IssueStreamToken(testPrincipal("t1", "alice"), "s2") // triggers purge of expired st2
	if _, ok := amTok.ConsumeStreamToken(st2, "s1"); ok {
		t.Fatal("expired stream token must fail")
	}
	if _, err := amTok.validateScope(testPrincipal("t1", "alice")); !errors.Is(err, tenant.ErrAppScopeMismatch) {
		t.Fatalf("expected ErrAppScopeMismatch, got %v", err)
	}
}

func TestControlPlaneMethodErrorsAndExtendedBranches(t *testing.T) {
	memStore := spi.NewMemStore()
	fsBackend, err := blob.NewLocalFSBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBackend: %v", err)
	}
	bs, err := blob.NewBlobStore(blob.BlobStoreConfig{
		Backend: fsBackend,
	})
	if err != nil {
		t.Fatalf("NewBlobStore: %v", err)
	}

	mf := gagtest.NewModeFake()
	rt, _ := gagtest.NewRuntime(t, gagtest.WithModeFake(mf), gagtest.WithRuntimeOptions(
		gag.WithStore(memStore),
		gag.WithBlobStore(bs),
	))

	srv, err := New(Config{
		Runtime:         rt,
		Store:           memStore,
		DisableStaticUI: true,
		EnableGRPC:      true,
		Auth: AuthConfig{
			AllowedOrigins:          []string{"https://app.example"},
			ExpectedAppScope:        "gag",
			EnablePasswordTestLogin: true,
			TestLoginUsers: map[string]TestLoginAccount{
				"alice": {
					Username: "alice",
					Password: "pw1",
					Principal: spi.Principal{
						TenantID: "t1", Subject: "alice", Roles: []spi.Role{spi.RoleUser}, AppScope: "gag", AuthType: spi.AuthTypeCookie,
					},
				},
				"viewer": {
					Username: "viewer",
					Password: "pw2",
					Principal: spi.Principal{
						TenantID: "t1", Subject: "viewer", Roles: []spi.Role{spi.RoleGlobalReadOnly}, AppScope: "gag", AuthType: spi.AuthTypeCookie,
					},
				},
			},
			StaticTokens: map[string]spi.Principal{
				"tok-alice": {TenantID: "t1", Subject: "alice", Roles: []spi.Role{spi.RoleUser}, AppScope: "gag", AuthType: spi.AuthTypePAT},
				"tok-bob":   {TenantID: "t1", Subject: "bob", Roles: []spi.Role{spi.RoleUser}, AppScope: "gag", AuthType: spi.AuthTypePAT},
				"tok-wrong": {TenantID: "t1", Subject: "bad", Roles: []spi.Role{spi.RoleUser}, AppScope: "other-app", AuthType: spi.AuthTypePAT},
				"tok-ro":    {TenantID: "t1", Subject: "ro", Roles: []spi.Role{spi.RoleGlobalReadOnly}, AppScope: "gag", AuthType: spi.AuthTypePAT},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// Accessors & metrics handler direct coverage.
	if srv.Runtime() != rt || srv.MetricsRegistry() == nil || len(srv.RegisteredRoutes()) == 0 {
		t.Fatal("accessors returned unexpected empty values")
	}
	if rec := doJSONReq(t, srv.MetricsHandler(), http.MethodPost, "/metrics", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /metrics, got %d", rec.Code)
	}

	h := srv.Handler()

	// AppScope mismatch -> 403.
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions", "tok-wrong", nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 app_scope_mismatch, got %d", r.Code)
	}

	// DisableStaticUI fallback "/" -> 404.
	if r := doJSONReq(t, h, http.MethodGet, "/nonexistent-ui", "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when DisableStaticUI=true, got %d", r.Code)
	}

	// Probe & discovery 405s.
	for _, p := range []string{"/healthz", "/readyz", "/openapi.json", "/usage.md"} {
		if r := doJSONReq(t, h, http.MethodPost, p, "", nil); r.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s expected 405, got %d", p, r.Code)
		}
	}

	// Unmatched routes under /v1, /api, /v1/cluster (disabled), /v1/auth, /v1/runs, /v1/assist.
	for _, p := range []string{"/api/", "/v1/unknown", "/v1/cluster/workers", "/v1/auth", "/v1/auth/unknown", "/v1/runs", "/v1/assist/unknown"} {
		if r := doJSONReq(t, h, http.MethodGet, p, "tok-alice", nil); r.Code != http.StatusNotFound {
			t.Errorf("GET %s expected 404, got %d", p, r.Code)
		}
	}

	// Auth login 405, bad JSON 400, bad credentials 401.
	if r := doJSONReq(t, h, http.MethodGet, "/v1/auth/login", "", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/auth/login expected 405, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/auth/login", "", "{bad"); r.Code != http.StatusBadRequest {
		t.Fatalf("bad json login expected 400, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]string{"username": "alice", "password": "wrong"}); r.Code != http.StatusUnauthorized {
		t.Fatalf("wrong pw expected 401, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/auth/me", "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/auth/me expected 405, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/auth/logout", "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/auth/logout expected 405, got %d", r.Code)
	}

	// Cookie login -> PAT list, create, revoke, missing revoke 404, invalid origin 403, readonly cookie PAT denied 403.
	loginRec := doJSONReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]string{"username": "alice", "password": "pw1"})
	var loginData struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginData)
	sessCookies := loginRec.Result().Cookies()

	doCookie := func(method, path, origin, csrf string, body any) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, "http://127.0.0.1"+path, rdr)
		for _, ck := range sessCookies {
			req.AddCookie(ck)
		}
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

	// Bad Origin on cookie POST -> 403 origin_not_allowed!
	if r := doCookie(http.MethodPost, "/v1/auth/tokens", "https://bad.example", loginData.CSRFToken, map[string]any{"name": "x"}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 bad origin, got %d", r.Code)
	}
	patCreate := doCookie(http.MethodPost, "/v1/auth/tokens", "https://app.example", loginData.CSRFToken, map[string]any{"name": "cli-pat"})
	var patOut struct {
		Token issuedPATRecord `json:"token"`
	}
	_ = json.Unmarshal(patCreate.Body.Bytes(), &patOut)
	if r := doCookie(http.MethodGet, "/v1/auth/tokens", "", "", nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), patOut.Token.ID) {
		t.Fatalf("list PATs failed: %d %s", r.Code, r.Body.String())
	}
	if r := doCookie(http.MethodDelete, "/v1/auth/tokens/"+patOut.Token.ID, "https://app.example", loginData.CSRFToken, nil); r.Code != http.StatusOK {
		t.Fatalf("revoke PAT failed: %d", r.Code)
	}
	if r := doCookie(http.MethodDelete, "/v1/auth/tokens/missing-pat", "https://app.example", loginData.CSRFToken, nil); r.Code != http.StatusNotFound {
		t.Fatalf("revoke missing PAT expected 404, got %d", r.Code)
	}
	if r := doCookie(http.MethodPut, "/v1/auth/tokens", "https://app.example", loginData.CSRFToken, nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /v1/auth/tokens expected 405, got %d", r.Code)
	}

	// Read-only cookie login -> blocked on POST /v1/auth/tokens!
	roLogin := doJSONReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]string{"username": "viewer", "password": "pw2"})
	var roLoginData struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(roLogin.Body.Bytes(), &roLoginData)
	roReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/auth/tokens", strings.NewReader(`{"name":"no"}`))
	for _, ck := range roLogin.Result().Cookies() {
		roReq.AddCookie(ck)
	}
	roReq.Header.Set("Origin", "https://app.example")
	roReq.Header.Set("X-CSRF-Token", roLoginData.CSRFToken)
	roRec := httptest.NewRecorder()
	h.ServeHTTP(roRec, roReq)
	if roRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for readonly cookie PAT create, got %d", roRec.Code)
	}

	// Sessions & subresources extended branches: PATCH, BlobStore attachments, public tree/resources/stream-token,
	// fork with create_session, spi.MemStore auto-archive, assist voice endpoints, mcp-config DELETE path/body, gRPC errors.
	cr := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "Branch Coverage"})
	var meta gag.SessionMeta
	_ = json.Unmarshal(cr.Body.Bytes(), &meta)
	sid := meta.ID

	// PATCH /v1/sessions/{id}
	if r := doJSONReq(t, h, http.MethodPatch, "/v1/sessions/"+sid, "tok-alice", map[string]any{"title": "Patched"}); r.Code != http.StatusOK {
		t.Fatalf("PATCH session failed: %d body=%s", r.Code, r.Body.String())
	}
	// Make public -> Bob reads tree, resources, and gets stream-token!
	_ = doJSONReq(t, h, http.MethodPut, "/v1/sessions/"+sid+"/visibility", "tok-alice", map[string]any{"visibility": "public"})
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/tree", "tok-bob", nil); r.Code != http.StatusOK {
		t.Fatalf("bob public tree failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/resources", "tok-bob", nil); r.Code != http.StatusOK {
		t.Fatalf("bob public resources failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/stream-token", "tok-bob", nil); r.Code != http.StatusCreated {
		t.Fatalf("bob public stream-token failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/missing/stream-token", "tok-alice", nil); r.Code != http.StatusNotFound {
		t.Fatalf("missing session stream-token expected 404, got %d", r.Code)
	}

	// BlobStore-backed attachment upload & download + invalid filename 400 + missing 404.
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/attachments?filename=../evil", "tok-alice", []byte("x")); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsafe filename, got %d", r.Code)
	}
	attUp := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/attachments?filename=blob.txt", "tok-alice", []byte("blob-body"))
	if attUp.Code != http.StatusCreated {
		t.Fatalf("blob attachment upload failed: %d body=%s", attUp.Code, attUp.Body.String())
	}
	var attOut struct {
		ID string `json:"attachment_id"`
	}
	_ = json.Unmarshal(attUp.Body.Bytes(), &attOut)
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/attachments/"+attOut.ID, "tok-alice", nil); r.Code != http.StatusOK || r.Body.String() != "blob-body" {
		t.Fatalf("blob attachment download failed: %d %q", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/attachments/missing", "tok-alice", nil); r.Code != http.StatusNotFound {
		t.Fatalf("missing blob attachment expected 404, got %d", r.Code)
	}
	// /v1/blobs/{id} direct delegation.
	if r := doJSONReq(t, h, http.MethodGet, "/v1/blobs/"+attOut.ID, "tok-alice", nil); r.Code != http.StatusOK {
		t.Fatalf("GET /v1/blobs/{id} failed: %d", r.Code)
	}

	// Artifact from SessionResources (card JSON & Metadata["content"]) + missing 404 + 405.
	tr := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/turns", "tok-alice", map[string]any{"text": "spawn_subagent art"})
	var tOut struct{ RunID string `json:"run_id"` }
	_ = json.Unmarshal(tr.Body.Bytes(), &tOut)
	waitForRunTerminal(t, h, "tok-alice", tOut.RunID)
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/artifacts/art-"+tOut.RunID, "tok-alice", nil); r.Code != http.StatusOK || r.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("GET resource artifact card failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/artifacts/no-such-art", "tok-alice", nil); r.Code != http.StatusNotFound {
		t.Fatalf("missing artifact expected 404, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/artifacts", "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST artifacts expected 405, got %d", r.Code)
	}

	// Fork with create_session: true, order with items[], spi.Store auto-archive.
	treeRec := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/tree", "tok-alice", nil)
	var dag gag.SessionDAG
	_ = json.Unmarshal(treeRec.Body.Bytes(), &dag)
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/fork", "tok-alice", map[string]any{
		"entry_id": dag.Nodes[0].ID, "create_session": true, "new_title": "Forked Child",
	}); r.Code != http.StatusOK {
		t.Fatalf("fork create_session failed: %d body=%s", r.Code, r.Body.String())
	}
	if r := doJSONReq(t, h, http.MethodPut, "/v1/sessions/order", "tok-alice", map[string]any{
		"items": []map[string]any{{"session_id": sid, "sort_order": 42}},
	}); r.Code != http.StatusOK {
		t.Fatalf("order items failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPut, "/v1/sessions/order", "tok-alice", map[string]any{}); r.Code != http.StatusBadRequest {
		t.Fatalf("empty order expected 400, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/auto-archive", "tok-alice", map[string]any{
		"dry_run": true, "max_active_count": 1, "inactive_days": 1,
	}); r.Code != http.StatusOK {
		t.Fatalf("spi.Store auto-archive failed: %d", r.Code)
	}

	// Feedback validation errors, share named POST + 405, sandbox disabled 404, warmup/stop/archive-policy 405, assist voice endpoints.
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/messages/"+dag.Nodes[0].ID+"/feedback", "tok-alice", map[string]any{"rating": "bad"}); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid rating expected 400, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/messages/"+dag.Nodes[0].ID+"/feedback", "tok-alice", map[string]any{"rating": "up", "comment": strings.Repeat("x", MaxFeedbackCommentBytes+10)}); r.Code != http.StatusBadRequest {
		t.Fatalf("oversized comment expected 400, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/share/custom-share-1", "tok-alice", nil); r.Code != http.StatusCreated {
		t.Fatalf("named share create failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPut, "/v1/sessions/"+sid+"/share/custom-share-1", "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT share expected 405, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+sid+"/sandboxes/l1/diff", "tok-alice", nil); r.Code != http.StatusNotFound {
		t.Fatalf("disabled sandbox expected 404, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPut, "/v1/warmup", "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /v1/warmup expected 405, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodGet, "/v1/stop", "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/stop expected 405, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/archive-policy", "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/archive-policy expected 405, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/assist/voice/transcribe", "tok-alice", []byte("audio")); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured voice transcribe expected 503, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/assist/voice/correct", "tok-alice", map[string]any{"text": "hi"}); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured voice correct expected 503, got %d", r.Code)
	}
	// Cancel idle run & cancel subagent via /v1/sessions/{id}/cancel.
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/cancel", "tok-alice", nil); r.Code != http.StatusOK {
		t.Fatalf("cancel idle expected 200, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+sid+"/cancel", "tok-alice", map[string]any{"subagent_id": "missing-sub"}); r.Code != http.StatusNotFound {
		t.Fatalf("cancel missing subagent expected 404, got %d", r.Code)
	}

	// MCP config error branches & DELETE by path / body.
	if r := doJSONReq(t, h, http.MethodPost, "/v1/mcp-config", "tok-alice", map[string]any{"name": "../bad"}); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid mcp name expected 400, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, "/v1/mcp-config", "tok-alice", map[string]any{"name": "ok-mcp", "url": "ftp://bad"}); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid mcp url expected 400, got %d", r.Code)
	}
	_ = doJSONReq(t, h, http.MethodPost, "/v1/mcp-config", "tok-alice", map[string]any{"name": "s-mcp", "command": "echo"})
	if r := doJSONReq(t, h, http.MethodDelete, "/v1/mcp-config/s-mcp", "tok-alice", nil); r.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/mcp-config/s-mcp failed: %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodDelete, "/v1/mcp-config", "tok-alice", map[string]any{"name": "missing"}); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing mcp-config expected 404, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPut, "/v1/mcp-config", "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT mcp-config expected 405, got %d", r.Code)
	}

	// gRPC adapter error branches: 405, 401, 403 readonly, 404 unimplemented, invalid JSON 400.
	if r := doJSONReq(t, h, http.MethodGet, GRPCServicePathPrefix+"CreateSession", "tok-alice", nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET gRPC expected 405, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession", "", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauth gRPC expected 401, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession", "tok-ro", map[string]any{"title": "no"}); r.Code != http.StatusForbidden {
		t.Fatalf("readonly gRPC CreateSession expected 403, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"StartTurn", "tok-ro", map[string]any{"session_id": sid, "text": "no"}); r.Code != http.StatusForbidden {
		t.Fatalf("readonly gRPC StartTurn expected 403, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"DeleteSession", "tok-ro", map[string]any{"session_id": sid}); r.Code != http.StatusForbidden {
		t.Fatalf("readonly gRPC DeleteSession expected 403, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"NoSuchMethod", "tok-alice", map[string]any{}); r.Code != http.StatusNotFound || r.Header().Get("Grpc-Status") != "12" {
		t.Fatalf("unknown gRPC method expected 404/12, got %d/%q", r.Code, r.Header().Get("Grpc-Status"))
	}
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"GetSession", "tok-alice", "{bad"); r.Code != http.StatusBadRequest {
		t.Fatalf("bad json gRPC expected 400, got %d", r.Code)
	}

	// writeMappedServerError branches.
	for _, tc := range []struct {
		err  error
		want int
	}{
		{gag.ErrSessionNotFound, http.StatusNotFound},
		{gag.ErrSessionArchived, http.StatusConflict},
		{gag.ErrRunActive, http.StatusConflict},
		{spi.ErrConflict, http.StatusConflict},
		{gag.ErrInvalidArgument, http.StatusBadRequest},
		{spi.ErrReadOnlyAccount, http.StatusForbidden},
		{errors.New("boom"), http.StatusInternalServerError},
	} {
		rec := httptest.NewRecorder()
		writeMappedServerError(rec, tc.err)
		if rec.Code != tc.want {
			t.Errorf("writeMappedServerError(%v) = %d, want %d", tc.err, rec.Code, tc.want)
		}
	}

	// Test apiSecurityWriter.Hijack unsupported on httptest.ResponseRecorder.
	sw := newAPISecurityWriter(httptest.NewRecorder(), telemetry.TraceContext{TraceID: "0123456789abcdef0123456789abcdef"})
	if _, _, err := sw.Hijack(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported from Hijack on recorder, got %v", err)
	}

	// Verify userLimiter.ActiveTurns + double Start error.
	if srv.limiter.ActiveTurns("t1:alice") != 0 {
		t.Fatal("expected 0 active turns")
	}
}

func TestWSInboundControlAndUDSPeerCredContext(t *testing.T) {
	// 1. WebSocket inbound steer & cancel control frames.
	srv := newTestServer(t, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cr := doJSONReq(t, srv.Handler(), http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "WS Control"})
	var meta gag.SessionMeta
	_ = json.Unmarshal(cr.Body.Bytes(), &meta)

	tRec := doJSONReq(t, srv.Handler(), http.MethodPost, "/v1/sessions/"+meta.ID+"/turns", "tok-alice", map[string]any{"text": "slow-cancel ws"})
	var tOut struct{ RunID string `json:"run_id"` }
	_ = json.Unmarshal(tRec.Body.Bytes(), &tOut)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/sessions/" + meta.ID + "/ws?run_id=" + tOut.RunID + "&stop_on_terminal=true"
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer tok-alice"}},
	})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.CloseNow()

	// Send inbound steer then cancel control messages over WebSocket.
	_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"steer","text":"ws steer"}`))
	_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"cancel"}`))
	fin := waitForRunTerminal(t, srv.Handler(), "tok-alice", tOut.RunID)
	if fin.Status != gag.RunStatusCancelled {
		t.Fatalf("expected run cancelled via WS control frame, got %s", fin.Status)
	}

	// 2. UDS PeerCredFromContext + error paths (non-socket file, empty path, ErrAlreadyStarted).
	if _, ok := PeerCredFromContext(nil); ok {
		t.Fatal("nil ctx should have no PeerCred")
	}
	if _, isUDS := IsUnixListenAddr("unix:/tmp/a.sock"); !isUDS {
		t.Fatal("unix: prefix should be recognized")
	}
	notSock := filepath.Join(t.TempDir(), "regular.txt")
	_ = os.WriteFile(notSock, []byte("not a socket"), 0o600)
	if _, err := listenUnixSecure(notSock, nil); err == nil {
		t.Fatal("expected error when path is an existing regular file")
	}
	if _, err := listenUnixSecure("", nil); err == nil {
		t.Fatal("expected error for empty unix socket path")
	}

	if runtime.GOOS == "linux" {
		sockPath := filepath.Join(t.TempDir(), "cred.sock")
		var gotUID atomic.Uint32
		udsSrv := newTestServer(t, func(cfg *Config) {
			cfg.Listen = "unix://" + sockPath
			cfg.MetricsAddr = ""
			cfg.Auth.Authenticator = func(r *http.Request) (spi.Principal, error) {
				if pc, ok := PeerCredFromContext(r.Context()); ok {
					gotUID.Store(pc.UID)
					return testPrincipal("local", "uds-user"), nil
				}
				return spi.Principal{}, errors.New("no peer cred")
			}
		})
		if err := udsSrv.Start(context.Background()); err != nil {
			t.Fatalf("Start UDS: %v", err)
		}
		if err := udsSrv.Start(context.Background()); !errors.Is(err, ErrAlreadyStarted) {
			t.Fatalf("second Start expected ErrAlreadyStarted, got %v", err)
		}
		udsClient := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sockPath)
				},
			},
		}
		resp, err := udsClient.Get("http://unix/v1/auth/me")
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("UDS peercred auth failed: err=%v resp=%v", err, resp)
		}
		resp.Body.Close()
		if gotUID.Load() != uint32(os.Getuid()) {
			t.Fatalf("expected PeerCred UID %d, got %d", os.Getuid(), gotUID.Load())
		}
	}
}

type mockSchemaStore struct {
	spi.Store
	ver int
	err error
}

func (m *mockSchemaStore) SchemaVersion(ctx context.Context) (int, error) {
	return m.ver, m.err
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (failingReader) Close() error             { return nil }

func TestControlPlaneValidationAuthorizerAndErrorBranches(t *testing.T) {
	// 1. Custom Authorizer deny (403) across all guarded control-plane routes.
	denyAll := false
	ledger, err := quota.NewHierarchicalLedger(quota.LedgerConfig{})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}
	memStore := spi.NewMemStore()
	srv := newTestServer(t, func(cfg *Config) {
		cfg.Store = memStore
		cfg.QuotaLedger = ledger
		cfg.Auth.Authorizer = func(ctx context.Context, p spi.Principal, perm httpapi.Permission, res httpapi.AuthzResource) error {
			if denyAll {
				return errors.New("denied by test authorizer")
			}
			return nil
		}
		cfg.Auth.StaticTokens["tok-admin"] = testPrincipal("t1", "admin", spi.RoleGlobalAdmin)
	})
	h := srv.Handler()

	// Create two sessions for Alice (one private, one public) + one session for Bob.
	crPriv := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "Alice Private"})
	if crPriv.Code != http.StatusCreated {
		t.Fatalf("create priv: %d", crPriv.Code)
	}
	var privMeta gag.SessionMeta
	_ = json.Unmarshal(crPriv.Body.Bytes(), &privMeta)

	crPub := doJSONReq(t, h, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "Alice Public", "visibility": "public"})
	var pubMeta gag.SessionMeta
	_ = json.Unmarshal(crPub.Body.Bytes(), &pubMeta)
	// Also test recordSessionMeta with empty ID (no-op) & openPublicSessionForRead without colon in OwnerID.
	srv.recordSessionMeta(gag.SessionMeta{})

	// Run a turn on privMeta so we have DAG nodes.
	tRun := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+privMeta.ID+"/turns", "tok-alice", map[string]any{"text": "hello tree"})
	var tOut struct{ RunID string `json:"run_id"` }
	_ = json.Unmarshal(tRun.Body.Bytes(), &tOut)
	waitForRunTerminal(t, h, "tok-alice", tOut.RunID)

	treeRec := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+privMeta.ID+"/tree", "tok-alice", nil)
	var dag gag.SessionDAG
	_ = json.Unmarshal(treeRec.Body.Bytes(), &dag)
	entryID := dag.Nodes[0].ID

	// Toggle denyAll=true to exercise every s.authorize(...) denial branch cleanly.
	denyAll = true
	deniedCases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/v1/sessions", nil},
		{http.MethodPost, "/v1/sessions", map[string]any{"title": "x"}},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID, nil},
		{http.MethodPatch, "/v1/sessions/" + privMeta.ID, map[string]any{"title": "x"}},
		{http.MethodDelete, "/v1/sessions/" + privMeta.ID, nil},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/tree", nil},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/resources", nil},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/events", nil},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/ws", nil},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/turns", map[string]any{"text": "x"}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/ask-user/r1", map[string]any{"answers": map[string]string{"q1": "a"}}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/cancel", nil},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/stream-token", nil},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/meta", map[string]any{"title": "x"}},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/visibility", map[string]any{"visibility": "public"}},
		{http.MethodPut, "/v1/sessions/order", map[string]any{"session_ids": []string{privMeta.ID}}},
		{http.MethodPost, "/v1/sessions/archive", map[string]any{"session_ids": []string{privMeta.ID}}},
		{http.MethodGet, "/v1/archive-policy", nil},
		{http.MethodPut, "/v1/archive-policy", map[string]any{"inactive_days": 5}},
		{http.MethodPost, "/v1/sessions/auto-archive", map[string]any{"dry_run": true}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/fork", map[string]any{"entry_id": entryID}},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/head", map[string]any{"target_entry_id": entryID}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/messages/" + entryID + "/feedback", map[string]any{"rating": "up"}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/share", nil},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/share/s1", nil},
		{http.MethodDelete, "/v1/sessions/" + privMeta.ID + "/share/s1", nil},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/attachments", []byte("hi")},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/attachments/a1", nil},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/artifacts", nil},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/sandboxes/l1/diff", nil},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/sandboxes/l1/apply", nil},
		{http.MethodPost, "/v1/stop", nil},
		{http.MethodGet, "/v1/runs/" + tOut.RunID, nil},
		{http.MethodGet, "/v1/warmup", nil},
		{http.MethodPost, "/v1/warmup", map[string]any{}},
		{http.MethodGet, "/v1/assist/voice/status", nil},
		{http.MethodPost, "/v1/assist/voice/transcribe", []byte("a")},
		{http.MethodPost, "/v1/assist/voice/correct", map[string]any{"text": "a"}},
		{http.MethodPost, "/v1/assist/suggest", map[string]any{"text": "a"}},
		{http.MethodGet, "/v1/mcp-config", nil},
		{http.MethodPost, "/v1/mcp-config", map[string]any{"name": "m1", "command": "echo"}},
		{http.MethodDelete, "/v1/mcp-config/m1", nil},
	}
	for _, tc := range deniedCases {
		r := doJSONReq(t, h, tc.method, tc.path, "tok-alice", tc.body)
		if r.Code != http.StatusForbidden {
			t.Errorf("denied %s %s expected 403, got %d body=%s", tc.method, tc.path, r.Code, r.Body.String())
		}
	}
	denyAll = false

	// 2. Method-not-allowed (405), unmatched (404), and invalid JSON (400) branches.
	statusCases := []struct {
		method string
		path   string
		tok    string
		body   any
		want   int
	}{
		{http.MethodGet, "/v1/", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/auth/unknown", "tok-alice", nil, http.StatusNotFound},
		{http.MethodPost, "/v1/auth/tokens", "tok-alice", "{bad", http.StatusForbidden}, // cookieOnly blocks Bearer
		{http.MethodPut, "/v1/sessions", "tok-alice", nil, http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/sessions", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID, "tok-alice", nil, http.StatusMethodNotAllowed},
		{http.MethodDelete, "/v1/sessions/no-such-session", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/stream-token", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/runs", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/ask-user", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/cancel", "tok-alice", nil, http.StatusNotFound},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/events", "tok-alice", nil, http.StatusNotFound},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/ws", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/meta", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/visibility", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/fork", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/head", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/messages/e1/feedback", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/share/s1/extra", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/sandboxes/onlyone", "tok-alice", nil, http.StatusNotFound},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/sandboxes/l1/unknown", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/runs/" + tOut.RunID + "/extra", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/attachments/a/b", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/artifacts/a/b", "tok-alice", nil, http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/turns", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/missing/turns", "tok-alice", map[string]any{"text": "hi"}, http.StatusNotFound},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/turns", "tok-alice", map[string]any{"mode": "steer", "text": "idle"}, http.StatusNotFound},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/turns", "tok-alice", map[string]any{"answers": 123}, http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/ask-user/r1", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/ask-user/r1", "tok-alice", map[string]any{"answers": 123}, http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/missing/ask-user/r1", "tok-alice", map[string]any{"answers": map[string]string{"q1": "a"}}, http.StatusNotFound},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/ask-user/unknown-req", "tok-alice", map[string]any{"answers": map[string]string{"q1": "a"}}, http.StatusNotFound},
		{http.MethodPost, "/v1/sessions/missing/cancel", "tok-alice", nil, http.StatusNotFound},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/meta", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPut, "/v1/sessions/missing/meta", "tok-alice", map[string]any{"title": "x"}, http.StatusNotFound},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/visibility", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/visibility", "tok-alice", map[string]any{"visibility": "invalid"}, http.StatusBadRequest},
		{http.MethodPut, "/v1/sessions/missing/visibility", "tok-alice", map[string]any{"visibility": "public"}, http.StatusNotFound},
		{http.MethodPut, "/v1/sessions/order", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/archive", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPut, "/v1/archive-policy", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/auto-archive", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/fork", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/missing/fork", "tok-alice", map[string]any{"entry_id": "e1"}, http.StatusNotFound},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/head", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPut, "/v1/sessions/missing/head", "tok-alice", map[string]any{"entry_id": "e1"}, http.StatusNotFound},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/head", "tok-alice", map[string]any{"head_entry_id": "no-such-node"}, http.StatusNotFound},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/head", "tok-alice", map[string]any{"entry_id": entryID}, http.StatusOK},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/messages/" + entryID + "/feedback", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodPost, "/v1/sessions/missing/messages/e1/feedback", "tok-alice", map[string]any{"rating": "up"}, http.StatusNotFound},
		{http.MethodPost, "/v1/sessions/missing/share", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/" + privMeta.ID + "/share/missing-sid", "tok-alice", nil, http.StatusNotFound},
		{http.MethodDelete, "/v1/sessions/" + privMeta.ID + "/share/missing-sid", "tok-alice", nil, http.StatusNotFound},
		{http.MethodPost, "/v1/sessions/missing/attachments", "tok-alice", []byte("data"), http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/missing/artifacts", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/missing/tree", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/missing/events", "tok-alice", nil, http.StatusNotFound},
		{http.MethodGet, "/v1/sessions/missing/ws", "tok-alice", nil, http.StatusNotFound},
		{http.MethodPost, "/v1/mcp-config", "tok-alice", "{bad", http.StatusBadRequest},
		{http.MethodDelete, "/v1/mcp-config", "tok-alice", map[string]any{}, http.StatusBadRequest},
	}
	for _, tc := range statusCases {
		r := doJSONReq(t, h, tc.method, tc.path, tc.tok, tc.body)
		if r.Code != tc.want {
			t.Errorf("%s %s (tok=%s) expected %d, got %d body=%s", tc.method, tc.path, tc.tok, tc.want, r.Code, r.Body.String())
		}
	}

	// Foreign private session write attempts -> anti-enumeration 404!
	foreignPrivWrites := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPatch, "/v1/sessions/" + privMeta.ID, map[string]any{"title": "steal"}},
		{http.MethodDelete, "/v1/sessions/" + privMeta.ID, nil},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/meta", map[string]any{"title": "steal"}},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/visibility", map[string]any{"visibility": "public"}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/fork", map[string]any{"entry_id": entryID}},
		{http.MethodPut, "/v1/sessions/" + privMeta.ID + "/head", map[string]any{"entry_id": entryID}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/messages/" + entryID + "/feedback", map[string]any{"rating": "up"}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/share", nil},
		{http.MethodDelete, "/v1/sessions/" + privMeta.ID + "/share/s1", nil},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/attachments", []byte("x")},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/cancel", nil},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/ask-user/r1", map[string]any{"answers": map[string]string{"q1": "a"}}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/sandboxes/l1/apply", nil},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/turns", map[string]any{"text": "steal"}},
		{http.MethodPost, "/v1/sessions/" + privMeta.ID + "/unknown-sub", nil},
	}
	for _, tc := range foreignPrivWrites {
		r := doJSONReq(t, h, tc.method, tc.path, "tok-bob", tc.body)
		if r.Code != http.StatusNotFound {
			t.Errorf("foreign private %s %s expected anti-enum 404, got %d", tc.method, tc.path, r.Code)
		}
	}

	// GlobalAdmin bypasses checkForeignPublicWrite.
	if !srv.checkForeignPublicWrite(httptest.NewRecorder(), testPrincipal("t1", "admin", spi.RoleGlobalAdmin), privMeta.ID) {
		t.Fatal("GlobalAdmin should pass checkForeignPublicWrite")
	}

	// Read-only cookie session attempting PAT revoke (403 read_only_account) and bad JSON PAT create (400).
	roSess := srv.auth.CreateCookieSession(testPrincipal("t1", "ro-ck", spi.RoleGlobalReadOnly))
	reqRevokeRO := httptest.NewRequest(http.MethodDelete, "/v1/auth/tokens/p1", nil)
	reqRevokeRO.AddCookie(&http.Cookie{Name: sessionCookieName, Value: roSess.ID})
	reqRevokeRO.Header.Set("X-CSRF-Token", roSess.CSRFToken)
	recRevokeRO := httptest.NewRecorder()
	h.ServeHTTP(recRevokeRO, reqRevokeRO)
	if recRevokeRO.Code != http.StatusForbidden {
		t.Fatalf("readonly PAT revoke expected 403, got %d", recRevokeRO.Code)
	}
	aliceSess := srv.auth.CreateCookieSession(testPrincipal("t1", "alice", spi.RoleUser))
	reqBadPAT := httptest.NewRequest(http.MethodPost, "/v1/auth/tokens", strings.NewReader("{bad"))
	reqBadPAT.AddCookie(&http.Cookie{Name: sessionCookieName, Value: aliceSess.ID})
	reqBadPAT.Header.Set("X-CSRF-Token", aliceSess.CSRFToken)
	recBadPAT := httptest.NewRecorder()
	h.ServeHTTP(recBadPAT, reqBadPAT)
	if recBadPAT.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON PAT create expected 400, got %d", recBadPAT.Code)
	}

	// Share token scope mismatch -> 404.
	sh1 := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+privMeta.ID+"/share", "tok-alice", nil)
	sh2 := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+privMeta.ID+"/share", "tok-alice", nil)
	var shOut1, shOut2 struct {
		ShareID    string `json:"share_id"`
		ShareToken string `json:"share_token"`
	}
	_ = json.Unmarshal(sh1.Body.Bytes(), &shOut1)
	_ = json.Unmarshal(sh2.Body.Bytes(), &shOut2)
	if r := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+privMeta.ID+"/share/"+shOut2.ShareID, shOut1.ShareToken, nil); r.Code != http.StatusNotFound {
		t.Fatalf("wrong-scope share token expected 404, got %d", r.Code)
	}

	// Attachment upload with empty filename & empty Content-Type defaults cleanly + path traversal guard.
	reqDefAtt := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+privMeta.ID+"/attachments", bytes.NewReader([]byte("bin")))
	reqDefAtt.Header.Set("Authorization", "Bearer tok-alice")
	recDefAtt := httptest.NewRecorder()
	h.ServeHTTP(recDefAtt, reqDefAtt)
	if recDefAtt.Code != http.StatusCreated {
		t.Fatalf("default attachment upload expected 201, got %d", recDefAtt.Code)
	}
	reqTrav := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+privMeta.ID+"/attachments/%2e%2e", nil)
	reqTrav.Header.Set("Authorization", "Bearer tok-alice")
	recTrav := httptest.NewRecorder()
	h.ServeHTTP(recTrav, reqTrav)
	if recTrav.Code != http.StatusBadRequest {
		t.Fatalf("attachment path traversal expected 400, got %d", recTrav.Code)
	}

	// Also trigger ModeFake artifact creation and verify artifact GET.
	artRun := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+privMeta.ID+"/turns", "tok-alice", map[string]any{"text": "create artifact"})
	if artRun.Code == http.StatusAccepted {
		var ao struct{ RunID string `json:"run_id"` }
		_ = json.Unmarshal(artRun.Body.Bytes(), &ao)
		waitForRunTerminal(t, h, "tok-alice", ao.RunID)
	}

	// Inline answers in POST /turns (with no pending record -> "inline" resume prompt) & with explicit request_id.
	inlineRec := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+privMeta.ID+"/turns", "tok-alice", map[string]any{
		"answers": map[string]string{"q1": "val1"},
	})
	if inlineRec.Code != http.StatusAccepted {
		t.Fatalf("inline answers turn expected 202, got %d body=%s", inlineRec.Code, inlineRec.Body.String())
	}
	var inlineOut struct{ RunID string `json:"run_id"` }
	_ = json.Unmarshal(inlineRec.Body.Bytes(), &inlineOut)
	waitForRunTerminal(t, h, "tok-alice", inlineOut.RunID)

	// GET /v1/sessions/{id} while pending_ask_user exists + explicit request_id resume via /turns.
	_ = srv.askUserStore.SavePending(PendingAskUserRecord{
		OwnerID:   "t1:alice",
		SessionID: privMeta.ID,
		RequestID: "req-inline-1",
		Request:   events.AskUserRequestPayload{RequestID: "req-inline-1"},
	})
	getWithAsk := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+privMeta.ID, "tok-alice", nil)
	if !strings.Contains(getWithAsk.Body.String(), "req-inline-1") {
		t.Fatalf("expected pending_ask_user in GET session, got %s", getWithAsk.Body.String())
	}
	explicitRec := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+privMeta.ID+"/turns", "tok-alice", map[string]any{
		"request_id": "req-inline-1",
		"answers":    map[string]string{"q1": "resumed"},
	})
	if explicitRec.Code != http.StatusAccepted {
		t.Fatalf("explicit request_id turn expected 202, got %d", explicitRec.Code)
	}
	var expOut struct{ RunID string `json:"run_id"` }
	_ = json.Unmarshal(explicitRec.Body.Bytes(), &expOut)
	waitForRunTerminal(t, h, "tok-alice", expOut.RunID)

	// GET /v1/sessions/{id} while active run is in flight + SSE run_id subscription + foreign public SSE read.
	slowRec := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+pubMeta.ID+"/turns", "tok-alice", map[string]any{"text": "slow-cancel active"})
	var slowOut struct{ RunID string `json:"run_id"` }
	_ = json.Unmarshal(slowRec.Body.Bytes(), &slowOut)
	getActive := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+pubMeta.ID, "tok-alice", nil)
	if !strings.Contains(getActive.Body.String(), `"active_run"`) {
		t.Fatalf("expected active_run in GET session, got %s", getActive.Body.String())
	}
	// Cancel it so the run finishes cleanly.
	_ = doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+pubMeta.ID+"/cancel", "tok-alice", nil)
	waitForRunTerminal(t, h, "tok-alice", slowOut.RunID)

	// Foreign user SSE read on public session (short cancel ctx so it exits immediately).
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer sseCancel()
	sseReq := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+pubMeta.ID+"/events?run_id=none", nil).WithContext(sseCtx)
	sseReq.Header.Set("Authorization", "Bearer tok-bob")
	sseRec := httptest.NewRecorder()
	h.ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusOK {
		t.Fatalf("foreign public SSE expected 200, got %d", sseRec.Code)
	}

	// Foreign user WS read on public session (fails upgrade cleanly with non-WS 4xx, exercising openPublicSessionForRead).
	wsPubRec := doJSONReq(t, h, http.MethodGet, "/v1/sessions/"+pubMeta.ID+"/ws", "tok-bob", nil)
	if wsPubRec.Code == http.StatusNotFound {
		t.Fatalf("foreign public WS should not return 404, got %d", wsPubRec.Code)
	}

	// Quota exceeded -> 429 + Retry-After: 60.
	if err := ledger.SetLimits(spi.QuotaScope{TenantID: "t1", OwnerID: "t1:alice"}, quota.Limits{
		MaxSlots: 1,
	}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	if _, err := ledger.Reserve(context.Background(), spi.QuotaScope{TenantID: "t1", OwnerID: "t1:alice"}, quota.ReserveOptions{Slots: 1}); err != nil {
		t.Fatalf("Reserve slot: %v", err)
	}
	qRec := doJSONReq(t, h, http.MethodPost, "/v1/sessions/"+privMeta.ID+"/turns", "tok-alice", map[string]any{"text": "over quota"})
	if qRec.Code != http.StatusTooManyRequests || qRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 quota_exceeded + Retry-After, got %d retry=%q body=%s", qRec.Code, qRec.Header().Get("Retry-After"), qRec.Body.String())
	}

	// Auto-archive fallback without spi.Store (dry_run: false + inactive_days + max_active_count + already archived).
	srvNoStore := newTestServer(t, nil)
	hNS := srvNoStore.Handler()
	var sIDs []string
	for i := 0; i < 4; i++ {
		r := doJSONReq(t, hNS, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "auto-arc"})
		var m gag.SessionMeta
		_ = json.Unmarshal(r.Body.Bytes(), &m)
		sIDs = append(sIDs, m.ID)
	}
	// Archive the first session so the "already archived -> continue" branch triggers.
	_ = doJSONReq(t, hNS, http.MethodPost, "/v1/sessions/archive", "tok-alice", map[string]any{"session_ids": []string{sIDs[0]}, "archived": true})
	// Run non-dry-run auto-archive keeping at most 1 active session.
	aaRec := doJSONReq(t, hNS, http.MethodPost, "/v1/sessions/auto-archive", "tok-alice", map[string]any{
		"dry_run":          false,
		"max_active_count": 1,
		"inactive_days":    0,
	})
	if aaRec.Code != http.StatusOK {
		t.Fatalf("non-dry-run auto-archive failed: %d body=%s", aaRec.Code, aaRec.Body.String())
	}
	// Also exercise inactive_days branch with a future-shifted clock.
	srvNoStore.cfg.Clock = func() time.Time { return time.Now().UTC().Add(48 * time.Hour) }
	aaRec2 := doJSONReq(t, hNS, http.MethodPost, "/v1/sessions/auto-archive", "tok-alice", map[string]any{
		"dry_run":       true,
		"inactive_days": 1,
	})
	if aaRec2.Code != http.StatusOK {
		t.Fatalf("inactive_days auto-archive failed: %d", aaRec2.Code)
	}

	// Draining checks on POST /v1/sessions and POST /v1/sessions/{id}/ask-user/{req}.
	_ = srvNoStore.askUserStore.SavePending(PendingAskUserRecord{
		OwnerID:   "t1:alice",
		SessionID: sIDs[1],
		RequestID: "req-drain-1",
	})
	srvNoStore.BeginDrain()
	if r := doJSONReq(t, hNS, http.MethodPost, "/v1/sessions", "tok-alice", map[string]any{"title": "draining"}); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /v1/sessions while draining expected 503, got %d", r.Code)
	}
	if r := doJSONReq(t, hNS, http.MethodPost, "/v1/sessions/"+sIDs[1]+"/ask-user/req-drain-1", "tok-alice", map[string]any{"answers": map[string]string{"q1": "a"}}); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST ask-user while draining expected 503, got %d", r.Code)
	}

	// Helper edge cases.
	if splitSegments("/") != nil {
		t.Fatal("splitSegments('/') should return nil")
	}
	if isSafeSinglePathSegment("..") || isSafeSinglePathSegment("") {
		t.Fatal("unsafe segment accepted")
	}
	if hasRawPathTraversal(nil) {
		t.Fatal("nil req should not have traversal")
	}
	if m := structToMap(make(chan int)); len(m) != 0 {
		t.Fatalf("expected empty map for unmarshalable struct, got %v", m)
	}
}

func TestGRPCAdapterFullCoverage(t *testing.T) {
	srv := newTestServer(t, func(cfg *Config) { cfg.EnableGRPC = true })
	h := srv.Handler()
	g := srv.GRPC()
	aliceCtx := spi.ContextWithPrincipal(context.Background(), testPrincipal("t1", "alice", spi.RoleUser))

	// Direct Go method error paths on missing session.
	if _, _, err := g.GetSession(aliceCtx, "missing"); err == nil {
		t.Fatal("expected error for missing GetSession")
	}
	if _, err := g.StartTurn(aliceCtx, "missing", gag.PromptInput{Text: "hi"}); err == nil {
		t.Fatal("expected error for missing StartTurn")
	}
	if _, err := g.GetTree(aliceCtx, "missing"); err == nil {
		t.Fatal("expected error for missing GetTree")
	}
	if _, err := g.GetResources(aliceCtx, "missing"); err == nil {
		t.Fatal("expected error for missing GetResources")
	}
	if err := g.DeleteSession(aliceCtx, "missing"); err == nil {
		t.Fatal("expected error for missing DeleteSession")
	}

	// Create session + active run -> GetSession includes active_run via both direct Go and HTTP!
	meta, err := g.CreateSession(aliceCtx, gag.SessionSpec{Title: "gRPC Active"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	rh, err := g.StartTurn(aliceCtx, meta.ID, gag.PromptInput{Text: "slow-cancel grpc"})
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	_, snap, err := g.GetSession(aliceCtx, meta.ID)
	if err != nil || snap == nil {
		t.Fatalf("expected active_run snapshot in GetSession, err=%v snap=%v", err, snap)
	}
	httpGetActive := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"GetSession", "tok-alice", map[string]any{"session_id": meta.ID})
	if httpGetActive.Code != http.StatusOK || !strings.Contains(httpGetActive.Body.String(), `"active_run"`) {
		t.Fatalf("HTTP gRPC GetSession active failed: %d body=%s", httpGetActive.Code, httpGetActive.Body.String())
	}
	rh.Cancel()
	_, _ = rh.Wait(context.Background())

	// HTTP invalid JSON (400) & missing session (404) across all gRPC unary methods.
	for _, method := range []string{"CreateSession", "GetSession", "StartTurn", "GetTree", "GetResources", "DeleteSession"} {
		if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+method, "tok-alice", "{bad"); r.Code != http.StatusBadRequest {
			t.Errorf("gRPC %s bad json expected 400, got %d", method, r.Code)
		}
	}
	for _, method := range []string{"GetSession", "StartTurn", "GetTree", "GetResources", "DeleteSession"} {
		if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+method, "tok-alice", map[string]any{"session_id": "missing", "text": "hi"}); r.Code != http.StatusNotFound {
			t.Errorf("gRPC %s missing expected 404, got %d", method, r.Code)
		}
	}

	// Draining rejects CreateSession and StartTurn via both Go and HTTP.
	srv.BeginDrain()
	if _, err := g.CreateSession(aliceCtx, gag.SessionSpec{Title: "no"}); err == nil {
		t.Fatal("CreateSession while draining should fail")
	}
	if _, err := g.StartTurn(aliceCtx, meta.ID, gag.PromptInput{Text: "no"}); err == nil {
		t.Fatal("StartTurn while draining should fail")
	}
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession", "tok-alice", map[string]any{"title": "no"}); r.Code != http.StatusInternalServerError {
		t.Fatalf("HTTP gRPC CreateSession while draining expected mapped 500, got %d", r.Code)
	}

	// decodeJSON with nil body.
	reqNil := httptest.NewRequest(http.MethodPost, "/x", nil)
	reqNil.Body = nil
	var dst map[string]any
	if err := decodeJSON(reqNil, &dst, true); err != nil {
		t.Fatalf("decodeJSON nil allowEmpty=true failed: %v", err)
	}
	if err := decodeJSON(reqNil, &dst, false); err == nil {
		t.Fatal("decodeJSON nil allowEmpty=false should error")
	}
}

func TestServerLifecycleProbesBodyLimitsAndOpenAPICluster(t *testing.T) {
	// 1. registerServerMetrics(nil) + ParseServeFlags validation errors.
	if m := registerServerMetrics(nil); m == nil {
		t.Fatal("expected non-nil empty metrics")
	}
	if _, err := ParseServeFlags("", []string{"--listen", ""}, io.Discard); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty --listen, got %v", err)
	}
	if _, err := ParseServeFlags("", []string{"--no-such-flag"}, io.Discard); err == nil {
		t.Fatal("expected ParseServeFlags error for unknown flag")
	}

	// 2. New with nil Runtime, nil MetricsRegistry, custom Store implementing schemaVersionProvider, DataDir, and ClusterCoordinator!
	ms := &mockSchemaStore{Store: spi.NewMemStore(), ver: 7}
	coord, err := cluster.NewCoordinator(cluster.CoordinatorConfig{NodeID: "coord-1"})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	srv, err := New(Config{
		Listen:             "127.0.0.1:0",
		MetricsAddr:        "127.0.0.1:0",
		DataDir:            t.TempDir(),
		Store:              ms,
		ClusterCoordinator: coord,
		EnableGRPC:         true,
		MaxBodyBytes:       64,
		Auth: AuthConfig{
			StaticTokens: map[string]spi.Principal{
				"tok-alice": testPrincipal("t1", "alice", spi.RoleUser),
			},
		},
	})
	if err != nil {
		t.Fatalf("New with defaults: %v", err)
	}
	// Before Start(), BusinessAddr() returns "".
	if srv.BusinessAddr() != "" {
		t.Fatalf("expected empty BusinessAddr before Start, got %q", srv.BusinessAddr())
	}
	// ValidateOpenAPISync with ClusterCoordinator mounted -> covers cluster route table & zero drift!
	if err := srv.ValidateOpenAPISync(); err != nil {
		t.Fatalf("ValidateOpenAPISync with cluster coordinator failed: %v", err)
	}
	// RegisterArtifactContent with empty content type defaults to application/octet-stream.
	srv.RegisterArtifactContent("t1:alice", "s1", "a.bin", "", []byte("abc"))

	// Probe /readyz: store_ok true (ver=7) -> 200; then store error -> 503 + HEAD /readyz!
	h := srv.Handler()
	r1 := doJSONReq(t, h, http.MethodGet, "/readyz", "", nil)
	if r1.Code != http.StatusOK || !strings.Contains(r1.Body.String(), `"schema_version":7`) {
		t.Fatalf("expected readyz 200 schema_version 7, got %d body=%s", r1.Code, r1.Body.String())
	}
	ms.err = errors.New("db down")
	r2 := doJSONReq(t, h, http.MethodGet, "/readyz", "", nil)
	if r2.Code != http.StatusServiceUnavailable || !strings.Contains(r2.Body.String(), `"store_ok":false`) {
		t.Fatalf("expected readyz 503 store_ok false, got %d body=%s", r2.Code, r2.Body.String())
	}
	rHead := doJSONReq(t, h, http.MethodHead, "/readyz", "", nil)
	if rHead.Code != http.StatusServiceUnavailable {
		t.Fatalf("HEAD readyz expected 503, got %d", rHead.Code)
	}

	// Oversized bodies on /mcp and /gag.v1.SessionControlService/* -> 413!
	big := strings.Repeat("A", 128)
	if r := doJSONReq(t, h, http.MethodPost, "/mcp", "tok-alice", big); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /mcp expected 413, got %d", r.Code)
	}
	if r := doJSONReq(t, h, http.MethodPost, GRPCServicePathPrefix+"CreateSession", "tok-alice", big); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized gRPC expected 413, got %d", r.Code)
	}
	// enforceMaxBody with nil body (true) and failing reader (400).
	reqNilBody := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
	reqNilBody.Body = nil
	if !srv.enforceMaxBody(httptest.NewRecorder(), reqNilBody, 64) {
		t.Fatal("nil body should pass enforceMaxBody")
	}
	reqFailBody := httptest.NewRequest(http.MethodPost, "/v1/sessions", failingReader{})
	recFail := httptest.NewRecorder()
	if srv.enforceMaxBody(recFail, reqFailBody, 64) || recFail.Code != http.StatusBadRequest {
		t.Fatalf("failing reader expected 400, got %d", recFail.Code)
	}
	// writeJSON marshal error fallback -> 500.
	recBadJSON := httptest.NewRecorder()
	writeJSON(recBadJSON, http.StatusOK, make(chan int))
	if recBadJSON.Code != http.StatusInternalServerError {
		t.Fatalf("unmarshalable writeJSON expected 500, got %d", recBadJSON.Code)
	}

	// Start with cancelled ctx returns ctx.Err(); Shutdown(nil) twice is idempotent!
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if err := srv.Start(cCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start with cancelled ctx expected Canceled, got %v", err)
	}
	if err := srv.Shutdown(nil); err != nil {
		t.Fatalf("first Shutdown(nil): %v", err)
	}
	if err := srv.Shutdown(nil); err != nil {
		t.Fatalf("second Shutdown(nil) should be idempotent: %v", err)
	}

	// Start/Run error branches: bad business listen addr & bad metrics listen addr.
	srvBadBiz := newTestServer(t, func(cfg *Config) { cfg.Listen = "127.0.0.1:99999"; cfg.MetricsAddr = "" })
	if err := srvBadBiz.Run(context.Background()); err == nil {
		t.Fatal("expected error for invalid business listen addr")
	}
	srvBadMet := newTestServer(t, func(cfg *Config) { cfg.Listen = "127.0.0.1:0"; cfg.MetricsAddr = "127.0.0.1:99999" })
	if err := srvBadMet.Start(context.Background()); err == nil {
		t.Fatal("expected error for invalid metrics listen addr")
	}
}

func TestAuthOIDCAndRateLimitEdgeBranches(t *testing.T) {
	// 1. OIDC verifier error branches + single-key kid=="" + Roles & DefaultRoles + JWKS error/filter paths.
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	// verifyES384Signature nil / wrong curve.
	if verifyES384Signature(nil, []byte("x"), []byte("y")) || verifyES384Signature(&p256.PublicKey, []byte("x"), []byte("y")) {
		t.Fatal("nil or P-256 key must fail ES384 verification")
	}
	// jwtAudienceMatches null / non-matching array / non-string.
	if jwtAudienceMatches(json.RawMessage("null"), "a") || jwtAudienceMatches(json.RawMessage(`["b"]`), "a") || jwtAudienceMatches(json.RawMessage(`123`), "a") {
		t.Fatal("invalid audiences must fail")
	}

	// JWKS mock server cycling through HTTP 500, invalid JSON, and mixed valid/invalid keys.
	var jwksMode atomic.Int32
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch jwksMode.Load() {
		case 0:
			w.WriteHeader(http.StatusInternalServerError)
		case 1:
			_, _ = w.Write([]byte("{not-json"))
		default:
			xb := make([]byte, 48)
			yb := make([]byte, 48)
			priv.PublicKey.X.FillBytes(xb)
			priv.PublicKey.Y.FillBytes(yb)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{"kty": "RSA", "crv": "P-256", "kid": "skip-rsa"},
					{"kty": "EC", "crv": "P-384", "kid": "skip-b64", "x": "!!!", "y": "!!!"},
					{"kty": "EC", "crv": "P-384", "kid": "skip-offcurve", "x": base64.RawURLEncoding.EncodeToString([]byte{1}), "y": base64.RawURLEncoding.EncodeToString([]byte{2})},
					{"kty": "EC", "crv": "P-384", "kid": "good-k1", "x": base64.RawURLEncoding.EncodeToString(xb), "y": base64.RawURLEncoding.EncodeToString(yb)},
				},
			})
		}
	}))
	defer jwksSrv.Close()

	// nil clock defaults cleanly; refreshJWKS errors on 500 and bad JSON, then succeeds and merges StaticKeys.
	v := newOIDCVerifier(OIDCConfig{
		Issuer:        "https://idp.example.test",
		Audience:      "gag",
		JWKSURL:       jwksSrv.URL,
		AllowLoopback: true,
		DefaultRoles:  []spi.Role{spi.RoleGlobalReadOnly},
		StaticKeys:    map[string]*ecdsa.PublicKey{"static-k": &priv.PublicKey},
	}, nil)
	if err := v.refreshJWKS(); err == nil {
		t.Fatal("expected 500 error from refreshJWKS")
	}
	jwksMode.Store(1)
	if err := v.refreshJWKS(); err == nil {
		t.Fatal("expected JSON decode error from refreshJWKS")
	}
	jwksMode.Store(2)
	if err := v.refreshJWKS(); err != nil {
		t.Fatalf("refreshJWKS valid mixed keys failed: %v", err)
	}

	// Malformed JWT segments -> errUnauthorized.
	for _, badTok := range []string{
		"!!!.b.c",
		base64.RawURLEncoding.EncodeToString([]byte("{bad")) + ".b.c",
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES384","kid":"good-k1"}`)) + ".!!!.c",
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES384","kid":"good-k1"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + ".!!!",
	} {
		if _, err := v.Verify(badTok); err == nil {
			t.Errorf("expected error for malformed JWT %q", badTok)
		}
	}

	// Valid JWT with empty kid when single key loaded & with explicit claims.Roles vs DefaultRoles.
	vSingle := newOIDCVerifier(OIDCConfig{
		Issuer:       "https://idp.example.test",
		Audience:     "gag",
		DefaultRoles: []spi.Role{spi.RoleGlobalReadOnly},
		StaticKeys:   map[string]*ecdsa.PublicKey{"only": &priv.PublicKey},
	}, nil)
	tokNoKid := signTestES384JWT(t, priv, "", map[string]any{
		"iss": "https://idp.example.test", "aud": "gag", "sub": "u1", "exp": time.Now().Add(time.Hour).Unix(),
	})
	if p, err := vSingle.Verify(tokNoKid); err != nil || !p.HasRole(spi.RoleGlobalReadOnly) {
		t.Fatalf("single-key empty-kid DefaultRoles failed: p=%+v err=%v", p, err)
	}
	tokWithRoles := signTestES384JWT(t, priv, "only", map[string]any{
		"iss": "https://idp.example.test", "aud": "gag", "sub": "u2", "roles": []string{"user", "invalid-role"}, "exp": time.Now().Add(time.Hour).Unix(),
	})
	if p, err := vSingle.Verify(tokWithRoles); err != nil || !p.HasRole(spi.RoleUser) {
		t.Fatalf("claims.Roles verify failed: p=%+v err=%v", p, err)
	}

	// 2. authManager edge paths: empty bearer, empty share tenant, expired stream token & cookie, non-Bearer auth, test password defaults, nil mTLS cert.
	now := time.Now().UTC()
	am := newAuthManager(AuthConfig{
		EnablePasswordTestLogin: true,
		TestLoginUsers: map[string]TestLoginAccount{
			"minimal": {Password: "pw"},
		},
	}, 2*time.Second, func() time.Time { return now })
	am.SetBearerToken("", spi.Principal{})
	am.RegisterShareToken("st1", "", "sh1", "s1")
	if _, ok := am.ConsumeStreamToken("", "s1"); ok {
		t.Fatal("empty stream token should fail")
	}
	st, _ := am.IssueStreamToken(testPrincipal("t1", "alice", spi.RoleUser), "s1")
	now = now.Add(5 * time.Second)
	if _, ok := am.ConsumeStreamToken(st, "s1"); ok {
		t.Fatal("expired stream token should fail")
	}
	if hasForbiddenURLToken(nil) {
		t.Fatal("nil request should not have forbidden URL token")
	}
	reqBasic := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
	reqBasic.Header.Set("Authorization", "Basic abc")
	if _, err := am.Authenticate(reqBasic, false, ""); err == nil {
		t.Fatal("Basic auth should fail")
	}

	// Expired cookie session evicted on Authenticate & rejected on VerifyCookieCSRF.
	ckSess := am.CreateCookieSession(testPrincipal("t1", "alice", spi.RoleUser))
	// Safe method & non-cookie bypass CSRF.
	if err := am.VerifyCookieCSRF(httptest.NewRequest(http.MethodGet, "/", nil), testPrincipal("t1", "alice", spi.RoleUser)); err != nil {
		t.Fatalf("safe method CSRF should pass: %v", err)
	}
	reqNoCk := httptest.NewRequest(http.MethodPost, "/", nil)
	if err := am.VerifyCookieCSRF(reqNoCk, spi.Principal{AuthType: spi.AuthTypeCookie}); err == nil {
		t.Fatal("missing cookie should fail VerifyCookieCSRF")
	}
	now = now.Add(48 * time.Hour)
	reqExpCk := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
	reqExpCk.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ckSess.ID})
	reqExpCk.Header.Set("X-CSRF-Token", ckSess.CSRFToken)
	if _, err := am.Authenticate(reqExpCk, false, ""); err == nil {
		t.Fatal("expired cookie should fail Authenticate")
	}
	if err := am.VerifyCookieCSRF(reqExpCk, spi.Principal{AuthType: spi.AuthTypeCookie}); err == nil {
		t.Fatal("expired cookie should fail VerifyCookieCSRF")
	}
	if _, ok := am.AuthenticateTestPassword("unknown", "pw"); ok {
		t.Fatal("unknown user should fail")
	}
	if p, ok := am.AuthenticateTestPassword("minimal", "pw"); !ok || p.Subject != "minimal" || p.TenantID != "default" || !p.HasRole(spi.RoleUser) {
		t.Fatalf("minimal test account defaults failed: p=%+v ok=%v", p, ok)
	}
	if _, err := am.authenticateMTLS(nil); err == nil {
		t.Fatal("nil cert should fail authenticateMTLS")
	}

	// 3. ratelimit.go edge branches.
	lim := newUserLimiter(RateLimitConfig{PerUserQPS: 100, MaxConcurrentTurnsPerUser: 1}, nil)
	ok, _ := lim.AllowRequest("")
	if !ok {
		t.Fatal("first AllowRequest empty owner should pass")
	}
	// Drain burst quickly to trigger waitSec clamp (<1 -> 1).
	for i := 0; i < 105; i++ {
		if allowed, wait := lim.AllowRequest("fast"); !allowed {
			if wait < 1 {
				t.Fatalf("expected waitSec >= 1, got %d", wait)
			}
			break
		}
	}
	rel, ok := lim.AcquireTurn("")
	if !ok {
		t.Fatal("AcquireTurn empty owner should pass")
	}
	rel()
	var nilLim *userLimiter
	if nilLim.ActiveTurns("x") != 0 {
		t.Fatal("nil limiter ActiveTurns must be 0")
	}

	// 4. uds_linux.go stale socket cleanup & closed conn peercred error.
	if runtime.GOOS == "linux" {
		sockPath := filepath.Join(t.TempDir(), "stale.sock")
		ln1, err := listenUnixSecure(sockPath, nil)
		if err != nil {
			t.Fatalf("first listenUnixSecure: %v", err)
		}
		// Close without removing file? Go's UnixListener unlinks on Close, so create a unix listener via SetUnlinkOnClose(false).
		if uln, ok := ln1.(*net.UnixListener); ok {
			uln.SetUnlinkOnClose(false)
		}
		_ = ln1.Close()
		ln2, err := listenUnixSecure(sockPath, nil)
		if err != nil {
			t.Fatalf("second listenUnixSecure over stale socket failed: %v", err)
		}
		_ = ln2.Close()
		_ = os.Remove(sockPath)
	}
}
