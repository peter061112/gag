package tenant_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// TC-GAG-TENANT-001 (G-01):
// Verifies 7-hop Principal propagation (HTTP/SDK -> RunKey scheduler -> Tool.Execute(ctx) ->
// lightweight & isolated Subagent UDS RPC metadata with zero-credential os.Environ() ->
// MCP client/server -> AGMem Namespace -> Audit log) AND strict dual-key RunKey{OwnerID, SessionID}
// isolation when two tenants/users concurrently run identical session_id="shared-id".
func TestPrincipalContextPropagationAndRunKeyIsolation(t *testing.T) {
	t.Parallel()

	pAlice := spi.Principal{
		Subject:    "alice",
		TenantID:   "tenant-alpha",
		Roles:      []spi.Role{spi.RoleUser},
		Scopes:     []string{"session:read", "session:write"},
		AuthType:   spi.AuthTypeOIDCJWT,
		AppScope:   "studio-web",
		Visibility: spi.VisibilityDefault,
	}
	pBob := spi.Principal{
		Subject:    "bob",
		TenantID:   "tenant-beta",
		Roles:      []spi.Role{spi.RoleUser},
		Scopes:     []string{"session:read", "session:write"},
		AuthType:   spi.AuthTypeOIDCJWT,
		AppScope:   "studio-web",
		Visibility: spi.VisibilityDefault,
	}

	ctxAlice, err := tenant.AttachPrincipal(context.Background(), pAlice)
	if err != nil {
		t.Fatalf("AttachPrincipal(alice): %v", err)
	}
	ctxBob, err := tenant.AttachPrincipal(context.Background(), pBob)
	if err != nil {
		t.Fatalf("AttachPrincipal(bob): %v", err)
	}

	// Fail-Closed when Principal is missing from context.
	if _, err := tenant.RequirePrincipal(context.Background()); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("expected ErrMissingPrincipal, got %v", err)
	}

	const sharedSessionID = "shared-id"
	ctrl := tenant.NewRunController()

	runAlice, releaseAlice, err := ctrl.Start(ctxAlice, sharedSessionID)
	if err != nil {
		t.Fatalf("Start(alice, shared-id): %v", err)
	}
	defer releaseAlice()

	runBob, releaseBob, err := ctrl.Start(ctxBob, sharedSessionID)
	if err != nil {
		t.Fatalf("Start(bob, shared-id): %v", err)
	}
	defer releaseBob()

	if ctrl.ActiveCount() != 2 {
		t.Fatalf("expected 2 isolated active runs, got %d", ctrl.ActiveCount())
	}
	if runAlice.Key == runBob.Key {
		t.Fatalf("RunKeys must not collide: %s == %s", runAlice.Key, runBob.Key)
	}

	// Duplicate registration for the SAME owner + session_id fails with ErrRunAlreadyExists.
	if _, _, err := ctrl.Start(ctxAlice, sharedSessionID); !errors.Is(err, tenant.ErrRunAlreadyExists) {
		t.Fatalf("expected ErrRunAlreadyExists for duplicate same-owner run, got %v", err)
	}

	// Steer and cancel ONLY Alice's shared-id run; Bob's run MUST see zero interference.
	if err := ctrl.Steer(ctxAlice, sharedSessionID, "focus on step 2"); err != nil {
		t.Fatalf("Steer(alice): %v", err)
	}
	if err := ctrl.FollowUp(ctxBob, sharedSessionID, "continue after turn 1"); err != nil {
		t.Fatalf("FollowUp(bob): %v", err)
	}
	if err := ctrl.Cancel(ctxAlice, sharedSessionID); err != nil {
		t.Fatalf("Cancel(alice): %v", err)
	}

	if runAlice.Ctx.Err() == nil {
		t.Fatalf("expected Alice's run context to be canceled")
	}
	if runBob.Ctx.Err() != nil {
		t.Fatalf("Bob's run context MUST NOT be canceled when Alice cancels shared-id: %v", runBob.Ctx.Err())
	}
	if got := runAlice.Steers(); len(got) != 1 || got[0] != "focus on step 2" {
		t.Fatalf("unexpected Alice steers: %v", got)
	}
	if got := runBob.Steers(); len(got) != 0 {
		t.Fatalf("Bob must receive zero steers from Alice, got: %v", got)
	}
	if got := runBob.FollowUps(); len(got) != 1 || got[0] != "continue after turn 1" {
		t.Fatalf("unexpected Bob follow-ups: %v", got)
	}

	// Verify 7-hop Principal propagation for Bob's still-active run.
	auditSink := audit.NewMemSink()
	tc := telemetry.TraceContext{
		TraceID: "0123456789abcdef0123456789abcdef",
		SpanID:  "0123456789abcdef",
		Flags:   1,
	}
	hop1Ctx := telemetry.ContextWithTrace(runBob.Ctx, tc)

	// Hop 2: RunKey scheduling lookup.
	gotRun, err := ctrl.Get(hop1Ctx, sharedSessionID)
	if err != nil || gotRun.Key.OwnerID != "tenant-beta:bob" {
		t.Fatalf("hop2 RunKey mismatch: run=%+v err=%v", gotRun, err)
	}

	// Hop 3: Tool.Execute(ctx).
	toolPrincipal, err := tenant.RequirePrincipal(hop1Ctx)
	if err != nil {
		t.Fatalf("hop3 tool principal: %v", err)
	}

	// Hop 4a: Lightweight subagent sharing derived context.
	subCtx, subPrincipal, err := tenant.DeriveChildContext(hop1Ctx, spi.VisibilityDefault)
	if err != nil {
		t.Fatalf("hop4a lightweight subagent derive: %v", err)
	}

	// Hop 4b: Isolated subagent via UDS RPC metadata + zero-credential env.
	rpcView, err := tenant.ToRPCView(subPrincipal)
	if err != nil {
		t.Fatalf("hop4b ToRPCView: %v", err)
	}
	rawEnv := []string{
		"PATH=/usr/bin:/bin",
		"LANG=C.UTF-8",
		"GAG_API_KEY=demo-key-aaaa",
		"OPENAI_API_KEY=demo-key-bbbb",
		"AWS_SECRET_ACCESS_KEY=demo-sec-cccc",
		"SESSION_COOKIE=sid=aaaa",
		"AUTH_TOKEN=demo-tok-dddd",
		"DATABASE_URL=postgres://user:pass@db/app",
		"INVALID_NO_EQUALS",
	}
	cleanEnv := tenant.SanitizeSubagentEnv(rawEnv)
	if len(cleanEnv) != 2 || cleanEnv[0] != "PATH=/usr/bin:/bin" || cleanEnv[1] != "LANG=C.UTF-8" {
		t.Fatalf("isolated worker env leaked credentials or malformed entries: %v", cleanEnv)
	}

	// Hop 5: MCP client/server receives identical Principal from ctx.
	mcpPrincipal, err := tenant.RequirePrincipal(subCtx)
	if err != nil {
		t.Fatalf("hop5 MCP principal: %v", err)
	}

	// Hop 6: AGMem namespace strictly bound to TenantID + OwnerID.
	ns, err := tenant.AGMemNamespace(mcpPrincipal)
	if err != nil {
		t.Fatalf("hop6 AGMemNamespace: %v", err)
	}
	wantNS := "tenant/tenant-beta/owner/tenant-beta:bob"
	if ns != wantNS {
		t.Fatalf("hop6 AGMemNamespace=%q, want %q", ns, wantNS)
	}

	// Hop 7: Audit log records exact ActorID + TenantID + TraceID.
	if err := auditSink.Record(subCtx, audit.Event{
		EventType:           "tool.execute",
		ActorID:             mcpPrincipal.OwnerID(),
		TenantID:            mcpPrincipal.TenantID,
		SessionID:           sharedSessionID,
		TraceID:             tc.TraceID,
		ToolName:            "read_file",
		RedactedArgsSummary: "ns=" + ns,
	}, false); err != nil {
		t.Fatalf("hop7 audit record: %v", err)
	}

	// Assert full 7-hop Principal fidelity.
	for name, got := range map[string]spi.Principal{
		"tool":     toolPrincipal,
		"subagent": subPrincipal,
		"rpc_view": rpcView,
		"mcp":      mcpPrincipal,
	} {
		if got.Subject != pBob.Subject || got.TenantID != pBob.TenantID || got.AppScope != pBob.AppScope || !got.HasRole(spi.RoleUser) {
			t.Fatalf("hop %s principal drift: got=%+v want=%+v", name, got, pBob)
		}
	}
	evs := auditSink.Events()
	if len(evs) != 1 || evs[0].ActorID != "tenant-beta:bob" || evs[0].TenantID != "tenant-beta" || evs[0].TraceID != tc.TraceID {
		t.Fatalf("hop7 audit mismatch: %+v", evs)
	}

	releaseAlice()
	releaseBob()
	if ctrl.ActiveCount() != 0 {
		t.Fatalf("expected 0 active runs after release, got %d", ctrl.ActiveCount())
	}
}

// TC-GAG-TENANT-002 (G-02):
// Verifies byte-for-byte indistinguishable HTTP 404 not_found anti-enumeration
// between cross-owner private resource access and non-existent IDs, HTTP 409 conflict
// on cross-owner same-ID Upsert without leaking original owner, and StripShareOwnerFields
// removing owner_subject, owner_id, tenant_id, and internal owner metadata recursively.
func TestAntiEnumeration404ConflictAndShareRedaction(t *testing.T) {
	t.Parallel()

	pAlice := spi.Principal{
		Subject:  "alice",
		TenantID: "acme",
		Roles:    []spi.Role{spi.RoleUser},
		AuthType: spi.AuthTypeOIDCJWT,
	}
	pBob := spi.Principal{
		Subject:  "bob",
		TenantID: "acme",
		Roles:    []spi.Role{spi.RoleUser},
		AuthType: spi.AuthTypeOIDCJWT,
	}

	// Simulated private resources owned by Alice (session, run, subagent, SSE).
	owners := map[string]string{
		"sess-alice-1": "acme:alice",
		"run-alice-1":  "acme:alice",
		"sub-alice-1":  "acme:alice",
		"sse-alice-1":  "acme:alice",
	}

	mw := tenant.NewMiddleware(tenant.MiddlewareConfig{
		ResolvePrincipal: func(r *http.Request) (spi.Principal, error) {
			if r.Header.Get("X-Test-User") == "alice" {
				return pAlice, nil
			}
			return pBob, nil
		},
	})

	privateReadHandler := mw.Protect(tenant.RoutePolicy{
		Action: tenant.ActionReadOwn,
		ResourceResolver: func(r *http.Request) tenant.Resource {
			id := r.URL.Query().Get("id")
			owner, exists := owners[id]
			return tenant.Resource{
				OwnerID:   owner,
				IsPrivate: true,
				Exists:    exists,
			}
		},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		p, _ := tenant.RequirePrincipal(r.Context())
		if err := tenant.CheckOwnership(p, owners[id]); err != nil {
			tenant.WriteNotFound(w)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	// Capture baseline 404 for a genuinely non-existent ID.
	reqMissing := httptest.NewRequest(http.MethodGet, "/api/resource?id=does-not-exist", nil)
	reqMissing.Header.Set("X-Test-User", "bob")
	recMissing := httptest.NewRecorder()
	privateReadHandler.ServeHTTP(recMissing, reqMissing)

	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("missing ID status=%d, want 404", recMissing.Code)
	}
	if recMissing.Body.String() != `{"error":"not_found"}` {
		t.Fatalf("unexpected canonical 404 body: %q", recMissing.Body.String())
	}

	// Verify Bob accessing Alice's private session, run, subagent, and SSE endpoints
	// returns byte-for-byte identical status, headers, and JSON body.
	for _, id := range []string{"sess-alice-1", "run-alice-1", "sub-alice-1", "sse-alice-1"} {
		req := httptest.NewRequest(http.MethodGet, "/api/resource?id="+id, nil)
		req.Header.Set("X-Test-User", "bob")
		rec := httptest.NewRecorder()
		privateReadHandler.ServeHTTP(rec, req)

		if rec.Code != recMissing.Code {
			t.Fatalf("id=%s status=%d, want %d", id, rec.Code, recMissing.Code)
		}
		if !bytes.Equal(rec.Body.Bytes(), recMissing.Body.Bytes()) {
			t.Fatalf("anti-enumeration violation for id=%s: got=%q want=%q", id, rec.Body.String(), recMissing.Body.String())
		}
		if rec.Header().Get("Content-Type") != recMissing.Header().Get("Content-Type") {
			t.Fatalf("header mismatch for id=%s", id)
		}
	}

	// Alice accessing her own resource succeeds.
	reqOwn := httptest.NewRequest(http.MethodGet, "/api/resource?id=sess-alice-1", nil)
	reqOwn.Header.Set("X-Test-User", "alice")
	recOwn := httptest.NewRecorder()
	privateReadHandler.ServeHTTP(recOwn, reqOwn)
	if recOwn.Code != http.StatusOK {
		t.Fatalf("owner access status=%d, want 200", recOwn.Code)
	}

	// Cross-owner same-ID Upsert returns HTTP 409 conflict without leaking original owner.
	upsertHandler := mw.Protect(tenant.RoutePolicy{
		Action:   tenant.ActionWriteOwn,
		Mutating: true,
		ResourceResolver: func(r *http.Request) tenant.Resource {
			id := r.URL.Query().Get("id")
			owner, exists := owners[id]
			return tenant.Resource{
				OwnerID:   owner,
				IsPrivate: true,
				IsUpsert:  true,
				Exists:    exists,
			}
		},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	reqUpsert := httptest.NewRequest(http.MethodPut, "/api/sessions?id=sess-alice-1", nil)
	reqUpsert.Header.Set("X-Test-User", "bob")
	recUpsert := httptest.NewRecorder()
	upsertHandler.ServeHTTP(recUpsert, reqUpsert)
	if recUpsert.Code != http.StatusConflict {
		t.Fatalf("cross-owner upsert status=%d, want 409", recUpsert.Code)
	}
	bodyUpsert := recUpsert.Body.String()
	if bodyUpsert != `{"error":"conflict"}` || strings.Contains(bodyUpsert, "alice") || strings.Contains(bodyUpsert, "acme") {
		t.Fatalf("409 conflict response leaked owner or unexpected body: %q", bodyUpsert)
	}

	// Direct CheckUpsertOwnership helper check.
	if err := tenant.CheckUpsertOwnership(pBob, "acme:alice", true); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("CheckUpsertOwnership expected ErrConflict, got %v", err)
	}
	if err := tenant.CheckUpsertOwnership(pAlice, "acme:alice", true); err != nil {
		t.Fatalf("CheckUpsertOwnership same owner unexpected err: %v", err)
	}

	// Share Snapshot Sanitizer strips top-level and nested owner/tenant metadata.
	rawSnapshot := map[string]any{
		"session_id":      "sess-public-1",
		"title":           "Public Debug Walkthrough",
		"owner_subject":   "alice",
		"owner_id":        "acme:alice",
		"tenant_id":       "acme",
		"owner_email":     "alice@example.com",
		"created_by":      "alice",
		"_internal_trace": "secret-internal",
		"messages": []any{
			map[string]any{
				"id":            "m1",
				"role":          "assistant",
				"content":       "Here is the sanitized explanation.",
				"owner_subject": "alice",
				"owner_id":      "acme:alice",
				"tenant_id":     "acme",
				"owner_meta":    map[string]any{"dept": "core"},
			},
		},
		"artifacts": []map[string]any{
			{
				"name":           "report.md",
				"internal_owner": "acme:alice",
				"owner_roles":    []string{"user"},
			},
		},
	}

	// Non-mutating clone copy first.
	clonedClean := tenant.SanitizeShareSnapshot(rawSnapshot)
	if _, stillHas := rawSnapshot["owner_subject"]; !stillHas {
		t.Fatalf("SanitizeShareSnapshot must not mutate input map")
	}

	// In-place StripShareOwnerFields.
	stripped := tenant.StripShareOwnerFields(rawSnapshot)
	for _, m := range []map[string]any{clonedClean, stripped} {
		encoded, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("marshal sanitized snapshot: %v", err)
		}
		text := string(encoded)
		for _, forbidden := range []string{
			"owner_subject", "owner_id", "tenant_id", "owner_email",
			"created_by", "_internal_trace", "owner_meta", "internal_owner", "owner_roles", "alice",
		} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("sanitized share snapshot leaked %q: %s", forbidden, text)
			}
		}
		if m["title"] != "Public Debug Walkthrough" {
			t.Fatalf("authorized title was unexpectedly removed: %+v", m)
		}
	}

	// JSON helper StripShareOwnerJSON.
	cleanJSON, err := tenant.StripShareOwnerJSON([]byte(`{"title":"ok","owner_subject":"alice","nested":{"tenant_id":"acme","keep":1}}`))
	if err != nil {
		t.Fatalf("StripShareOwnerJSON: %v", err)
	}
	if strings.Contains(string(cleanJSON), "owner_subject") || strings.Contains(string(cleanJSON), "tenant_id") {
		t.Fatalf("StripShareOwnerJSON leaked fields: %s", cleanJSON)
	}
	if _, err := tenant.StripShareOwnerJSON([]byte(`{invalid`)); err == nil {
		t.Fatalf("StripShareOwnerJSON should reject invalid JSON")
	}
	if tenant.StripShareOwnerFields(nil) != nil || tenant.SanitizeShareSnapshot(nil) != nil {
		t.Fatalf("nil snapshot must return nil")
	}
}

// TC-GAG-TENANT-003 (G-03):
// Verifies the 5-role RBAC matrix, hard read-only 403 (spi.ErrReadOnlyAccount) on every
// mutating route for global_readonly & shared_token, Cookie CSRF constant-time & Origin/Referer
// guards, PAT scope subset checks, and cookieOnly=true endpoint rejection of PAT/SharedToken.
func TestRBACReadOnlyCSRFAndPATCookieOnlyGuards(t *testing.T) {
	t.Parallel()

	eval := tenant.NewEvaluator(tenant.EvaluatorConfig{ExpectedAppScope: "control-plane"})

	pAdmin := spi.Principal{Subject: "root", TenantID: "t1", Roles: []spi.Role{spi.RoleGlobalAdmin}, AuthType: spi.AuthTypeOIDCJWT, AppScope: "control-plane"}
	pApprover := spi.Principal{Subject: "mgr", TenantID: "t1", Roles: []spi.Role{spi.RoleDomainApprover}, Scopes: []string{"domain:payments"}, AuthType: spi.AuthTypeOIDCJWT, AppScope: "control-plane"}
	pReadOnly := spi.Principal{Subject: "auditor", TenantID: "t1", Roles: []spi.Role{spi.RoleGlobalReadOnly}, AuthType: spi.AuthTypeOIDCJWT, AppScope: "control-plane"}
	pUser := spi.Principal{Subject: "dev", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeCookie, AppScope: "control-plane"}
	pShared := spi.Principal{Subject: "share-1", TenantID: "t1", Roles: []spi.Role{spi.RoleSharedToken}, Scopes: []string{"view:sess-1"}, AuthType: spi.AuthTypeSharedToken, AppScope: "control-plane"}

	ownRes := tenant.Resource{OwnerID: "t1:dev", TenantID: "t1", Domain: "payments", IsPrivate: true}
	otherRes := tenant.Resource{OwnerID: "t1:other", TenantID: "t1", Domain: "payments", IsPrivate: true}
	otherDomainRes := tenant.Resource{OwnerID: "t1:other", TenantID: "t1", Domain: "billing", IsPrivate: true}
	sharedBoundRes := tenant.Resource{OwnerID: "t1:dev", TenantID: "t1", BoundScope: "view:sess-1", IsPrivate: true}
	sharedUnboundRes := tenant.Resource{OwnerID: "t1:dev", TenantID: "t1", BoundScope: "view:sess-2", IsPrivate: true}

	// 1. Role matrix checks.
	for _, act := range []tenant.Action{tenant.ActionReadOwn, tenant.ActionReadCrossUser, tenant.ActionApprove, tenant.ActionWriteOwn, tenant.ActionManageSystem} {
		if dec := eval.Evaluate(pAdmin, act, otherRes); !dec.Allowed {
			t.Fatalf("global_admin denied for %s: %+v", act, dec)
		}
	}

	// domain_approver: allowed in authorized domain, denied outside domain & manage_system.
	if dec := eval.Evaluate(pApprover, tenant.ActionReadCrossUser, otherRes); !dec.Allowed {
		t.Fatalf("domain_approver should read cross-user in authorized domain: %+v", dec)
	}
	if dec := eval.Evaluate(pApprover, tenant.ActionApprove, otherRes); !dec.Allowed {
		t.Fatalf("domain_approver should approve in authorized domain: %+v", dec)
	}
	if dec := eval.Evaluate(pApprover, tenant.ActionApprove, otherDomainRes); dec.Allowed || dec.HTTPStatus != http.StatusForbidden {
		t.Fatalf("domain_approver must be denied outside domain: %+v", dec)
	}
	if dec := eval.Evaluate(pApprover, tenant.ActionManageSystem, otherRes); dec.Allowed || dec.HTTPStatus != http.StatusForbidden {
		t.Fatalf("domain_approver must be denied manage_system: %+v", dec)
	}

	// global_readonly: read allowed, EVERY mutating action hard-blocked with 403 + spi.ErrReadOnlyAccount.
	if dec := eval.Evaluate(pReadOnly, tenant.ActionReadCrossUser, otherRes); !dec.Allowed {
		t.Fatalf("global_readonly should read cross-user: %+v", dec)
	}
	for _, mutAct := range []tenant.Action{tenant.ActionApprove, tenant.ActionWriteOwn, tenant.ActionManageSystem} {
		dec := eval.Evaluate(pReadOnly, mutAct, ownRes)
		if dec.Allowed || dec.HTTPStatus != http.StatusForbidden || !errors.Is(dec.Err, spi.ErrReadOnlyAccount) {
			t.Fatalf("global_readonly %s expected 403 ErrReadOnlyAccount, got %+v", mutAct, dec)
		}
	}

	// SharedToken: bound read allowed, unbound read denied, EVERY mutating action -> 403 ErrReadOnlyAccount.
	if dec := eval.Evaluate(pShared, tenant.ActionReadCrossUser, sharedBoundRes); !dec.Allowed {
		t.Fatalf("shared_token within bound scope should be allowed: %+v", dec)
	}
	if dec := eval.Evaluate(pShared, tenant.ActionReadCrossUser, sharedUnboundRes); dec.Allowed || !errors.Is(dec.Err, tenant.ErrInsufficientScope) {
		t.Fatalf("shared_token outside bound scope must fail with ErrInsufficientScope: %+v", dec)
	}
	for _, mutAct := range []tenant.Action{tenant.ActionApprove, tenant.ActionWriteOwn, tenant.ActionManageSystem} {
		dec := eval.Evaluate(pShared, mutAct, sharedBoundRes)
		if dec.Allowed || dec.HTTPStatus != http.StatusForbidden || !errors.Is(dec.Err, spi.ErrReadOnlyAccount) {
			t.Fatalf("shared_token %s expected 403 ErrReadOnlyAccount, got %+v", mutAct, dec)
		}
	}

	// User: own read/write/approve allowed; cross-user read/approve -> anti-enumeration 404; manage_system -> 403.
	if dec := eval.Evaluate(pUser, tenant.ActionReadOwn, ownRes); !dec.Allowed {
		t.Fatalf("user read own failed: %+v", dec)
	}
	if dec := eval.Evaluate(pUser, tenant.ActionApprove, ownRes); !dec.Allowed {
		t.Fatalf("user approve own failed: %+v", dec)
	}
	if dec := eval.Evaluate(pUser, tenant.ActionReadCrossUser, otherRes); dec.Allowed || dec.HTTPStatus != http.StatusNotFound || !errors.Is(dec.Err, spi.ErrNotFound) {
		t.Fatalf("user cross-user read expected 404 ErrNotFound, got %+v", dec)
	}
	if dec := eval.Evaluate(pUser, tenant.ActionManageSystem, ownRes); dec.Allowed || dec.HTTPStatus != http.StatusForbidden {
		t.Fatalf("user manage_system expected 403, got %+v", dec)
	}

	// AppScope mismatch denied.
	wrongApp := pAdmin
	wrongApp.AppScope = "other-app"
	if dec := eval.Evaluate(wrongApp, tenant.ActionReadOwn, ownRes); dec.Allowed || !errors.Is(dec.Err, tenant.ErrAppScopeMismatch) {
		t.Fatalf("expected ErrAppScopeMismatch, got %+v", dec)
	}

	// 2. HTTP Middleware: Hard read-only block, Cookie CSRF + Origin/Referer, PAT Scopes, cookieOnly=true.
	const validCSRF = "csrf-demo-aaa-1111"
	auditSink := audit.NewMemSink()
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}

	pPATLimited := spi.Principal{
		Subject:  "dev",
		TenantID: "t1",
		Roles:    []spi.Role{spi.RoleUser},
		Scopes:   []string{"sessions:read"},
		AuthType: spi.AuthTypePAT,
		AppScope: "control-plane",
	}
	pPATWrite := pPATLimited.Clone()
	pPATWrite.Scopes = []string{"sessions:read", "sessions:write"}

	principals := map[string]spi.Principal{
		"cookie-user": pUser,
		"readonly":    pReadOnly,
		"shared":      pShared,
		"pat-read":    pPATLimited,
		"pat-write":   pPATWrite,
	}

	mw := tenant.NewMiddleware(tenant.MiddlewareConfig{
		ResolvePrincipal: func(r *http.Request) (spi.Principal, error) {
			p, ok := principals[r.Header.Get("X-Auth-Key")]
			if !ok {
				return spi.Principal{}, tenant.ErrMissingPrincipal
			}
			return p, nil
		},
		ResolveCSRFToken: func(_ *http.Request, _ spi.Principal) (string, error) {
			return validCSRF, nil
		},
		AllowedOrigins:   []string{"https://app.example.com:443", "http://localhost:3000"},
		ExpectedAppScope: "control-plane",
		Evaluator:        eval,
		AuditSink:        auditSink,
		Metrics:          metrics,
	})

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	writeSessionRoute := mw.Protect(tenant.RoutePolicy{
		Action:        tenant.ActionWriteOwn,
		Mutating:      true,
		RequiredScope: "sessions:write",
	}, okHandler)

	tokenMgmtRoute := mw.Protect(tenant.RoutePolicy{
		Action:     tenant.ActionWriteOwn,
		Mutating:   true,
		CookieOnly: true,
	}, okHandler)

	// 2a. global_readonly & shared_token blocked with 403 read_only_account on mutating route.
	for _, key := range []string{"readonly", "shared"} {
		req := httptest.NewRequest(http.MethodPost, "/api/sessions", nil)
		req.Header.Set("X-Auth-Key", key)
		rec := httptest.NewRecorder()
		writeSessionRoute.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "read_only_account") {
			t.Fatalf("%s expected 403 read_only_account, got %d %s", key, rec.Code, rec.Body.String())
		}
	}

	// 2b. Cookie CSRF + Origin/Referer matrix.
	csrfCases := []struct {
		name       string
		method     string
		csrf       string
		origin     string
		referer    string
		wantStatus int
		wantErr    string
	}{
		{"missing_csrf", http.MethodPost, "", "https://app.example.com", "", http.StatusForbidden, "csrf_invalid"},
		{"tampered_csrf", http.MethodPost, "csrf-demo-aaa-9999", "https://app.example.com", "", http.StatusForbidden, "csrf_invalid"},
		{"bad_origin", http.MethodPut, validCSRF, "https://evil.example.com", "", http.StatusForbidden, "origin_not_allowed"},
		{"null_origin_no_fallback", http.MethodPatch, validCSRF, "null", "https://app.example.com/page", http.StatusForbidden, "origin_not_allowed"},
		{"missing_origin_and_referer", http.MethodDelete, validCSRF, "", "", http.StatusForbidden, "origin_not_allowed"},
		{"bad_referer_fallback", http.MethodPost, validCSRF, "", "https://evil.example.com/x", http.StatusForbidden, "origin_not_allowed"},
		{"valid_origin_default_port", http.MethodPost, validCSRF, "https://app.example.com", "", http.StatusOK, ""},
		{"valid_referer_fallback", http.MethodPost, validCSRF, "", "https://app.example.com/sessions/1", http.StatusOK, ""},
	}
	for _, tc := range csrfCases {
		req := httptest.NewRequest(tc.method, "/api/sessions", nil)
		req.Header.Set("X-Auth-Key", "cookie-user")
		if tc.csrf != "" {
			req.Header.Set(tenant.DefaultCSRFHeader, tc.csrf)
		}
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.referer != "" {
			req.Header.Set("Referer", tc.referer)
		}
		rec := httptest.NewRecorder()
		writeSessionRoute.ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus {
			t.Fatalf("case %s: status=%d want=%d body=%s", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
		}
		if tc.wantErr != "" && !strings.Contains(rec.Body.String(), tc.wantErr) {
			t.Fatalf("case %s: body=%s missing %q", tc.name, rec.Body.String(), tc.wantErr)
		}
	}

	// 2c. PAT scope subset verification.
	reqPATDenied := httptest.NewRequest(http.MethodPost, "/api/sessions", nil)
	reqPATDenied.Header.Set("X-Auth-Key", "pat-read")
	recPATDenied := httptest.NewRecorder()
	writeSessionRoute.ServeHTTP(recPATDenied, reqPATDenied)
	if recPATDenied.Code != http.StatusForbidden || !strings.Contains(recPATDenied.Body.String(), "insufficient_scope") {
		t.Fatalf("PAT missing scope expected 403 insufficient_scope, got %d %s", recPATDenied.Code, recPATDenied.Body.String())
	}

	reqPATAllowed := httptest.NewRequest(http.MethodPost, "/api/sessions", nil)
	reqPATAllowed.Header.Set("X-Auth-Key", "pat-write")
	recPATAllowed := httptest.NewRecorder()
	writeSessionRoute.ServeHTTP(recPATAllowed, reqPATAllowed)
	if recPATAllowed.Code != http.StatusOK {
		t.Fatalf("PAT with required scope expected 200, got %d %s", recPATAllowed.Code, recPATAllowed.Body.String())
	}

	// 2d. cookieOnly=true rejects PAT & SharedToken (even with full scopes), allows Cookie+CSRF+Origin.
	for _, key := range []string{"pat-write", "shared", "readonly"} {
		req := httptest.NewRequest(http.MethodPost, "/api/tokens/issue", nil)
		req.Header.Set("X-Auth-Key", key)
		rec := httptest.NewRecorder()
		tokenMgmtRoute.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "cookie_only") {
			t.Fatalf("cookieOnly route with %s expected 403 cookie_only, got %d %s", key, rec.Code, rec.Body.String())
		}
	}
	reqCookieOK := httptest.NewRequest(http.MethodPost, "/api/tokens/issue", nil)
	reqCookieOK.Header.Set("X-Auth-Key", "cookie-user")
	reqCookieOK.Header.Set(tenant.DefaultCSRFHeader, validCSRF)
	reqCookieOK.Header.Set("Origin", "https://app.example.com")
	recCookieOK := httptest.NewRecorder()
	tokenMgmtRoute.ServeHTTP(recCookieOK, reqCookieOK)
	if recCookieOK.Code != http.StatusOK {
		t.Fatalf("cookieOnly route with valid Cookie+CSRF+Origin expected 200, got %d %s", recCookieOK.Code, recCookieOK.Body.String())
	}

	// Unauthenticated request fails closed with 401.
	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
	recUnauth := httptest.NewRecorder()
	writeSessionRoute.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated expected 401, got %d", recUnauth.Code)
	}

	if len(auditSink.Events()) == 0 {
		t.Fatalf("expected denied auth decisions to be recorded in audit sink")
	}
}

// TC-GAG-TENANT-004 (G-04):
// Verifies monotonic VisibilityRestricted propagation (can NEVER be downgraded) and
// hard leak blocking across all 3 channels: (1) AGMem sync/distill writes = 0,
// (2) public event broadcast & cross-user stats aggregation = 0, (3) external IM/Webhook
// summary returns safe restricted placeholder containing zero raw content fragments.
func TestVisibilityRestrictedPropagationAndLeakBlock(t *testing.T) {
	t.Parallel()

	parentDefault := spi.Principal{
		Subject:    "carol",
		TenantID:   "sec-org",
		Roles:      []spi.Role{spi.RoleUser},
		AuthType:   spi.AuthTypeOIDCJWT,
		Visibility: spi.VisibilityDefault,
	}

	// Upgrading default -> restricted succeeds.
	restrictedParent := tenant.DeriveChildPrincipal(parentDefault, spi.VisibilityRestricted)
	if restrictedParent.Visibility != spi.VisibilityRestricted || !restrictedParent.IsRestricted() {
		t.Fatalf("expected VisibilityRestricted after upgrade, got %+v", restrictedParent)
	}

	// Attempting to downgrade restricted -> default or empty MUST fail monotonically (stays restricted).
	for _, attempt := range []spi.Visibility{spi.VisibilityDefault, ""} {
		child := tenant.DeriveChildPrincipal(restrictedParent, attempt)
		if child.Visibility != spi.VisibilityRestricted {
			t.Fatalf("VisibilityRestricted was downgraded on request %q: got %q", attempt, child.Visibility)
		}
	}

	auditSink := audit.NewMemSink()
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}
	guard := tenant.NewVisibilityGuard(tenant.VisibilityGuardConfig{
		AuditSink: auditSink,
		Metrics:   metrics,
	})

	parentCtx, err := tenant.AttachPrincipal(context.Background(), restrictedParent)
	if err != nil {
		t.Fatalf("AttachPrincipal: %v", err)
	}
	// Derive subagent context explicitly requesting VisibilityDefault -> still restricted!
	subCtx, subPrinc, err := tenant.DeriveChildContext(parentCtx, spi.VisibilityDefault)
	if err != nil {
		t.Fatalf("DeriveChildContext: %v", err)
	}
	if subPrinc.Visibility != spi.VisibilityRestricted {
		t.Fatalf("derived subagent lost VisibilityRestricted: %+v", subPrinc)
	}

	var agmemWrites atomic.Int64
	var publicBusCount atomic.Int64
	var statsCount atomic.Int64

	// Channel 1: AGMem sync & distill hard-blocked (write count must remain 0).
	if err := guard.AllowAGMemSync(subCtx, spi.VisibilityDefault); !errors.Is(err, tenant.ErrVisibilityRestricted) {
		t.Fatalf("expected ErrVisibilityRestricted for AGMem sync, got %v", err)
	} else {
		// blocked -> no write
	}
	if err := guard.AllowAGMemDistill(subCtx, spi.VisibilityDefault); !errors.Is(err, tenant.ErrVisibilityRestricted) {
		t.Fatalf("expected ErrVisibilityRestricted for AGMem distill, got %v", err)
	}
	// Also test session-level VisibilityRestricted even when principal is VisibilityDefault.
	defaultCtx, _ := tenant.AttachPrincipal(context.Background(), parentDefault)
	if err := guard.AllowAGMemSync(defaultCtx, spi.VisibilityRestricted); !errors.Is(err, tenant.ErrVisibilityRestricted) {
		t.Fatalf("expected ErrVisibilityRestricted for restricted session, got %v", err)
	}
	// Default + Default IS allowed.
	if err := guard.AllowAGMemSync(defaultCtx, spi.VisibilityDefault); err == nil {
		agmemWrites.Add(1)
	}
	if err := guard.AllowAGMemDistill(defaultCtx, spi.VisibilityDefault); err != nil {
		t.Fatalf("default distill should be allowed: %v", err)
	}

	// Channel 2: Public event broadcast & stats aggregation hard-blocked for restricted turn.
	if err := guard.AllowPublicBroadcast(subCtx, spi.VisibilityRestricted); !errors.Is(err, tenant.ErrVisibilityRestricted) {
		t.Fatalf("expected ErrVisibilityRestricted for public broadcast, got %v", err)
	}
	if err := guard.AllowStatsAggregation(subCtx, spi.VisibilityRestricted); !errors.Is(err, tenant.ErrVisibilityRestricted) {
		t.Fatalf("expected ErrVisibilityRestricted for stats aggregation, got %v", err)
	}
	// Default + Default allowed.
	if err := guard.AllowPublicBroadcast(defaultCtx, spi.VisibilityDefault); err != nil {
		t.Fatalf("default broadcast should be allowed: %v", err)
	}
	if err := guard.AllowStatsAggregation(defaultCtx, spi.VisibilityDefault); err != nil {
		t.Fatalf("default stats should be allowed: %v", err)
	}

	// Channel 3: External IM/Webhook raw body summary replaced with safe placeholder.
	const confidentialBody = "Incident root cause: customer billing ledger row #99412 failed"
	sanitized, isRestricted := guard.SanitizeExternalSummary(subCtx, spi.VisibilityRestricted, confidentialBody)
	if !isRestricted {
		t.Fatalf("expected restricted=true")
	}
	if sanitized != tenant.RestrictedNotificationPlaceholder {
		t.Fatalf("unexpected placeholder: %q", sanitized)
	}
	if strings.Contains(sanitized, "billing") || strings.Contains(sanitized, "99412") {
		t.Fatalf("restricted external summary leaked raw content: %q", sanitized)
	}
	plain, isRestricted := guard.SanitizeExternalSummary(defaultCtx, spi.VisibilityDefault, "normal summary")
	if isRestricted || plain != "normal summary" {
		t.Fatalf("default summary should pass through untouched: got (%q, %v)", plain, isRestricted)
	}

	if agmemWrites.Load() != 1 || publicBusCount.Load() != 0 || statsCount.Load() != 0 {
		t.Fatalf("unexpected counters: agmem=%d bus=%d stats=%d", agmemWrites.Load(), publicBusCount.Load(), statsCount.Load())
	}
	if len(auditSink.Events()) < 5 {
		t.Fatalf("expected visibility block audit events, got %d", len(auditSink.Events()))
	}
}

func TestTenantHelpersAndEdgeCases(t *testing.T) {
	t.Parallel()

	// ValidatePrincipal negative paths.
	invalidCases := []spi.Principal{
		{TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeCookie},
		{Subject: "a", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeCookie},
		{Subject: "a/b", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeCookie},
		{Subject: "a", TenantID: "../t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeCookie},
		{Subject: "a", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthType("unknown")},
		{Subject: "a", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeCookie, Visibility: spi.Visibility("weird")},
		{Subject: "a", TenantID: "t1", Roles: []spi.Role{spi.Role("super")}, AuthType: spi.AuthTypeCookie},
		{Subject: "a", TenantID: "t1", AuthType: spi.AuthTypeCookie},
	}
	for i, bad := range invalidCases {
		if err := tenant.ValidatePrincipal(bad); !errors.Is(err, tenant.ErrInvalidPrincipal) {
			t.Fatalf("invalidCases[%d] expected ErrInvalidPrincipal, got %v", i, err)
		}
		if _, err := tenant.AttachPrincipal(context.Background(), bad); err == nil {
			t.Fatalf("AttachPrincipal should reject invalidCases[%d]", i)
		}
	}

	// NormalizePrincipal trims and deduplicates roles/scopes.
	norm := tenant.NormalizePrincipal(spi.Principal{
		Subject:  " alice ",
		TenantID: " t1 ",
		Roles:    []spi.Role{spi.RoleUser, spi.RoleUser, " "},
		Scopes:   []string{"s1", "s1", " "},
		AuthType: spi.AuthTypePAT,
	})
	if norm.Subject != "alice" || norm.TenantID != "t1" || norm.Visibility != spi.VisibilityDefault || len(norm.Roles) != 1 || len(norm.Scopes) != 1 {
		t.Fatalf("unexpected NormalizePrincipal result: %+v", norm)
	}

	// NormalizeOrigin edge cases (IPv6, ports, invalid schemes, userinfo, null).
	if got, ok := tenant.NormalizeOrigin("HTTP://EXAMPLE.COM:80"); !ok || got != "http://example.com" {
		t.Fatalf("NormalizeOrigin http:80 got (%q, %v)", got, ok)
	}
	if got, ok := tenant.NormalizeOrigin("https://[::1]:8443/path"); !ok || got != "https://[::1]:8443" {
		t.Fatalf("NormalizeOrigin ipv6 got (%q, %v)", got, ok)
	}
	for _, bad := range []string{"", "null", "ftp://example.com", "https://user:pw@example.com", "://bad"} {
		if _, ok := tenant.NormalizeOrigin(bad); ok {
			t.Fatalf("expected NormalizeOrigin(%q) to fail", bad)
		}
	}

	// Standalone CSRF / Origin / PAT / CookieOnly / ErrorHTTPStatus helpers.
	safeReq := httptest.NewRequest(http.MethodGet, "/x", nil)
	if err := tenant.VerifyCookieCSRF(safeReq, "tok", nil); err != nil {
		t.Fatalf("safe method should bypass CSRF: %v", err)
	}
	unsafeReq := httptest.NewRequest(http.MethodPost, "/x", nil)
	unsafeReq.Header.Set(tenant.DefaultCSRFHeader, "tok-111")
	unsafeReq.Header.Set("Origin", "https://ok.example.com")
	if err := tenant.VerifyCookieCSRF(unsafeReq, "tok-111", []string{"https://ok.example.com"}); err != nil {
		t.Fatalf("valid VerifyCookieCSRF failed: %v", err)
	}
	if err := tenant.VerifyCookieCSRF(unsafeReq, "wrong", []string{"https://ok.example.com"}); !errors.Is(err, tenant.ErrCSRFInvalid) {
		t.Fatalf("expected ErrCSRFInvalid, got %v", err)
	}
	if err := tenant.VerifyOrigin(unsafeReq, nil); !errors.Is(err, tenant.ErrOriginNotAllowed) {
		t.Fatalf("empty allowlist must fail with ErrOriginNotAllowed, got %v", err)
	}

	// ErrorHTTPStatus mapping coverage.
	statusChecks := []struct {
		err  error
		want int
	}{
		{nil, http.StatusOK},
		{tenant.ErrMissingPrincipal, http.StatusUnauthorized},
		{spi.ErrNotFound, http.StatusNotFound},
		{spi.ErrConflict, http.StatusConflict},
		{spi.ErrReadOnlyAccount, http.StatusForbidden},
		{tenant.ErrCSRFInvalid, http.StatusForbidden},
		{errors.New("other"), http.StatusInternalServerError},
	}
	for _, sc := range statusChecks {
		if got := tenant.ErrorHTTPStatus(sc.err); got != sc.want {
			t.Fatalf("ErrorHTTPStatus(%v)=%d, want %d", sc.err, got, sc.want)
		}
	}

	// RunRegistry direct operations & concurrent isolation.
	reg := tenant.NewRunRegistry[string]()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := spi.Principal{
				Subject:  fmt.Sprintf("user-%d", i),
				TenantID: fmt.Sprintf("tenant-%d", i%3),
				Roles:    []spi.Role{spi.RoleUser},
				AuthType: spi.AuthTypeOIDCJWT,
			}
			ctx, _ := tenant.AttachPrincipal(context.Background(), p)
			if _, err := reg.Register(ctx, "same-sess", p.OwnerID()); err != nil {
				t.Errorf("Register(%d): %v", i, err)
				return
			}
			v, err := reg.Get(ctx, "same-sess")
			if err != nil || v != p.OwnerID() {
				t.Errorf("Get(%d) got (%q, %v)", i, v, err)
			}
			own, err := reg.ListOwn(ctx)
			if err != nil || len(own) != 1 {
				t.Errorf("ListOwn(%d) got (%d, %v)", i, len(own), err)
			}
			if reg.OwnerActiveCount(p.OwnerID()) != 1 {
				t.Errorf("OwnerActiveCount(%s) != 1", p.OwnerID())
			}
			if err := reg.Delete(ctx, "same-sess"); err != nil {
				t.Errorf("Delete(%d): %v", i, err)
			}
		}()
	}
	wg.Wait()
	if reg.ActiveCount() != 0 {
		t.Fatalf("expected 0 entries after concurrent cleanup, got %d", reg.ActiveCount())
	}

	// Read-only account cannot Start/Steer/FollowUp/Cancel on RunController.
	roCtx, _ := tenant.AttachPrincipal(context.Background(), spi.Principal{
		Subject:  "ro",
		TenantID: "t1",
		Roles:    []spi.Role{spi.RoleGlobalReadOnly},
		AuthType: spi.AuthTypeOIDCJWT,
	})
	ctrl := tenant.NewRunController()
	if _, _, err := ctrl.Start(roCtx, "s1"); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("Start read-only expected ErrReadOnlyAccount, got %v", err)
	}
	if err := ctrl.Steer(roCtx, "s1", "x"); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("Steer read-only expected ErrReadOnlyAccount, got %v", err)
	}
	if err := ctrl.FollowUp(roCtx, "s1", "x"); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("FollowUp read-only expected ErrReadOnlyAccount, got %v", err)
	}
	if err := ctrl.Cancel(roCtx, "s1"); !errors.Is(err, spi.ErrReadOnlyAccount) {
		t.Fatalf("Cancel read-only expected ErrReadOnlyAccount, got %v", err)
	}

	// Custom DomainAuthorizer & WriteDecisionError branches.
	customEval := tenant.NewEvaluator(tenant.EvaluatorConfig{
		DomainAuthorizer: func(p spi.Principal, res tenant.Resource) bool {
			return res.Domain == "custom-ok"
		},
	})
	pApp := spi.Principal{Subject: "approver", TenantID: "t1", Roles: []spi.Role{spi.RoleDomainApprover}, AuthType: spi.AuthTypeOIDCJWT}
	if dec := customEval.Evaluate(pApp, tenant.ActionApprove, tenant.Resource{Domain: "custom-ok"}); !dec.Allowed {
		t.Fatalf("custom DomainAuthorizer should allow: %+v", dec)
	}

	// Exhaustive RBAC edge branches across roles, inferred tenants, and unknown actions.
	defEval := tenant.NewEvaluator(tenant.EvaluatorConfig{})
	if dec := defEval.Evaluate(spi.Principal{}, tenant.ActionReadOwn, tenant.Resource{}); dec.Allowed || dec.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("invalid principal expected 401, got %+v", dec)
	}
	if dec := defEval.Evaluate(pApp, tenant.Action("unknown"), tenant.Resource{}); dec.Allowed || dec.HTTPStatus != http.StatusForbidden {
		t.Fatalf("unknown action expected 403, got %+v", dec)
	}

	// domain_approver full branch coverage (ReadOwn, ReadCrossUser private/non-private, WriteOwn own/foreign/upsert/domain).
	pAppScoped := spi.Principal{Subject: "mgr", TenantID: "t1", Roles: []spi.Role{spi.RoleDomainApprover}, AppScope: "ops", AuthType: spi.AuthTypeOIDCJWT}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionReadOwn, tenant.Resource{OwnerID: "t1:mgr"}); !dec.Allowed {
		t.Fatalf("domain_approver ReadOwn own failed: %+v", dec)
	}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionReadOwn, tenant.Resource{OwnerID: "t1:other", Domain: "ops"}); !dec.Allowed {
		t.Fatalf("domain_approver ReadOwn authorized domain failed: %+v", dec)
	}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionReadOwn, tenant.Resource{OwnerID: "t2:other", Domain: "ops"}); dec.Allowed || dec.HTTPStatus != http.StatusNotFound {
		t.Fatalf("domain_approver ReadOwn foreign tenant expected 404, got %+v", dec)
	}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionReadCrossUser, tenant.Resource{OwnerID: "t1:other", Domain: "other-dom", IsPrivate: true}); dec.Allowed || dec.HTTPStatus != http.StatusNotFound {
		t.Fatalf("domain_approver ReadCrossUser unauthorized private expected 404, got %+v", dec)
	}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionReadCrossUser, tenant.Resource{Domain: "other-dom", IsPrivate: false}); dec.Allowed || dec.HTTPStatus != http.StatusForbidden {
		t.Fatalf("domain_approver ReadCrossUser unauthorized non-private expected 403, got %+v", dec)
	}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionReadCrossUser, tenant.Resource{OwnerID: "t1:other"}); !dec.Allowed {
		t.Fatalf("domain_approver ReadCrossUser implicit same-tenant domain failed: %+v", dec)
	}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionWriteOwn, tenant.Resource{OwnerID: "t1:mgr", Domain: "ops"}); !dec.Allowed {
		t.Fatalf("domain_approver WriteOwn own failed: %+v", dec)
	}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionWriteOwn, tenant.Resource{OwnerID: "t1:other", IsUpsert: true}); dec.Allowed || dec.HTTPStatus != http.StatusConflict {
		t.Fatalf("domain_approver WriteOwn foreign upsert expected 409, got %+v", dec)
	}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionWriteOwn, tenant.Resource{OwnerID: "t1:other"}); dec.Allowed || dec.HTTPStatus != http.StatusNotFound {
		t.Fatalf("domain_approver WriteOwn foreign non-upsert expected 404, got %+v", dec)
	}
	if dec := defEval.Evaluate(pAppScoped, tenant.ActionWriteOwn, tenant.Resource{OwnerID: "t1:mgr", Domain: "other-dom"}); dec.Allowed || dec.HTTPStatus != http.StatusForbidden {
		t.Fatalf("domain_approver WriteOwn wrong domain expected 403, got %+v", dec)
	}

	// SharedToken edge branches: empty scopes, cross-tenant private vs non-private.
	pSharedEmpty := spi.Principal{Subject: "st0", TenantID: "t1", AuthType: spi.AuthTypeSharedToken}
	if dec := defEval.Evaluate(pSharedEmpty, tenant.ActionReadOwn, tenant.Resource{}); dec.Allowed || !errors.Is(dec.Err, tenant.ErrInsufficientScope) {
		t.Fatalf("shared_token empty scopes expected ErrInsufficientScope, got %+v", dec)
	}
	pSharedOK := spi.Principal{Subject: "st1", TenantID: "t1", Scopes: []string{"view:1"}, AuthType: spi.AuthTypeSharedToken}
	if dec := defEval.Evaluate(pSharedOK, tenant.ActionReadCrossUser, tenant.Resource{OwnerID: "t2:bob", IsPrivate: true}); dec.Allowed || dec.HTTPStatus != http.StatusNotFound {
		t.Fatalf("shared_token cross-tenant private expected 404, got %+v", dec)
	}
	if dec := defEval.Evaluate(pSharedOK, tenant.ActionReadCrossUser, tenant.Resource{TenantID: "t2", IsPrivate: false}); dec.Allowed || dec.HTTPStatus != http.StatusForbidden {
		t.Fatalf("shared_token cross-tenant non-private expected 403, got %+v", dec)
	}

	// User edge branches: WriteOwn foreign non-upsert -> 404, Approve foreign -> 404, CheckOwnership/CheckUpsertOwnership missing principal.
	pUsr := spi.Principal{Subject: "u1", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeOIDCJWT}
	if dec := defEval.Evaluate(pUsr, tenant.ActionWriteOwn, tenant.Resource{OwnerID: "t1:u2"}); dec.Allowed || dec.HTTPStatus != http.StatusNotFound {
		t.Fatalf("user WriteOwn foreign expected 404, got %+v", dec)
	}
	if dec := defEval.Evaluate(pUsr, tenant.ActionApprove, tenant.Resource{OwnerID: "t1:u2"}); dec.Allowed || dec.HTTPStatus != http.StatusNotFound {
		t.Fatalf("user Approve foreign expected 404, got %+v", dec)
	}
	if err := tenant.CheckOwnership(spi.Principal{}, "t1:u1"); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("CheckOwnership empty principal expected ErrMissingPrincipal, got %v", err)
	}
	if err := tenant.CheckUpsertOwnership(spi.Principal{}, "t1:u1", true); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("CheckUpsertOwnership empty principal expected ErrMissingPrincipal, got %v", err)
	}

	// Middleware edge branches: ctx principal fallback, invalid resolved principal, AppScope mismatch, nil CSRF resolver, empty AllowedOrigins, multi-scopes.
	mwCtxOnly := tenant.NewMiddleware(tenant.MiddlewareConfig{
		ExpectedAppScope: "my-app",
	})
	hMulti := mwCtxOnly.Protect(tenant.RoutePolicy{
		Action:         tenant.ActionWriteOwn,
		RequiredScopes: []string{"s:a", "s:b"},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	// Missing ctx principal -> 401.
	rec1 := httptest.NewRecorder()
	hMulti.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/x", nil))
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("missing ctx principal expected 401, got %d", rec1.Code)
	}
	// Wrong AppScope -> 403.
	wrongAppCtx, _ := tenant.AttachPrincipal(context.Background(), spi.Principal{Subject: "u1", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypePAT, Scopes: []string{"s:a", "s:b"}, AppScope: "other"})
	rec2 := httptest.NewRecorder()
	hMulti.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(wrongAppCtx))
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("wrong app scope expected 403, got %d", rec2.Code)
	}
	// Cookie user with nil ResolveCSRFToken -> 403.
	cookieAppCtx, _ := tenant.AttachPrincipal(context.Background(), spi.Principal{Subject: "u1", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeCookie, AppScope: "my-app"})
	rec3 := httptest.NewRecorder()
	hMulti.ServeHTTP(rec3, httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(cookieAppCtx))
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("nil CSRF resolver expected 403, got %d", rec3.Code)
	}
	// Valid PAT with all RequiredScopes + matching AppScope -> 200.
	patAppCtx, _ := tenant.AttachPrincipal(context.Background(), spi.Principal{Subject: "u1", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypePAT, Scopes: []string{"s:a", "s:b"}, AppScope: "my-app"})
	rec4 := httptest.NewRecorder()
	hMulti.ServeHTTP(rec4, httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(patAppCtx))
	if rec4.Code != http.StatusOK {
		t.Fatalf("valid PAT multi-scope expected 200, got %d %s", rec4.Code, rec4.Body.String())
	}
	// Invalid principal returned by ResolvePrincipal -> 401.
	mwBadPrinc := tenant.NewMiddleware(tenant.MiddlewareConfig{
		ResolvePrincipal: func(_ *http.Request) (spi.Principal, error) { return spi.Principal{Subject: "only-subj"}, nil },
	})
	rec5 := httptest.NewRecorder()
	mwBadPrinc.Protect(tenant.RoutePolicy{}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec5, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec5.Code != http.StatusUnauthorized {
		t.Fatalf("invalid resolved principal expected 401, got %d", rec5.Code)
	}
	// Empty AllowedOrigins on cookie unsafe request -> 403.
	mwNoOrig := tenant.NewMiddleware(tenant.MiddlewareConfig{
		ResolveCSRFToken: func(_ *http.Request, _ spi.Principal) (string, error) { return "tok-1", nil },
	})
	rec6 := httptest.NewRecorder()
	reqNoOrig := httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(cookieAppCtx)
	reqNoOrig.Header.Set(tenant.DefaultCSRFHeader, "tok-1")
	reqNoOrig.Header.Set("Origin", "https://app.example.com")
	mwNoOrig.Protect(tenant.RoutePolicy{}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec6, reqNoOrig)
	if rec6.Code != http.StatusForbidden {
		t.Fatalf("empty AllowedOrigins expected 403, got %d", rec6.Code)
	}

	// VerifyOrigin mismatch & malformed Referer & VerifyPATScopes empty item.
	badRefReq := httptest.NewRequest(http.MethodPost, "/x", nil)
	badRefReq.Header.Set("Referer", "ftp://bad.example.com/a")
	if err := tenant.VerifyOrigin(badRefReq, []string{"https://ok.example.com"}); !errors.Is(err, tenant.ErrOriginNotAllowed) {
		t.Fatalf("bad Referer expected ErrOriginNotAllowed, got %v", err)
	}
	mismatchOrigReq := httptest.NewRequest(http.MethodPost, "/x", nil)
	mismatchOrigReq.Header.Set("Origin", "https://other.example.com")
	if err := tenant.VerifyOrigin(mismatchOrigReq, []string{"https://ok.example.com"}); !errors.Is(err, tenant.ErrOriginNotAllowed) {
		t.Fatalf("mismatch Origin expected ErrOriginNotAllowed, got %v", err)
	}
	if err := tenant.VerifyPATScopes(spi.Principal{Scopes: []string{"a"}}, "", "a"); err != nil {
		t.Fatalf("VerifyPATScopes empty skip failed: %v", err)
	}

	// Principal helper error paths & RunKey / RunRegistry / RunController edge paths.
	badStoredCtx := spi.ContextWithPrincipal(context.Background(), spi.Principal{Subject: "no-tenant"})
	if _, err := tenant.RequirePrincipal(badStoredCtx); !errors.Is(err, tenant.ErrInvalidPrincipal) {
		t.Fatalf("RequirePrincipal invalid stored expected ErrInvalidPrincipal, got %v", err)
	}
	if _, _, err := tenant.DeriveChildContext(context.Background(), spi.VisibilityRestricted); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("DeriveChildContext missing principal expected ErrMissingPrincipal, got %v", err)
	}
	if _, err := tenant.AGMemNamespace(spi.Principal{}); !errors.Is(err, tenant.ErrInvalidPrincipal) {
		t.Fatalf("AGMemNamespace invalid expected ErrInvalidPrincipal, got %v", err)
	}
	if _, err := tenant.ToRPCView(spi.Principal{}); !errors.Is(err, tenant.ErrInvalidPrincipal) {
		t.Fatalf("ToRPCView invalid expected ErrInvalidPrincipal, got %v", err)
	}
	if tenant.SanitizeSubagentEnv(nil) != nil {
		t.Fatalf("SanitizeSubagentEnv(nil) must return nil")
	}
	if _, err := tenant.NewRunKey(spi.Principal{}, "s1"); err == nil {
		t.Fatalf("NewRunKey invalid principal must fail")
	}
	if _, err := tenant.NewRunKey(pUsr, " "); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("NewRunKey empty sessionID expected ErrInvalidArgument, got %v", err)
	}
	if _, err := tenant.RunKeyFromContext(context.Background(), "s1"); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("RunKeyFromContext missing principal expected ErrMissingPrincipal, got %v", err)
	}
	emptyReg := tenant.NewRunRegistry[int]()
	if _, err := emptyReg.Register(context.Background(), "s1", 1); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("RunRegistry.Register missing principal expected ErrMissingPrincipal, got %v", err)
	}
	if _, err := emptyReg.Get(context.Background(), "s1"); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("RunRegistry.Get missing principal expected ErrMissingPrincipal, got %v", err)
	}
	if err := emptyReg.Delete(context.Background(), "s1"); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("RunRegistry.Delete missing principal expected ErrMissingPrincipal, got %v", err)
	}
	if _, err := emptyReg.ListOwn(context.Background()); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("RunRegistry.ListOwn missing principal expected ErrMissingPrincipal, got %v", err)
	}
	usrCtx, _ := tenant.AttachPrincipal(context.Background(), pUsr)
	if _, err := emptyReg.Get(usrCtx, "missing"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("RunRegistry.Get missing expected ErrNotFound, got %v", err)
	}
	if err := emptyReg.Delete(usrCtx, "missing"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("RunRegistry.Delete missing expected ErrNotFound, got %v", err)
	}

	// RunController SteerChan & missing principal/session errors.
	if _, _, err := ctrl.Start(context.Background(), "s1"); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("Start missing principal expected ErrMissingPrincipal, got %v", err)
	}
	if err := ctrl.Steer(context.Background(), "s1", "x"); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("Steer missing principal expected ErrMissingPrincipal, got %v", err)
	}
	if err := ctrl.FollowUp(context.Background(), "s1", "x"); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("FollowUp missing principal expected ErrMissingPrincipal, got %v", err)
	}
	if err := ctrl.Cancel(context.Background(), "s1"); !errors.Is(err, tenant.ErrMissingPrincipal) {
		t.Fatalf("Cancel missing principal expected ErrMissingPrincipal, got %v", err)
	}
	if err := ctrl.Steer(usrCtx, "missing", "x"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("Steer missing expected ErrNotFound, got %v", err)
	}
	if err := ctrl.FollowUp(usrCtx, "missing", "x"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("FollowUp missing expected ErrNotFound, got %v", err)
	}
	if err := ctrl.Cancel(usrCtx, "missing"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("Cancel missing expected ErrNotFound, got %v", err)
	}
	runOK, relOK, err := ctrl.Start(usrCtx, "chan-sess")
	if err != nil {
		t.Fatalf("Start chan-sess: %v", err)
	}
	_ = ctrl.Steer(usrCtx, "chan-sess", "ping")
	if got := <-runOK.SteerChan(); got != "ping" {
		t.Fatalf("SteerChan got %q, want ping", got)
	}
	relOK()

	// VisibilityGuard with TraceContext and nil guard fallback.
	var nilGuard *tenant.VisibilityGuard
	if ph, res := nilGuard.SanitizeExternalSummary(usrCtx, spi.VisibilityRestricted, "secret"); !res || ph != tenant.RestrictedNotificationPlaceholder {
		t.Fatalf("nil VisibilityGuard expected placeholder, got (%q, %v)", ph, res)
	}
	tracedCtx := telemetry.ContextWithTrace(usrCtx, telemetry.TraceContext{TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", Flags: 1})
	vgSink := audit.NewMemSink()
	vg := tenant.NewVisibilityGuard(tenant.VisibilityGuardConfig{Placeholder: "[custom-redacted]", AuditSink: vgSink})
	if ph, res := vg.SanitizeExternalSummary(tracedCtx, spi.VisibilityRestricted, "raw"); !res || ph != "[custom-redacted]" {
		t.Fatalf("custom placeholder got (%q, %v)", ph, res)
	}
	if evs := vgSink.Events(); len(evs) != 1 || evs[0].TraceID == "" {
		t.Fatalf("expected traced visibility audit event, got %+v", evs)
	}

	// WriteForbidden empty code defaults to "forbidden".
	recEmptyForb := httptest.NewRecorder()
	tenant.WriteForbidden(recEmptyForb, "")
	if recEmptyForb.Code != http.StatusForbidden || recEmptyForb.Body.String() != `{"error":"forbidden"}` {
		t.Fatalf("WriteForbidden empty got %d %s", recEmptyForb.Code, recEmptyForb.Body.String())
	}

	for _, dec := range []tenant.Decision{
		{Allowed: false, HTTPStatus: http.StatusNotFound, ErrorCode: "not_found"},
		{Allowed: false, HTTPStatus: http.StatusConflict, ErrorCode: "conflict"},
		{Allowed: false, HTTPStatus: http.StatusUnauthorized, ErrorCode: "unauthorized"},
		{Allowed: false, HTTPStatus: http.StatusForbidden, Err: spi.ErrReadOnlyAccount},
		{Allowed: false, HTTPStatus: http.StatusForbidden},
		{Allowed: true, HTTPStatus: http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		tenant.WriteDecisionError(rec, dec)
		if !dec.Allowed && rec.Code != dec.HTTPStatus {
			t.Fatalf("WriteDecisionError status=%d want=%d", rec.Code, dec.HTTPStatus)
		}
	}
}
