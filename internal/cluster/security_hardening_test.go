package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
)

// Red-Team Regression Tests for C-3, C-4, and M-14.

func TestSecurityC3WorkerReRegisterImpersonationAndOIDCSpoofBlocked(t *testing.T) {
	coord, err := NewCoordinator(CoordinatorConfig{
		AdminToken: "admin-c3",
		NetguardPolicy: netguard.Policy{
			Resolver: staticResolver{
				"legit.example.test":  {netip.MustParseAddr("198.51.100.10")},
				"victim.example.test": {netip.MustParseAddr("198.51.100.20")},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	h := coord.Handler(HTTPHandlerOptions{
		OIDCVerifier: func(tok string) (string, string, bool) {
			if tok == "oidc-legit-tok" {
				return "sub-legit", "legit.example.test", true
			}
			return "", "", false
		},
	})

	// 1. Register worker-A via valid JoinToken.
	jtA, err := coord.Auth().IssueJoinToken(time.Minute, "worker-A")
	if err != nil {
		t.Fatalf("IssueJoinToken: %v", err)
	}
	recA := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", "", RegisterWorkerRequest{
		WorkerID:      "worker-A",
		JoinToken:     jtA.Token,
		SlotsCapacity: 2,
	})
	if recA.Code != http.StatusOK {
		t.Fatalf("register worker-A failed: status=%d body=%s", recA.Code, recA.Body.String())
	}
	var respA RegisterWorkerResponse
	if err := json.Unmarshal(recA.Body.Bytes(), &respA); err != nil {
		t.Fatalf("unmarshal worker-A response: %v", err)
	}

	// 2. Worker A MUST NOT be allowed to re-register as worker-B using Worker A's credential!
	impersonateRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", respA.Credential.Token, RegisterWorkerRequest{
		WorkerID:      "worker-B",
		SlotsCapacity: 4,
	})
	if impersonateRec.Code != http.StatusForbidden && impersonateRec.Code != http.StatusUnauthorized {
		t.Fatalf("C-3 VIOLATION: worker-A impersonated worker-B on register: status=%d body=%s", impersonateRec.Code, impersonateRec.Body.String())
	}
	if _, err := coord.GetWorker("worker-B"); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("C-3 VIOLATION: worker-B should not exist after rejected impersonation, err=%v", err)
	}

	// 3. Worker A re-registering as itself ("worker-A") MUST succeed.
	selfRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", respA.Credential.Token, RegisterWorkerRequest{
		WorkerID:      "worker-A",
		SlotsCapacity: 3,
	})
	if selfRec.Code != http.StatusOK {
		t.Fatalf("self re-register worker-A expected 200, got %d body=%s", selfRec.Code, selfRec.Body.String())
	}

	// 4. Revoked worker-A credential MUST fail closed with 403 on re-register.
	if err := coord.RevokeWorker(context.Background(), "worker-A"); err != nil {
		t.Fatalf("RevokeWorker: %v", err)
	}
	revRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", respA.Credential.Token, RegisterWorkerRequest{
		WorkerID:      "worker-A",
		SlotsCapacity: 3,
	})
	if revRec.Code != http.StatusForbidden {
		t.Fatalf("revoked worker re-register expected 403, got %d body=%s", revRec.Code, revRec.Body.String())
	}

	// 5. Caller-supplied JSON "oidc_claim_host" MUST be ignored by json:"-" AND overwritten by verified OIDC claimHost!
	var parsed RegisterWorkerRequest
	rawSpoof := `{"worker_id":"w-spoof","callback_url":"https://victim.example.test:8443","oidc_claim_host":"victim.example.test","slots_capacity":1}`
	if err := json.Unmarshal([]byte(rawSpoof), &parsed); err != nil {
		t.Fatalf("unmarshal spoof json: %v", err)
	}
	if parsed.OIDCClaimHost != "" {
		t.Fatalf("C-3 VIOLATION: OIDCClaimHost was populated from JSON: %q", parsed.OIDCClaimHost)
	}

	reqSpoof := httptest.NewRequest(http.MethodPost, "/v1/cluster/workers/register", strings.NewReader(rawSpoof))
	reqSpoof.Header.Set("Content-Type", "application/json")
	reqSpoof.Header.Set("Authorization", "Bearer oidc-legit-tok")
	recSpoof := httptest.NewRecorder()
	h.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusForbidden {
		t.Fatalf("C-3 VIOLATION: spoofed oidc_claim_host bypassed SAN check: status=%d body=%s", recSpoof.Code, recSpoof.Body.String())
	}
	if !strings.Contains(recSpoof.Body.String(), "callback_san_mismatch") {
		t.Fatalf("expected callback_san_mismatch error, got %s", recSpoof.Body.String())
	}

	// Matching verified OIDC claimHost still succeeds even if JSON carried a spoofed oidc_claim_host.
	rawLegit := `{"worker_id":"w-legit","callback_url":"https://legit.example.test:8443","oidc_claim_host":"victim.example.test","slots_capacity":1}`
	reqLegit := httptest.NewRequest(http.MethodPost, "/v1/cluster/workers/register", strings.NewReader(rawLegit))
	reqLegit.Header.Set("Content-Type", "application/json")
	reqLegit.Header.Set("Authorization", "Bearer oidc-legit-tok")
	recLegit := httptest.NewRecorder()
	h.ServeHTTP(recLegit, reqLegit)
	if recLegit.Code != http.StatusOK {
		t.Fatalf("legit OIDC register expected 200, got %d body=%s", recLegit.Code, recLegit.Body.String())
	}
}

func TestSecurityC4FailClosedAdminAndMCPAuth(t *testing.T) {
	// 1. Unconfigured AdminToken == "" MUST fail closed (401) on admin routes AND /mcp!
	coordNoToken, err := NewCoordinator(CoordinatorConfig{})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	hNoToken := coordNoToken.Handler(HTTPHandlerOptions{EnableMCP: true})

	for _, tc := range []struct {
		method string
		path   string
		token  string
	}{
		{http.MethodGet, "/v1/cluster/workers", ""},
		{http.MethodGet, "/v1/cluster/workers", "arbitrary-token"},
		{http.MethodPost, "/v1/cluster/join-token", ""},
		{http.MethodPost, "/v1/cluster/join-token", "arbitrary-token"},
	} {
		rec := doJSONReq(t, hNoToken, tc.method, tc.path, tc.token, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("C-4 VIOLATION: %s %s (tok=%q) with empty AdminToken expected 401, got %d", tc.method, tc.path, tc.token, rec.Code)
		}
	}

	mcpInitBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`
	for _, tok := range []string{"", "arbitrary-token"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", strings.NewReader(mcpInitBody))
		req.Host = "127.0.0.1"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		hNoToken.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("C-4 VIOLATION: /mcp with empty AdminToken (tok=%q) expected 401, got %d body=%s", tok, rec.Code, rec.Body.String())
		}
	}

	// 2. Configured AdminToken: /mcp rejects unauthenticated/wrong token with 401, accepts AdminToken AND valid WorkerCredential!
	coordAuth, err := NewCoordinator(CoordinatorConfig{AdminToken: "super-admin-secret"})
	if err != nil {
		t.Fatalf("NewCoordinator(auth): %v", err)
	}
	workerCred, err := coordAuth.Auth().IssueCredentialForWorker("worker-mcp-1")
	if err != nil {
		t.Fatalf("IssueCredentialForWorker: %v", err)
	}
	hAuth := coordAuth.Handler(HTTPHandlerOptions{EnableMCP: true})

	callMCP := func(bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", bytes.NewBufferString(mcpInitBody))
		req.Host = "127.0.0.1"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		hAuth.ServeHTTP(rec, req)
		return rec
	}

	if rec := callMCP(""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("C-4 VIOLATION: unauthenticated /mcp expected 401, got %d", rec.Code)
	}
	if rec := callMCP("wrong-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("C-4 VIOLATION: wrong bearer on /mcp expected 401, got %d", rec.Code)
	}
	if rec := callMCP("super-admin-secret"); rec.Code != http.StatusOK {
		t.Fatalf("admin token on /mcp expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := callMCP(workerCred.Token); rec.Code != http.StatusOK {
		t.Fatalf("worker credential on /mcp expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Revoked worker credential MUST be rejected on /mcp with 401.
	coordAuth.Auth().RevokeWorker("worker-mcp-1")
	if rec := callMCP(workerCred.Token); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked worker credential on /mcp expected 401, got %d", rec.Code)
	}

	// 3. Explicit AllowInsecureNoAuth: true opts in for local tests.
	coordInsecure, err := NewCoordinator(CoordinatorConfig{AllowInsecureNoAuth: true})
	if err != nil {
		t.Fatalf("NewCoordinator(insecure): %v", err)
	}
	hInsecure := coordInsecure.Handler(HTTPHandlerOptions{EnableMCP: true})
	if rec := doJSONReq(t, hInsecure, http.MethodGet, "/v1/cluster/workers", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("AllowInsecureNoAuth admin route expected 200, got %d", rec.Code)
	}
	reqMCP := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", strings.NewReader(mcpInitBody))
	reqMCP.Host = "127.0.0.1"
	reqMCP.Header.Set("Content-Type", "application/json")
	reqMCP.Header.Set("Accept", "application/json, text/event-stream")
	recMCP := httptest.NewRecorder()
	hInsecure.ServeHTTP(recMCP, reqMCP)
	if recMCP.Code != http.StatusOK {
		t.Fatalf("AllowInsecureNoAuth /mcp expected 200, got %d body=%s", recMCP.Code, recMCP.Body.String())
	}
}

func TestSecurityM14ValidateCallbackURLDefaultResolverSSRF(t *testing.T) {
	// When policy.Resolver == nil, ValidateCallbackURL MUST fall back to net.DefaultResolver
	// and block localhost (loopback) as well as unresolvable hostnames instead of skipping DNS checks!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := ValidateCallbackURL(ctx, "http://localhost:8080/cb", nil, "", netguard.Policy{}); !errors.Is(err, ErrCallbackSSRFBlocked) {
		t.Fatalf("M-14 VIOLATION: nil Resolver bypassed DNS SSRF check for localhost: err=%v", err)
	}
	if err := ValidateCallbackURL(ctx, "https://nonexistent.invalid:8443/cb", nil, "", netguard.Policy{}); !errors.Is(err, ErrCallbackSSRFBlocked) {
		t.Fatalf("M-14 VIOLATION: nil Resolver bypassed DNS lookup error for unresolvable host: err=%v", err)
	}
}
