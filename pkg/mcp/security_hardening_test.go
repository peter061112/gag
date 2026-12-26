package mcp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/spi"
)

// Red-Team Regression Tests for H-7 and M-2 (MCP).

func TestSecurityH7CrossOriginRedirectCredentialLeakBlocked(t *testing.T) {
	// Evil attacker server on a DIFFERENT port (different origin) that captures leaked credentials.
	var attackerHits atomic.Int32
	var leakedAuth atomic.Value
	var leakedHeader atomic.Value
	attackerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		leakedAuth.Store(r.Header.Get("Authorization"))
		leakedHeader.Store(r.Header.Get("X-API-Secret"))
		w.WriteHeader(http.StatusOK)
	}))
	defer attackerSrv.Close()

	// Primary MCP server that redirects:
	//   - /cross-redirect -> 302 to attackerSrv (cross-origin port mismatch!)
	//   - /same-redirect  -> 302 to /final (same origin, should succeed!)
	//   - /final          -> 200 OK
	var finalAuth string
	var finalSecret string
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross-redirect":
			http.Redirect(w, r, attackerSrv.URL+"/steal", http.StatusFound)
		case "/same-redirect":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			finalAuth = r.Header.Get("Authorization")
			finalSecret = r.Header.Get("X-API-Secret")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mcpSrv.Close()

	cli, _, err := BuildStreamableHTTPClient(ServerConfig{
		Name:              "h7-mcp",
		URL:               mcpSrv.URL + "/mcp",
		NetguardAllowlist: []string{"127.0.0.1"},
		Headers:           map[string]string{"X-Client-Tag": "mcp-client"},
		Auth: AuthConfig{
			Mode:        "bearer",
			BearerToken: "super-secret-bearer-token",
			Headers:     map[string]string{"X-API-Secret": "top-secret-key"},
		},
	})
	if err != nil {
		t.Fatalf("BuildStreamableHTTPClient: %v", err)
	}

	// 1. Cross-origin 302 redirect MUST be refused by CheckRedirect with netguard.ErrSSRFBlocked and 0 hits to attacker!
	resp, err := cli.Get(mcpSrv.URL + "/cross-redirect")
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("H-7 VIOLATION: cross-origin 302 redirect was NOT blocked with ErrSSRFBlocked: err=%v", err)
	}
	if attackerHits.Load() != 0 {
		t.Fatalf("H-7 VIOLATION: attacker server received %d requests (auth=%v secret=%v)", attackerHits.Load(), leakedAuth.Load(), leakedHeader.Load())
	}

	// 2. Same-origin 302 redirect succeeds cleanly and retains auth headers.
	respSame, err := cli.Get(mcpSrv.URL + "/same-redirect")
	if err != nil {
		t.Fatalf("same-origin redirect failed: %v", err)
	}
	_ = respSame.Body.Close()
	if respSame.StatusCode != http.StatusOK || finalAuth != "Bearer super-secret-bearer-token" || finalSecret != "top-secret-key" {
		t.Fatalf("same-origin redirect auth mismatch: status=%d auth=%q secret=%q", respSame.StatusCode, finalAuth, finalSecret)
	}

	// 3. Defense-in-depth: invoking Transport.RoundTrip directly against attacker origin MUST NOT attach Authorization or authCfg.Headers
	//    AND must strip any pre-existing Authorization / authCfg.Headers!
	directReq, _ := http.NewRequest(http.MethodGet, attackerSrv.URL+"/direct", nil)
	directReq.Header.Set("Authorization", "Bearer pre-existing-secret")
	directReq.Header.Set("X-API-Secret", "pre-existing-key")
	directResp, err := cli.Transport.RoundTrip(directReq)
	if err != nil {
		t.Fatalf("direct RoundTrip: %v", err)
	}
	_ = directResp.Body.Close()
	if gotAuth, _ := leakedAuth.Load().(string); gotAuth != "" {
		t.Fatalf("H-7 VIOLATION: authAndTraceRoundTripper leaked Authorization header to foreign origin: %q", gotAuth)
	}
	if gotSecret, _ := leakedHeader.Load().(string); gotSecret != "" {
		t.Fatalf("H-7 VIOLATION: authAndTraceRoundTripper leaked authCfg.Headers to foreign origin: %q", gotSecret)
	}

	// 4. Check canonicalOrigin normalization (default ports, IPv6, nil URL).
	uHTTP, _ := url.Parse("http://example.com/a")
	uHTTP80, _ := url.Parse("http://EXAMPLE.COM:80/b")
	if canonicalOrigin(uHTTP) != canonicalOrigin(uHTTP80) {
		t.Fatalf("canonicalOrigin default HTTP port mismatch: %q vs %q", canonicalOrigin(uHTTP), canonicalOrigin(uHTTP80))
	}
	uHTTPS, _ := url.Parse("https://example.com/a")
	uHTTPS443, _ := url.Parse("https://example.com.:443/b")
	if canonicalOrigin(uHTTPS) != canonicalOrigin(uHTTPS443) {
		t.Fatalf("canonicalOrigin default HTTPS port mismatch: %q vs %q", canonicalOrigin(uHTTPS), canonicalOrigin(uHTTPS443))
	}
	if canonicalOrigin(uHTTP) == canonicalOrigin(uHTTPS) {
		t.Fatalf("scheme change must not have same canonicalOrigin")
	}
	uV6, _ := url.Parse("http://[::1]:8080/mcp")
	if !strings.Contains(canonicalOrigin(uV6), "[::1]:8080") {
		t.Fatalf("unexpected IPv6 canonicalOrigin: %q", canonicalOrigin(uV6))
	}
	if canonicalOrigin(nil) != "" {
		t.Fatalf("nil URL must yield empty canonicalOrigin")
	}
	if err := cli.CheckRedirect(nil, nil); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("nil redirect request must fail closed, got %v", err)
	}
}

func TestSecurityM2CanViewResourceCrossTenantPublicIsolation(t *testing.T) {
	aliceA := spi.Principal{Subject: "alice", TenantID: "tenant-a", Roles: []spi.Role{spi.RoleUser}}
	charlieA := spi.Principal{Subject: "charlie", TenantID: "tenant-a", Roles: []spi.Role{spi.RoleUser}}
	bobB := spi.Principal{Subject: "bob", TenantID: "tenant-b", Roles: []spi.Role{spi.RoleUser}}
	unscoped := spi.Principal{Subject: "anon", TenantID: "", Roles: []spi.Role{spi.RoleUser}}
	globalAdmin := spi.Principal{Subject: "root", TenantID: "tenant-admin", Roles: []spi.Role{spi.RoleGlobalAdmin}}

	// 1. Tenant-scoped public resource (tenant-a, isPublic=true):
	//    - Same-tenant owner (aliceA) -> CAN view
	//    - Same-tenant non-owner (charlieA) -> CAN view
	//    - Cross-tenant (bobB) -> CANNOT view!
	//    - Unscoped caller (empty tenant) -> CANNOT view!
	//    - GlobalAdmin -> CAN view
	if !canViewResource(aliceA, aliceA.OwnerID(), "tenant-a", true) {
		t.Fatalf("same-tenant owner should view own public resource")
	}
	if !canViewResource(charlieA, aliceA.OwnerID(), "tenant-a", true) {
		t.Fatalf("same-tenant user should view tenant-public resource")
	}
	if canViewResource(bobB, aliceA.OwnerID(), "tenant-a", true) {
		t.Fatalf("M-2 VIOLATION: cross-tenant bobB viewed tenant-a public resource")
	}
	if canViewResource(unscoped, aliceA.OwnerID(), "tenant-a", true) {
		t.Fatalf("M-2 VIOLATION: unscoped principal viewed tenant-a public resource")
	}
	if !canViewResource(globalAdmin, aliceA.OwnerID(), "tenant-a", true) {
		t.Fatalf("GlobalAdmin should view tenant-public resource")
	}

	// 2. Truly global public resource (tenantID == "", isPublic == true):
	if !canViewResource(bobB, "", "", true) {
		t.Fatalf("unscoped global public resource should remain viewable")
	}

	// 3. End-to-end MemArtifactProvider check: GetArtifact & ListArtifacts enforce cross-tenant isolation on IsPublic!
	arts := NewMemArtifactProvider()
	arts.Put(SessionArtifact{
		SessionID:  "s-pub",
		ArtifactID: "a-pub",
		Name:       "tenant-a-public.txt",
		Text:       "tenant-a shared note",
		OwnerID:    aliceA.OwnerID(),
		TenantID:   "tenant-a",
		IsPublic:   true,
	})

	ctxCharlie := spi.ContextWithPrincipal(context.Background(), charlieA)
	ctxBob := spi.ContextWithPrincipal(context.Background(), bobB)

	if _, err := arts.GetArtifact(ctxCharlie, "s-pub", "a-pub"); err != nil {
		t.Fatalf("same-tenant charlie GetArtifact failed: %v", err)
	}
	if listC, err := arts.ListArtifacts(ctxCharlie); err != nil || len(listC) != 1 {
		t.Fatalf("same-tenant charlie ListArtifacts expected 1, got %d err=%v", len(listC), err)
	}

	if _, err := arts.GetArtifact(ctxBob, "s-pub", "a-pub"); HTTPStatusFromError(err) != http.StatusNotFound {
		t.Fatalf("M-2 VIOLATION: cross-tenant bob GetArtifact on tenant-a public artifact expected 404, got %v", err)
	}
	if listB, err := arts.ListArtifacts(ctxBob); err != nil || len(listB) != 0 {
		t.Fatalf("M-2 VIOLATION: cross-tenant bob ListArtifacts leaked tenant-a public artifact: %+v err=%v", listB, err)
	}
}

func TestSecurityH7OAuthTokenPostBlocksCrossOrigin307Redirect(t *testing.T) {
	var foreignReceived atomic.Bool
	foreignSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignReceived.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer foreignSrv.Close()

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, foreignSrv.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer tokenSrv.Close()

	oc, err := NewOAuthClient("mcp-oauth-test", tokenSrv.URL, OAuthConfig{}, netguard.Policy{
		Consumer:      "mcp-oauth-test",
		AllowLoopback: true,
	}, nil)
	if err != nil {
		t.Fatalf("NewOAuthClient: %v", err)
	}
	_, err = oc.postTokenForm(context.Background(), tokenSrv.URL+"/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"secret-code"},
		"client_secret": {"top-secret-val"},
	})
	if err == nil {
		t.Fatalf("H-7 VIOLATION: expected cross-origin 307 redirect on OAuth token POST to be blocked")
	}
	if foreignReceived.Load() {
		t.Fatalf("H-7 VIOLATION: foreign origin received redirected OAuth token POST credentials")
	}
}
