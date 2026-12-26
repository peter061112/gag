package mcp

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

func TestMCPOAuthAndTLSEdgeCases(t *testing.T) {
	ctx := context.Background()

	// MemoryTokenStore Delete + OAuthToken zero ExpiresAt.
	ms := NewMemoryTokenStore()
	_ = ms.Save("s1", OAuthToken{AccessToken: "a1"})
	tok, ok, _ := ms.Load("s1")
	if !ok || tok.IsExpired(time.Now()) {
		t.Fatalf("token with zero expiry should not be expired")
	}
	if err := ms.Delete("s1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok, _ := ms.Load("s1"); ok {
		t.Fatalf("expected deleted key absent")
	}

	// FileTokenStore error cases: empty path, corrupt JSON, empty file.
	if _, err := NewFileTokenStore("   "); err == nil {
		t.Fatalf("expected empty token path error")
	}
	dir := t.TempDir()
	emptyPath := filepath.Join(dir, "empty.json")
	_ = os.WriteFile(emptyPath, []byte("   "), 0o600)
	ftsEmpty, _ := NewFileTokenStore(emptyPath)
	if _, ok, err := ftsEmpty.Load("k"); err != nil || ok {
		t.Fatalf("expected empty file to load cleanly as empty map, ok=%v err=%v", ok, err)
	}
	corruptPath := filepath.Join(dir, "corrupt.json")
	_ = os.WriteFile(corruptPath, []byte("{not-json"), 0o600)
	ftsCorrupt, _ := NewFileTokenStore(corruptPath)
	if _, _, err := ftsCorrupt.Load("k"); err == nil {
		t.Fatalf("expected corrupt JSON load error")
	}
	if err := ftsCorrupt.Save("k", OAuthToken{AccessToken: "x"}); err == nil {
		t.Fatalf("expected corrupt JSON save error")
	}
	if err := ftsCorrupt.Delete("k"); err == nil {
		t.Fatalf("expected corrupt JSON delete error")
	}

	// BuildNetguardPolicy with CIDR, IPv6, host:port loopback, localhost, and domain allowlist.
	pol := BuildNetguardPolicy("test-srv", []string{
		"",
		"192.168.50.0/24",
		"::1",
		"127.0.0.1:8080",
		"localhost",
		"api.example.test:443",
	}, nil)
	if len(pol.AllowedCIDRs) != 2 || len(pol.AllowedLoopbackPorts) != 1 || !pol.AllowLoopback || len(pol.AllowedHosts) != 1 {
		t.Fatalf("BuildNetguardPolicy parsed unexpected policy: %+v", pol)
	}

	// BuildTLSConfig file-based + error paths.
	caCert, caKey := generateTestCA(t)
	cliCertPEM, cliKeyPEM := generateTestCert(t, caCert, caKey, "cli", false)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})

	certPath := filepath.Join(dir, "cli.crt")
	keyPath := filepath.Join(dir, "cli.key")
	caPath := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(certPath, cliCertPEM, 0o600)
	_ = os.WriteFile(keyPath, cliKeyPEM, 0o600)
	_ = os.WriteFile(caPath, caPEM, 0o600)

	if tlsCfg, err := BuildTLSConfig(&TLSConfig{CertFile: certPath, KeyFile: keyPath, CAFile: caPath}); err != nil || len(tlsCfg.Certificates) != 1 || tlsCfg.RootCAs == nil {
		t.Fatalf("BuildTLSConfig from files failed: %+v err=%v", tlsCfg, err)
	}
	if _, err := BuildTLSConfig(&TLSConfig{CertPEM: []byte("bad"), KeyPEM: []byte("bad")}); err == nil {
		t.Fatalf("expected invalid PEM keypair error")
	}
	if _, err := BuildTLSConfig(&TLSConfig{CertFile: filepath.Join(dir, "missing.crt"), KeyFile: keyPath}); err == nil {
		t.Fatalf("expected missing cert file error")
	}
	if _, err := BuildTLSConfig(&TLSConfig{CAPEM: []byte("not-a-cert")}); err == nil {
		t.Fatalf("expected invalid CA PEM error")
	}
	if _, err := BuildTLSConfig(&TLSConfig{CAFile: filepath.Join(dir, "missing.ca")}); err == nil {
		t.Fatalf("expected missing CA file error")
	}
	badCAPath := filepath.Join(dir, "bad.ca")
	_ = os.WriteFile(badCAPath, []byte("not-pem"), 0o600)
	if _, err := BuildTLSConfig(&TLSConfig{CAFile: badCAPath}); err == nil {
		t.Fatalf("expected invalid CA file PEM error")
	}

	// OAuth URL builders & claim extraction & error cases.
	if _, err := NewOAuthClient("s", "", OAuthConfig{}, netguard.Policy{}, nil); err == nil {
		t.Fatalf("expected missing resource URL error")
	}
	if u, err := buildProtectedResourceMetadataURL("https://api.example.test/v1/mcp"); err != nil || u != "https://api.example.test/.well-known/oauth-protected-resource/v1/mcp" {
		t.Fatalf("unexpected PRM URL with path: %q err=%v", u, err)
	}
	if u, err := buildProtectedResourceMetadataURL("https://api.example.test"); err != nil || u != "https://api.example.test/.well-known/oauth-protected-resource" {
		t.Fatalf("unexpected PRM URL root: %q err=%v", u, err)
	}
	if _, err := buildProtectedResourceMetadataURL("://bad"); err == nil {
		t.Fatalf("expected invalid resource URL error")
	}
	if u, err := buildAuthServerMetadataURL("https://idp.example.test/tenant1"); err != nil || u != "https://idp.example.test/.well-known/oauth-authorization-server/tenant1" {
		t.Fatalf("unexpected AS URL with path: %q err=%v", u, err)
	}
	if _, err := buildAuthServerMetadataURL("://bad"); err == nil {
		t.Fatalf("expected invalid issuer URL error")
	}
	if claims := extractAudienceClaims("https://a.test"); len(claims) != 1 || claims[0] != "https://a.test" {
		t.Fatalf("extractAudienceClaims string failed: %v", claims)
	}
	if claims := extractAudienceClaims([]any{"https://a.test", "https://b.test"}); len(claims) != 2 {
		t.Fatalf("extractAudienceClaims slice failed: %v", claims)
	}
	if extractResourceMetadataURL([]string{`Bearer resource_metadata="https://a.test/meta"`}) != "https://a.test/meta" {
		t.Fatalf("extractResourceMetadataURL failed")
	}
	if extractResourceMetadataURL([]string{`invalid header ===`}) != "" {
		t.Fatalf("expected malformed WWW-Authenticate to return empty")
	}

	// OAuth token endpoint negative responses (500, invalid JSON, empty token, audience mismatch, state mismatch, empty code, nil AuthorizeFunc).
	var mode string
	var srvURL string
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp":
			if mode == "no_as" {
				_ = json.NewEncoder(w).Encode(map[string]any{"resource": srvURL + "/mcp"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              srvURL + "/mcp",
				"authorization_servers": []string{srvURL},
			})
		case "/.well-known/oauth-authorization-server":
			if mode == "no_token_ep" {
				_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srvURL})
				return
			}
			if mode == "bad_json" {
				_, _ = w.Write([]byte("{corrupt"))
				return
			}
			if mode == "meta_500" {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srvURL,
				"authorization_endpoint": srvURL + "/auth",
				"token_endpoint":         srvURL + "/token",
			})
		case "/token":
			switch mode {
			case "tok_500":
				http.Error(w, "err", http.StatusInternalServerError)
			case "tok_bad_json":
				_, _ = w.Write([]byte("{bad"))
			case "tok_empty":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": ""})
			case "tok_wrong_res":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "a1", "resource": "https://other.test"})
			case "tok_wrong_aud":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "a1", "aud": []string{"https://other.test"}})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "a-ok", "expires_in": 60})
			}
		}
	}))
	defer mockOAuth.Close()
	srvURL = mockOAuth.URL
	loopPol := BuildNetguardPolicy("mock-oauth", []string{"127.0.0.1"}, nil)

	mode = "no_as"
	ocNoAS, _ := NewOAuthClient("s", srvURL+"/mcp", OAuthConfig{}, loopPol, nil)
	if _, err := ocNoAS.DiscoverProtectedResource(ctx, ""); !errors.Is(err, ErrOAuthUnauthorized) {
		t.Fatalf("expected ErrOAuthUnauthorized for missing authorization_servers, got %v", err)
	}

	mode = "no_token_ep"
	ocMeta, _ := NewOAuthClient("s", srvURL+"/mcp", OAuthConfig{}, loopPol, nil)
	if _, err := ocMeta.DiscoverAuthServer(ctx, srvURL); !errors.Is(err, ErrOAuthUnauthorized) {
		t.Fatalf("expected ErrOAuthUnauthorized for missing token_endpoint, got %v", err)
	}
	mode = "bad_json"
	if _, err := ocMeta.DiscoverAuthServer(ctx, srvURL); err == nil {
		t.Fatalf("expected bad JSON decode error")
	}
	mode = "meta_500"
	if _, err := ocMeta.DiscoverAuthServer(ctx, srvURL); err == nil {
		t.Fatalf("expected HTTP 500 error")
	}

	mode = "ok"
	// Nil AuthorizeFunc -> ErrOAuthUnauthorized.
	ocNilAuth, _ := NewOAuthClient("s", srvURL+"/mcp", OAuthConfig{}, loopPol, nil)
	if _, err := ocNilAuth.AcquireTokenPKCE(ctx, nil); !errors.Is(err, ErrOAuthUnauthorized) {
		t.Fatalf("expected ErrOAuthUnauthorized when AuthorizeFunc nil, got %v", err)
	}

	// Expired token without refresh token & nil AuthorizeFunc -> 401.
	expStore := NewMemoryTokenStore()
	_ = expStore.Save("s", OAuthToken{AccessToken: "old", ExpiresAt: time.Now().Add(-time.Hour)})
	ocExp, _ := NewOAuthClient("s", srvURL+"/mcp", OAuthConfig{TokenStore: expStore}, loopPol, nil)
	if _, err := ocExp.AccessToken(ctx, nil); !errors.Is(err, ErrOAuthUnauthorized) {
		t.Fatalf("expected ErrOAuthUnauthorized for expired token without refresh, got %v", err)
	}

	// State mismatch, empty code, callback error.
	ocBadState, _ := NewOAuthClient("s", srvURL+"/mcp", OAuthConfig{
		ClientSecret: "cs-1",
		AuthorizeFunc: func(_ context.Context, _ OAuthAuthorizeRequest) (string, string, error) {
			return "c1", "wrong-state", nil
		},
	}, loopPol, nil)
	if _, err := ocBadState.AcquireTokenPKCE(ctx, nil); !errors.Is(err, ErrOAuthUnauthorized) {
		t.Fatalf("expected state mismatch error, got %v", err)
	}
	ocEmptyCode, _ := NewOAuthClient("s", srvURL+"/mcp", OAuthConfig{
		AuthorizeFunc: func(_ context.Context, req OAuthAuthorizeRequest) (string, string, error) {
			return "", req.State, nil
		},
	}, loopPol, nil)
	if _, err := ocEmptyCode.AcquireTokenPKCE(ctx, nil); !errors.Is(err, ErrOAuthUnauthorized) {
		t.Fatalf("expected empty code error, got %v", err)
	}
	ocCbErr, _ := NewOAuthClient("s", srvURL+"/mcp", OAuthConfig{
		AuthorizeFunc: func(_ context.Context, _ OAuthAuthorizeRequest) (string, string, error) {
			return "", "", errors.New("user cancelled")
		},
	}, loopPol, nil)
	if _, err := ocCbErr.AcquireTokenPKCE(ctx, nil); !errors.Is(err, ErrOAuthUnauthorized) {
		t.Fatalf("expected callback error, got %v", err)
	}

	// Token endpoint response anomalies.
	for _, tc := range []struct {
		m    string
		want error
	}{
		{"tok_500", nil},
		{"tok_bad_json", nil},
		{"tok_empty", ErrOAuthUnauthorized},
		{"tok_wrong_res", ErrOAuthResourceMismatch},
		{"tok_wrong_aud", ErrOAuthResourceMismatch},
	} {
		mode = tc.m
		ocTok, _ := NewOAuthClient("s", srvURL+"/mcp", OAuthConfig{
			ClientSecret: "cs-1",
			AuthorizeFunc: func(_ context.Context, req OAuthAuthorizeRequest) (string, string, error) {
				return "code-1", req.State, nil
			},
		}, loopPol, nil)
		_, err := ocTok.AcquireTokenPKCE(ctx, nil)
		if err == nil {
			t.Fatalf("mode %s expected error", tc.m)
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Fatalf("mode %s want %v, got %v", tc.m, tc.want, err)
		}
	}

	// authAndTraceRoundTripper with TokenProvider (success & failure) and custom headers.
	var gotHeader, gotAuth string
	echoHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Custom") + "|" + r.Header.Get("X-Auth-Hdr")
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer echoHTTP.Close()

	httpCli, _, err := BuildStreamableHTTPClient(ServerConfig{
		Name:              "hdr-test",
		URL:               echoHTTP.URL,
		Timeout:           time.Second,
		NetguardAllowlist: []string{"127.0.0.1"},
		Headers:           map[string]string{"X-Custom": "v1"},
		Auth: AuthConfig{
			Headers: map[string]string{"X-Auth-Hdr": "v2"},
			TokenProvider: func(context.Context) (string, error) {
				return "dyn-tok", nil
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildStreamableHTTPClient: %v", err)
	}
	resp, err := httpCli.Get(echoHTTP.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if gotHeader != "v1|v2" || gotAuth != "Bearer dyn-tok" {
		t.Fatalf("unexpected headers/auth: %q %q", gotHeader, gotAuth)
	}

	// TokenProvider error propagates cleanly.
	errCli, _, _ := BuildStreamableHTTPClient(ServerConfig{
		Name:              "err-tok",
		URL:               echoHTTP.URL,
		NetguardAllowlist: []string{"127.0.0.1"},
		Auth: AuthConfig{
			TokenProvider: func(context.Context) (string, error) {
				return "", errors.New("provider boom")
			},
		},
	})
	if _, err := errCli.Get(echoHTTP.URL); err == nil {
		t.Fatalf("expected TokenProvider error")
	}
	// policyTransport nil request check.
	pt := &policyTransport{policy: loopPol}
	if _, err := pt.RoundTrip(nil); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on nil req, got %v", err)
	}
}

func TestMCPSamplingTasksProtocolAndServerEdgeCases(t *testing.T) {
	ctx := context.Background()
	tReg := telemetry.NewRegistry()
	metrics, _ := RegisterMetrics(tReg, 16)

	// Nil Metrics receiver safety & RegisterMetrics(nil, 0) + duplicate registration error.
	var nilMetrics *Metrics
	if nilMetrics.CardinalityCap() != 0 {
		t.Fatalf("nil CardinalityCap should be 0")
	}
	nilMetrics.RecordClientCall("s", "t", "ok")
	nilMetrics.RecordListChanged("s")
	nilMetrics.RecordSamplingDecision("s", "ok")
	nilMetrics.RecordAnnotationRejected("s")
	nilMetrics.RecordServerRequest("", "m", "ok")
	nilMetrics.RecordServerTask("working")
	nilMetrics.RecordSSEResume()
	if metrics.CardinalityCap() != 16 {
		t.Fatalf("expected cap 16, got %d", metrics.CardinalityCap())
	}
	if _, err := RegisterMetrics(nil, 0); err != nil {
		t.Fatalf("RegisterMetrics(nil, 0): %v", err)
	}
	if _, err := RegisterMetrics(tReg, 16); err == nil {
		t.Fatalf("expected duplicate metric registration error")
	}

	// SamplingGuard edge branches.
	if _, err := NewSamplingGuard("s", SamplingConfig{AllowSampling: false}, nil, nil, nil, nil, nil, metrics).
		HandleCreateMessage(ctx, &sdkmcp.CreateMessageParams{}); !errors.Is(err, ErrSamplingDisabled) {
		t.Fatalf("expected ErrSamplingDisabled, got %v", err)
	}
	if _, err := NewSamplingGuard("s", SamplingConfig{AllowSampling: true}, nil, nil, nil, nil, nil, metrics).
		HandleCreateMessage(ctx, nil); !errors.Is(err, ErrSamplingDenied) {
		t.Fatalf("expected ErrSamplingDenied for nil params, got %v", err)
	}
	if _, err := NewSamplingGuard("s", SamplingConfig{AllowSampling: true}, nil, nil, nil, nil, nil, metrics).
		HandleCreateMessage(ctx, &sdkmcp.CreateMessageParams{IncludeContext: "unknownMode"}); !errors.Is(err, ErrSamplingContextForbidden) {
		t.Fatalf("expected ErrSamplingContextForbidden for unknown includeContext, got %v", err)
	}
	// Missing approver when RequireApproval=true.
	if _, err := NewSamplingGuard("s", SamplingConfig{AllowSampling: true}, nil, nil, nil, nil, nil, metrics).
		HandleCreateMessage(ctx, &sdkmcp.CreateMessageParams{MaxTokens: 10}); !errors.Is(err, ErrSamplingDenied) {
		t.Fatalf("expected ErrSamplingDenied when approver missing, got %v", err)
	}
	// Approver returning error.
	if _, err := NewSamplingGuard("s", SamplingConfig{AllowSampling: true}, nil,
		func(context.Context, SamplingApprovalRequest) (bool, string, error) {
			return false, "", errors.New("approver io error")
		}, nil, nil, nil, metrics).
		HandleCreateMessage(ctx, &sdkmcp.CreateMessageParams{MaxTokens: 10}); !errors.Is(err, ErrSamplingDenied) {
		t.Fatalf("expected ErrSamplingDenied on approver error, got %v", err)
	}
	// Nil completer after approval.
	if _, err := NewSamplingGuard("s", SamplingConfig{AllowSampling: true}, nil,
		func(context.Context, SamplingApprovalRequest) (bool, string, error) { return true, "ok", nil },
		nil, nil, nil, metrics).
		HandleCreateMessage(ctx, &sdkmcp.CreateMessageParams{MaxTokens: 10}); !errors.Is(err, ErrSamplingDenied) {
		t.Fatalf("expected ErrSamplingDenied on nil completer, got %v", err)
	}
	// Completer error + post-flight token & cost ceiling exceeded + pre-flight session token ceiling!
	sgPostTok := NewSamplingGuard("s", SamplingConfig{
		AllowSampling:       true,
		RequireApproval:     boolPtr(false),
		MaxTokensPerCall:    100,
		MaxTokensPerSession: 50,
		MaxCostUSD:          1.0,
		MaxCalls:            5,
		MaxDepth:            2,
	}, nil, nil, func(context.Context, *sdkmcp.CreateMessageParams) (*sdkmcp.CreateMessageResult, SamplingUsage, error) {
		return &sdkmcp.CreateMessageResult{Content: &sdkmcp.TextContent{Text: "ok"}}, SamplingUsage{InputTokens: 30, OutputTokens: 30, CostUSD: 0.01}, nil
	}, nil, nil, metrics)
	if _, err := sgPostTok.HandleCreateMessage(ctx, &sdkmcp.CreateMessageParams{MaxTokens: 20, SystemPrompt: "sys"}); !errors.Is(err, ErrSamplingQuotaExceeded) {
		t.Fatalf("expected post-flight token quota error, got %v", err)
	}
	// Subsequent call hits pre-flight MaxTokensPerSession!
	if _, err := sgPostTok.HandleCreateMessage(ctx, &sdkmcp.CreateMessageParams{MaxTokens: 10}); !errors.Is(err, ErrSamplingQuotaExceeded) {
		t.Fatalf("expected pre-flight session token quota error, got %v", err)
	}
	sgPostCost := NewSamplingGuard("s", SamplingConfig{
		AllowSampling:       true,
		RequireApproval:     boolPtr(false),
		MaxTokensPerCall:    100,
		MaxTokensPerSession: 500,
		MaxCostUSD:          0.05,
		MaxCalls:            5,
		MaxDepth:            2,
	}, nil, nil, func(context.Context, *sdkmcp.CreateMessageParams) (*sdkmcp.CreateMessageResult, SamplingUsage, error) {
		return &sdkmcp.CreateMessageResult{Content: &sdkmcp.TextContent{Text: "ok"}}, SamplingUsage{InputTokens: 5, OutputTokens: 5, CostUSD: 0.09}, nil
	}, nil, nil, metrics)
	if _, err := sgPostCost.HandleCreateMessage(ctx, &sdkmcp.CreateMessageParams{MaxTokens: 10}); !errors.Is(err, ErrSamplingQuotaExceeded) {
		t.Fatalf("expected post-flight cost quota error, got %v", err)
	}
	if _, err := sgPostCost.HandleCreateMessage(ctx, &sdkmcp.CreateMessageParams{MaxTokens: 10}); !errors.Is(err, ErrSamplingQuotaExceeded) {
		t.Fatalf("expected pre-flight cost quota error, got %v", err)
	}
	if SamplingDepthFromContext(nil) != 0 {
		t.Fatalf("nil ctx depth should be 0")
	}

	// Protocol helpers: StatusError, HTTPStatusFromError, SanitizeMCPTool (nil, OutputSchema, RawMessage, slice), ServerTraceMiddleware.
	se1 := &StatusError{HTTPStatus: 404, Code: CodeNotFound, Err: ErrNotFound}
	if !strings.Contains(se1.Error(), "not found") || !errors.Is(se1, ErrNotFound) {
		t.Fatalf("StatusError fallback Error/Unwrap failed: %v", se1)
	}
	se2 := &StatusError{HTTPStatus: 418}
	if !strings.Contains(se2.Error(), "418") {
		t.Fatalf("StatusError numeric fallback failed: %s", se2.Error())
	}
	if HTTPStatusFromError(ErrUnauthorized) != 401 ||
		HTTPStatusFromError(&jsonrpc.Error{Code: CodeForbidden}) != 403 ||
		HTTPStatusFromError(&jsonrpc.Error{Code: CodeUnauthorized}) != 401 ||
		HTTPStatusFromError(&jsonrpc.Error{Code: CodeNotFound}) != 404 ||
		HTTPStatusFromError(errors.New("resource not found")) != 404 ||
		HTTPStatusFromError(errors.New("forbidden (403)")) != 403 ||
		HTTPStatusFromError(errors.New("unauthorized (401)")) != 401 ||
		HTTPStatusFromError(errors.New("other")) != 0 {
		t.Fatalf("HTTPStatusFromError branch checks failed")
	}
	if cleaned, n := SanitizeMCPTool(nil); cleaned != nil || n != 0 {
		t.Fatalf("SanitizeMCPTool(nil) failed")
	}
	rawTool := &sdkmcp.Tool{
		Name:         "t",
		InputSchema:  json.RawMessage(`{"items":["a\u200b","b"]}`),
		OutputSchema: []any{"out\u202e"},
	}
	cleanedTool, stripped := SanitizeMCPTool(rawTool)
	if stripped != 2 || strings.Contains(string(cleanedTool.InputSchema.(json.RawMessage)), "\u200b") {
		t.Fatalf("SanitizeMCPTool raw/output schema failed: stripped=%d", stripped)
	}
	// Invalid json.RawMessage fallback.
	_, nBadRaw := sanitizeSchemaValue(json.RawMessage("{bad\u200b"))
	if nBadRaw != 1 {
		t.Fatalf("expected invalid RawMessage sanitize to strip 1 rune, got %d", nBadRaw)
	}

	// Standalone ServerTraceMiddleware check.
	exp := &telemetry.MemSpanExporter{}
	tr := telemetry.NewTracer(telemetry.TracerConfig{Exporter: exp})
	mw := ServerTraceMiddleware(tr)
	called := false
	_, _ = mw(func(c context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
		called = true
		return nil, errors.New("boom")
	})(ctx, "tools/call", nil)
	if !called || len(exp.Spans()) != 1 {
		t.Fatalf("ServerTraceMiddleware failed: called=%v spans=%d", called, len(exp.Spans()))
	}

	// TaskManager edge cases: progress update, failing task, missing task, read-only cancel, unauthorized list, subagent_spawn async!
	tm := NewTaskManager(metrics)
	defer tm.Close()
	if _, err := tm.List(ctx, true); HTTPStatusFromError(err) != 401 {
		t.Fatalf("expected 401 on TaskManager.List without principal, got %v", err)
	}
	if _, err := tm.Get(ctx, "missing", false); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 on missing TaskManager.Get, got %v", err)
	}
	if _, err := tm.Result(ctx, "missing", false); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 on missing TaskManager.Result, got %v", err)
	}
	if _, err := tm.Cancel(ctx, "missing", "r", false); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 on missing TaskManager.Cancel, got %v", err)
	}
	ownerP := spi.Principal{Subject: "u1", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}}
	ownerCtx := spi.ContextWithPrincipal(ctx, ownerP)
	failTask := tm.Start(ownerCtx, "fail_tool", func(_ context.Context, update func(float64, float64, string)) (any, error) {
		update(0.5, 1.0, "half")
		return nil, errors.New("task failed")
	})
	failRes, err := tm.Result(ownerCtx, failTask.TaskID, true)
	if err != nil || failRes.Status != TaskStatusFailed || !failRes.IsError {
		t.Fatalf("expected failed task result, got %+v err=%v", failRes, err)
	}

	// Unopened RingEventStore error paths.
	es := NewRingEventStore(4, metrics)
	if err := es.Append(ctx, "x", "y", []byte("a")); err == nil {
		t.Fatalf("expected Append on unopened stream to fail")
	}
	var afterErr error
	for _, err := range es.After(ctx, "x", "y", 0) {
		afterErr = err
	}
	if afterErr == nil {
		t.Fatalf("expected After on missing stream to yield error")
	}

	// StderrBuffer line callback & overflow + ProcessGroupCommandTransport empty command error.
	var lines []string
	sb := NewStderrBuffer(16, nil, func(ln string) { lines = append(lines, ln) })
	_, _ = sb.Write([]byte("line1\nline2-overflow-extra-bytes\n"))
	if len(lines) != 2 || len(sb.String()) > 16 {
		t.Fatalf("StderrBuffer mismatch: lines=%v buf=%q", lines, sb.String())
	}
	pg := &ProcessGroupCommandTransport{}
	if _, err := pg.Connect(ctx); err == nil {
		t.Fatalf("expected empty stdio command error")
	}

	// Server stateless mode, DefaultPrincipal, async subagent_spawn, MemOrchestrationBackend 404s, toolResultToMCP multimodal, and ClientManager edge cases.
	defP := spi.Principal{Subject: "local", TenantID: "t-local", Roles: []spi.Role{spi.RoleGlobalAdmin}}
	orch := NewMemOrchestrationBackend(true)
	if _, err := orch.SessionPrompt(ownerCtx, SessionPromptRequest{SessionID: "missing"}); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 missing session prompt, got %v", err)
	}
	if _, err := orch.SessionCancel(ownerCtx, SessionCancelRequest{SessionID: "missing"}); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 missing session cancel, got %v", err)
	}
	if _, err := orch.SubagentStatus(ownerCtx, SubagentStatusRequest{SubagentID: "missing"}); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 missing subagent status, got %v", err)
	}
	if _, err := orch.SubagentSteer(ownerCtx, SubagentSteerRequest{SubagentID: "missing"}); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 missing subagent steer, got %v", err)
	}
	if _, err := orch.SubagentCancel(ownerCtx, SubagentCancelRequest{SubagentID: "missing"}); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 missing subagent cancel, got %v", err)
	}
	if _, err := orch.AgentRun(ownerCtx, AgentRunRequest{SessionID: "missing", Prompt: "x"}); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 missing session in AgentRun, got %v", err)
	}
	if _, err := orch.SubagentSpawn(ownerCtx, SubagentSpawnRequest{SessionID: "missing", Prompt: "x"}); HTTPStatusFromError(err) != 404 {
		t.Fatalf("expected 404 missing session in SubagentSpawn, got %v", err)
	}

	mcpRes := toolResultToMCP(tools.ToolResult{
		ContentParts: []tools.ContentPart{
			{Type: resilience.ContentPartText, Text: "part-text"},
			{Type: resilience.ContentPartImage, MimeType: "image/png", Data: makeTestPNG()},
			{Type: resilience.ContentPartDocument, MimeType: "application/pdf", Data: makeTestPDF()},
		},
	})
	if len(mcpRes.Content) != 3 {
		t.Fatalf("toolResultToMCP expected 3 blocks, got %d", len(mcpRes.Content))
	}
	emptyRes := toolResultToMCP(tools.ToolResult{})
	if len(emptyRes.Content) != 1 {
		t.Fatalf("toolResultToMCP empty expected 1 empty text block")
	}
	if !bodyRequestsStatelessProtocol([]byte(`[{"jsonrpc":"2.0","id":1,"method":"server/discover"}]`)) {
		t.Fatalf("expected batch server/discover detected as stateless")
	}
	if bodyRequestsStatelessProtocol([]byte(`invalid`)) || bodyRequestsStatelessProtocol(nil) {
		t.Fatalf("invalid/empty body should not be stateless")
	}

	srvStateless, err := NewServer(ServerOptions{
		ProtocolMode:        ProtocolModeStateless,
		DefaultPrincipal:    &defP,
		Orchestrator:        orch,
		ExposeOrchestration: boolPtr(true),
		EnableAsyncTasks:    true,
		Metrics:             metrics,
	})
	if err != nil {
		t.Fatalf("NewServer stateless: %v", err)
	}
	defer srvStateless.Close()
	if srvStateless.EventStore() == nil || srvStateless.TaskManager() == nil {
		t.Fatalf("expected non-nil EventStore and TaskManager")
	}
	hStateless, _ := srvStateless.NewHTTPHandler()
	tsStateless := httptest.NewServer(hStateless)
	t.Cleanup(tsStateless.Close)

	cmEdge := NewClientManager(ClientManagerConfig{Metrics: metrics, AuditSink: audit.NewMemSink()})
	t.Cleanup(func() { _ = cmEdge.Close() })

	if _, err := cmEdge.Connect(ctx, ServerConfig{Name: ""}); err == nil {
		t.Fatalf("expected empty server name error")
	}
	if _, err := cmEdge.Connect(ctx, ServerConfig{Name: "bad-tr", Transport: "carrier-pigeon"}); err == nil {
		t.Fatalf("expected unsupported transport error")
	}
	if err := cmEdge.SyncTools(ctx, "missing"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound for SyncTools, got %v", err)
	}
	if _, err := cmEdge.ListResourceTemplates(ctx, "missing"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound for ListResourceTemplates")
	}
	if err := cmEdge.SubscribeResource(ctx, "missing", "u"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound for SubscribeResource")
	}
	if err := cmEdge.UnsubscribeResource(ctx, "missing", "u"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound for UnsubscribeResource")
	}
	if _, err := cmEdge.GetTask(ctx, "missing", "1"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound for GetTask")
	}
	if _, err := cmEdge.TaskResult(ctx, "missing", "1"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound for TaskResult")
	}
	if _, err := cmEdge.ListTasks(ctx, "missing"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound for ListTasks")
	}
	if _, err := cmEdge.CancelTask(ctx, "missing", "1", "r"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound for CancelTask")
	}

	// Connect to stateless server & test async subagent_spawn + SyncTools + Servers() + extFromMIME!
	if _, err := cmEdge.Connect(ctx, ServerConfig{
		Name:              "stateless",
		Transport:         "http",
		URL:               tsStateless.URL,
		ProtocolVersion:   ProtocolVersion20260728,
		NetguardAllowlist: []string{"127.0.0.1"},
	}); err != nil {
		t.Fatalf("Connect stateless: %v", err)
	}
	if len(cmEdge.Servers()) != 1 {
		t.Fatalf("expected 1 server")
	}
	if err := cmEdge.SyncTools(ctx, "stateless"); err != nil {
		t.Fatalf("SyncTools: %v", err)
	}
	subAsyncRes, err := cmEdge.CallTool(ctx, "stateless", "subagent_spawn", json.RawMessage(`{"prompt":"bg","async":true}`))
	if err != nil || !strings.Contains(subAsyncRes.Text, "task-") {
		t.Fatalf("async subagent_spawn failed: %+v err=%v", subAsyncRes, err)
	}
	// Invalid JSON arguments error path.
	if _, err := cmEdge.CallTool(ctx, "stateless", "agent_run", json.RawMessage(`{invalid`)); err == nil {
		t.Fatalf("expected invalid args JSON error")
	}

	// Structured log redaction + extFromMIME variants.
	cmEdge.handleLoggingMessage("stateless", &sdkmcp.LoggingMessageParams{
		Level:  "warn",
		Logger: "l",
		Data:   map[string]any{"msg": "secret=" + "sk-" + strings.Repeat("W", 24)},
	})
	for mime, want := range map[string]string{
		"image/jpeg": ".jpg",
		"image/gif":  ".gif",
		"image/webp": ".webp",
		"audio/mp3":  ".mp3",
		"audio/ogg":  ".ogg",
		"unknown":    ".bin",
	} {
		if got := extFromMIME(mime); got != want {
			t.Fatalf("extFromMIME(%q)=%q want %q", mime, got, want)
		}
	}
}

func TestMCPDeepEdgeCoverage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// 1. OAuth 401 challenge + POST body replay retry path in authAndTraceRoundTripper!
	var (
		chalSrvURL string
		hitCount   int
	)
	chalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              chalSrvURL + "/mcp",
				"authorization_servers": []string{chalSrvURL},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 chalSrvURL,
				"authorization_endpoint": chalSrvURL + "/auth",
				"token_endpoint":         chalSrvURL + "/token",
			})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "fresh-tok",
				"token_type":   "Bearer",
				"expires_in":   120,
				"resource":     chalSrvURL + "/mcp",
			})
		case "/mcp":
			hitCount++
			if r.Header.Get("Authorization") != "Bearer fresh-tok" {
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+chalSrvURL+`/.well-known/oauth-protected-resource"`)
				http.Error(w, "need fresh token", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("retry-ok"))
		}
	}))
	defer chalSrv.Close()
	chalSrvURL = chalSrv.URL

	// Pre-populate store with a stale/revoked (not yet expired) token that triggers HTTP 401,
	// then clear it in AuthorizeFunc after removing stale token? Better: start with NO AuthorizeFunc
	// initially? No: set expired token? Wait: attachAuth only skips acquiring when !hasTok && AuthorizeFunc == nil!
	// If we pre-seed an expired-soon token or swap token inside store on 401:
	staleStore := NewMemoryTokenStore()
	// Pre-seed token whose AccessToken is rejected by server, and mark it expired right after first read via custom TokenStore!
	flipStore := &flipOnceTokenStore{
		first:  OAuthToken{AccessToken: "revoked-tok", Resource: chalSrvURL + "/mcp", ExpiresAt: time.Now().Add(time.Hour)},
		second: OAuthToken{AccessToken: "revoked-tok", RefreshToken: "rf1", Resource: chalSrvURL + "/mcp", ExpiresAt: time.Now().Add(-time.Hour)},
		inner:  staleStore,
	}
	httpCli, _, err := BuildStreamableHTTPClient(ServerConfig{
		Name:              "retry-401",
		URL:               chalSrvURL + "/mcp",
		NetguardAllowlist: []string{"127.0.0.1"},
		Headers:           map[string]string{"X-Test": "1"},
		Auth: AuthConfig{
			Mode:    "oauth2",
			Headers: map[string]string{"X-Auth": "2"},
			OAuth: &OAuthConfig{
				Resource:   chalSrvURL + "/mcp",
				TokenStore: flipStore,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildStreamableHTTPClient: %v", err)
	}
	// Send POST with non-rewindable io.Reader body to cover savedBody buffering + 401 retry!
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, chalSrvURL+"/mcp", struct{ *strings.Reader }{strings.NewReader(`{"hello":"world"}`)})
	resp, err := httpCli.Do(req)
	if err != nil {
		t.Fatalf("POST 401-retry failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || hitCount != 2 {
		t.Fatalf("expected 401 retry to succeed on 2nd attempt, status=%d hits=%d", resp.StatusCode, hitCount)
	}

	// 2. ClientManager deep branches: structuredContent, embedded image, resourceLink desc,
	//    non-vision ReadResource blob spill, ToolFilter denylist, TrustAnnotations mutating tool,
	//    and reconnect replacing existing server name.
	spillMgr, _ := resilience.NewSpillManager(resilience.SpillConfig{Ephemeral: true})
	sdkSrv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "deep", Version: "1.0"}, nil)
	sdkSrv.AddTool(&sdkmcp.Tool{
		Name:        "structured_tool",
		Description: "Returns structured content only",
		Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(false)},
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{
			StructuredContent: map[string]any{"k": "v"},
		}, nil
	})
	sdkSrv.AddTool(&sdkmcp.Tool{
		Name:        "embedded_img_tool",
		Description: "Returns embedded PNG & resource link with description",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{
				&sdkmcp.ResourceLink{URI: "https://example.com/x", Name: "x", Description: "desc\u200b"},
				&sdkmcp.EmbeddedResource{Resource: &sdkmcp.ResourceContents{URI: "mem://pic.png", MIMEType: "image/png", Blob: makeTestPNG()}},
			},
		}, nil
	})
	sdkSrv.AddTool(&sdkmcp.Tool{
		Name:        "blocked_tool",
		Description: "Filtered out by denylist",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{}, nil
	})
	sdkSrv.AddResource(&sdkmcp.Resource{URI: "mem://raw.bin", Name: "raw.bin", MIMEType: "application/octet-stream"},
		func(_ context.Context, req *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
			return &sdkmcp.ReadResourceResult{
				Contents: []*sdkmcp.ResourceContents{{URI: req.Params.URI, MIMEType: "application/octet-stream", Blob: []byte("raw-binary-bytes")}},
			}, nil
		})

	ct1, st1 := sdkmcp.NewInMemoryTransports()
	ss1, _ := sdkSrv.Connect(ctx, st1, nil)
	defer ss1.Close()

	cm := NewClientManager(ClientManagerConfig{
		SpillManager:      spillMgr,
		ModelCapabilities: resilience.ModelCapabilities{SupportsVision: true},
	})
	defer cm.Close()
	if _, err := cm.Connect(ctx, ServerConfig{
		Name:             "deep",
		CustomTransport:  ct1,
		TrustAnnotations: true,
		ToolFilter:       ToolFilterConfig{Denylist: []string{"mcp.deep.blocked_tool"}},
	}); err != nil {
		t.Fatalf("Connect deep: %v", err)
	}
	resStruct, err := cm.CallTool(ctx, "deep", "structured_tool", nil)
	if err != nil || !strings.Contains(resStruct.Text, `"k":"v"`) {
		t.Fatalf("structured_tool unexpected: %+v err=%v", resStruct, err)
	}
	resImg, err := cm.CallTool(ctx, "deep", "embedded_img_tool", nil)
	if err != nil || len(resImg.ContentParts) != 1 || !strings.Contains(resImg.Text, "desc") {
		t.Fatalf("embedded_img_tool unexpected: %+v err=%v", resImg, err)
	}
	resBlob, err := cm.ReadResource(ctx, "deep", "mem://raw.bin")
	if err != nil || len(resBlob.SpillRefs) != 1 {
		t.Fatalf("ReadResource binary blob spill unexpected: %+v err=%v", resBlob, err)
	}

	// Reconnect same server name replaces prior session cleanly.
	ct2, st2 := sdkmcp.NewInMemoryTransports()
	ss2, _ := sdkSrv.Connect(ctx, st2, nil)
	defer ss2.Close()
	if _, err := cm.Connect(ctx, ServerConfig{Name: "deep", CustomTransport: ct2}); err != nil {
		t.Fatalf("Reconnect deep failed: %v", err)
	}

	// 3. TaskManager direct Close cancellation + marshal error path.
	tm := NewTaskManager(nil)
	badTask := tm.Start(ctx, "bad_marshal", func(context.Context, func(float64, float64, string)) (any, error) {
		return func() {}, nil // json.Marshal fails on func
	})
	badRes, err := tm.Result(ctx, badTask.TaskID, false)
	if err != nil || badRes.Status != TaskStatusFailed {
		t.Fatalf("expected marshal error task failure, got %+v err=%v", badRes, err)
	}
	blockTask := tm.Start(ctx, "block_close", func(tctx context.Context, _ func(float64, float64, string)) (any, error) {
		<-tctx.Done()
		return nil, tctx.Err()
	})
	tm.Close()
	blockRes, err := tm.Result(ctx, blockTask.TaskID, false)
	if err != nil || blockRes.Status != TaskStatusCancelled {
		t.Fatalf("expected Close() to transition task to cancelled, got %+v err=%v", blockRes, err)
	}

	// 4. Server Close() while HTTP server is actively listening + direct business tool error without Executor.
	bizReg := tools.NewRegistry(tools.RegistryConfig{})
	errTool, _ := tools.NewRawTool("fail_biz", "Fails", nil, func(context.Context, json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{}, errors.New("biz error")
	}, tools.WithReadOnly(true))
	_ = bizReg.Register(errTool)

	srvActive, err := NewServer(ServerOptions{Registry: bizReg})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	errListenCh := make(chan error, 1)
	go func() { errListenCh <- srvActive.ListenAndServeHTTP(context.Background(), "127.0.0.1:0") }()
	waitUntil(t, time.Second, func() bool {
		srvActive.mu.Lock()
		defer srvActive.mu.Unlock()
		return srvActive.httpServer != nil
	}, "httpServer started")
	if err := srvActive.Close(); err != nil {
		t.Fatalf("Server.Close() while active: %v", err)
	}
	if err := <-errListenCh; err != nil {
		t.Fatalf("ListenAndServeHTTP after Close() returned unexpected error: %v", err)
	}

	// Call fail_biz via in-memory transport (no Executor) -> returns isError=true CallToolResult.
	ct3, st3 := sdkmcp.NewInMemoryTransports()
	ss3, _ := srvActive.SDKServer().Connect(ctx, st3, nil)
	defer ss3.Close()
	c3 := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "c3", Version: "1"}, nil)
	cs3, _ := c3.Connect(ctx, ct3, nil)
	defer cs3.Close()
	bizOut, err := cs3.CallTool(ctx, &sdkmcp.CallToolParams{Name: "fail_biz"})
	if err != nil || !bizOut.IsError {
		t.Fatalf("expected fail_biz isError=true, got %+v err=%v", bizOut, err)
	}
}

type flipOnceTokenStore struct {
	calls  int
	first  OAuthToken
	second OAuthToken
	inner  TokenStore
}

func (f *flipOnceTokenStore) Load(k string) (OAuthToken, bool, error) {
	f.calls++
	if f.calls == 1 {
		return f.first, true, nil
	}
	if f.calls == 2 {
		return f.second, true, nil
	}
	return f.inner.Load(k)
}

func (f *flipOnceTokenStore) Save(k string, tok OAuthToken) error {
	return f.inner.Save(k, tok)
}

func (f *flipOnceTokenStore) Delete(k string) error {
	return f.inner.Delete(k)
}
