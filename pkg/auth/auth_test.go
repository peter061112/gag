package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

func testLoopbackPolicy(requireHTTPS bool) BaseURLPolicyOptions {
	return BaseURLPolicyOptions{
		AllowInsecureLocalhost: !requireHTTPS,
		NetguardPolicy: &netguard.Policy{
			Consumer:      "auth_test",
			AllowLoopback: true,
			RequireHTTPS:  requireHTTPS,
		},
	}
}

func makeSyntheticSecret(parts ...string) string {
	return strings.Join(parts, "")
}

// TC-GAG-AUTH-001: Full 4-phase device login, authorization_pending + slow_down (+5s backoff),
// idempotent /api/token/default, and atomic 0600 multi-origin persistence.
func TestDeviceLoginFullFlowAndIdempotentDefaultToken(t *testing.T) {
	tmp := t.TempDir()
	authPath := DefaultAuthFilePath(tmp, filepath.Join(tmp, "xdg"))
	store := NewFileCredentialStore(authPath)

	synthDeviceCode := makeSyntheticSecret("devcode-", "ephemeral-", "99887766")
	synthAccess := makeSyntheticSecret("acc-", "session-", "jwt-val-001")
	synthCookie := makeSyntheticSecret("gag_refresh=", "cookie-rot-val-001")
	synthRelayKey := makeSyntheticSecret("sk-", "relay-", "0123456789abcdefghij")

	var (
		mu             sync.Mutex
		pollCalls      int
		defaultCalls   int
		observedSleeps []time.Duration
		promptSeen     DevicePrompt
		srvURL         string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login/device/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               synthDeviceCode,
				"user_code":                 "ABCD-1234",
				"verification_uri_complete": srvURL + "/device?user_code=ABCD-1234",
				"expires_in":                600,
				"interval":                  5,
			})
		case "/api/user/login/device/token":
			mu.Lock()
			pollCalls++
			call := pollCalls
			mu.Unlock()
			switch call {
			case 1:
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "slow_down"})
			default:
				w.Header().Add("Set-Cookie", synthCookie+"; Path=/; HttpOnly; Secure")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":      synthAccess,
					"access_expires_at": time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
					"user":              map[string]any{"id": "u-1", "username": "alice", "email": "alice@example.com"},
				})
			}
		case "/api/token/default":
			if r.Header.Get("Authorization") != "Bearer "+synthAccess {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			defaultCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"key": synthRelayKey})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client := NewDeviceLoginClient(store)
	client.BaseURLPolicy = testLoopbackPolicy(false)
	client.Sleep = func(_ context.Context, d time.Duration) error {
		observedSleeps = append(observedSleeps, d)
		return nil
	}

	cred, err := client.LoginDevice(context.Background(), srv.URL, func(p DevicePrompt) {
		promptSeen = p
	})
	if err != nil {
		t.Fatalf("LoginDevice failed: %v", err)
	}
	if promptSeen.UserCode != "ABCD-1234" || !strings.HasSuffix(promptSeen.VerificationURIComplete, "/device?user_code=ABCD-1234") {
		t.Fatalf("unexpected DevicePrompt: %+v", promptSeen)
	}
	// Verify slow_down increased interval by +5s (5s then 10s).
	if len(observedSleeps) != 2 || observedSleeps[0] != 5*time.Second || observedSleeps[1] != 10*time.Second {
		t.Fatalf("expected poll sleeps [5s, 10s], got %v", observedSleeps)
	}
	if defaultCalls != 1 {
		t.Fatalf("expected 1 /api/token/default call, got %d", defaultCalls)
	}
	if cred.RelayAPIKey != synthRelayKey || cred.AccessToken != synthAccess || cred.RefreshCookie != synthCookie {
		t.Fatalf("unexpected persisted credential fields")
	}

	// Verify 0600 file permissions and 0700 parent directory.
	fi, err := os.Stat(authPath)
	if err != nil {
		t.Fatalf("stat auth.json: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected auth.json mode 0600, got %04o", fi.Mode().Perm())
	}
	if err := store.CheckPermissions(); err != nil {
		t.Fatalf("CheckPermissions failed: %v", err)
	}

	// Ensure device_code was NEVER written to disk.
	rawFile, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawFile), synthDeviceCode) {
		t.Fatalf("device_code leaked to auth.json!")
	}
}

// TC-GAG-AUTH-002: Reject 4 illegal verification_uri_complete forms & guarantee 0 device_code leaks.
func TestDeviceURIValidationAndNoDeviceCodeLeak(t *testing.T) {
	base := "https://gateway.example.com"
	badURIs := []struct {
		name string
		uri  string
	}{
		{"http scheme", "http://gateway.example.com/device?user_code=ABCD"},
		{"cross origin", "https://phishing.example.com/device?user_code=ABCD"},
		{"wrong path", "https://gateway.example.com/oauth/device?user_code=ABCD"},
		{"extra query param", "https://gateway.example.com/device?user_code=ABCD&redirect=https://evil.example.com"},
		{"userinfo injection", "https://user:pass@gateway.example.com/device?user_code=ABCD"},
		{"fragment xss", "https://gateway.example.com/device?user_code=ABCD#<script>"},
		{"javascript scheme", "javascript:alert(1)"},
		{"semicolon query", "https://gateway.example.com/device?user_code=ABCD;evil=1"},
	}
	for _, tc := range badURIs {
		if err := ValidateVerificationURI(base, tc.uri, "ABCD", false); !errors.Is(err, ErrInvalidVerificationURI) {
			t.Errorf("%s: expected ErrInvalidVerificationURI for %q, got %v", tc.name, tc.uri, err)
		}
	}
	if err := ValidateVerificationURI(base, "https://gateway.example.com/device?user_code=ABCD", "ABCD", false); err != nil {
		t.Fatalf("expected valid verification URI to pass, got %v", err)
	}

	// End-to-end: malicious server returns cross-origin URI -> aborted before onPrompt & 0 device_code leak.
	tmp := t.TempDir()
	store := NewFileCredentialStore(filepath.Join(tmp, "auth.json"))
	synthDeviceCode := makeSyntheticSecret("devcode-", "noleak-", "55667788")
	var debugBuf bytes.Buffer
	auditSink := audit.NewMemSink()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code":               synthDeviceCode,
			"user_code":                 "XYZ-99",
			"verification_uri_complete": "https://evil.example.com/device?user_code=XYZ-99",
			"expires_in":                300,
			"interval":                  5,
		})
	}))
	defer srv.Close()

	client := NewDeviceLoginClient(store)
	client.BaseURLPolicy = testLoopbackPolicy(false)
	client.DebugLog = &debugBuf
	client.AuditSink = auditSink

	promptCalled := false
	_, err := client.LoginDevice(context.Background(), srv.URL, func(DevicePrompt) {
		promptCalled = true
	})
	if !errors.Is(err, ErrInvalidVerificationURI) {
		t.Fatalf("expected ErrInvalidVerificationURI, got %v", err)
	}
	if promptCalled {
		t.Fatalf("onPrompt must NOT be called for invalid verification URI")
	}
	if strings.Contains(debugBuf.String(), synthDeviceCode) || strings.Contains(err.Error(), synthDeviceCode) {
		t.Fatalf("device_code leaked into debug log or error!")
	}
	for _, ev := range auditSink.Events() {
		if strings.Contains(ev.RedactedArgsSummary, synthDeviceCode) {
			t.Fatalf("device_code leaked into audit event!")
		}
	}
	if _, statErr := os.Stat(filepath.Join(tmp, "auth.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("auth.json should not be created on rejected login")
	}
}

// TC-GAG-AUTH-003: Poll access_denied, expired_token, and local expires_in deadline all stop immediately with exit code 3.
func TestDevicePollDeniedExpiredAndTimeout(t *testing.T) {
	cases := []struct {
		name      string
		pollCode  int
		pollErr   string
		expiresIn int
		wantErr   error
		maxPolls  int
	}{
		{"access_denied", http.StatusBadRequest, "access_denied", 300, ErrAccessDenied, 1},
		{"expired_token", http.StatusBadRequest, "expired_token", 300, ErrExpiredToken, 1},
		{"local_timeout", http.StatusAccepted, "authorization_pending", 5, ErrExpiredToken, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var polls atomic.Int32
			var srvURL string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/device/code":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"device_code":               makeSyntheticSecret("dev-", tc.name, "-123456"),
						"user_code":                 "CODE-1",
						"verification_uri_complete": srvURL + "/device?user_code=CODE-1",
						"expires_in":                tc.expiresIn,
						"interval":                  5,
					})
				case "/api/device/token":
					polls.Add(1)
					w.WriteHeader(tc.pollCode)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": tc.pollErr})
				}
			}))
			defer srv.Close()
			srvURL = srv.URL

			now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
			client := NewDeviceLoginClient(NewFileCredentialStore(filepath.Join(t.TempDir(), "auth.json")))
			client.Endpoints = RFC8628Endpoints()
			client.BaseURLPolicy = testLoopbackPolicy(false)
			client.Clock = func() time.Time { return now }
			client.Sleep = func(_ context.Context, d time.Duration) error {
				now = now.Add(d)
				return nil
			}

			_, err := client.LoginDevice(context.Background(), srv.URL, nil)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
			var authErr *AuthError
			if !errors.As(err, &authErr) || authErr.ExitStatus() != ExitCodeAuthFailed {
				t.Fatalf("expected AuthError with exit code 3, got %+v", err)
			}
			if int(polls.Load()) != tc.maxPolls {
				t.Fatalf("expected exactly %d poll request(s), got %d", tc.maxPolls, polls.Load())
			}
		})
	}
}

// TC-GAG-AUTH-004: Auto silent refresh (<30s buffer) with singleflight deduplication, Whoami, and Logout.
func TestAutoRefreshWhoamiAndLogoutLifecycle(t *testing.T) {
	tmp := t.TempDir()
	store := NewFileCredentialStore(filepath.Join(tmp, "auth.json"))

	oldAccess := makeSyntheticSecret("acc-", "expiring-", "0001")
	newAccess := makeSyntheticSecret("acc-", "fresh-", "0002")
	oldCookie := makeSyntheticSecret("rt=", "cookie-v1-0001")
	newCookie := makeSyntheticSecret("rt=", "cookie-v2-0002")
	relayKey := makeSyntheticSecret("sk-", "keepme-", "11223344556677889900")

	var (
		refreshCalls   atomic.Int32
		logoutCalled   atomic.Bool
		refreshOrigin  string
		refreshCookie  string
		mu             sync.Mutex
		refreshRelease = make(chan struct{})
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/auth/refresh":
			n := refreshCalls.Add(1)
			mu.Lock()
			refreshOrigin = r.Header.Get("Origin")
			refreshCookie = r.Header.Get("Cookie")
			mu.Unlock()
			if n == 1 {
				<-refreshRelease
			}
			w.Header().Add("Set-Cookie", newCookie+"; Path=/; HttpOnly")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      newAccess,
				"access_expires_at": time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339),
			})
		case "/api/user/self":
			if r.Header.Get("Authorization") != "Bearer "+newAccess {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "42",
				"username": "bob",
				"email":    "bob@example.com",
			})
		case "/api/user/self/available-models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"id": "gpt-5"}, {"id": "claude-sonnet-4-5"}},
			})
		case "/api/user/auth/logout":
			logoutCalled.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Seed credential expiring in 15s (< 30s buffer) + a second untouched origin.
	otherOrigin := "https://other.example.com"
	if err := store.Set(otherOrigin, &OriginCredential{RelayAPIKey: makeSyntheticSecret("sk-", "other-", "aabbccddeeff00112233")}); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(srv.URL, &OriginCredential{
		User:            &UserInfo{Username: "bob"},
		AccessToken:     oldAccess,
		AccessExpiresAt: time.Now().UTC().Add(15 * time.Second),
		RefreshCookie:   oldCookie,
		RelayAPIKey:     relayKey,
	}); err != nil {
		t.Fatal(err)
	}

	client := NewDeviceLoginClient(store)
	client.BaseURLPolicy = testLoopbackPolicy(false)

	// Launch 6 concurrent RefreshSession calls -> singleflight deduplicates to 1 HTTP request!
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := client.RefreshSession(context.Background(), srv.URL)
			if err != nil {
				errs[idx] = err
				return
			}
			if c.AccessToken != newAccess || c.RelayAPIKey != relayKey {
				errs[idx] = fmt.Errorf("unexpected refreshed cred: %+v", c)
			}
		}(i)
	}
	// Release singleflight after brief pause so goroutines queue onto flight.
	time.Sleep(15 * time.Millisecond)
	close(refreshRelease)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("concurrent refresh error: %v", err)
		}
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected singleflight refresh to issue exactly 1 HTTP call, got %d", refreshCalls.Load())
	}
	if refreshOrigin != srv.URL || refreshCookie != oldCookie {
		t.Fatalf("refresh headers mismatch: Origin=%q Cookie=%q", refreshOrigin, refreshCookie)
	}

	// Verify rotated cookie & preserved relay key in store.
	afterRefresh, err := store.Get(srv.URL)
	if err != nil || afterRefresh.RefreshCookie != newCookie || afterRefresh.RelayAPIKey != relayKey {
		t.Fatalf("store state after refresh invalid: %+v %v", afterRefresh, err)
	}

	// Whoami succeeds with refreshed token and never formats plaintext token.
	who, err := client.Whoami(context.Background(), srv.URL, CredentialResolveOptions{})
	if err != nil {
		t.Fatalf("Whoami failed: %v", err)
	}
	if who.User == nil || who.User.Username != "bob" || len(who.AvailableModels) != 2 {
		t.Fatalf("unexpected Whoami result: %+v", who)
	}
	formatted := who.Format()
	if strings.Contains(formatted, newAccess) || strings.Contains(formatted, relayKey) {
		t.Fatalf("Whoami.Format leaked plaintext secret:\n%s", formatted)
	}

	// Logout revokes remotely and deletes ONLY srv.URL while keeping otherOrigin intact.
	out, err := client.Logout(context.Background(), srv.URL)
	if err != nil || !out.RemoteRevoked || !out.LocalCleared || !logoutCalled.Load() {
		t.Fatalf("Logout unexpected result: %+v err=%v", out, err)
	}
	if got, _ := store.Get(srv.URL); got != nil {
		t.Fatalf("expected logged-out origin to be cleared")
	}
	if got, _ := store.Get(otherOrigin); got == nil {
		t.Fatalf("expected otherOrigin to remain untouched after Logout")
	}
}

// TC-GAG-AUTH-005: Non-interactive token override precedence (--token-stdin > GAG_API_KEY > OPENAI/ANTHROPIC > auth.json) & multi-origin isolation.
func TestNonInteractiveTokenOverridesAndMultiOriginIsolation(t *testing.T) {
	tmp := t.TempDir()
	store := NewFileCredentialStore(filepath.Join(tmp, "auth.json"))

	originA := "https://gw-a.example.com"
	originB := "https://gw-b.example.com:8443"
	keyA := makeSyntheticSecret("sk-", "originA-", "11112222333344445555")
	keyB := makeSyntheticSecret("sk-", "originB-", "66667777888899990000")
	stdinTok := makeSyntheticSecret("sk-", "stdin-", "aaaaabbbbbcccccddddd")
	gagEnvTok := makeSyntheticSecret("sk-", "gagenv-", "eeeeefffff1111122222")
	openaiTok := makeSyntheticSecret("sk-", "oai-", "33333444445555566666")
	anthTok := makeSyntheticSecret("sk-ant-", "anth-", "77777888889999900000")

	if err := store.Set(originA, &OriginCredential{RelayAPIKey: keyA}); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(originB, &OriginCredential{RelayAPIKey: keyB}); err != nil {
		t.Fatal(err)
	}

	// Multi-origin isolation: both slots exist independently and route accurately.
	origins, err := store.ListOrigins()
	if err != nil || len(origins) != 2 {
		t.Fatalf("expected 2 isolated origins, got %v (%v)", origins, err)
	}
	rA, err := ResolveCredential(originA, CredentialResolveOptions{Store: store, ForInference: true, Env: map[string]string{}})
	if err != nil || rA.Token != keyA || rA.Source != SourceDeviceLogin {
		t.Fatalf("originA lookup failed: %+v %v", rA, err)
	}
	rB, err := ResolveCredential(originB, CredentialResolveOptions{Store: store, ForInference: true, Env: map[string]string{}})
	if err != nil || rB.Token != keyB || rB.Source != SourceDeviceLogin {
		t.Fatalf("originB lookup failed: %+v %v", rB, err)
	}

	// Precedence 1: --token-stdin wins over all env vars & auth.json without mutating auth.json.
	r1, err := ResolveCredential(originA, CredentialResolveOptions{
		TokenStdin: strings.NewReader(stdinTok + "\r\n"),
		Env: map[string]string{
			"GAG_API_KEY":       gagEnvTok,
			"OPENAI_API_KEY":    openaiTok,
			"ANTHROPIC_API_KEY": anthTok,
		},
		Store:        store,
		ForInference: true,
	})
	if err != nil || r1.Token != stdinTok || r1.Source != SourceTokenStdin || !r1.ReadOnlyOverride {
		t.Fatalf("expected --token-stdin precedence, got %+v %v", r1, err)
	}

	// Precedence 2: GAG_API_KEY wins over OPENAI_API_KEY / ANTHROPIC_API_KEY.
	r2, err := ResolveCredential(originA, CredentialResolveOptions{
		Env: map[string]string{
			"GAG_API_KEY":       gagEnvTok,
			"OPENAI_API_KEY":    openaiTok,
			"ANTHROPIC_API_KEY": anthTok,
		},
		Store:        store,
		ForInference: true,
	})
	if err != nil || r2.Token != gagEnvTok || r2.Source != SourceEnvGAGAPIKey {
		t.Fatalf("expected GAG_API_KEY precedence, got %+v %v", r2, err)
	}

	// Precedence 3: OPENAI_API_KEY wins over ANTHROPIC_API_KEY.
	r3, err := ResolveCredential(originA, CredentialResolveOptions{
		Env: map[string]string{
			"OPENAI_API_KEY":    openaiTok,
			"ANTHROPIC_API_KEY": anthTok,
		},
		Store: store,
	})
	if err != nil || r3.Token != openaiTok || r3.Source != SourceEnvOpenAIKey {
		t.Fatalf("expected OPENAI_API_KEY precedence, got %+v %v", r3, err)
	}

	// Precedence 4: ANTHROPIC_API_KEY wins over auth.json.
	r4, err := ResolveCredential(originA, CredentialResolveOptions{
		Env:   map[string]string{"ANTHROPIC_API_KEY": anthTok},
		Store: store,
	})
	if err != nil || r4.Token != anthTok || r4.Source != SourceEnvAnthropicKey {
		t.Fatalf("expected ANTHROPIC_API_KEY precedence, got %+v %v", r4, err)
	}

	// Verify stored auth.json was never mutated by overrides.
	storedA, _ := store.Get(originA)
	if storedA.RelayAPIKey != keyA {
		t.Fatalf("auth.json was mutated by non-interactive override!")
	}
}

// TC-GAG-AUTH-006: 4-layer generic fault attribution classifier (local-proxy, egress-proxy, gateway, upstream) & empty base_url hygiene.
func TestThreeLayerFaultAttributionClassifierAndOSSHygiene(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	red := redactor.New()

	// 0. Empty base_url rejected with exit code 2 (zero hardcoded internal fallback!).
	if _, _, err := ValidateBaseURL("", BaseURLPolicyOptions{}); !errors.Is(err, ErrMissingBaseURL) {
		t.Fatalf("expected ErrMissingBaseURL for empty base_url, got %v", err)
	} else {
		var ae *AuthError
		if !errors.As(err, &ae) || ae.ExitStatus() != ExitCodeUsage {
			t.Fatalf("expected exit code 2 for empty base_url, got %+v", err)
		}
	}

	// 1. local-proxy: loopback dial error + req_... request ID.
	localDialErr := &net.OpError{
		Op:   "dial",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 17021},
		Err:  errors.New("connection refused"),
	}
	a1 := ClassifyUpstreamError(UpstreamErrorInput{
		Err:       localDialErr,
		TargetURL: "https://gateway.example.com",
	}, metrics, red)
	if a1.Layer != LayerLocalProxy {
		t.Fatalf("expected local-proxy for loopback dial error, got %+v", a1)
	}
	a1Req := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusBadGateway,
		Headers:    http.Header{"X-Request-Id": []string{"req_local_9981"}},
		Body:       []byte(`{"error":"local proxy upstream reset"}`),
	}, metrics, red)
	if a1Req.Layer != LayerLocalProxy || a1Req.RequestID != "req_local_9981" {
		t.Fatalf("expected local-proxy with req_local_9981, got %+v", a1Req)
	}

	// 2. egress-proxy: HTTP 429 daily quota & HTTP 403 domain ACL block.
	a2Quota := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusTooManyRequests,
		Headers:    http.Header{"X-Egress-Proxy": []string{"egress-1"}},
		Body:       []byte(`daily traffic quota exceeded`),
	}, metrics, red)
	if a2Quota.Layer != LayerEgressProxy {
		t.Fatalf("expected egress-proxy for 429 quota, got %+v", a2Quota)
	}
	a2ACL := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusForbidden,
		Body:       []byte(`egress proxy ACL: domain blocked`),
	}, metrics, red)
	if a2ACL.Layer != LayerEgressProxy {
		t.Fatalf("expected egress-proxy for 403 ACL, got %+v", a2ACL)
	}

	// 3. gateway: x-oneapi-request-id + gateway error.
	a3 := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusPaymentRequired,
		Headers: http.Header{
			"X-Oneapi-Request-Id": []string{"gw-req-7744"},
			"X-Gateway-Version":   []string{"2.1.0"},
		},
		Body: []byte(`{"error":{"type":"insufficient_user_quota","message":"quota exhausted"}}`),
	}, metrics, red)
	if a3.Layer != LayerGateway || a3.RequestID != "gw-req-7744" {
		t.Fatalf("expected gateway layer with gw-req-7744, got %+v", a3)
	}

	// 4. upstream: pass-through upstream model vendor error with traceable request ID.
	a4 := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusServiceUnavailable,
		Headers: http.Header{
			"X-Oneapi-Request-Id":   []string{"gw-req-8855"},
			"X-Upstream-Request-Id": []string{"up-req-1234"},
			"X-Upstream-Provider":   []string{"anthropic"},
		},
		Body: []byte(`{"error":{"type":"overloaded_error","message":"upstream overloaded"}}`),
	}, metrics, red)
	if a4.Layer != LayerUpstream || a4.RequestID != "up-req-1234" || a4.GatewayReqID != "gw-req-8855" {
		t.Fatalf("expected upstream layer with up-req-1234, got %+v", a4)
	}

	// Verify gag_upstream_errors_total{layer} incremented across all 4 layers.
	if got := metrics.UpstreamErrorsTotal.Value(LayerLocalProxy); got != 2 {
		t.Fatalf("expected local-proxy count=2, got %v", got)
	}
	if got := metrics.UpstreamErrorsTotal.Value(LayerEgressProxy); got != 2 {
		t.Fatalf("expected egress-proxy count=2, got %v", got)
	}
	if got := metrics.UpstreamErrorsTotal.Value(LayerGateway); got != 1 {
		t.Fatalf("expected gateway count=1, got %v", got)
	}
	if got := metrics.UpstreamErrorsTotal.Value(LayerUpstream); got != 1 {
		t.Fatalf("expected upstream count=1, got %v", got)
	}
}

// TC-GAG-AUTH-007: Verbose debug logs, errors, and audit records have 0 secret leaks,
// all replaced with FUN-143 [REDACTED:<type>:fp=<8hex>].
func TestZeroSecretRedactionAcrossLogsAndErrors(t *testing.T) {
	tmp := t.TempDir()
	store := NewFileCredentialStore(filepath.Join(tmp, "auth.json"))
	var debugBuf bytes.Buffer
	auditSink := audit.NewMemSink()

	devCode := makeSyntheticSecret("devcode-", "redaction-", "test9876")
	accTok := makeSyntheticSecret("acc-", "redaction-", "jwt87654321")
	cookieVal := makeSyntheticSecret("sid=", "cookie-secret-val-9988")
	relayKey := makeSyntheticSecret("sk-", "redact-", "a1b2c3d4e5f6g7h8i9j0")

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login/device/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               devCode,
				"user_code":                 "RED-1",
				"verification_uri_complete": srvURL + "/device?user_code=RED-1",
				"expires_in":                300,
				"interval":                  1,
			})
		case "/api/user/login/device/token":
			w.Header().Add("Set-Cookie", cookieVal+"; HttpOnly")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      accTok,
				"access_expires_at": time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339),
				"user":              map[string]any{"username": "carol"},
			})
		case "/api/token/default":
			_ = json.NewEncoder(w).Encode(map[string]any{"key": relayKey})
		case "/api/user/auth/refresh":
			// Simulate error echoing secrets in body -> must be redacted!
			w.Header().Set("X-Oneapi-Request-Id", "gw-redact-1")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("failed with " + relayKey + " and Bearer " + accTok))
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client := NewDeviceLoginClient(store)
	client.BaseURLPolicy = testLoopbackPolicy(false)
	client.DebugLog = &debugBuf
	client.AuditSink = auditSink

	if _, err := client.LoginDevice(context.Background(), srv.URL, nil); err != nil {
		t.Fatalf("LoginDevice failed: %v", err)
	}
	_, refreshErr := client.RefreshSession(context.Background(), srv.URL)
	if refreshErr == nil {
		t.Fatalf("expected refresh 500 error")
	}

	allOutputs := []string{debugBuf.String(), refreshErr.Error()}
	for _, ev := range auditSink.Events() {
		allOutputs = append(allOutputs, ev.RedactedArgsSummary)
	}
	combined := strings.Join(allOutputs, "\n")

	for _, secret := range []string{devCode, accTok, cookieVal, relayKey} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret leaked in logs/errors/audit! combined:\n%s", combined)
		}
	}
	if !strings.Contains(combined, "[REDACTED:") || !strings.Contains(combined, ":fp=") {
		t.Fatalf("expected FUN-143 [REDACTED:<type>:fp=<8hex>] placeholder in logs:\n%s", combined)
	}
}

// TC-GAG-AUTH-008: Repeated device logins & refresh cookie rotations preserve idempotent relay_api_key
// and never reuse rotated refresh cookies.
func TestRefreshTokenRotationAndIdempotentRelayKeyRegression(t *testing.T) {
	tmp := t.TempDir()
	store := NewFileCredentialStore(filepath.Join(tmp, "auth.json"))
	fixedRelayKey := makeSyntheticSecret("sk-", "stable-", "99887766554433221100")

	var (
		mu              sync.Mutex
		loginRound      int
		refreshRound    int
		expectedCookie  string
		srvURL          string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/user/login/device/start":
			loginRound++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               fmt.Sprintf("dev-round-%d-abcdef", loginRound),
				"user_code":                 fmt.Sprintf("U%d", loginRound),
				"verification_uri_complete": fmt.Sprintf("%s/device?user_code=U%d", srvURL, loginRound),
				"expires_in":                300,
				"interval":                  1,
			})
		case "/api/user/login/device/token":
			expectedCookie = fmt.Sprintf("rt=login-%d-cookie-val", loginRound)
			w.Header().Add("Set-Cookie", expectedCookie+"; HttpOnly")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      fmt.Sprintf("acc-login-%d-tok", loginRound),
				"access_expires_at": time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339),
			})
		case "/api/token/default":
			// Idempotent: always returns the same personal relay key.
			_ = json.NewEncoder(w).Encode(map[string]any{"key": fixedRelayKey})
		case "/api/user/auth/refresh":
			if r.Header.Get("Cookie") != expectedCookie {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"stale_refresh_cookie"}`))
				return
			}
			refreshRound++
			expectedCookie = fmt.Sprintf("rt=rotated-%d-cookie-val", refreshRound)
			w.Header().Add("Set-Cookie", expectedCookie+"; HttpOnly")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      fmt.Sprintf("acc-rot-%d-tok", refreshRound),
				"access_expires_at": time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339),
			})
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client := NewDeviceLoginClient(store)
	client.BaseURLPolicy = testLoopbackPolicy(false)

	// Login 1 -> Refresh 1 -> Refresh 2 -> Login 2 -> Refresh 3.
	c1, err := client.LoginDevice(context.Background(), srv.URL, nil)
	if err != nil || c1.RelayAPIKey != fixedRelayKey {
		t.Fatalf("login 1 failed: %+v %v", c1, err)
	}
	r1, err := client.RefreshSession(context.Background(), srv.URL)
	if err != nil || r1.RelayAPIKey != fixedRelayKey || r1.RefreshCookie != "rt=rotated-1-cookie-val" {
		t.Fatalf("refresh 1 failed: %+v %v", r1, err)
	}
	r2, err := client.RefreshSession(context.Background(), srv.URL)
	if err != nil || r2.RelayAPIKey != fixedRelayKey || r2.RefreshCookie != "rt=rotated-2-cookie-val" {
		t.Fatalf("refresh 2 failed (old cookie would 401): %+v %v", r2, err)
	}
	c2, err := client.LoginDevice(context.Background(), srv.URL, nil)
	if err != nil || c2.RelayAPIKey != fixedRelayKey {
		t.Fatalf("login 2 failed: %+v %v", c2, err)
	}
	r3, err := client.RefreshSession(context.Background(), srv.URL)
	if err != nil || r3.RelayAPIKey != fixedRelayKey {
		t.Fatalf("refresh 3 failed: %+v %v", r3, err)
	}
}

// TC-GAG-AUTH-009: --base-url HTTPS/SSRF netguard blocks, auth_mode="none" loopback allowance,
// untrusted self-signed enterprise CA x509 guidance + CA bundle handshake success, W3C traceparent, audit & metrics.
func TestBaseURLSSRFGuardLocalNoAuthCustomCAAndAuditTelemetry(t *testing.T) {
	// 1. Block plaintext public http:// and cloud metadata endpoints before any packet is sent.
	blockedCases := []struct {
		rawURL   string
		authMode string
	}{
		{"http://gateway.example.com", ""},
		{"http://169.254.169.254", ""},
		{"https://169.254.169.254", ""},
		{"https://[::ffff:169.254.169.254]", ""},
		{"http://169.254.169.254", "none"}, // still blocked even when auth_mode="none"!
		{"https://localhost:8443", ""},     // loopback blocked by default policy!
	}
	for _, tc := range blockedCases {
		if _, _, err := ValidateBaseURL(tc.rawURL, BaseURLPolicyOptions{AuthMode: tc.authMode}); !errors.Is(err, netguard.ErrSSRFBlocked) {
			t.Errorf("ValidateBaseURL(%q, authMode=%q): expected ErrSSRFBlocked, got %v", tc.rawURL, tc.authMode, err)
		}
	}

	// 2. auth_mode="none" explicitly allows local loopback http://127.0.0.1:<port> (FUN-131).
	if orig, _, err := ValidateBaseURL("http://127.0.0.1:11434/v1", BaseURLPolicyOptions{AuthMode: "none"}); err != nil || orig != "http://127.0.0.1:11434" {
		t.Fatalf("expected local loopback allowed under auth_mode=none, got orig=%q err=%v", orig, err)
	}

	// 2b. HTTPS enterprise/VPC gateway DNS hostnames permit pinned RFC 1918 resolution
	// while still rejecting cross-host redirects, metadata IPs, and loopback IPs.
	origCorp, corpPol, err := ValidateBaseURL("https://gateway.corp.example/v1", BaseURLPolicyOptions{})
	if err != nil || origCorp != "https://gateway.corp.example" {
		t.Fatalf("ValidateBaseURL enterprise DNS: orig=%q err=%v", origCorp, err)
	}
	if len(corpPol.AllowedHosts) != 1 || corpPol.AllowedHosts[0] != "gateway.corp.example" {
		t.Fatalf("expected pinned AllowedHosts, got %+v", corpPol.AllowedHosts)
	}
	if blocked, reason := netguard.IsBlockedAddr(netip.AddrFrom4([4]byte{10, 1, 2, 3}), corpPol); blocked {
		t.Fatalf("expected RFC 1918 address allowed for pinned HTTPS DNS gateway, got blocked (%s)", reason)
	}
	if blocked, _ := netguard.IsBlockedAddr(netip.AddrFrom4([4]byte{169, 254, 169, 254}), corpPol); !blocked {
		t.Fatalf("cloud metadata IP must remain blocked")
	}
	if blocked, _ := netguard.IsBlockedAddr(netip.AddrFrom4([4]byte{127, 0, 0, 1}), corpPol); !blocked {
		t.Fatalf("loopback IP must remain blocked")
	}
	if err := corpPol.ValidateURL("https://other.corp.example/evil"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("cross-host URL must be rejected by pinned AllowedHosts, got %v", err)
	}

	// 3. Untrusted self-signed enterprise CA TLS server -> x509 guidance -> configure CA bundle -> succeeds with traceparent + audit + metrics!
	var (
		seenTraceParent string
		mu              sync.Mutex
	)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenTraceParent = r.Header.Get("traceparent")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Oneapi-Request-Id", "gw-ca-trace-1")
		switch r.URL.Path {
		case "/api/user/self":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "dana"})
		case "/api/user/self/available-models":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []string{"gpt-5"}})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer tlsSrv.Close()

	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	auditSink := audit.NewMemSink()
	spanExp := &telemetry.MemSpanExporter{}
	tracer := telemetry.NewTracer(telemetry.TracerConfig{Exporter: spanExp})

	tmp := t.TempDir()
	store := NewFileCredentialStore(filepath.Join(tmp, "auth.json"))
	tok := makeSyntheticSecret("sk-", "ca-test-", "1234567890abcdef1234")

	// First attempt WITHOUT CA bundle -> fails with x509 unknown authority & remediation hint!
	clientNoCA := NewDeviceLoginClient(store)
	clientNoCA.BaseURLPolicy = BaseURLPolicyOptions{
		NetguardPolicy: &netguard.Policy{
			Consumer:      "auth_ca_test",
			AllowLoopback: true,
			RequireHTTPS:  true,
		},
		EnvLookup: func(string) (string, bool) { return "", false },
	}
	clientNoCA.Metrics = metrics
	clientNoCA.AuditSink = auditSink
	clientNoCA.Tracer = tracer

	_, caErr := clientNoCA.Whoami(context.Background(), tlsSrv.URL, CredentialResolveOptions{TokenStdinValue: tok})
	var ae *AuthError
	if !errors.As(caErr, &ae) || ae.Attribution == nil || !ae.Attribution.IsCertError {
		t.Fatalf("expected x509 cert AuthError with IsCertError=true, got %+v", caErr)
	}
	if !strings.Contains(ae.Attribution.RemediationHint, "SSL_CERT_FILE") || !strings.Contains(ae.Attribution.RemediationHint, "network.ca_bundle") {
		t.Fatalf("missing enterprise CA remediation hint: %q", ae.Attribution.RemediationHint)
	}
	if metrics.UpstreamErrorsTotal.Value(LayerGateway) != 1 {
		t.Fatalf("expected gag_upstream_errors_total{layer=gateway}=1, got %v", metrics.UpstreamErrorsTotal.Value(LayerGateway))
	}

	// Write test server certificate as enterprise CA bundle PEM -> handshake succeeds with InsecureSkipVerify=false!
	caPath := filepath.Join(tmp, "enterprise-ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	clientWithCA := NewDeviceLoginClient(store)
	clientWithCA.BaseURLPolicy = BaseURLPolicyOptions{
		CABundlePath: caPath,
		NetguardPolicy: &netguard.Policy{
			Consumer:      "auth_ca_test",
			AllowLoopback: true,
			RequireHTTPS:  true,
		},
	}
	clientWithCA.Metrics = metrics
	clientWithCA.AuditSink = auditSink
	clientWithCA.Tracer = tracer

	who, err := clientWithCA.Whoami(context.Background(), tlsSrv.URL, CredentialResolveOptions{TokenStdinValue: tok})
	if err != nil {
		t.Fatalf("Whoami with custom CA bundle failed: %v", err)
	}
	if who.User == nil || who.User.Username != "dana" {
		t.Fatalf("unexpected whoami user: %+v", who)
	}

	// Verify W3C traceparent was injected on outbound HTTP request & gateway request ID backfilled onto span.
	mu.Lock()
	tp := seenTraceParent
	mu.Unlock()
	if _, parseErr := telemetry.ParseTraceParent(tp); parseErr != nil {
		t.Fatalf("expected valid W3C traceparent on outbound request, got %q (%v)", tp, parseErr)
	}
	if len(auditSink.Events()) == 0 {
		t.Fatalf("expected FUN-144 audit events recorded")
	}
	if len(spanExp.Spans()) == 0 {
		t.Fatalf("expected telemetry spans exported")
	}
}

func TestAuthStorePermissionsAndTLSValidationEdgeCases(t *testing.T) {
	tmp := t.TempDir()

	// Loose 0644 auth.json rejected by store.
	loosePath := filepath.Join(tmp, "sub", "auth.json")
	if err := os.MkdirAll(filepath.Dir(loosePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(loosePath, []byte(`{"version":1,"origins":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(loosePath, 0o644)
	looseStore := NewFileCredentialStore(loosePath)
	if err := looseStore.CheckPermissions(); !errors.Is(err, ErrInsecureStoreMode) {
		t.Fatalf("expected ErrInsecureStoreMode for 0644 auth.json, got %v", err)
	}
	if _, err := looseStore.Get("https://gw.example.com"); !errors.Is(err, ErrInsecureStoreMode) {
		t.Fatalf("expected Get to reject 0644 auth.json, got %v", err)
	}

	// Symlink auth.json rejected.
	realFile := filepath.Join(tmp, "real.json")
	_ = os.WriteFile(realFile, []byte(`{}`), 0o600)
	symPath := filepath.Join(tmp, "sub", "sym-auth.json")
	if err := os.Symlink(realFile, symPath); err != nil {
		t.Fatal(err)
	}
	symStore := NewFileCredentialStore(symPath)
	if err := symStore.CheckPermissions(); !errors.Is(err, ErrSymlinkStore) {
		t.Fatalf("expected ErrSymlinkStore, got %v", err)
	}

	// Broken/missing CA bundle fails fast (never silently skips TLS verification).
	badCAPath := filepath.Join(tmp, "bad-ca.pem")
	_ = os.WriteFile(badCAPath, []byte("not a cert"), 0o600)
	if _, err := NewTLSConfig(badCAPath, "", "", nil); !errors.Is(err, ErrInvalidTLSConfig) {
		t.Fatalf("expected ErrInvalidTLSConfig for invalid CA PEM, got %v", err)
	}
	if _, err := NewTLSConfig(filepath.Join(tmp, "missing-ca.pem"), "", "", nil); !errors.Is(err, ErrInvalidTLSConfig) {
		t.Fatalf("expected ErrInvalidTLSConfig for missing CA file, got %v", err)
	}

	// mTLS key file with permissive 0644 mode rejected; valid 0600 self-signed keypair succeeds.
	certPath, keyPath := generateTestKeypair(t, tmp, 0o644)
	if _, err := NewTLSConfig("", certPath, keyPath, func(string) (string, bool) { return "", false }); !errors.Is(err, ErrInvalidTLSConfig) {
		t.Fatalf("expected ErrInvalidTLSConfig for 0644 mTLS key, got %v", err)
	}
	_ = os.Chmod(keyPath, 0o600)
	tlsCfg, err := NewTLSConfig("", certPath, keyPath, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("expected 0600 mTLS keypair to load cleanly, got %v", err)
	}
	if tlsCfg.InsecureSkipVerify || len(tlsCfg.Certificates) != 1 {
		t.Fatalf("unexpected TLS config: InsecureSkipVerify=%v certs=%d", tlsCfg.InsecureSkipVerify, len(tlsCfg.Certificates))
	}

	// CanonicalOrigin normalization & rejection checks.
	if got, err := CanonicalOrigin("HTTPS://Gateway.Example.COM:443/v1/chat"); err != nil || got != "https://gateway.example.com" {
		t.Fatalf("CanonicalOrigin unexpected: %q %v", got, err)
	}
	if _, err := CanonicalOrigin("https://user:pass@gateway.example.com"); err == nil {
		t.Fatalf("expected userinfo in base_url rejected")
	}
	if _, err := CanonicalOrigin("ftp://gateway.example.com"); err == nil {
		t.Fatalf("expected non-http scheme rejected")
	}

	// Logout clears local slot even when remote server is unreachable.
	offlineStore := NewFileCredentialStore(filepath.Join(tmp, "offline", "auth.json"))
	offlineOrigin := "http://127.0.0.1:1"
	_ = offlineStore.Set(offlineOrigin, &OriginCredential{
		AccessToken:   makeSyntheticSecret("acc-", "offline-", "12345"),
		RefreshCookie: makeSyntheticSecret("rt=", "offline-cookie-99"),
	})
	offlineClient := NewDeviceLoginClient(offlineStore)
	offlineClient.BaseURLPolicy = testLoopbackPolicy(false)
	offlineClient.BaseURLPolicy.Timeout = 200 * time.Millisecond
	lres, err := offlineClient.Logout(context.Background(), offlineOrigin)
	if err != nil || !lres.LocalCleared || lres.RemoteRevoked {
		t.Fatalf("expected local cleared despite unreachable remote: %+v err=%v", lres, err)
	}
	if got, _ := offlineStore.Get(offlineOrigin); got != nil {
		t.Fatalf("expected offline origin removed locally")
	}
}

func TestAuthAdditionalErrorAndEdgeCoverage(t *testing.T) {
	tmp := t.TempDir()

	// 1. AuthError edge cases (nil, empty message, Unwrap, ExitStatus).
	var nilAE *AuthError
	if nilAE.Error() != "" || nilAE.Unwrap() != nil || nilAE.ExitStatus() != ExitCodeAuthFailed {
		t.Fatalf("unexpected nil AuthError methods")
	}
	codeOnlyAE := &AuthError{Code: "custom_code"}
	if !strings.Contains(codeOnlyAE.Error(), "custom_code") || codeOnlyAE.ExitStatus() != ExitCodeAuthFailed {
		t.Fatalf("unexpected code-only AuthError: %s", codeOnlyAE.Error())
	}
	wrappedAE := &AuthError{Err: ErrUnauthorized}
	if !errors.Is(wrappedAE, ErrUnauthorized) || wrappedAE.Error() != ErrUnauthorized.Error() {
		t.Fatalf("unexpected wrapped AuthError")
	}

	// 2. DefaultAuthFilePath without XDG + store.Path() + empty/corrupt auth.json + Delete nonexistent + Set nil + 0755 dir.
	if p := DefaultAuthFilePath(tmp, ""); !strings.HasSuffix(p, filepath.Join(".config", "gag", "auth.json")) {
		t.Fatalf("unexpected DefaultAuthFilePath: %q", p)
	}
	stPath := filepath.Join(tmp, "st", "auth.json")
	st := NewFileCredentialStore(stPath)
	if st.Path() != stPath {
		t.Fatalf("Path() mismatch")
	}
	if err := st.Set("https://gw.example.com", nil); err == nil {
		t.Fatalf("expected error on Set nil cred")
	}
	if err := st.Delete("https://gw.example.com"); err != nil {
		t.Fatalf("Delete on nonexistent origin should be no-op, got %v", err)
	}
	// Empty auth.json file reads cleanly.
	_ = os.MkdirAll(filepath.Dir(stPath), 0o700)
	_ = os.WriteFile(stPath, []byte("   \n"), 0o600)
	if origins, err := st.ListOrigins(); err != nil || len(origins) != 0 {
		t.Fatalf("expected empty origins on blank auth.json: %v %v", origins, err)
	}
	// Corrupt JSON returns decode error.
	_ = os.WriteFile(stPath, []byte("{corrupt"), 0o600)
	if _, err := st.Get("https://gw.example.com"); err == nil {
		t.Fatalf("expected decode error on corrupt auth.json")
	}
	// Loose 0755 parent directory caught by CheckPermissions.
	looseDir := filepath.Join(tmp, "loose-dir")
	_ = os.MkdirAll(looseDir, 0o755)
	_ = os.Chmod(looseDir, 0o755)
	if err := NewFileCredentialStore(filepath.Join(looseDir, "auth.json")).CheckPermissions(); !errors.Is(err, ErrInsecureStoreMode) {
		t.Fatalf("expected ErrInsecureStoreMode for 0755 dir, got %v", err)
	}

	// 3. CanonicalOrigin IPv6, control char, missing host + NewTLSConfig SSL_CERT_FILE & missing cert.
	if orig, err := CanonicalOrigin("https://[2001:db8::1]:8443/api"); err != nil || orig != "https://[2001:db8::1]:8443" {
		t.Fatalf("IPv6 CanonicalOrigin failed: %q %v", orig, err)
	}
	if _, err := CanonicalOrigin("https://gw.example.com/\x00"); err == nil {
		t.Fatalf("expected control char rejected")
	}
	if _, err := CanonicalOrigin("https:///nohost"); err == nil {
		t.Fatalf("expected missing host rejected")
	}
	if _, err := NewTLSConfig("", "", "/tmp/only-key.pem", func(string) (string, bool) { return "", false }); !errors.Is(err, ErrInvalidTLSConfig) {
		t.Fatalf("expected ErrInvalidTLSConfig when only key_file set, got %v", err)
	}
	if _, err := NewTLSConfig("", "", "", func(k string) (string, bool) {
		if k == "SSL_CERT_FILE" {
			return filepath.Join(tmp, "nonexistent-env-ca.pem"), true
		}
		return "", false
	}); !errors.Is(err, ErrInvalidTLSConfig) {
		t.Fatalf("expected ErrInvalidTLSConfig for missing SSL_CERT_FILE, got %v", err)
	}

	// 4. NewGuardedHTTPClient redirect limit & SSRF redirect blocking.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/loop" {
			http.Redirect(w, r, "/loop", http.StatusFound)
			return
		}
		http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
	}))
	defer redirSrv.Close()
	gClient := NewGuardedHTTPClient(netguard.Policy{AllowLoopback: true, RequireHTTPS: false, MaxRedirects: 1}, nil, 2*time.Second)
	if _, err := gClient.Get(redirSrv.URL + "/loop"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("expected redirect limit ErrSSRFBlocked, got %v", err)
	}
	if _, err := gClient.Get(redirSrv.URL + "/meta"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("expected metadata redirect ErrSSRFBlocked, got %v", err)
	}

	// 5. Fault classifier additional branches: remote proxy error, x509 via proxies, 407, direct upstream, long body, gateway fallback, custom gateway header.
	red := redactor.New()
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		Err:      x509.UnknownAuthorityError{},
		ProxyURL: "http://127.0.0.1:3128",
	}, nil, red); a.Layer != LayerLocalProxy || !a.IsCertError {
		t.Fatalf("expected local-proxy cert error, got %+v", a)
	}
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		Err:      x509.UnknownAuthorityError{},
		ProxyURL: "http://proxy.example.com:3128",
	}, nil, red); a.Layer != LayerEgressProxy || !a.IsCertError {
		t.Fatalf("expected egress-proxy cert error, got %+v", a)
	}
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		Err:      errors.New("proxyconnect tcp: dial tcp proxy.example.com:3128: connection refused"),
		ProxyURL: "http://proxy.example.com:3128",
	}, nil, red); a.Layer != LayerEgressProxy {
		t.Fatalf("expected egress-proxy transport error, got %+v", a)
	}
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		Err:       errors.New("dial tcp 203.0.113.10:443: i/o timeout"),
		TargetURL: "https://gateway.example.com",
	}, nil, red); a.Layer != LayerGateway {
		t.Fatalf("expected gateway transport error, got %+v", a)
	}
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusProxyAuthRequired,
	}, nil, red); a.Layer != LayerEgressProxy {
		t.Fatalf("expected egress-proxy for HTTP 407, got %+v", a)
	}
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusTooManyRequests,
		Body:       []byte(`{"error":{"type":"rate_limit_error","message":"` + strings.Repeat("m", 250) + `"}}`),
	}, nil, red); a.Layer != LayerUpstream || !strings.HasSuffix(a.Summary, "...") {
		t.Fatalf("expected upstream layer with truncated long message, got %+v", a)
	}
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode:    http.StatusBadGateway,
		Headers:       http.Header{"X-Custom-Gw": []string{"1.0"}},
		GatewayHeader: "X-Custom-Gw",
		Body:          []byte("plain 502"),
	}, nil, red); a.Layer != LayerGateway {
		t.Fatalf("expected gateway for custom gateway header, got %+v", a)
	}
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusBadGateway,
	}, nil, red); a.Layer != LayerGateway {
		t.Fatalf("expected default gateway fallback for bare 502, got %+v", a)
	}

	// 6. ReadTokenFromStdin & ResolveCredential error paths + ForInference=false fallback.
	if _, err := ReadTokenFromStdin(nil); err == nil {
		t.Fatalf("expected error on nil reader")
	}
	if _, err := ReadTokenFromStdin(strings.NewReader("   \n")); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expected ErrNoCredential on blank stdin, got %v", err)
	}
	if _, err := ResolveCredential("https://none.example.com", CredentialResolveOptions{Env: map[string]string{}}); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expected ErrNoCredential, got %v", err)
	}

	// 7. DeviceLoginClient lifecycle error branches: 401->refresh->200 in Whoami, device/start 500, empty device_code,
	//    202 slow_down, 429 slow_down, 400 pending, expires_in integer, nested data.api_key, real short sleep + cancel.
	var (
		selfCalls atomic.Int32
		pollStep  atomic.Int32
		srvURL    string
	)
	accInitial := makeSyntheticSecret("acc-", "stale-", "1111")
	accRefreshed := makeSyntheticSecret("acc-", "reauth-", "2222")
	nestedKey := makeSyntheticSecret("sk-", "nested-", "00112233445566778899")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login/device/start":
			if r.Header.Get("X-Fail-Start") != "" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               makeSyntheticSecret("dev-", "extra-", "778899"),
				"user_code":                 "EX-1",
				"verification_uri_complete": srvURL + "/device?user_code=EX-1",
				"expires_in":                600,
				"interval":                  1,
			})
		case "/api/user/login/device/token":
			step := pollStep.Add(1)
			switch step {
			case 1:
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "slow_down"})
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
			case 3:
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "slow_down"})
			default:
				w.Header().Add("Set-Cookie", makeSyntheticSecret("rt=", "val-extra-1")+"; HttpOnly")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": accInitial,
					"expires_in":   3600,
				})
			}
		case "/api/token/default":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"api_key": nestedKey}})
		case "/api/user/self":
			if selfCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": 99, "username": "eve", "display_name": "Eve", "role": "user"}})
		case "/api/user/self/available-models":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []string{"gpt-5"}})
		case "/api/user/auth/refresh":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": accRefreshed, "expires_in": 3600})
		case "/api/user/auth/logout":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	store2 := NewFileCredentialStore(filepath.Join(tmp, "st2", "auth.json"))
	cli := &DeviceLoginClient{
		Store:         store2,
		BaseURLPolicy: testLoopbackPolicy(false),
		Sleep:         func(_ context.Context, _ time.Duration) error { return nil },
	}

	// Pre-populate W3C traceparent in ctx to verify propagation branch.
	inTrace := telemetry.TraceContext{
		TraceID: "0123456789abcdef0123456789abcdef",
		SpanID:  "0123456789abcdef",
		Flags:   0x01,
	}
	ctx := telemetry.ContextWithTrace(context.Background(), inTrace)

	cred, err := cli.LoginDevice(ctx, srv.URL, nil)
	if err != nil || cred.RelayAPIKey != nestedKey {
		t.Fatalf("LoginDevice extra branches failed: %+v %v", cred, err)
	}

	// Whoami hits 401 -> auto-refreshes -> retries -> 200!
	who, err := cli.Whoami(ctx, srv.URL, CredentialResolveOptions{})
	if err != nil || !who.Refreshed || who.User == nil || who.User.Username != "eve" {
		t.Fatalf("Whoami 401-retry refresh failed: %+v %v", who, err)
	}

	// Logout handles remote HTTP 500 gracefully and still clears local slot.
	lres, err := cli.Logout(ctx, srv.URL)
	if err != nil || lres.RemoteRevoked || !lres.LocalCleared || lres.RemoteError != "HTTP 500" {
		t.Fatalf("Logout HTTP 500 handling unexpected: %+v %v", lres, err)
	}

	// RefreshSession with missing stored credential fails cleanly.
	if _, err := cli.RefreshSession(ctx, srv.URL); !errors.Is(err, ErrRefreshFailed) {
		t.Fatalf("expected ErrRefreshFailed when no cookie stored, got %v", err)
	}

	// Default real sleep honors context cancellation and short duration.
	rawCli := NewDeviceLoginClient(nil)
	if err := rawCli.sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("short sleep failed: %v", err)
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := rawCli.sleep(cancelCtx, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from sleep, got %v", err)
	}

	// ValidateVerificationURI extra edge cases.
	for _, bad := range []string{"", "https://gw.example.com/device?user_code=A\x01", "https://gw.example.com/device?user_code=A&user_code=B", "https://gw.example.com/device?user_code=<x>"} {
		if err := ValidateVerificationURI("https://gw.example.com", bad, "A", false); !errors.Is(err, ErrInvalidVerificationURI) {
			t.Errorf("expected ErrInvalidVerificationURI for %q, got %v", bad, err)
		}
	}
	if err := ValidateVerificationURI("https://gw.example.com", "https://gw.example.com/device?user_code=WRONG", "RIGHT", false); !errors.Is(err, ErrInvalidVerificationURI) {
		t.Fatalf("expected user_code mismatch rejected, got %v", err)
	}

	// 8. Exercise remaining DeviceLoginClient, RefreshSession, EnsureAccessToken, Whoami, and Store error paths.
	testDeviceAndRefreshErrorPaths(t, tmp)
}

func testDeviceAndRefreshErrorPaths(t *testing.T, tmp string) {
	t.Helper()

	// a) prepareClient invalid TLS config & custom HTTPClient override.
	badTLSCli := NewDeviceLoginClient(nil)
	badTLSCli.BaseURLPolicy = BaseURLPolicyOptions{
		CABundlePath:   filepath.Join(tmp, "does-not-exist.pem"),
		NetguardPolicy: &netguard.Policy{AllowLoopback: true, RequireHTTPS: false},
	}
	if _, err := badTLSCli.LoginDevice(context.Background(), "http://127.0.0.1:9999", nil); !errors.Is(err, ErrInvalidTLSConfig) {
		t.Fatalf("expected ErrInvalidTLSConfig from prepareClient, got %v", err)
	}

	// b) Device start 500, invalid JSON, empty device_code; poll 400 unknown, 429 rate-limit, 500, 200 empty token; default token 500 & empty key.
	mode := ""
	var srvURL string
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login/device/start":
			switch mode {
			case "start-500":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"boom"}`))
			case "start-bad-json":
				_, _ = w.Write([]byte(`{not-json`))
			case "start-empty-code":
				_, _ = w.Write([]byte(`{"device_code":"","user_code":"A","verification_uri_complete":"` + srvURL + `/device?user_code=A"}`))
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"device_code":               makeSyntheticSecret("dev-", mode, "-abcdef"),
					"user_code":                 "ERR-1",
					"verification_uri_complete": srvURL + "/device?user_code=ERR-1",
					"expires_in":                60,
					"interval":                  1,
				})
			}
		case "/api/user/login/device/token":
			switch mode {
			case "poll-400-other":
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			case "poll-429":
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"too_many_requests"}`))
			case "poll-500":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"server_err"}`))
			case "poll-empty-tok":
				_, _ = w.Write([]byte(`{"access_token":""}`))
			default:
				_, _ = w.Write([]byte(`{"access_token":"` + makeSyntheticSecret("acc-", "ok-", "1234") + `","expires_in":60}`))
			}
		case "/api/token/default":
			switch mode {
			case "def-500":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"def_err"}`))
			case "def-empty":
				_, _ = w.Write([]byte(`{"key":""}`))
			}
		case "/api/user/auth/refresh":
			switch mode {
			case "ref-bad-json":
				_, _ = w.Write([]byte(`{bad`))
			case "ref-empty-tok":
				_, _ = w.Write([]byte(`{"access_token":""}`))
			case "ref-ok":
				_, _ = w.Write([]byte(`{"access_token":"` + makeSyntheticSecret("acc-", "ref2-", "9999") + `","expires_in":600}`))
			}
		case "/api/user/self":
			switch mode {
			case "self-401":
				w.WriteHeader(http.StatusUnauthorized)
			case "self-user-wrap":
				_, _ = w.Write([]byte(`{"user":{"id":"7","username":"frank","email":"frank@example.com"}}`))
			}
		case "/api/user/self/available-models":
			_, _ = w.Write([]byte(`{"data":["m1"]}`))
		}
	}))
	defer errSrv.Close()
	srvURL = errSrv.URL

	cli := NewDeviceLoginClient(NewFileCredentialStore(filepath.Join(tmp, "err-auth.json")))
	cli.BaseURLPolicy = testLoopbackPolicy(false)
	cli.HTTPClient = errSrv.Client()
	cli.Sleep = func(context.Context, time.Duration) error { return nil }

	for _, m := range []string{"start-500", "start-bad-json", "start-empty-code", "poll-400-other", "poll-429", "poll-500", "poll-empty-tok", "def-500", "def-empty"} {
		mode = m
		if _, err := cli.LoginDevice(context.Background(), errSrv.URL, nil); err == nil {
			t.Errorf("mode %q: expected error from LoginDevice", m)
		}
	}

	// c) EnsureAccessToken auto-refresh when expiring <30s + Whoami using {"user":...} envelope + persistent 401 failure.
	_ = cli.Store.Set(errSrv.URL, &OriginCredential{
		AccessToken:     makeSyntheticSecret("acc-", "exp-", "0001"),
		AccessExpiresAt: time.Now().UTC().Add(10 * time.Second),
		RefreshCookie:   makeSyntheticSecret("rt=", "cookie-errpath-1"),
		RelayAPIKey:     makeSyntheticSecret("sk-", "errpath-", "1234567890abcdefghij"),
	})
	mode = "ref-bad-json"
	if _, err := cli.RefreshSession(context.Background(), errSrv.URL); !errors.Is(err, ErrRefreshFailed) {
		t.Fatalf("expected ErrRefreshFailed on bad JSON refresh, got %v", err)
	}
	mode = "ref-empty-tok"
	if _, err := cli.RefreshSession(context.Background(), errSrv.URL); !errors.Is(err, ErrRefreshFailed) {
		t.Fatalf("expected ErrRefreshFailed on empty token refresh, got %v", err)
	}
	mode = "ref-ok"
	refCred, didRef, err := cli.EnsureAccessToken(context.Background(), errSrv.URL)
	if err != nil || !didRef || refCred.AccessToken == "" {
		t.Fatalf("EnsureAccessToken auto-refresh failed: %+v didRef=%v err=%v", refCred, didRef, err)
	}
	// Now token is fresh -> EnsureAccessToken does NOT refresh.
	if _, didRef2, err := cli.EnsureAccessToken(context.Background(), errSrv.URL); err != nil || didRef2 {
		t.Fatalf("expected no refresh when token fresh: didRef=%v err=%v", didRef2, err)
	}
	mode = "self-user-wrap"
	if who, err := cli.Whoami(context.Background(), errSrv.URL, CredentialResolveOptions{}); err != nil || who.User == nil || who.User.Username != "frank" {
		t.Fatalf("Whoami user-wrap failed: %+v %v", who, err)
	}
	mode = "self-401"
	if _, err := cli.Whoami(context.Background(), errSrv.URL, CredentialResolveOptions{TokenStdinValue: makeSyntheticSecret("sk-", "bad-", "1234567890abcdefghij")}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on 401 whoami override, got %v", err)
	}

	// d) EnsureAccessToken & RefreshSession with nil store / missing origin.
	nilStoreCli := NewDeviceLoginClient(nil)
	nilStoreCli.BaseURLPolicy = testLoopbackPolicy(false)
	if _, _, err := nilStoreCli.EnsureAccessToken(context.Background(), errSrv.URL); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expected ErrNoCredential with nil store, got %v", err)
	}
	if _, err := nilStoreCli.RefreshSession(context.Background(), errSrv.URL); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expected ErrNoCredential with nil store, got %v", err)
	}

	// e) Store symlink parent directory rejection on write.
	realDir := filepath.Join(tmp, "real-dir")
	_ = os.MkdirAll(realDir, 0o700)
	symDir := filepath.Join(tmp, "sym-dir")
	_ = os.Symlink(realDir, symDir)
	symDirStore := NewFileCredentialStore(filepath.Join(symDir, "auth.json"))
	if err := symDirStore.Set("https://gw.example.com", &OriginCredential{RelayAPIKey: "k"}); !errors.Is(err, ErrSymlinkStore) {
		t.Fatalf("expected ErrSymlinkStore for symlink parent dir, got %v", err)
	}

	// f) Additional transport/cancellation/envelope/store branch coverage.
	var nilCred *OriginCredential
	if nilCred.Clone() != nil {
		t.Fatalf("nil Clone must return nil")
	}
	if err := cli.Store.Set("", &OriginCredential{RelayAPIKey: "k"}); !errors.Is(err, ErrMissingBaseURL) {
		t.Fatalf("expected ErrMissingBaseURL on empty origin Set, got %v", err)
	}
	if err := cli.Store.Delete(""); !errors.Is(err, ErrMissingBaseURL) {
		t.Fatalf("expected ErrMissingBaseURL on empty origin Delete, got %v", err)
	}
	// auth.json with version:0 and null origins initializes cleanly.
	minPath := filepath.Join(tmp, "min-auth.json")
	_ = os.WriteFile(minPath, []byte(`{"version":0}`), 0o600)
	minStore := NewFileCredentialStore(minPath)
	if origins, err := minStore.ListOrigins(); err != nil || len(origins) != 0 {
		t.Fatalf("expected clean read of minimal auth.json: %v %v", origins, err)
	}
	// Transport errors during LoginDevice start & RefreshSession + EnsureAccessToken missing origin.
	closedSrv := httptest.NewServer(http.NotFoundHandler())
	closedURL := closedSrv.URL
	closedSrv.Close()
	if _, err := cli.LoginDevice(context.Background(), closedURL, nil); err == nil {
		t.Fatalf("expected transport error on closed server LoginDevice")
	}
	_ = cli.Store.Set(closedURL, &OriginCredential{
		AccessToken:     makeSyntheticSecret("acc-", "closed-", "123"),
		AccessExpiresAt: time.Now().UTC().Add(5 * time.Second),
		RefreshCookie:   makeSyntheticSecret("rt=", "closed-cookie-1"),
	})
	if _, err := cli.RefreshSession(context.Background(), closedURL); !errors.Is(err, ErrRefreshFailed) {
		t.Fatalf("expected ErrRefreshFailed on closed server refresh, got %v", err)
	}
	if _, _, err := cli.EnsureAccessToken(context.Background(), closedURL); !errors.Is(err, ErrRefreshFailed) {
		t.Fatalf("expected EnsureAccessToken to propagate refresh error, got %v", err)
	}
	if _, _, err := cli.EnsureAccessToken(context.Background(), "https://missing.example.com"); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expected ErrNoCredential for missing origin, got %v", err)
	}
	if _, err := cli.Whoami(context.Background(), "https://missing.example.com", CredentialResolveOptions{}); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expected ErrNoCredential for Whoami missing origin, got %v", err)
	}

	// Whoami fallback to RelayAPIKey when AccessToken is empty + ResolveCredential ForInference=false fallback.
	relayOnlyOrigin := errSrv.URL
	_ = cli.Store.Set(relayOnlyOrigin, &OriginCredential{
		RelayAPIKey: makeSyntheticSecret("sk-", "onlyrelay-", "1234567890abcdefghij"),
	})
	if rc, err := ResolveCredential(relayOnlyOrigin, CredentialResolveOptions{Store: cli.Store, ForInference: false, Env: map[string]string{}}); err != nil || rc.Token == "" {
		t.Fatalf("expected ForInference=false fallback to RelayAPIKey: %+v %v", rc, err)
	}
	mode = "self-user-wrap"
	if who, err := cli.Whoami(context.Background(), relayOnlyOrigin, CredentialResolveOptions{}); err != nil || who.User == nil {
		t.Fatalf("Whoami with relay-only cred failed: %+v %v", who, err)
	}

	// Fault classifier envelope fields & loopback proxyconnect string.
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		Err: errors.New("proxyconnect tcp: dial tcp 127.0.0.1:8080: connection refused"),
	}, nil, nil); a.Layer != LayerLocalProxy {
		t.Fatalf("expected local-proxy for loopback proxyconnect, got %+v", a)
	}
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusBadRequest,
		Headers:    http.Header{"X-Oneapi-Request-Id": []string{"gw-env-1"}},
		Body:       []byte(`{"request_id":"top-req-1","error_description":"desc","error":{"source":"upstream","provider":"vendor","request_id":"inner-req-1","message":"bad req"}}`),
	}, nil, nil); a.Layer != LayerUpstream || a.UpstreamReqID != "top-req-1" {
		t.Fatalf("expected upstream attribution from envelope source/provider, got %+v", a)
	}
	if a := ClassifyUpstreamError(UpstreamErrorInput{
		StatusCode: http.StatusInternalServerError,
		Body:       []byte(`{"request_id":"req_body_7788","message":"local proxy crash"}`),
	}, nil, nil); a.Layer != LayerLocalProxy || a.RequestID != "req_body_7788" {
		t.Fatalf("expected local-proxy from body req_... ID, got %+v", a)
	}

	// Guarded RoundTrip nil request rejection, parseAccessExpiresAt zero, parseAvailableModels name field.
	rt := &authGuardedRoundTripper{policy: netguard.Policy{RequireHTTPS: true}}
	if _, err := rt.RoundTrip(nil); err == nil {
		t.Fatalf("expected error on nil RoundTrip request")
	}
	if !parseAccessExpiresAt("", 0, time.Now()).IsZero() {
		t.Fatalf("expected zero time for empty expires")
	}
	if models := parseAvailableModels([]byte(`{"data":[{"name":"m-named"}]}`)); len(models) != 1 || models[0] != "m-named" {
		t.Fatalf("unexpected parseAvailableModels: %v", models)
	}
}

// TestEnvelopeWrappedGatewayFullLifecycle verifies 4-phase device login, session refresh,
// whoami, available-models (data.items), and numeric UserInfo id/role against standard
// {"success":true,"message":"","data":{...}} gateway envelopes.
func TestEnvelopeWrappedGatewayFullLifecycle(t *testing.T) {
	tmp := t.TempDir()
	authPath := DefaultAuthFilePath(tmp, filepath.Join(tmp, "xdg"))
	store := NewFileCredentialStore(authPath)

	devCode := makeSyntheticSecret("devcode-", "env-", "11223344")
	acc1 := makeSyntheticSecret("acc-", "env-tok-", "0001")
	acc2 := makeSyntheticSecret("acc-", "env-tok-", "0002")
	cookie1 := makeSyntheticSecret("gag_refresh=", "env-cookie-0001")
	cookie2 := makeSyntheticSecret("gag_refresh=", "env-cookie-0002")
	relayKey := makeSyntheticSecret("sk-", "env-relay-", "aabbccddeeff00112233")

	var (
		pollCount      atomic.Int32
		gotAppVersion  string
		gotVersion     string
		observedSleeps []time.Duration
		srvURL         string
		mu             sync.Mutex
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login/device/start":
			var req deviceStartRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			gotVersion = req.ClientInfo.Version
			gotAppVersion = req.ClientInfo.AppVersion
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"device_code":               devCode,
					"user_code":                 "ENV-4242",
					"verification_uri":          srvURL + "/device",
					"verification_uri_complete": srvURL + "/device?user_code=ENV-4242",
					"expires_in":                600,
					"interval":                  5,
				},
			})
		case "/api/user/login/device/token":
			switch pollCount.Add(1) {
			case 1:
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": "",
					"data":    map[string]any{"status": "authorization_pending"},
				})
			case 2:
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": "",
					"data":    map[string]any{"status": "slow_down"},
				})
			default:
				w.Header().Add("Set-Cookie", cookie1+"; Path=/; HttpOnly; Secure")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": "",
					"data": map[string]any{
						"access_token":      acc1,
						"access_expires_at": time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
						"expires_in":        900,
						"user": map[string]any{
							"id":           42,
							"username":     "alice",
							"display_name": "Alice",
							"email":        "alice@example.com",
							"role":         100,
						},
					},
				})
			}
		case "/api/token/default":
			if r.Header.Get("Authorization") != "Bearer "+acc1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data":    map[string]any{"key": relayKey},
			})
		case "/api/user/auth/refresh":
			if r.Header.Get("Cookie") != cookie1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Add("Set-Cookie", cookie2+"; Path=/; HttpOnly")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"access_token": acc2,
					"expires_in":   1800,
					"user": map[string]any{
						"id":       42,
						"username": "alice",
						"role":     100,
					},
				},
			})
		case "/api/user/self":
			if r.Header.Get("Authorization") != "Bearer "+acc2 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"id":           42,
					"username":     "alice",
					"display_name": "Alice",
					"email":        "alice@example.com",
					"role":         100,
				},
			})
		case "/api/user/self/available-models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"items": []map[string]any{
						{"model": "gpt-5", "id": "ignored-id", "sources": []string{"platform"}},
						{"model": "claude-sonnet-4-6"},
						{"id": "model-via-id", "name": "ignored-name"},
						{"name": "model-via-name"},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client := NewDeviceLoginClient(store)
	client.BaseURLPolicy = testLoopbackPolicy(false)
	client.Sleep = func(_ context.Context, d time.Duration) error {
		observedSleeps = append(observedSleeps, d)
		return nil
	}

	cred, err := client.LoginDevice(context.Background(), srv.URL, nil)
	if err != nil {
		t.Fatalf("envelope LoginDevice failed: %v", err)
	}
	mu.Lock()
	ver, appVer := gotVersion, gotAppVersion
	mu.Unlock()
	if ver != "dev" || appVer != "dev" {
		t.Fatalf("expected ClientInfo version and app_version populated, got version=%q app_version=%q", ver, appVer)
	}
	if len(observedSleeps) != 2 || observedSleeps[0] != 5*time.Second || observedSleeps[1] != 10*time.Second {
		t.Fatalf("expected sleeps [5s, 10s], got %v", observedSleeps)
	}
	if cred.User == nil || cred.User.ID != "42" || cred.User.Role != "100" || cred.User.Username != "alice" {
		t.Fatalf("unexpected decoded UserInfo: %+v", cred.User)
	}
	if cred.RelayAPIKey != relayKey || cred.AccessToken != acc1 || cred.RefreshCookie != cookie1 {
		t.Fatalf("unexpected persisted credentials: %+v", cred)
	}

	// Verify auth.json persists ID and Role as clean strings and reloads cleanly.
	rawAuth, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawAuth), `"id": "42"`) || !strings.Contains(string(rawAuth), `"role": "100"`) {
		t.Fatalf("expected clean string id/role in auth.json, got:\n%s", string(rawAuth))
	}
	reloaded, err := store.Get(srv.URL)
	if err != nil || reloaded == nil || reloaded.User == nil || reloaded.User.ID != "42" || reloaded.User.Role != "100" {
		t.Fatalf("reloaded credential mismatch: %+v %v", reloaded, err)
	}

	// Wrapped refresh rotates access_token + refresh_cookie while preserving relay_api_key.
	refreshed, err := client.RefreshSession(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("envelope RefreshSession failed: %v", err)
	}
	if refreshed.AccessToken != acc2 || refreshed.RefreshCookie != cookie2 || refreshed.RelayAPIKey != relayKey {
		t.Fatalf("unexpected refreshed credential: %+v", refreshed)
	}
	if refreshed.User == nil || refreshed.User.ID != "42" || refreshed.User.Role != "100" {
		t.Fatalf("unexpected refreshed UserInfo: %+v", refreshed.User)
	}

	// Whoami against wrapped /api/user/self (numeric id+role) and /api/user/self/available-models (data.items).
	who, err := client.Whoami(context.Background(), srv.URL, CredentialResolveOptions{})
	if err != nil {
		t.Fatalf("envelope Whoami failed: %v", err)
	}
	if who.User == nil || who.User.ID != "42" || who.User.Role != "100" || who.User.Username != "alice" {
		t.Fatalf("unexpected Whoami user: %+v", who.User)
	}
	wantModels := []string{"claude-sonnet-4-6", "gpt-5", "model-via-id", "model-via-name"}
	if len(who.AvailableModels) != len(wantModels) {
		t.Fatalf("expected models %v, got %v", wantModels, who.AvailableModels)
	}
	for i, m := range wantModels {
		if who.AvailableModels[i] != m {
			t.Fatalf("model[%d]: want %q, got %q (all=%v)", i, m, who.AvailableModels[i], who.AvailableModels)
		}
	}
}

// TestEnvelopeErrorDecodersAndFlexibleUserInfo covers envelope error payloads,
// HTTP 200 success=false responses, object errors, and flexString edge cases.
func TestEnvelopeErrorDecodersAndFlexibleUserInfo(t *testing.T) {
	// 1. UserInfo UnmarshalJSON with string, numeric, null, and invalid field values.
	var u1 UserInfo
	if err := json.Unmarshal([]byte(`{"id":7,"role":10,"username":"num"}`), &u1); err != nil || u1.ID != "7" || u1.Role != "10" {
		t.Fatalf("numeric UserInfo failed: %+v %v", u1, err)
	}
	var u2 UserInfo
	if err := json.Unmarshal([]byte(`{"id":"u-7","role":"admin","username":"str"}`), &u2); err != nil || u2.ID != "u-7" || u2.Role != "admin" {
		t.Fatalf("string UserInfo failed: %+v %v", u2, err)
	}
	var u3 UserInfo
	if err := json.Unmarshal([]byte(`{"id":null,"role":null,"username":"nil"}`), &u3); err != nil || u3.ID != "" || u3.Role != "" {
		t.Fatalf("null UserInfo failed: %+v %v", u3, err)
	}
	var uBad UserInfo
	if err := json.Unmarshal([]byte(`{"id":true}`), &uBad); err == nil {
		t.Fatalf("expected error for boolean UserInfo.id")
	}
	var fs flexString
	if err := fs.UnmarshalJSON([]byte(`   `)); err != nil || fs != "" {
		t.Fatalf("expected empty flexString on whitespace, got %q %v", fs, err)
	}

	// 2. decodeDeviceStartResponse envelope errors (success:false, object error, bad nested data).
	if _, err := decodeDeviceStartResponse([]byte(`{"success":false,"code":"device_disabled","message":"login disabled"}`)); err == nil || !strings.Contains(err.Error(), "login disabled") {
		t.Fatalf("expected device_disabled error, got %v", err)
	}
	if _, err := decodeDeviceStartResponse([]byte(`{"success":false,"error":{"code":"err_obj","message":"object error msg"}}`)); err == nil || !strings.Contains(err.Error(), "object error msg") {
		t.Fatalf("expected object error message, got %v", err)
	}
	if _, err := decodeDeviceStartResponse([]byte(`{"success":true,"data":{"expires_in":"not-an-int"}}`)); err == nil {
		t.Fatalf("expected decode error on malformed data payload")
	}
	if c, m := extractEnvelopeError(json.RawMessage(`123`)); c != "" || m != "" {
		t.Fatalf("expected empty result for non-string/object error, got %q %q", c, m)
	}

	// 3. decodeDeviceTokenResponse envelope & status/code preservation.
	if pr, err := decodeDeviceTokenResponse([]byte(`{"success":false,"code":"bad_req","data":{"status":"expired_token"}}`)); err != nil || pr.effectiveErrorCode() != "expired_token" {
		t.Fatalf("expected expired_token priority, got %+v err=%v", pr, err)
	}
	if pr, err := decodeDeviceTokenResponse([]byte(`{"success":false,"error":{"type":"access_denied","message":"nope"}}`)); err != nil || pr.effectiveErrorCode() != "access_denied" || pr.Message != "nope" {
		t.Fatalf("expected object error decoded, got %+v err=%v", pr, err)
	}
	if _, err := decodeDeviceTokenResponse([]byte(`{"success":true,"data":{"expires_in":"bad"}}`)); err == nil {
		t.Fatalf("expected decode error on malformed token data")
	}

	// 4. parseAvailableModels nested data.models and invalid JSON.
	if ms := parseAvailableModels([]byte(`{"data":{"models":[{"model":"m-a"},{"model":"m-b"}]}}`)); len(ms) != 2 || ms[0] != "m-a" {
		t.Fatalf("expected data.models parsed, got %v", ms)
	}
	if ms := parseAvailableModels([]byte(`{bad`)); ms != nil {
		t.Fatalf("expected nil on invalid JSON, got %v", ms)
	}

	// 5. LoginDevice + RefreshSession handling of HTTP 200 success=false, HTTP 200 pending/slow_down,
	//    HTTP 403/410 terminal codes, and invalid JSON on 200.
	mode := ""
	var srvURL string
	var pollStep atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login/device/start":
			if mode == "start-success-false" {
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "code": "disabled", "message": "device login disabled"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"device_code":               makeSyntheticSecret("dev-", mode, "-556677"),
					"user_code":                 "ERR-2",
					"verification_uri_complete": srvURL + "/device?user_code=ERR-2",
					"expires_in":                120,
					"interval":                  1,
				},
			})
		case "/api/user/login/device/token":
			switch mode {
			case "poll-200-bad-json":
				_, _ = w.Write([]byte(`{bad`))
			case "poll-200-false-denied":
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "code": "access_denied", "message": "denied via 200"})
			case "poll-200-false-other":
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "code": "custom_err", "message": "rejected"})
			case "poll-410-expired":
				w.WriteHeader(http.StatusGone)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "code": "expired_token", "message": "gone"})
			case "poll-200-pending-then-ok":
				switch pollStep.Add(1) {
				case 1:
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "code": "authorization_pending"})
				case 2:
					_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "code": "slow_down"})
				case 3:
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"status": "authorization_pending"}})
				case 4:
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"status": "slow_down"}})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"access_token": makeSyntheticSecret("acc-", "ok200-", "1234"), "expires_in": 60}})
				}
			}
		case "/api/token/default":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"key": makeSyntheticSecret("sk-", "ok200-", "1234567890abcdefghij")}})
		case "/api/user/auth/refresh":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "code": "session_revoked", "message": "refresh token revoked"})
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	store := NewFileCredentialStore(filepath.Join(t.TempDir(), "auth.json"))
	cli := NewDeviceLoginClient(store)
	cli.BaseURLPolicy = testLoopbackPolicy(false)
	cli.HTTPClient = srv.Client()
	cli.Sleep = func(context.Context, time.Duration) error { return nil }

	mode = "start-success-false"
	if _, err := cli.LoginDevice(context.Background(), srv.URL, nil); err == nil || !strings.Contains(err.Error(), "device login disabled") {
		t.Fatalf("expected device login disabled error, got %v", err)
	}
	mode = "poll-200-bad-json"
	if _, err := cli.LoginDevice(context.Background(), srv.URL, nil); err == nil {
		t.Fatalf("expected bad JSON error on HTTP 200 poll")
	}
	mode = "poll-200-false-denied"
	if _, err := cli.LoginDevice(context.Background(), srv.URL, nil); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied on HTTP 200 success=false, got %v", err)
	}
	mode = "poll-200-false-other"
	if _, err := cli.LoginDevice(context.Background(), srv.URL, nil); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected rejected error on HTTP 200 success=false, got %v", err)
	}
	mode = "poll-410-expired"
	if _, err := cli.LoginDevice(context.Background(), srv.URL, nil); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken on HTTP 410 expired_token, got %v", err)
	}
	mode = "poll-200-pending-then-ok"
	if cred, err := cli.LoginDevice(context.Background(), srv.URL, nil); err != nil || cred.RelayAPIKey == "" {
		t.Fatalf("expected HTTP 200 pending/slow_down sequence to succeed, got %+v err=%v", cred, err)
	}

	// Refresh returning HTTP 200 {"success":false} fails with ErrRefreshFailed.
	_ = store.Set(srv.URL, &OriginCredential{
		AccessToken:   makeSyntheticSecret("acc-", "stale-", "999"),
		RefreshCookie: makeSyntheticSecret("rt=", "revoked-cookie-1"),
	})
	if _, err := cli.RefreshSession(context.Background(), srv.URL); !errors.Is(err, ErrRefreshFailed) || !strings.Contains(err.Error(), "refresh token revoked") {
		t.Fatalf("expected ErrRefreshFailed on wrapped success=false refresh, got %v", err)
	}
}

// TestNumericAccessExpiresAtAndLiveGatewaySchema verifies full compatibility with
// gateways returning Unix epoch integers for access_expires_at (seconds/ms/us/ns/float)
// alongside session metadata, numeric user id/role, and numeric error codes.
func TestNumericAccessExpiresAtAndLiveGatewaySchema(t *testing.T) {
	now := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	wantExp := now.Add(2 * time.Hour)
	wantUnix := wantExp.Unix()

	// 1. parseAccessExpiresAt covers RFC3339, Unix sec/ms/us/ns, float, numeric string, zero fallback.
	if got := parseAccessExpiresAt(wantExp.Format(time.RFC3339), 0, now); !got.Equal(wantExp) {
		t.Fatalf("RFC3339: got %v want %v", got, wantExp)
	}
	if got := parseAccessExpiresAt(fmt.Sprintf("%d", wantUnix), 0, now); !got.Equal(wantExp) {
		t.Fatalf("unix seconds: got %v want %v", got, wantExp)
	}
	if got := parseAccessExpiresAt(fmt.Sprintf("%d", wantExp.UnixMilli()), 0, now); !got.Equal(wantExp) {
		t.Fatalf("unix millis: got %v want %v", got, wantExp)
	}
	if got := parseAccessExpiresAt(fmt.Sprintf("%d", wantExp.UnixMicro()), 0, now); !got.Equal(wantExp) {
		t.Fatalf("unix micros: got %v want %v", got, wantExp)
	}
	if got := parseAccessExpiresAt(fmt.Sprintf("%d", wantExp.UnixNano()), 0, now); !got.Equal(wantExp) {
		t.Fatalf("unix nanos: got %v want %v", got, wantExp)
	}
	if got := parseAccessExpiresAt(fmt.Sprintf("%d.5", wantUnix), 0, now); got.Unix() != wantUnix || got.Nanosecond() != 500000000 {
		t.Fatalf("unix float sec: got %v", got)
	}
	if got := parseAccessExpiresAt(fmt.Sprintf("%d.0", wantExp.UnixMilli()), 0, now); !got.Equal(wantExp) {
		t.Fatalf("unix float millis: got %v want %v", got, wantExp)
	}
	if got := parseAccessExpiresAt("0", 300, now); !got.Equal(now.Add(5 * time.Minute)) {
		t.Fatalf("zero fallback to expires_in: got %v", got)
	}
	if got := parseAccessExpiresAt("invalid", 0, now); !got.IsZero() {
		t.Fatalf("invalid without expires_in: got %v", got)
	}

	// 2. flexInt covers int, float, numeric string, empty/null, and invalid values.
	var fi flexInt
	for _, tc := range []struct {
		raw  string
		want int
		err  bool
	}{
		{"42", 42, false},
		{"42.0", 42, false},
		{`"600"`, 600, false},
		{`""`, 0, false},
		{"null", 0, false},
		{"   ", 0, false},
		{`"abc"`, 0, true},
		{"true", 0, true},
	} {
		fi = -1
		err := fi.UnmarshalJSON([]byte(tc.raw))
		if tc.err && err == nil {
			t.Errorf("flexInt(%s): expected error", tc.raw)
		}
		if !tc.err && (err != nil || int(fi) != tc.want) {
			t.Errorf("flexInt(%s): got %d err=%v want %d", tc.raw, fi, err, tc.want)
		}
	}

	// 3. Full 4-phase device login + refresh against realistic numeric access_expires_at gateway payload.
	devCode := makeSyntheticSecret("dev-", "numexp-", "112233")
	acc1 := makeSyntheticSecret("jwt-", "numexp1-", "aaa")
	acc2 := makeSyntheticSecret("jwt-", "numexp2-", "bbb")
	relayKey := makeSyntheticSecret("sk-", "numexp-", "0123456789abcdefghij")
	cookie1 := "gw_refresh=sid-1.sec-1"
	cookie2 := "gw_refresh=sid-1.sec-2"
	exp1 := now.Add(15 * time.Minute).Unix()
	exp2 := now.Add(30 * time.Minute).Unix()

	var srvURL string
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login/device/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"device_code":               devCode,
					"user_code":                 "NUM-9900",
					"verification_uri":          srvURL + "/device",
					"verification_uri_complete": srvURL + "/device?user_code=NUM-9900",
					"expires_in":                600,
					"interval":                  5,
				},
			})
		case "/api/user/login/device/token":
			if polls.Add(1) == 1 {
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"data":    map[string]any{"status": "authorization_pending"},
				})
				return
			}
			w.Header().Add("Set-Cookie", cookie1+"; Path=/api/user/auth; HttpOnly; Secure; SameSite=Strict")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"access_token":      acc1,
					"token_type":        "Bearer",
					"access_expires_at": exp1,
					"session": map[string]any{
						"sid":          "sid-1",
						"current":      true,
						"login_method": "device",
						"created_at":   now.Unix(),
						"expires_at":   now.Add(24 * time.Hour).Unix(),
					},
					"user": map[string]any{
						"id":           7,
						"username":     "tester",
						"display_name": "Test User",
						"role":         100,
						"status":       1,
						"email":        "tester@example.test",
					},
				},
			})
		case "/api/token/default":
			if r.Header.Get("Authorization") != "Bearer "+acc1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"id":          101,
					"name":        "default",
					"key":         relayKey,
					"created_now": false,
				},
			})
		case "/api/user/auth/refresh":
			if r.Header.Get("Origin") != srvURL || r.Header.Get("Cookie") != cookie1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Add("Set-Cookie", cookie2+"; Path=/api/user/auth; HttpOnly; Secure; SameSite=Strict")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"access_token":      acc2,
					"token_type":        "Bearer",
					"access_expires_at": exp2,
					"user": map[string]any{
						"id":       7,
						"username": "tester",
						"role":     100,
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	store := NewFileCredentialStore(filepath.Join(t.TempDir(), "auth.json"))
	cli := NewDeviceLoginClient(store)
	cli.BaseURLPolicy = testLoopbackPolicy(false)
	cli.HTTPClient = srv.Client()
	cli.Clock = func() time.Time { return now }
	cli.Sleep = func(context.Context, time.Duration) error { return nil }

	cred, err := cli.LoginDevice(context.Background(), srv.URL, nil)
	if err != nil {
		t.Fatalf("LoginDevice with numeric access_expires_at failed: %v", err)
	}
	if cred.AccessToken != acc1 || cred.RelayAPIKey != relayKey || cred.RefreshCookie != cookie1 {
		t.Fatalf("unexpected cred: %+v", cred)
	}
	if cred.AccessExpiresAt.Unix() != exp1 {
		t.Fatalf("expected AccessExpiresAt=%d, got %v (%d)", exp1, cred.AccessExpiresAt, cred.AccessExpiresAt.Unix())
	}
	if cred.User == nil || cred.User.ID != "7" || cred.User.Username != "tester" || cred.User.Role != "100" {
		t.Fatalf("unexpected user: %+v", cred.User)
	}

	ref, err := cli.RefreshSession(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("RefreshSession with numeric access_expires_at failed: %v", err)
	}
	if ref.AccessToken != acc2 || ref.AccessExpiresAt.Unix() != exp2 || ref.RefreshCookie != cookie2 || ref.RelayAPIKey != relayKey {
		t.Fatalf("unexpected refreshed cred: %+v", ref)
	}
}


func generateTestKeypair(t *testing.T, dir string, keyMode os.FileMode) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "gag-test-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyType := "EC " + "PRIVATE " + "KEY"
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: keyType, Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, keyMode); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(keyPath, keyMode)
	return certPath, keyPath
}
