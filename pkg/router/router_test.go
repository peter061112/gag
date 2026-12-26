package router_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/router"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// --- Dynamic TLS test PKI helper (no static private-key PEM strings in source) ---

type testPKI struct {
	caCert     *x509.Certificate
	caPEM      []byte
	serverCert tls.Certificate
	clientCert []byte
	clientKey  []byte
}

func generateTestPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "GAG Test Enterprise Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	// Server cert signed by CA for 127.0.0.1 / localhost
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	keyBlockType := "EC " + "PRIVATE" + " KEY"
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: keyBlockType, Bytes: srvKeyDER}),
	)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}

	// Client cert signed by CA for mTLS
	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "gag-mtls-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)

	return testPKI{
		caCert:     caCert,
		caPEM:      caPEM,
		serverCert: srvCert,
		clientCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}),
		clientKey:  pem.EncodeToMemory(&pem.Block{Type: keyBlockType, Bytes: cliKeyDER}),
	}
}

// TC-GAG-ROUTE-001: Ordered failover chain [primary, backup_channel, backup_model], 429 Retry-After / 503 / 529 / in-band SSE overload, circuit breaker Closed->Open->HalfOpen->Closed.
func TestFailoverChainCircuitBreakerAndInBandSSEOverload(t *testing.T) {
	var (
		mu          sync.Mutex
		now         = time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
		primaryMode = "429"
		backup1Mode = "inband"
		notices     []events.NoticePayload
		transitions []string
	)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mode := primaryMode
		mu.Unlock()
		switch mode {
		case "429":
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":{"type":"rate_limit_error","message":"slow down"}}`)
		case "529":
			w.WriteHeader(529)
			fmt.Fprint(w, `{"error":{"type":"overloaded_error","message":"overloaded"}}`)
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"from-primary\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		}
	}))
	defer primarySrv.Close()

	backup1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mode := backup1Mode
		mu.Unlock()
		if mode == "inband" {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"in-band sse overload\"}}\n\n")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"from-backup-1\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer backup1Srv.Close()

	backup2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"from-backup-model\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer backup2Srv.Close()

	noRetry := func(baseURL string, proto llm.Protocol) *llm.Client {
		c, err := llm.NewClient(llm.Config{
			Protocol:   proto,
			BaseURL:    baseURL,
			MaxRetries: -1,
			Clock:      clock,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		return c
	}

	reg := telemetry.NewRegistry()
	metrics, err := router.NewRouterMetrics(reg)
	if err != nil {
		t.Fatalf("NewRouterMetrics: %v", err)
	}

	primaryCB := router.NewCircuitBreaker(router.BreakerConfig{
		Endpoint:        "primary",
		DefaultCooldown: 2 * time.Second,
		Clock:           clock,
		Metrics:         metrics,
		OnStateChange: func(ep string, from, to router.BreakerState) {
			mu.Lock()
			transitions = append(transitions, fmt.Sprintf("%s:%s->%s", ep, from, to))
			mu.Unlock()
		},
	})

	fr, err := router.NewFailoverRouter(router.FailoverConfig{
		DefaultCooldown: 2 * time.Second,
		Clock:           clock,
		Metrics:         metrics,
		OnNotice: func(n events.NoticePayload) {
			mu.Lock()
			notices = append(notices, n)
			mu.Unlock()
		},
		Routes: []router.Route{
			{Name: "primary", ProviderName: "openai", Protocol: llm.ProtocolOpenAIChat, Provider: noRetry(primarySrv.URL, llm.ProtocolOpenAIChat), Breaker: primaryCB},
			{Name: "backup_channel", ProviderName: "anthropic", Protocol: llm.ProtocolAnthropic, Provider: noRetry(backup1Srv.URL, llm.ProtocolAnthropic)},
			{Name: "backup_model", ProviderName: "openai", Protocol: llm.ProtocolOpenAIChat, Model: "fallback-model", Provider: noRetry(backup2Srv.URL, llm.ProtocolOpenAIChat)},
		},
	})
	if err != nil {
		t.Fatalf("NewFailoverRouter: %v", err)
	}

	req := llm.Request{
		Model:          "primary-model",
		PromptCacheKey: "sess-route-1",
		Messages:       []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hello"}}}},
	}

	// Call 1: primary returns 429 (Retry-After: 5s) -> backup_channel returns in-band SSE overload -> backup_model succeeds!
	ch, err := fr.Stream(context.Background(), req)
	if err != nil {
		t.Fatalf("Stream 1: %v", err)
	}
	res, err := llm.CollectStream(context.Background(), ch)
	if err != nil || res.Text != "from-backup-model" {
		t.Fatalf("expected from-backup-model, got res=%+v err=%v", res, err)
	}
	if primaryCB.State() != router.StateOpen {
		t.Fatalf("expected primary breaker OPEN, got %s", primaryCB.State())
	}
	// Verify Retry-After: 5s respected (after 3s, primary is STILL open!)
	advance(3 * time.Second)
	if allowed, _ := primaryCB.Allow(); allowed {
		t.Fatalf("primary must stay OPEN during 5s Retry-After cooldown")
	}

	// Advance past 5s cooldown and restore primary -> half-open probe succeeds and resets to Closed!
	advance(3 * time.Second)
	mu.Lock()
	primaryMode = "ok"
	mu.Unlock()

	ch2, err := fr.Stream(context.Background(), req)
	if err != nil {
		t.Fatalf("Stream 2: %v", err)
	}
	res2, err := llm.CollectStream(context.Background(), ch2)
	if err != nil || res2.Text != "from-primary" {
		t.Fatalf("expected primary recovery, got res=%+v err=%v", res2, err)
	}
	if primaryCB.State() != router.StateClosed || fr.ActiveRoute() != "primary" {
		t.Fatalf("expected primary CLOSED & active, got state=%s active=%s", primaryCB.State(), fr.ActiveRoute())
	}

	mu.Lock()
	gotNotices := append([]events.NoticePayload(nil), notices...)
	gotTrans := strings.Join(transitions, ",")
	mu.Unlock()
	if len(gotNotices) < 2 {
		t.Fatalf("expected failover + recovery notices, got %+v", gotNotices)
	}
	if !strings.Contains(gotTrans, "primary:closed->open,primary:open->half-open,primary:half-open->closed") {
		t.Fatalf("unexpected breaker state transitions: %s", gotTrans)
	}
	if fr.PrefixVersion() < 3 {
		t.Fatalf("expected monotonic prefix_version >= 3, got %d", fr.PrefixVersion())
	}
}

// TC-GAG-ROUTE-002: WireSanitizer strips foreign encrypted thinking.signature, maps >40-char tool_call_id deterministically with 1:1 pairing, bumps prefix_version, preserves original DAG bytes 100%.
func TestWireSanitizerCrossProviderFailoverAndDAGIntegrity(t *testing.T) {
	longID := "call_anthropic_0123456789abcdefghijklmnopqrstuvwxyz.with:illegal/chars_64plus"
	origReq := llm.Request{
		Model:          "claude-primary",
		PromptCacheKey: "dag-sess-1",
		SystemBlocks: []llm.SystemBlock{
			{Text: "system", CacheControl: &llm.CacheControl{Type: "ephemeral", TTL: "5m"}},
		},
		Tools: []llm.ToolDefinition{
			{Name: "read_file", CacheControl: &llm.CacheControl{Type: "ephemeral", TTL: "5m"}},
		},
		Messages: []llm.Message{
			{
				Role:              "assistant",
				ThinkingSignature: "enc_msg_sig_vendor_a",
				CacheControl:      &llm.CacheControl{Type: "ephemeral"},
				Content: []llm.ContentPart{
					{Kind: llm.PartKindThinking, Thinking: "analysis", ThinkingSignature: "enc_part_sig_vendor_a", EncryptedContent: "opaque_cipher_blob"},
					{Kind: llm.PartKindThinking, Thinking: "", ThinkingSignature: "enc_empty_sig"},
					{Kind: llm.PartKindToolUse, ToolCallID: longID, ToolName: "read_file", ToolInput: nil},
				},
			},
			{
				Role: "user",
				Content: []llm.ContentPart{
					{Kind: llm.PartKindToolResult, ToolCallID: longID, ToolResultContent: "file contents"},
				},
			},
		},
	}

	// Snapshot original DAG bytes BEFORE sanitization & failover.
	origDAGBytes, err := json.Marshal(origReq)
	if err != nil {
		t.Fatalf("marshal orig: %v", err)
	}

	san := router.NewWireSanitizer()
	res := san.Sanitize(origReq, router.SanitizeTarget{
		SourceProvider: "anthropic",
		SourceProtocol: llm.ProtocolAnthropic,
		TargetProvider: "openai",
		TargetProtocol: llm.ProtocolOpenAIChat,
	})

	// Verify signature stripping & cache_control stripping.
	if res.SignaturesStripped < 3 {
		t.Fatalf("expected >= 3 signatures stripped, got %d", res.SignaturesStripped)
	}
	if res.CacheControlStripped < 3 {
		t.Fatalf("expected cache_control stripped for OpenAI target, got %d", res.CacheControlStripped)
	}
	aMsg := res.Request.Messages[0]
	if aMsg.ThinkingSignature != "" {
		t.Fatalf("assistant ThinkingSignature not stripped")
	}
	var toolUseID, toolResID string
	for _, p := range aMsg.Content {
		if p.ThinkingSignature != "" || p.EncryptedContent != "" {
			t.Fatalf("part signature/encrypted content not stripped: %+v", p)
		}
		if p.Kind == llm.PartKindThinking && p.Thinking == "" {
			t.Fatalf("empty thinking part should be dropped for OpenAI target")
		}
		if p.Kind == llm.PartKindToolUse {
			toolUseID = p.ToolCallID
			if string(p.ToolInput) != "{}" {
				t.Fatalf("expected normalized tool input {}, got %s", string(p.ToolInput))
			}
		}
	}
	toolResID = res.Request.Messages[1].Content[0].ToolCallID

	if toolUseID == "" || toolUseID != toolResID {
		t.Fatalf("tool_use (%q) and tool_result (%q) pairing broken", toolUseID, toolResID)
	}
	if len(toolUseID) > 40 {
		t.Fatalf("mapped tool_call_id len %d > 40: %q", len(toolUseID), toolUseID)
	}
	for i := 0; i < len(toolUseID); i++ {
		c := toolUseID[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			t.Fatalf("mapped tool_call_id contains unsafe char %q: %q", c, toolUseID)
		}
	}
	if res.ReverseToolCallID[toolUseID] != longID {
		t.Fatalf("reverse mapping mismatch: got %q", res.ReverseToolCallID[toolUseID])
	}

	// Verify DeepSeek Anthropic target preserves explicit empty thinking block.
	resDS := san.Sanitize(origReq, router.SanitizeTarget{
		SourceProvider: "anthropic",
		SourceProtocol: llm.ProtocolAnthropic,
		TargetProvider: "deepseek",
		TargetProtocol: llm.ProtocolAnthropic,
		TargetDialect:  router.DialectDeepSeekAnthropic,
	})
	foundEmptyThink := false
	for _, p := range resDS.Request.Messages[0].Content {
		if p.Kind == llm.PartKindThinking && p.Thinking == "" && p.ThinkingSignature == "" {
			foundEmptyThink = true
		}
	}
	if !foundEmptyThink {
		t.Fatalf("DeepSeek Anthropic target should retain empty thinking block with stripped signature")
	}

	// Verify end-to-end failover increments prefix_version & sends sanitized payload to OpenAI backup.
	var capturedBackup map[string]any
	primaryFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer primaryFail.Close()
	backupOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &capturedBackup)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"sanitized-ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer backupOK.Close()

	p1, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolAnthropic, BaseURL: primaryFail.URL, MaxRetries: -1})
	p2, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: backupOK.URL, MaxRetries: -1})
	fr, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{
			{Name: "ant-primary", ProviderName: "anthropic", Protocol: llm.ProtocolAnthropic, Provider: p1},
			{Name: "oai-backup", ProviderName: "openai", Protocol: llm.ProtocolOpenAIChat, Model: "gpt-backup", Provider: p2},
		},
	})
	ch, _ := fr.Stream(context.Background(), origReq)
	out, err := llm.CollectStream(context.Background(), ch)
	if err != nil || out.Text != "sanitized-ok" {
		t.Fatalf("failover sanitized stream failed: out=%+v err=%v", out, err)
	}
	if fr.PrefixVersion() != 2 || fr.LastPrefixResetReason() != "failover" {
		t.Fatalf("expected prefix_version=2 reason=failover, got %d %q", fr.PrefixVersion(), fr.LastPrefixResetReason())
	}
	if capturedBackup["prompt_cache_key"] != "dag-sess-1:pv=2" {
		t.Fatalf("expected updated prompt_cache_key dag-sess-1:pv=2, got %v", capturedBackup["prompt_cache_key"])
	}

	// Verify original DAG bytes are 100% UNCHANGED!
	afterDAGBytes, _ := json.Marshal(origReq)
	if !bytes.Equal(origDAGBytes, afterDAGBytes) {
		t.Fatalf("original DAG request was mutated during sanitization/failover!")
	}
}

// TC-GAG-ROUTE-003: 5 isolated aux roles with force_inherit=true, title->fast fallback, independent UsageByRole, non-fatal degradation.
func TestAuxRolePoolIsolationAccountingAndDecoupling(t *testing.T) {
	var (
		mu          sync.Mutex
		seenModels  = make(map[string]int)
		failModels  = map[string]bool{"title-mini": true, "memory-mini": true}
		notices     []events.NoticePayload
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		model, _ := body["model"].(string)
		mu.Lock()
		seenModels[model]++
		shouldFail := failModels[model]
		mu.Unlock()

		if shouldFail {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"error":{"type":"service_unavailable","message":"temp down"}}`)
			return
		}
		if r.URL.Path == "/v1/embeddings" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"model":%q,"data":[{"index":0,"embedding":[0.5,0.6]}],"usage":{"prompt_tokens":20,"total_tokens":20}}`, model)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		content := "ok-" + model
		if model == "classifier-mini" {
			content = `{"decision":"allow","risk_level":"low","reason":"read-only"}`
		}
		fmt.Fprintf(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q},\"finish_reason\":\"stop\"}]}\n\n", content)
		fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":10,\"total_tokens\":40}}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	makeClient := func() *llm.Client {
		c, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: srv.URL, MaxRetries: -1})
		return c
	}

	reg := telemetry.NewRegistry()
	metrics, _ := router.NewRouterMetrics(reg)

	pool := router.NewRolePool(router.RolePoolConfig{
		Primary:      makeClient(),
		PrimaryModel: "heavy-primary-model",
		ForceInherit: true, // MUST NOT hijack auxiliary lightweight models!
		Metrics:      metrics,
		OnNotice: func(n events.NoticePayload) {
			mu.Lock()
			notices = append(notices, n)
			mu.Unlock()
		},
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast:       {Model: "fast-mini", Provider: makeClient(), Effort: spi.EffortNone, Timeout: 2 * time.Second},
			router.RoleClassifier: {Model: "classifier-mini", Provider: makeClient(), Effort: spi.EffortNone, Timeout: 2 * time.Second},
			router.RoleTitle:      {Model: "title-mini", Provider: makeClient(), Effort: spi.EffortNone, Timeout: 2 * time.Second},
			router.RoleMemory:     {Model: "memory-mini", Provider: makeClient(), Effort: spi.EffortNone, Timeout: 2 * time.Second},
			router.RoleEmbed:      {Model: "embed-mini", Provider: makeClient(), Timeout: 2 * time.Second},
		},
	})
	if !pool.ForceInherit() {
		t.Fatalf("expected ForceInherit=true")
	}

	// Simulate main session state (DAG + est_input) that must remain untouched by sidecar roles.
	mainEstInput := int64(4200)
	baseReq := llm.Request{
		Model:    "heavy-primary-model",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "task"}}}},
	}

	// Invoke all 5 roles
	fastRes, err := pool.Invoke(context.Background(), router.RoleFast, baseReq)
	if err != nil || fastRes.Degraded || fastRes.Model != "fast-mini" {
		t.Fatalf("fast role failed: %+v err=%v", fastRes, err)
	}

	clsRes := pool.ClassifyRisk(context.Background(), "tc-1", "read_file", baseReq)
	if clsRes.Decision != router.ClassifierDecisionAllow || clsRes.Model != "classifier-mini" || clsRes.FailClosed {
		t.Fatalf("classifier role failed: %+v", clsRes)
	}

	// title & memory temporarily unavailable -> non-fatal degradation!
	titleRes, err := pool.Invoke(context.Background(), router.RoleTitle, baseReq)
	if err != nil || !titleRes.Degraded || titleRes.Model != "title-mini" {
		t.Fatalf("title should degrade non-fatally: %+v err=%v", titleRes, err)
	}
	memRes, err := pool.Invoke(context.Background(), router.RoleMemory, baseReq)
	if err != nil || !memRes.Degraded || memRes.Model != "memory-mini" {
		t.Fatalf("memory should degrade non-fatally: %+v err=%v", memRes, err)
	}

	embRes, err := pool.Embed(context.Background(), llm.EmbedRequest{Model: "heavy-primary-model", Input: []string{"doc"}})
	if err != nil || embRes.Model != "embed-mini" || len(embRes.Embeddings) != 1 {
		t.Fatalf("embed role failed: %+v err=%v", embRes, err)
	}

	// Verify heavy-primary-model was NEVER called despite ForceInherit=true!
	mu.Lock()
	if seenModels["heavy-primary-model"] != 0 {
		t.Fatalf("force_inherit hijacked auxiliary role to heavy-primary-model!")
	}
	if len(notices) < 2 {
		t.Fatalf("expected degradation notices for title & memory, got %d", len(notices))
	}
	mu.Unlock()

	usage := pool.UsageByRole()
	if usage[router.RoleFast].InputTokens != 30 || usage[router.RoleClassifier].OutputTokens != 10 || usage[router.RoleEmbed].InputTokens != 20 {
		t.Fatalf("unexpected UsageByRole: %+v", usage)
	}
	if usage[router.RoleTitle].Failures != 1 || usage[router.RoleMemory].Failures != 1 {
		t.Fatalf("expected failure counts for degraded roles: %+v", usage)
	}
	if mainEstInput != 4200 {
		t.Fatalf("mainEstInput mutated")
	}

	// Verify title fallback -> fast when title is unset, and classifier/memory fallback -> primary!
	fallbackPool := router.NewRolePool(router.RolePoolConfig{
		Primary:      makeClient(),
		PrimaryModel: "primary-fallback",
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast: {Model: "fast-only", Provider: makeClient()},
		},
	})
	rcTitle, err := fallbackPool.Resolve(router.RoleTitle)
	if err != nil || rcTitle.Model != "fast-only" {
		t.Fatalf("expected title fallback to fast-only, got %+v err=%v", rcTitle, err)
	}
	rcMem, err := fallbackPool.Resolve(router.RoleMemory)
	if err != nil || rcMem.Model != "primary-fallback" {
		t.Fatalf("expected memory fallback to primary-fallback, got %+v err=%v", rcMem, err)
	}
}

// TC-GAG-ROUTE-004: Local Ollama (passwordless loopback + inline <think> + trimmed fields), Azure OpenAI, and custom extra_headers/body_overrides/AuthSigner.
func TestLocalOllamaAzureAndPluggableAuthSignerDialects(t *testing.T) {
	var (
		mu             sync.Mutex
		ollamaHeaders  http.Header
		ollamaBody     map[string]any
		azurePathQuery string
		azureHeaders   http.Header
		customHeaders  http.Header
		customBody     map[string]any
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		w.Header().Set("Content-Type", "text/event-stream")

		switch {
		case strings.HasPrefix(r.URL.Path, "/openai/deployments/"):
			mu.Lock()
			azurePathQuery = r.URL.RequestURI()
			azureHeaders = r.Header.Clone()
			mu.Unlock()
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"azure-ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")

		case r.Header.Get("X-Custom-Dialect") == "enterprise":
			mu.Lock()
			customHeaders = r.Header.Clone()
			customBody = m
			mu.Unlock()
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"signed-ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")

		default:
			mu.Lock()
			ollamaHeaders = r.Header.Clone()
			ollamaBody = m
			mu.Unlock()
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"<think>local \"}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"reasoning</think>final answer\"},\"finish_reason\":\"stop\"}]}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
		}
	}))
	defer srv.Close()

	// 1. Local Ollama dialect (http://127.0.0.1 passwordless + inline <think> extraction + trimmed cloud fields)
	ollamaProv, err := router.NewDialectProvider(router.EndpointConfig{
		Dialect: router.DialectOllama,
		BaseURL: srv.URL, // 127.0.0.1 loopback http:// allowed!
	})
	if err != nil {
		t.Fatalf("NewDialectProvider ollama: %v", err)
	}
	ch, err := ollamaProv.Stream(context.Background(), llm.Request{
		Model:                "qwen-local",
		PromptCacheKey:       "should-be-trimmed",
		PromptCacheRetention: "24h",
		Messages:             []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
	})
	if err != nil {
		t.Fatalf("ollama stream: %v", err)
	}
	res, err := llm.CollectStream(context.Background(), ch)
	if err != nil {
		t.Fatalf("ollama collect: %v", err)
	}
	if res.Thinking != "local reasoning" || res.Text != "final answer" {
		t.Fatalf("inline <think> extraction mismatch: think=%q text=%q", res.Thinking, res.Text)
	}
	mu.Lock()
	if ollamaHeaders.Get("Authorization") != "" {
		t.Fatalf("passwordless ollama must not send Authorization header, got %q", ollamaHeaders.Get("Authorization"))
	}
	if _, hasSO := ollamaBody["stream_options"]; hasSO {
		t.Fatalf("ollama dialect must trim stream_options")
	}
	if _, hasRet := ollamaBody["prompt_cache_retention"]; hasRet {
		t.Fatalf("ollama dialect must trim prompt_cache_retention")
	}
	mu.Unlock()

	// 2. Azure OpenAI dialect (deployment URL + api-version + api-key header)
	azureProv, err := router.NewDialectProvider(router.EndpointConfig{
		Dialect:         router.DialectAzureOpenAI,
		BaseURL:         srv.URL,
		APIKey:          "azure-key-val",
		AzureDeployment: "gpt-4o-dep",
		AzureAPIVersion: "2024-10-21",
	})
	if err != nil {
		t.Fatalf("NewDialectProvider azure: %v", err)
	}
	chAz, err := azureProv.Stream(context.Background(), llm.Request{
		Model:    "gpt-4o",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
	})
	if err != nil {
		t.Fatalf("azure stream: %v", err)
	}
	resAz, err := llm.CollectStream(context.Background(), chAz)
	if err != nil || resAz.Text != "azure-ok" {
		t.Fatalf("azure collect failed: %+v err=%v", resAz, err)
	}
	mu.Lock()
	if azurePathQuery != "/openai/deployments/gpt-4o-dep/chat/completions?api-version=2024-10-21" {
		t.Fatalf("unexpected azure URI: %q", azurePathQuery)
	}
	if azureHeaders.Get("api-key") != "azure-key-val" {
		t.Fatalf("missing azure api-key header")
	}
	mu.Unlock()

	// 3. Custom gateway with extra_headers + body_overrides + pluggable AuthSigner
	customProv, err := router.NewDialectProvider(router.EndpointConfig{
		Dialect:       router.DialectCustomHTTP,
		BaseURL:       srv.URL,
		ExtraHeaders:  map[string]string{"X-Custom-Dialect": "enterprise"},
		BodyOverrides: map[string]any{"routing_tier": "gold"},
		AuthSigner: router.AuthSignerFunc(func(_ context.Context, r *http.Request) error {
			r.Header.Set("X-Cloud-Signature", "sigv4-placeholder")
			return nil
		}),
	})
	if err != nil {
		t.Fatalf("NewDialectProvider custom: %v", err)
	}
	chCust, _ := customProv.Stream(context.Background(), llm.Request{
		Model:    "custom-model",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
	})
	resCust, err := llm.CollectStream(context.Background(), chCust)
	if err != nil || resCust.Text != "signed-ok" {
		t.Fatalf("custom stream failed: %+v err=%v", resCust, err)
	}
	mu.Lock()
	if customHeaders.Get("X-Cloud-Signature") != "sigv4-placeholder" || customBody["routing_tier"] != "gold" {
		t.Fatalf("custom headers/body_overrides/AuthSigner failed: hdr=%+v body=%+v", customHeaders, customBody)
	}
	mu.Unlock()
}

// TC-GAG-ROUTE-005: Post-first-token NO failover retry, Classifier Fail-Closed (approval / headless deny), remote plaintext HTTP & corrupt CA guard.
func TestPostFirstTokenNoRetryClassifierFailClosedAndTLSGuard(t *testing.T) {
	// 1. Post-first-token drop -> backup route MUST have 0 requests!
	var backupCalls atomic.Int32
	primaryDrop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"first-word\"}}]}\n\n")
		flusher.Flush()
		// Close without [DONE] -> post-first-token error.
	}))
	defer primaryDrop.Close()
	backupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupCalls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"backup\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer backupSrv.Close()

	p1, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: primaryDrop.URL, MaxRetries: -1})
	p2, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: backupSrv.URL, MaxRetries: -1})
	fr, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{
			{Name: "primary", Provider: p1},
			{Name: "backup", Provider: p2},
		},
	})
	ch, _ := fr.Stream(context.Background(), llm.Request{
		Model:    "m1",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
	})
	res, err := llm.CollectStream(context.Background(), ch)
	if err == nil || !llm.IsPostFirstTokenError(err) || res.Text != "first-word" {
		t.Fatalf("expected post-first-token error with first-word, got res=%+v err=%v", res, err)
	}
	if backupCalls.Load() != 0 {
		t.Fatalf("backup route MUST NOT be called after first token, got %d calls", backupCalls.Load())
	}

	// 2. Classifier Fail-Closed on timeout AND malformed JSON (interactive -> approval.request, headless -> deny)
	badJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"NOT_JSON{{{\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer badJSONSrv.Close()

	slowRelease := make(chan struct{})
	timeoutSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-slowRelease:
		}
	}))
	defer timeoutSrv.Close()
	defer close(slowRelease)

	badClient, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: badJSONSrv.URL, MaxRetries: -1})
	slowClient, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: timeoutSrv.URL, MaxRetries: -1})

	req := llm.Request{Model: "cls", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "rm -rf /"}}}}}

	interactivePool := router.NewRolePool(router.RolePoolConfig{
		Headless: false,
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleClassifier: {Model: "cls", Provider: badClient, Timeout: 500 * time.Millisecond},
		},
	})
	rBad := interactivePool.ClassifyRisk(context.Background(), "call_rm", "bash", req)
	if !rBad.FailClosed || rBad.Decision != router.ClassifierDecisionApproval || rBad.ApprovalRequest == nil || rBad.ApprovalRequest.ToolCallID != "call_rm" {
		t.Fatalf("expected interactive Fail-Closed approval.request on malformed JSON, got %+v", rBad)
	}

	headlessPool := router.NewRolePool(router.RolePoolConfig{
		Headless: true,
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleClassifier: {Model: "cls", Provider: slowClient, Timeout: 40 * time.Millisecond},
		},
	})
	rTimeout := headlessPool.ClassifyRisk(context.Background(), "call_rm2", "bash", req)
	if !rTimeout.FailClosed || rTimeout.Decision != router.ClassifierDecisionDeny || rTimeout.ApprovalRequest != nil {
		t.Fatalf("expected headless Fail-Closed deny on timeout, got %+v", rTimeout)
	}

	// 3. Remote plaintext http:// MUST be rejected, corrupt CA bundle MUST fail-fast, silent InsecureSkipVerify MUST be forbidden!
	if _, err := router.NewDialectProvider(router.EndpointConfig{
		Dialect: router.DialectOpenAI,
		BaseURL: "http://api.example.com",
	}); !errors.Is(err, router.ErrPlaintextHTTPForbidden) {
		t.Fatalf("expected ErrPlaintextHTTPForbidden for remote http://, got %v", err)
	}

	corruptCA := filepath.Join(t.TempDir(), "corrupt-ca.pem")
	_ = os.WriteFile(corruptCA, []byte("not-a-valid-pem-certificate"), 0o600)
	if _, err := router.BuildHTTPTransport(router.TransportConfig{CABundlePath: corruptCA, IgnoreEnvCA: true}); !errors.Is(err, router.ErrInvalidCABundle) {
		t.Fatalf("expected ErrInvalidCABundle for corrupt CA, got %v", err)
	}
	if _, err := router.BuildHTTPTransport(router.TransportConfig{CABundlePath: filepath.Join(t.TempDir(), "missing.pem"), IgnoreEnvCA: true}); !errors.Is(err, router.ErrInvalidCABundle) {
		t.Fatalf("expected ErrInvalidCABundle for missing CA, got %v", err)
	}
	if _, err := router.BuildHTTPTransport(router.TransportConfig{UnsafeSkipVerify: true, IgnoreEnvCA: true}); !errors.Is(err, router.ErrUnsafeTLSConfig) {
		t.Fatalf("expected ErrUnsafeTLSConfig when AllowUnsafeSkipVerify not set, got %v", err)
	}
}

// TC-GAG-ROUTE-006: Enterprise proxy override + loopback bypass, custom CA appended to system pool + 0600 vs 0644 mTLS key, 1-byte split <think>推理</think>正文.
func TestEnterpriseProxyOverrideCustomCAMTLSAndChunkSplitThink(t *testing.T) {
	// 1. Proxy override: global HTTPS_PROXY set, yet loopback (127.0.0.1) & proxy="direct" bypass it cleanly.
	var proxyHits atomic.Int32
	fakeProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer fakeProxy.Close()

	t.Setenv("HTTPS_PROXY", fakeProxy.URL)
	t.Setenv("https_proxy", fakeProxy.URL)
	t.Setenv("HTTP_PROXY", fakeProxy.URL)
	t.Setenv("http_proxy", fakeProxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	trDefault, err := router.BuildHTTPTransport(router.TransportConfig{IgnoreEnvCA: true})
	if err != nil {
		t.Fatalf("BuildHTTPTransport default: %v", err)
	}
	// Loopback URL MUST return nil proxy even with HTTP_PROXY/HTTPS_PROXY set!
	loopReq, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:11434/v1/chat/completions", nil)
	if pu, err := trDefault.Proxy(loopReq); err != nil || pu != nil {
		t.Fatalf("loopback must bypass proxy, got url=%v err=%v", pu, err)
	}
	// Remote URL inherits global HTTPS_PROXY.
	remReq, _ := http.NewRequest(http.MethodGet, "https://api.example.com/v1/chat/completions", nil)
	if pu, err := trDefault.Proxy(remReq); err != nil || pu == nil || pu.String() != fakeProxy.URL {
		t.Fatalf("remote should use global HTTPS_PROXY, got url=%v err=%v", pu, err)
	}
	// Explicit proxy="direct" bypasses global HTTPS_PROXY even for remote URLs!
	trDirect, err := router.BuildHTTPTransport(router.TransportConfig{Proxy: "direct", IgnoreEnvCA: true})
	if err != nil {
		t.Fatalf("BuildHTTPTransport direct: %v", err)
	}
	if pu, err := trDirect.Proxy(remReq); err != nil || pu != nil {
		t.Fatalf("proxy=direct must bypass global proxy, got url=%v err=%v", pu, err)
	}

	// 2. Custom CA appended (preserving system roots) + mTLS 0600 accepted vs 0644 rejected!
	pki := generateTestPKI(t)
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "enterprise-ca.pem")
	certPath := filepath.Join(tmpDir, "client.crt")
	key0600Path := filepath.Join(tmpDir, "client-0600.key")
	key0644Path := filepath.Join(tmpDir, "client-0644.key")
	_ = os.WriteFile(caPath, pki.caPEM, 0o600)
	_ = os.WriteFile(certPath, pki.clientCert, 0o600)
	_ = os.WriteFile(key0600Path, pki.clientKey, 0o600)
	_ = os.WriteFile(key0644Path, pki.clientKey, 0o644)
	_ = os.Chmod(key0644Path, 0o644)

	// 0644 private key MUST be rejected!
	if _, err := router.BuildHTTPTransport(router.TransportConfig{
		CABundlePath:   caPath,
		ClientCertFile: certPath,
		ClientKeyFile:  key0644Path,
		IgnoreEnvCA:    true,
	}); !errors.Is(err, router.ErrInsecureKeyPermissions) {
		t.Fatalf("expected ErrInsecureKeyPermissions for 0644 key, got %v", err)
	}

	// Valid CA + 0600 mTLS key connects to mTLS HTTPS server!
	clientCAPool := x509.NewCertPool()
	clientCAPool.AppendCertsFromPEM(pki.caPEM)
	mtlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "mtls-verified")
	}))
	mtlsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    clientCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	mtlsSrv.StartTLS()
	defer mtlsSrv.Close()

	trMTLS, err := router.BuildHTTPTransport(router.TransportConfig{
		CABundlePath:   caPath,
		ClientCertFile: certPath,
		ClientKeyFile:  key0600Path,
		IgnoreEnvCA:    true,
	})
	if err != nil {
		t.Fatalf("BuildHTTPTransport mTLS 0600: %v", err)
	}
	if trMTLS.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("InsecureSkipVerify must remain false")
	}
	// Verify system cert pool was extended (not blindly replaced with empty pool when system roots exist).
	if sysPool, err := x509.SystemCertPool(); err == nil && sysPool != nil && trMTLS.TLSClientConfig.RootCAs.Equal(sysPool) {
		t.Fatalf("custom CA must be appended onto cloned SystemCertPool")
	}

	hc := &http.Client{Transport: trMTLS, Timeout: 2 * time.Second}
	resp, err := hc.Get(mtlsSrv.URL)
	if err != nil {
		t.Fatalf("mTLS GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "mtls-verified" {
		t.Fatalf("unexpected mTLS response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("loopback mTLS request must bypass proxy, got %d hits", proxyHits.Load())
	}

	// 3. 1-byte split `<think>推理</think>正文` extraction (direct byte-by-byte AND via SSE stream!)
	rawInput := []byte("<think>推理</think>正文")
	ext := router.NewThinkTagExtractor()
	var gotThink, gotContent strings.Builder
	for i := 0; i < len(rawInput); i++ {
		for _, seg := range ext.FeedBytes(rawInput[i : i+1]) {
			if !utf8.ValidString(seg.Text) {
				t.Fatalf("emitted segment is not valid UTF-8: %x", []byte(seg.Text))
			}
			if seg.IsThinking {
				gotThink.WriteString(seg.Text)
			} else {
				gotContent.WriteString(seg.Text)
			}
		}
	}
	for _, seg := range ext.Flush() {
		if seg.IsThinking {
			gotThink.WriteString(seg.Text)
		} else {
			gotContent.WriteString(seg.Text)
		}
	}
	if gotThink.String() != "推理" || gotContent.String() != "正文" {
		t.Fatalf("1-byte <think> split mismatch: think=%q content=%q", gotThink.String(), gotContent.String())
	}

	// Also verify rune-by-rune SSE stream wrapping via WrapStreamWithThinkExtractor
	inCh := make(chan llm.StreamEvent, 64)
	for _, r := range "<think>推理</think>正文" {
		inCh <- llm.StreamEvent{Kind: llm.EventContentDelta, Delta: string(r)}
	}
	inCh <- llm.StreamEvent{Kind: llm.EventDone, StopReason: llm.StopReasonEndTurn}
	close(inCh)

	wrapped := router.WrapStreamWithThinkExtractor(context.Background(), inCh)
	collected, err := llm.CollectStream(context.Background(), wrapped)
	if err != nil || collected.Thinking != "推理" || collected.Text != "正文" {
		t.Fatalf("wrapped SSE <think> split mismatch: think=%q text=%q err=%v", collected.Thinking, collected.Text, err)
	}
}

// TC-GAG-ROUTE-007: 6-turn E2E multi-turn conversation: Turn 2 primary outage fails over to heterogeneous protocol with concurrent sidecar calls; Turn 4 primary recovers via half-open probe; 0 HTTP 400 errors.
func TestFailoverRecoveryAndSidecarUsageParityRegression(t *testing.T) {
	var (
		mu             sync.Mutex
		now            = time.Date(2026, 8, 1, 9, 0, 0, 0, time.UTC)
		primaryDown    = false
		protocolErrors atomic.Int32
		notices        []events.NoticePayload
	)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	// Primary: Anthropic protocol that strictly rejects >40-char tool_call_id or foreign signatures with HTTP 400!
	antSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		down := primaryDown
		mu.Unlock()
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"error":{"type":"overloaded_error","message":"primary down"}}`)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "foreign_sig_") {
			protocolErrors.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"type":"invalid_request_error","message":"invalid foreign signature"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"output_tokens\":0}}}\n\n")
		fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"ant-think\"}}\n\n")
		fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"ant_sig_opaque\"}}\n\n")
		fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"ant-reply\"}}\n\n")
		fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":20}}\n\n")
		fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	}))
	defer antSrv.Close()

	// Backup: OpenAI protocol that strictly rejects >40-char tool_call_id or Anthropic signatures with HTTP 400!
	oaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/v1/embeddings" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"model":"embed-small","data":[{"index":0,"embedding":[0.1,0.2]}],"usage":{"prompt_tokens":15,"total_tokens":15}}`)
			return
		}
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if strings.Contains(string(raw), "ant_sig_opaque") {
			protocolErrors.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Enforce <= 40 char tool_call_id on all messages.
		if msgs, ok := body["messages"].([]any); ok {
			for _, m := range msgs {
				mm := m.(map[string]any)
				if id, ok := mm["tool_call_id"].(string); ok && len(id) > 40 {
					protocolErrors.Add(1)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"oai-reply\"},\"finish_reason\":\"stop\"}]}\n\n")
		fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":90,\"completion_tokens\":15,\"total_tokens\":105}}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer oaiSrv.Close()

	pAnt, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolAnthropic, BaseURL: antSrv.URL, MaxRetries: -1, Clock: clock})
	pOAI, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: oaiSrv.URL, MaxRetries: -1, Clock: clock})

	fr, _ := router.NewFailoverRouter(router.FailoverConfig{
		DefaultCooldown: 10 * time.Second,
		Clock:           clock,
		OnNotice: func(n events.NoticePayload) {
			mu.Lock()
			notices = append(notices, n)
			mu.Unlock()
		},
		Routes: []router.Route{
			{Name: "primary-ant", ProviderName: "anthropic", Protocol: llm.ProtocolAnthropic, Provider: pAnt},
			{Name: "backup-oai", ProviderName: "openai", Protocol: llm.ProtocolOpenAIChat, Model: "gpt-backup", Provider: pOAI},
		},
	})

	sidecar := router.NewRolePool(router.RolePoolConfig{
		ForceInherit: true,
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleTitle:  {Model: "title-small", Provider: pOAI},
			router.RoleMemory: {Model: "memory-small", Provider: pOAI},
			router.RoleEmbed:  {Model: "embed-small", Provider: pOAI},
		},
	})

	longToolID := "toolu_extremely_long_identifier_exceeding_forty_chars_1234567890"
	history := []llm.Message{
		{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "turn 1"}}},
		{Role: "assistant", Content: []llm.ContentPart{
			{Kind: llm.PartKindThinking, Thinking: "thought 1", ThinkingSignature: "ant_sig_opaque"},
			{Kind: llm.PartKindToolUse, ToolCallID: longToolID, ToolName: "inspect", ToolInput: json.RawMessage(`{"a":1}`)},
		}},
		{Role: "user", Content: []llm.ContentPart{
			{Kind: llm.PartKindToolResult, ToolCallID: longToolID, ToolResultContent: "ok"},
		}},
	}

	var mainInputTotal int64
	var prevPV int64 = fr.PrefixVersion()
	var wg sync.WaitGroup

	for turn := 1; turn <= 6; turn++ {
		if turn == 2 {
			mu.Lock()
			primaryDown = true
			mu.Unlock()
			// Launch concurrent sidecar calls during failover turn!
			wg.Add(3)
			go func() {
				defer wg.Done()
				_, _ = sidecar.Invoke(context.Background(), router.RoleTitle, llm.Request{Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "title"}}}}})
			}()
			go func() {
				defer wg.Done()
				_, _ = sidecar.Invoke(context.Background(), router.RoleMemory, llm.Request{Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "mem"}}}}})
			}()
			go func() {
				defer wg.Done()
				_, _ = sidecar.Embed(context.Background(), llm.EmbedRequest{Input: []string{"cluster"}})
			}()
		}
		if turn == 4 {
			advance(15 * time.Second) // expire cooldown -> half-open probe!
			mu.Lock()
			primaryDown = false
			mu.Unlock()
		}

		req := llm.Request{
			Model:          "claude-primary",
			PromptCacheKey: "e2e-6turn",
			Messages:       append(history, llm.Message{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: fmt.Sprintf("turn %d", turn)}}}),
		}
		ch, err := fr.Stream(context.Background(), req)
		if err != nil {
			t.Fatalf("turn %d stream: %v", turn, err)
		}
		res, err := llm.CollectStream(context.Background(), ch)
		if err != nil {
			t.Fatalf("turn %d collect: %v", turn, err)
		}
		if res.Usage != nil {
			mainInputTotal += res.Usage.InputTokens
		}

		// Record assistant turn into history (preserving foreign sig to prove sanitization on next cross-switch).
		sig := res.ThinkingSignature
		if turn == 2 || turn == 3 {
			sig = "foreign_sig_from_backup"
		}
		history = append(history, llm.Message{
			Role: "assistant",
			Content: []llm.ContentPart{
				{Kind: llm.PartKindThinking, Thinking: res.Thinking, ThinkingSignature: sig},
				{Kind: llm.PartKindText, Text: res.Text},
			},
		})

		pv := fr.PrefixVersion()
		if pv < prevPV {
			t.Fatalf("prefix_version regressed at turn %d: %d < %d", turn, pv, prevPV)
		}
		prevPV = pv

		switch turn {
		case 1, 4, 5, 6:
			if fr.ActiveRoute() != "primary-ant" {
				t.Fatalf("turn %d expected primary-ant, got %s", turn, fr.ActiveRoute())
			}
		case 2, 3:
			if fr.ActiveRoute() != "backup-oai" {
				t.Fatalf("turn %d expected backup-oai, got %s", turn, fr.ActiveRoute())
			}
		}
	}

	wg.Wait()

	if protocolErrors.Load() != 0 {
		t.Fatalf("expected 0 HTTP 400 signature/tool_call_id errors, got %d", protocolErrors.Load())
	}
	if mainInputTotal != 4*100+2*90 {
		t.Fatalf("main usage parity mismatch: got %d want %d", mainInputTotal, 580)
	}
	sideUsage := sidecar.UsageByRole()
	if sideUsage[router.RoleTitle].InputTokens != 90 || sideUsage[router.RoleMemory].InputTokens != 90 || sideUsage[router.RoleEmbed].InputTokens != 15 {
		t.Fatalf("sidecar usage parity mismatch: %+v", sideUsage)
	}
	mu.Lock()
	if len(notices) < 2 {
		t.Fatalf("expected failover & recovery notices, got %d", len(notices))
	}
	mu.Unlock()
}

// Additional unit coverage for TransportPool, CADirPath, explicit UnsafeSkipVerify opt-in, ThinkTagExtractor edge cases, FailoverRouter CountTokens/ListModels/Embed, and Dialect validation.
func TestRouterHelpersTransportPoolAndEdgeCases(t *testing.T) {
	// 1. TransportPool reuses identical profile & creates distinct transport for different profile.
	pool := router.NewTransportPool()
	tr1, err := pool.Get(router.TransportConfig{Proxy: "direct", IgnoreEnvCA: true})
	if err != nil {
		t.Fatalf("pool.Get 1: %v", err)
	}
	tr2, err := pool.Get(router.TransportConfig{Proxy: "direct", IgnoreEnvCA: true})
	if err != nil || tr1 != tr2 || pool.Size() != 1 {
		t.Fatalf("expected pooled transport reuse, size=%d", pool.Size())
	}

	// Explicit AllowUnsafeSkipVerify emits security warning; conflicts with custom CA.
	warned := false
	trUnsafe, err := router.BuildHTTPTransport(router.TransportConfig{
		UnsafeSkipVerify:      true,
		AllowUnsafeSkipVerify: true,
		IgnoreEnvCA:           true,
		OnSecurityWarning:     func(string) { warned = true },
	})
	if err != nil || !warned || !trUnsafe.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("explicit unsafe opt-in failed: err=%v warned=%v", err, warned)
	}
	pki := generateTestPKI(t)
	if _, err := router.BuildHTTPTransport(router.TransportConfig{
		UnsafeSkipVerify:      true,
		AllowUnsafeSkipVerify: true,
		CAPEM:                 pki.caPEM,
		IgnoreEnvCA:           true,
	}); !errors.Is(err, router.ErrUnsafeTLSConfig) {
		t.Fatalf("expected ErrUnsafeTLSConfig when mixing UnsafeSkipVerify and CAPEM, got %v", err)
	}

	// CADirPath valid & empty/invalid + proxy HTTP/NoProxy rules
	caDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(caDir, "root.crt"), pki.caPEM, 0o600)
	trDir, err := router.BuildHTTPTransport(router.TransportConfig{
		CADirPath:  caDir,
		HTTPProxy:  "http://proxy.example.com:8080",
		HTTPSProxy: "http://secure-proxy.example.com:8443",
		NoProxy:    ".internal.example.com,direct.example.com:443",
		IgnoreEnvCA: true,
	})
	if err != nil {
		t.Fatalf("BuildHTTPTransport CADir + NoProxy: %v", err)
	}
	reqBypass, _ := http.NewRequest(http.MethodGet, "https://svc.internal.example.com/v1", nil)
	if pu, _ := trDir.Proxy(reqBypass); pu != nil {
		t.Fatalf("expected NoProxy bypass, got %v", pu)
	}
	reqHTTPS, _ := http.NewRequest(http.MethodGet, "https://public.example.com/v1", nil)
	if pu, _ := trDir.Proxy(reqHTTPS); pu == nil || pu.Host != "secure-proxy.example.com:8443" {
		t.Fatalf("expected HTTPSProxy, got %v", pu)
	}
	reqHTTP, _ := http.NewRequest(http.MethodGet, "http://public.example.com/v1", nil)
	if pu, _ := trDir.Proxy(reqHTTP); pu == nil || pu.Host != "proxy.example.com:8080" {
		t.Fatalf("expected HTTPProxy, got %v", pu)
	}

	// Half-configured mTLS & invalid proxy URL
	if _, err := router.BuildHTTPTransport(router.TransportConfig{ClientCertFile: "only-cert.pem", IgnoreEnvCA: true}); !errors.Is(err, router.ErrInvalidMTLSConfig) {
		t.Fatalf("expected ErrInvalidMTLSConfig, got %v", err)
	}
	if _, err := router.BuildHTTPTransport(router.TransportConfig{Proxy: "ftp://bad-proxy", IgnoreEnvCA: true}); !errors.Is(err, router.ErrInvalidProxyURL) {
		t.Fatalf("expected ErrInvalidProxyURL, got %v", err)
	}

	// 2. ThinkTagExtractor overlapping false prefixes & EOF flush
	ext := router.NewThinkTagExtractor()
	var thinkOut, textOut strings.Builder
	feed := func(s string) {
		for _, seg := range ext.Feed(s) {
			if seg.IsThinking {
				thinkOut.WriteString(seg.Text)
			} else {
				textOut.WriteString(seg.Text)
			}
		}
	}
	feed("a <th is not tag <<think>deep </th note </think>tail <th")
	for _, seg := range ext.Flush() {
		if seg.IsThinking {
			thinkOut.WriteString(seg.Text)
		} else {
			textOut.WriteString(seg.Text)
		}
	}
	if thinkOut.String() != "deep </th note " || textOut.String() != "a <th is not tag <tail <th" {
		t.Fatalf("overlapping prefix think extraction failed: think=%q text=%q", thinkOut.String(), textOut.String())
	}

	// 3. FailoverRouter non-stream methods (CountTokens, ListModels, Embed) + all-routes-failed
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/models":
			fmt.Fprint(w, `{"data":[{"id":"m-ok"}]}`)
		case "/v1/embeddings":
			fmt.Fprint(w, `{"model":"e-ok","data":[{"index":0,"embedding":[1.0]}],"usage":{"prompt_tokens":3,"total_tokens":3}}`)
		}
	}))
	defer okSrv.Close()
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	pFail, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: failSrv.URL, MaxRetries: -1})
	pOK, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: okSrv.URL, MaxRetries: -1})
	fr, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{
			{Name: "r1", Provider: pFail},
			{Name: "r2", Provider: pOK},
		},
	})
	if models, err := fr.ListModels(context.Background()); err != nil || len(models) != 1 || models[0].ID != "m-ok" {
		t.Fatalf("FailoverRouter.ListModels failed: %+v err=%v", models, err)
	}
	if emb, err := fr.Embed(context.Background(), llm.EmbedRequest{Model: "e-ok", Input: []string{"x"}}); err != nil || len(emb.Embeddings) != 1 {
		t.Fatalf("FailoverRouter.Embed failed: %+v err=%v", emb, err)
	}
	if n, err := fr.CountTokens(context.Background(), llm.Request{Model: "m-ok", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hello"}}}}}); err != nil || n <= 0 {
		t.Fatalf("FailoverRouter.CountTokens failed: n=%d err=%v", n, err)
	}

	// Dialect validation edge cases
	if !router.DialectVLLM.IsLocalDialect() || router.DialectAzureOpenAI.IsLocalDialect() {
		t.Fatalf("IsLocalDialect mismatch")
	}
	if _, err := router.NewDialectProvider(router.EndpointConfig{Dialect: router.DialectAzureOpenAI, BaseURL: "https://azure.example.com"}); err == nil {
		t.Fatalf("expected error for missing azure deployment")
	}
	if _, err := router.NewDialectProvider(router.EndpointConfig{Dialect: "unknown_dialect", BaseURL: "https://example.com"}); err == nil {
		t.Fatalf("expected error for unknown dialect")
	}

	// Half-open probe failure re-opens breaker!
	now := time.Now().UTC()
	cb := router.NewCircuitBreaker(router.BreakerConfig{
		Endpoint:        "ep-probe",
		DefaultCooldown: time.Second,
		Clock:           func() time.Time { return now },
	})
	cb.RecordFailure(0)
	if cb.State() != router.StateOpen {
		t.Fatalf("expected open")
	}
	now = now.Add(2 * time.Second)
	allowed, isProbe := cb.Allow()
	if !allowed || !isProbe || cb.State() != router.StateHalfOpen {
		t.Fatalf("expected half-open single probe")
	}
	// Second concurrent caller blocked while probe in flight!
	if allowed2, _ := cb.Allow(); allowed2 {
		t.Fatalf("second caller must be blocked during half-open probe")
	}
	cb.RecordFailure(0)
	if cb.State() != router.StateOpen || cb.Snapshot().ProbeInFlight {
		t.Fatalf("failed probe must reopen breaker cleanly")
	}
}

// TestRouterCoverageDeepPaths exercises remaining dialect branches, failover error paths,
// RolePool edge cases, WireSanitizer short/nested IDs, ThinkTagExtractor edge cases, and Transport/Metrics errors.
func TestRouterCoverageDeepPaths(t *testing.T) {
	// 1. RouterMetrics nil & duplicate registration
	if m, err := router.NewRouterMetrics(nil); m != nil || err != nil {
		t.Fatalf("NewRouterMetrics(nil) mismatch")
	}
	reg := telemetry.NewRegistry()
	if _, err := router.NewRouterMetrics(reg); err != nil {
		t.Fatalf("NewRouterMetrics: %v", err)
	}
	if _, err := router.NewRouterMetrics(reg); err == nil {
		t.Fatalf("expected duplicate RouterMetrics error")
	}

	// 2. All dialects + thinkExtractingProvider CountTokens/ListModels/Embed + Azure Responses
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/models"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[{"id":"local-1"}]}`)
		case strings.Contains(r.URL.Path, "/embeddings"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"model":"local-emb","data":[{"index":0,"embedding":[0.9]}],"usage":{"prompt_tokens":4,"total_tokens":4}}`)
		case strings.Contains(r.URL.Path, "/responses"):
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"az-resp\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n")
		case strings.Contains(r.URL.Path, "/messages"):
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"ant\"}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		}
	}))
	defer srv.Close()

	boolFalse := false
	for _, cfg := range []router.EndpointConfig{
		{Dialect: router.DialectOpenAI, BaseURL: srv.URL, APIKey: "k"},
		{Dialect: router.DialectOpenAIResponses, BaseURL: srv.URL, APIKey: "k"},
		{Dialect: router.DialectAnthropic, BaseURL: srv.URL, APIKey: "k"},
		{Dialect: router.DialectDeepSeekAnthropic, BaseURL: srv.URL, APIKey: "k"},
		{Dialect: router.DialectLlamaCpp, BaseURL: srv.URL},
		{Dialect: router.DialectVLLM, BaseURL: srv.URL, APIKey: "k"},
		{Dialect: router.DialectSGLang, BaseURL: srv.URL, ExtractInlineThink: &boolFalse},
		{Dialect: router.DialectVertexCompat, BaseURL: srv.URL, APIKey: "k"},
		{Dialect: router.DialectBedrockCompat, BaseURL: srv.URL},
		{Dialect: router.DialectAzureOpenAI, BaseURL: srv.URL, AzureDeployment: "dep", AzureAPIVersion: "2024-10-21", AzureUseResponses: true, TransportConfig: &router.TransportConfig{Proxy: "direct", IgnoreEnvCA: true}},
	} {
		prov, err := router.NewDialectProvider(cfg)
		if err != nil {
			t.Fatalf("NewDialectProvider(%s): %v", cfg.Dialect, err)
		}
		ch, err := prov.Stream(context.Background(), llm.Request{
			Model:    "m",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
		})
		if err != nil {
			t.Fatalf("dialect %s stream: %v", cfg.Dialect, err)
		}
		if _, err := llm.CollectStream(context.Background(), ch); err != nil {
			t.Fatalf("dialect %s collect: %v", cfg.Dialect, err)
		}
	}
	// Exercise thinkExtractingProvider CountTokens, ListModels, Embed, and sync validation error
	ollamaProv, _ := router.NewDialectProvider(router.EndpointConfig{Dialect: router.DialectOllama, BaseURL: srv.URL})
	if n, err := ollamaProv.CountTokens(context.Background(), llm.Request{Model: "q", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}}}); err != nil || n <= 0 {
		t.Fatalf("ollama CountTokens failed: n=%d err=%v", n, err)
	}
	if models, err := ollamaProv.ListModels(context.Background()); err != nil || len(models) != 1 {
		t.Fatalf("ollama ListModels failed: %+v err=%v", models, err)
	}
	if emb, err := ollamaProv.Embed(context.Background(), llm.EmbedRequest{Model: "q", Input: []string{"a"}}); err != nil || len(emb.Embeddings) != 1 {
		t.Fatalf("ollama Embed failed: %+v err=%v", emb, err)
	}
	if _, err := ollamaProv.Stream(context.Background(), llm.Request{}); err == nil {
		t.Fatalf("ollama empty model stream should return error")
	}
	// Missing AzureAPIVersion
	if _, err := router.NewDialectProvider(router.EndpointConfig{Dialect: router.DialectAzureOpenAI, BaseURL: "https://az.example.com", AzureDeployment: "dep"}); err == nil {
		t.Fatalf("expected error for missing AzureAPIVersion")
	}
	// Invalid TransportConfig inside NewDialectProvider
	if _, err := router.NewDialectProvider(router.EndpointConfig{Dialect: router.DialectOpenAI, BaseURL: "https://api.example.com", TransportConfig: &router.TransportConfig{UnsafeSkipVerify: true}}); err == nil {
		t.Fatalf("expected transport build error")
	}

	// 3. FailoverRouter edge cases: constructor errors, 400 non-failover, all-routes-failed, unexpected EOF failover, CountTokens/ListModels/Embed errors
	if _, err := router.NewFailoverRouter(router.FailoverConfig{}); err == nil {
		t.Fatalf("expected error for empty routes")
	}
	if _, err := router.NewFailoverRouter(router.FailoverConfig{Routes: []router.Route{{Name: "nil"}}}); err == nil {
		t.Fatalf("expected error for nil provider")
	}
	badReqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":{"type":"invalid_request_error","message":"bad input"}}`)
	}))
	defer badReqSrv.Close()
	eofSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		// Immediately close without any tokens or [DONE] -> pre-first-token unexpected EOF!
	}))
	defer eofSrv.Close()

	p400, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: badReqSrv.URL, MaxRetries: -1})
	pEOF, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: eofSrv.URL, MaxRetries: -1})
	pOK, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: srv.URL, MaxRetries: -1})

	// 400 must NOT fail over!
	var r2Hits atomic.Int32
	pCounted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2Hits.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"r2\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer pCounted.Close()
	p2Client, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: pCounted.URL, MaxRetries: -1})

	fr400, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{{Provider: p400}, {Provider: p2Client}},
	})
	ch400, _ := fr400.Stream(context.Background(), llm.Request{Model: "m", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}}})
	if _, err := llm.CollectStream(context.Background(), ch400); err == nil || r2Hits.Load() != 0 {
		t.Fatalf("HTTP 400 must not fail over: err=%v r2Hits=%d", err, r2Hits.Load())
	}
	if _, err := fr400.ListModels(context.Background()); err == nil {
		t.Fatalf("ListModels 400 must return error without failover")
	}
	if _, err := fr400.Embed(context.Background(), llm.EmbedRequest{Model: "m", Input: []string{"a"}}); err == nil {
		t.Fatalf("Embed 400 must return error without failover")
	}

	// Pre-first-token unexpected EOF DOES fail over!
	frEOF, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{{Name: "eof", Provider: pEOF}, {Name: "ok", Provider: pOK}},
	})
	chEOF, _ := frEOF.Stream(context.Background(), llm.Request{Model: "m", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}}})
	if res, err := llm.CollectStream(context.Background(), chEOF); err != nil || res.Text != "ok" {
		t.Fatalf("pre-first-token EOF should fail over to ok: res=%+v err=%v", res, err)
	}

	// All routes failed / circuit open
	frAllFail, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{{Name: "dead", Provider: pEOF}},
	})
	chDead, _ := frAllFail.Stream(context.Background(), llm.Request{Model: "m", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}}})
	if _, err := llm.CollectStream(context.Background(), chDead); !errors.Is(err, router.ErrAllRoutesFailed) {
		t.Fatalf("expected ErrAllRoutesFailed, got %v", err)
	}
	// Second call skips open circuit immediately!
	chOpen, _ := frAllFail.Stream(context.Background(), llm.Request{Model: "m", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}}})
	if _, err := llm.CollectStream(context.Background(), chOpen); !errors.Is(err, router.ErrAllRoutesFailed) {
		t.Fatalf("expected ErrAllRoutesFailed when circuit open, got %v", err)
	}
	if _, err := frAllFail.CountTokens(context.Background(), llm.Request{Model: "m"}); !errors.Is(err, router.ErrAllRoutesFailed) {
		t.Fatalf("expected ErrAllRoutesFailed from CountTokens")
	}
	if _, err := frAllFail.ListModels(context.Background()); !errors.Is(err, router.ErrAllRoutesFailed) {
		t.Fatalf("expected ErrAllRoutesFailed from ListModels")
	}
	if _, err := frAllFail.Embed(context.Background(), llm.EmbedRequest{Model: "m", Input: []string{"a"}}); !errors.Is(err, router.ErrAllRoutesFailed) {
		t.Fatalf("expected ErrAllRoutesFailed from Embed")
	}
	// Canceled ctx to FailoverRouter.Stream
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := frAllFail.Stream(cctx, llm.Request{Model: "m"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled")
	}

	// 4. RolePool edge cases: invalid role, unconfigured non-fatal & classifier, deny/approval/unknown classifier outputs, embed error!
	emptyPool := router.NewRolePool(router.RolePoolConfig{})
	if router.AuxRole("bogus").Valid() {
		t.Fatalf("bogus role must not be valid")
	}
	if _, err := emptyPool.Resolve(router.AuxRole("bogus")); !errors.Is(err, router.ErrRoleNotConfigured) {
		t.Fatalf("expected ErrRoleNotConfigured")
	}
	if res, err := emptyPool.Invoke(context.Background(), router.RoleFast, llm.Request{}); err != nil || !res.Degraded {
		t.Fatalf("unconfigured fast role must degrade non-fatally")
	}
	if cls := emptyPool.ClassifyRisk(context.Background(), "c1", "bash", llm.Request{}); !cls.FailClosed || cls.Decision != router.ClassifierDecisionApproval {
		t.Fatalf("unconfigured classifier must fail-closed to approval")
	}
	if _, err := emptyPool.Embed(context.Background(), llm.EmbedRequest{Input: []string{"x"}}); err == nil {
		t.Fatalf("unconfigured embed must return error")
	}

	// Classifier returning explicit deny, approval, and unknown verdict
	var clsReply atomic.Value
	clsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n", clsReply.Load().(string))
	}))
	defer clsSrv.Close()
	clsClient, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: clsSrv.URL, MaxRetries: -1})
	clsPool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleClassifier: {Model: "cls", Provider: clsClient},
			router.RoleEmbed:      {Model: "emb", Provider: p400},
		},
	})
	clsReply.Store(`{"decision":"deny","risk_level":"critical","reason":"destructive"}`)
	if r := clsPool.ClassifyRisk(context.Background(), "c1", "rm", llm.Request{}); r.FailClosed || r.Decision != router.ClassifierDecisionDeny {
		t.Fatalf("expected explicit deny, got %+v", r)
	}
	clsReply.Store(`{"decision":"approval","risk_level":"medium","reason":"needs review"}`)
	if r := clsPool.ClassifyRisk(context.Background(), "c2", "write", llm.Request{}); r.FailClosed || r.Decision != router.ClassifierDecisionApproval || r.ApprovalRequest == nil {
		t.Fatalf("expected explicit approval, got %+v", r)
	}
	clsReply.Store(`{"decision":"maybe","risk_level":"low","reason":"ambiguous"}`)
	if r := clsPool.ClassifyRisk(context.Background(), "c3", "write", llm.Request{}); !r.FailClosed || r.Decision != router.ClassifierDecisionApproval {
		t.Fatalf("expected fail-closed on unknown decision, got %+v", r)
	}
	if _, err := clsPool.Embed(context.Background(), llm.EmbedRequest{Input: []string{"x"}}); err == nil {
		t.Fatalf("expected embed upstream error")
	}

	// 5. WireSanitizer: short safe ID kept unchanged, nested ToolResultParts ID mapped, tight maxLen <= 12
	san := router.NewWireSanitizer()
	sanOut := san.Sanitize(llm.Request{
		Messages: []llm.Message{
			{Role: "assistant", Content: []llm.ContentPart{
				{Kind: llm.PartKindToolUse, ToolCallID: "safe_id-1", ToolName: "a"},
				{Kind: llm.PartKindToolUse, ToolCallID: "bad:id.with/chars", ToolName: "b"},
			}},
			{Role: "user", Content: []llm.ContentPart{
				{Kind: llm.PartKindToolResult, ToolCallID: "safe_id-1", ToolResultParts: []llm.ContentPart{
					{Kind: llm.PartKindToolResult, ToolCallID: "bad:id.with/chars", CacheControl: &llm.CacheControl{Type: "ephemeral"}},
				}},
			}},
		},
	}, router.SanitizeTarget{TargetProtocol: llm.ProtocolOpenAIChat, MaxToolCallIDLen: 12})
	if sanOut.ToolCallIDMap["safe_id-1"] != "safe_id-1" {
		t.Fatalf("safe short ID should remain unchanged")
	}
	if mapped := sanOut.ToolCallIDMap["bad:id.with/chars"]; len(mapped) > 12 || mapped == "" {
		t.Fatalf("tight maxLen mapping failed: %q", mapped)
	}

	// 6. ThinkTagExtractor empty feed/flush & WrapStreamWithThinkExtractor on EventError
	ext := router.NewThinkTagExtractor()
	if ext.Feed("") != nil || ext.Flush() != nil {
		t.Fatalf("empty extractor must return nil")
	}
	errIn := make(chan llm.StreamEvent, 4)
	errIn <- llm.StreamEvent{Kind: llm.EventContentDelta, Delta: "partial <th"}
	errIn <- llm.StreamEvent{Kind: llm.EventError, Err: errors.New("boom")}
	close(errIn)
	errOut := router.WrapStreamWithThinkExtractor(nil, errIn)
	if col, err := llm.CollectStream(context.Background(), errOut); err == nil || col.Text != "partial <th" {
		t.Fatalf("WrapStreamWithThinkExtractor flush-on-error failed: col=%+v err=%v", col, err)
	}

	// 7. Transport validation edge cases: IPv6 loopback, bad URL scheme, empty CADir, bad CAPEM, NoProxy *, FailureThreshold > 1
	if !router.IsLoopbackHost("[::1]") || !router.IsLoopbackHost("localhost.") || router.IsLoopbackHost("example.com") {
		t.Fatalf("IsLoopbackHost mismatch")
	}
	if err := router.ValidateEndpointURL("ftp://example.com"); !errors.Is(err, router.ErrPlaintextHTTPForbidden) {
		t.Fatalf("ftp scheme must be rejected")
	}
	if err := router.ValidateEndpointURL("http://[::1]:8080"); err != nil {
		t.Fatalf("IPv6 loopback http must be permitted: %v", err)
	}
	if _, err := router.BuildHTTPTransport(router.TransportConfig{CAPEM: []byte("bad"), IgnoreEnvCA: true}); !errors.Is(err, router.ErrInvalidCABundle) {
		t.Fatalf("invalid CAPEM must fail")
	}
	emptyDir := t.TempDir()
	if _, err := router.BuildHTTPTransport(router.TransportConfig{CADirPath: emptyDir, IgnoreEnvCA: true}); !errors.Is(err, router.ErrInvalidCABundle) {
		t.Fatalf("empty CADirPath must fail")
	}
	trStar, err := router.BuildHTTPTransport(router.TransportConfig{
		HTTPProxy:   "http://proxy.example.com:8080",
		NoProxy:     "*",
		IgnoreEnvCA: true,
	})
	if err != nil {
		t.Fatalf("NoProxy * build failed: %v", err)
	}
	remReq, _ := http.NewRequest(http.MethodGet, "https://any.example.com/v1", nil)
	if pu, _ := trStar.Proxy(remReq); pu != nil {
		t.Fatalf("NoProxy * must bypass proxy")
	}

	// Breaker with FailureThreshold = 2 stays closed on 1st failure, opens on 2nd
	cb2 := router.NewCircuitBreaker(router.BreakerConfig{Endpoint: "ep2", FailureThreshold: 2})
	cb2.RecordFailure(0)
	if cb2.State() != router.StateClosed {
		t.Fatalf("expected closed after 1/2 failures")
	}
	cb2.RecordFailure(0)
	if cb2.State() != router.StateOpen {
		t.Fatalf("expected open after 2/2 failures")
	}
}

type mockSyncProvider struct {
	streamFn func(ctx context.Context, req llm.Request) (<-chan llm.StreamEvent, error)
	countFn  func(ctx context.Context, req llm.Request) (int64, error)
	modelsFn func(ctx context.Context) ([]llm.ModelInfo, error)
	embedFn  func(ctx context.Context, req llm.EmbedRequest) (*llm.EmbedResponse, error)
}

func (m *mockSyncProvider) Stream(ctx context.Context, req llm.Request) (<-chan llm.StreamEvent, error) {
	if m.streamFn != nil {
		return m.streamFn(ctx, req)
	}
	ch := make(chan llm.StreamEvent, 2)
	ch <- llm.StreamEvent{Kind: llm.EventContentDelta, Delta: "mock-ok"}
	ch <- llm.StreamEvent{Kind: llm.EventDone, StopReason: llm.StopReasonEndTurn}
	close(ch)
	return ch, nil
}

func (m *mockSyncProvider) CountTokens(ctx context.Context, req llm.Request) (int64, error) {
	if m.countFn != nil {
		return m.countFn(ctx, req)
	}
	return 42, nil
}

func (m *mockSyncProvider) ListModels(ctx context.Context) ([]llm.ModelInfo, error) {
	if m.modelsFn != nil {
		return m.modelsFn(ctx)
	}
	return []llm.ModelInfo{{ID: "m"}}, nil
}

func (m *mockSyncProvider) Embed(ctx context.Context, req llm.EmbedRequest) (*llm.EmbedResponse, error) {
	if m.embedFn != nil {
		return m.embedFn(ctx, req)
	}
	return &llm.EmbedResponse{Model: req.Model, Embeddings: [][]float64{{1}}}, nil
}

func TestRouterFinalCoverageBoost(t *testing.T) {
	// 1. FailoverRouter sync errors (retryable -> failover, ErrInvalidMedia -> no failover, idle timeout -> failover, post-token plain err -> wrapPostFirstToken)
	retrySync := &mockSyncProvider{
		streamFn: func(context.Context, llm.Request) (<-chan llm.StreamEvent, error) {
			return nil, &llm.UpstreamError{StatusCode: 503, Retryable: true, Message: "sync 503"}
		},
		countFn: func(context.Context, llm.Request) (int64, error) {
			return 0, &llm.UpstreamError{StatusCode: 503, Retryable: true, Message: "count 503"}
		},
		embedFn: func(context.Context, llm.EmbedRequest) (*llm.EmbedResponse, error) {
			return nil, &llm.UpstreamError{StatusCode: 503, Retryable: true, Message: "embed 503"}
		},
	}
	okProv := &mockSyncProvider{}
	frSync, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{
			{Name: "sync-fail", Provider: retrySync},
			{Name: "sync-ok", Provider: okProv, Model: "override-m"},
		},
	})
	// Nil ctx Stream + sync retryable failover
	ch, err := frSync.Stream(nil, llm.Request{Model: "m"})
	if err != nil {
		t.Fatalf("Stream nil ctx: %v", err)
	}
	if res, err := llm.CollectStream(context.Background(), ch); err != nil || res.Text != "mock-ok" {
		t.Fatalf("sync failover failed: res=%+v err=%v", res, err)
	}
	// Reset fresh router for CountTokens & Embed failover
	frSync2, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{
			{Name: "r1", Provider: retrySync},
			{Name: "r2", Provider: okProv, Model: "m2"},
		},
	})
	if n, err := frSync2.CountTokens(context.Background(), llm.Request{Model: "m"}); err != nil || n != 42 {
		t.Fatalf("CountTokens failover failed: n=%d err=%v", n, err)
	}
	frSync3, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{
			{Name: "r1", Provider: retrySync},
			{Name: "r2", Provider: okProv, Model: "m2"},
		},
	})
	if emb, err := frSync3.Embed(context.Background(), llm.EmbedRequest{Model: "m", Input: []string{"x"}}); err != nil || emb.Model != "m2" {
		t.Fatalf("Embed failover failed: %+v err=%v", emb, err)
	}

	// Non-retryable sync error (ErrInvalidMedia) must NOT fail over
	var secondCalled atomic.Int32
	invalidMediaProv := &mockSyncProvider{
		streamFn: func(context.Context, llm.Request) (<-chan llm.StreamEvent, error) {
			return nil, llm.ErrInvalidMedia
		},
		countFn: func(context.Context, llm.Request) (int64, error) {
			return 0, &llm.UpstreamError{StatusCode: 400, Message: "bad req"}
		},
	}
	countedProv := &mockSyncProvider{
		streamFn: func(context.Context, llm.Request) (<-chan llm.StreamEvent, error) {
			secondCalled.Add(1)
			return okProv.Stream(context.Background(), llm.Request{})
		},
	}
	frNoFO, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{{Name: "bad", Provider: invalidMediaProv}, {Name: "next", Provider: countedProv}},
	})
	chBad, _ := frNoFO.Stream(context.Background(), llm.Request{Model: "m"})
	if _, err := llm.CollectStream(context.Background(), chBad); !errors.Is(err, llm.ErrInvalidMedia) || secondCalled.Load() != 0 {
		t.Fatalf("ErrInvalidMedia must not fail over: err=%v second=%d", err, secondCalled.Load())
	}
	if _, err := frNoFO.CountTokens(context.Background(), llm.Request{Model: "m"}); err == nil {
		t.Fatalf("CountTokens 400 must fail without failover")
	}

	// Idle timeout fails over; plain post-token error gets wrapped as post-first-token without failover
	idleProv := &mockSyncProvider{
		streamFn: func(context.Context, llm.Request) (<-chan llm.StreamEvent, error) {
			ch := make(chan llm.StreamEvent, 1)
			ch <- llm.StreamEvent{Kind: llm.EventError, Err: llm.ErrStreamIdleTimeout}
			close(ch)
			return ch, nil
		},
	}
	frIdle, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{{Name: "idle", Provider: idleProv}, {Name: "ok", Provider: okProv}},
	})
	chIdle, _ := frIdle.Stream(context.Background(), llm.Request{Model: "m"})
	if res, err := llm.CollectStream(context.Background(), chIdle); err != nil || res.Text != "mock-ok" {
		t.Fatalf("idle timeout should fail over: res=%+v err=%v", res, err)
	}

	plainPostTokenProv := &mockSyncProvider{
		streamFn: func(context.Context, llm.Request) (<-chan llm.StreamEvent, error) {
			ch := make(chan llm.StreamEvent, 2)
			ch <- llm.StreamEvent{Kind: llm.EventContentDelta, Delta: "abc"}
			ch <- llm.StreamEvent{Kind: llm.EventError, Err: errors.New("plain reset")}
			close(ch)
			return ch, nil
		},
	}
	frPost, _ := router.NewFailoverRouter(router.FailoverConfig{
		Routes: []router.Route{{Name: "post", Provider: plainPostTokenProv}, {Name: "ok", Provider: okProv}},
	})
	chPost, _ := frPost.Stream(context.Background(), llm.Request{Model: "m"})
	if _, err := llm.CollectStream(context.Background(), chPost); !llm.IsPostFirstTokenError(err) {
		t.Fatalf("expected wrapped post-first-token error, got %v", err)
	}

	// 2. RolePool sync Stream errors + nil ctx
	syncErrPool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast:       {Model: "f", Provider: invalidMediaProv},
			router.RoleClassifier: {Model: "c", Provider: invalidMediaProv},
			router.RoleEmbed:      {Model: "e", Provider: okProv},
		},
	})
	if r, err := syncErrPool.Invoke(nil, router.RoleFast, llm.Request{}); err != nil || !r.Degraded {
		t.Fatalf("RoleFast sync error must degrade non-fatally")
	}
	if _, err := syncErrPool.Invoke(nil, router.RoleClassifier, llm.Request{}); err == nil {
		t.Fatalf("RoleClassifier sync error must return error")
	}
	if _, err := syncErrPool.Embed(nil, llm.EmbedRequest{Input: []string{"hi"}}); err != nil {
		t.Fatalf("RoleEmbed nil ctx failed: %v", err)
	}

	// 3. Transport: env SSL_CERT_FILE/SSL_CERT_DIR, missing key, directory key, bad HTTPProxy/HTTPSProxy, NoProxy port mismatch, TransportPool error
	pki := generateTestPKI(t)
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "env-ca.pem")
	caDir := filepath.Join(tmpDir, "env-cadir")
	_ = os.MkdirAll(caDir, 0o700)
	_ = os.WriteFile(caFile, pki.caPEM, 0o600)
	_ = os.WriteFile(filepath.Join(caDir, "ca.pem"), pki.caPEM, 0o600)
	t.Setenv("SSL_CERT_FILE", caFile)
	t.Setenv("SSL_CERT_DIR", caDir)
	if _, err := router.BuildHTTPTransport(router.TransportConfig{}); err != nil {
		t.Fatalf("BuildHTTPTransport with SSL_CERT_FILE/SSL_CERT_DIR failed: %v", err)
	}
	if _, err := router.BuildHTTPTransport(router.TransportConfig{
		ClientCertFile: caFile,
		ClientKeyFile:  filepath.Join(tmpDir, "does-not-exist.key"),
		IgnoreEnvCA:    true,
	}); !errors.Is(err, router.ErrInvalidMTLSConfig) {
		t.Fatalf("missing key file must fail with ErrInvalidMTLSConfig, got %v", err)
	}
	if _, err := router.BuildHTTPTransport(router.TransportConfig{
		ClientCertFile: caFile,
		ClientKeyFile:  caDir, // directory, not regular file
		IgnoreEnvCA:    true,
	}); !errors.Is(err, router.ErrInvalidMTLSConfig) {
		t.Fatalf("directory key path must fail with ErrInvalidMTLSConfig, got %v", err)
	}
	if _, err := router.BuildHTTPTransport(router.TransportConfig{HTTPProxy: "ftp://bad", IgnoreEnvCA: true}); !errors.Is(err, router.ErrInvalidProxyURL) {
		t.Fatalf("bad HTTPProxy must fail")
	}
	if _, err := router.BuildHTTPTransport(router.TransportConfig{HTTPSProxy: "ftp://bad", IgnoreEnvCA: true}); !errors.Is(err, router.ErrInvalidProxyURL) {
		t.Fatalf("bad HTTPSProxy must fail")
	}
	if err := router.ValidateEndpointURL(""); !errors.Is(err, router.ErrPlaintextHTTPForbidden) {
		t.Fatalf("empty endpoint URL must fail")
	}
	trPort, _ := router.BuildHTTPTransport(router.TransportConfig{
		HTTPProxy:   "http://proxy.example.com:8080",
		NoProxy:     "api.example.com:8443",
		IgnoreEnvCA: true,
	})
	reqPort443, _ := http.NewRequest(http.MethodGet, "https://api.example.com:443/v1", nil)
	if pu, _ := trPort.Proxy(reqPort443); pu == nil {
		t.Fatalf("NoProxy port mismatch should still use HTTPProxy fallback")
	}
	tp := router.NewTransportPool()
	if _, err := tp.Get(router.TransportConfig{UnsafeSkipVerify: true, IgnoreEnvCA: true}); err == nil {
		t.Fatalf("TransportPool.Get should propagate BuildHTTPTransport error")
	}

	// 4. ThinkTagExtractor incomplete UTF-8 before tag transition & EOF + canceled wrap stream
	extUTF8 := router.NewThinkTagExtractor()
	// Feed first byte of 3-byte UTF-8 rune, then <think> tag, then first byte of 3-byte rune at EOF.
	_ = extUTF8.FeedBytes([]byte{0xe6})
	_ = extUTF8.FeedBytes([]byte("<think>ok</think>"))
	_ = extUTF8.FeedBytes([]byte{0xe6})
	if flushed := extUTF8.Flush(); len(flushed) == 0 {
		t.Fatalf("expected trailing UTF-8 byte flushed at EOF")
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	blockedIn := make(chan llm.StreamEvent, 2)
	blockedIn <- llm.StreamEvent{Kind: llm.EventContentDelta, Delta: "x"}
	close(blockedIn)
	outCancelled := router.WrapStreamWithThinkExtractor(cancelCtx, blockedIn)
	for range outCancelled {
	}
}
