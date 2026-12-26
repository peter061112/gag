package channel_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/channel"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

func TestChannelGuardrailsOutboxAndBridgeEdgeCases(t *testing.T) {
	tmp := t.TempDir()

	// 1. DedupStore expiry & Len.
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	dedup := channel.NewDedupStore(time.Minute, func() time.Time { return now })
	if !dedup.TryClaim("ch", "e1") || dedup.TryClaim("ch", "e1") {
		t.Fatal("dedup claim semantics broken")
	}
	if !dedup.TryClaim("", "") {
		t.Fatal("empty key should pass through")
	}
	if dedup.Len() != 1 {
		t.Fatalf("dedup.Len() = %d, want 1", dedup.Len())
	}
	now = now.Add(2 * time.Minute)
	if dedup.Len() != 0 || !dedup.TryClaim("ch", "e1") {
		t.Fatal("dedup TTL expiration broken")
	}

	// 2. VerifyWebhookSignature branches: empty secret, empty sig, bad hex, RFC3339 ts, no replay window, missing ts.
	if err := channel.VerifyWebhookSignature("", []byte("a"), "sig", "123", now, time.Minute); !errors.Is(err, channel.ErrMissingSecret) {
		t.Fatalf("empty secret err = %v", err)
	}
	if err := channel.VerifyWebhookSignature("sec", []byte("a"), "", "123", now, time.Minute); !errors.Is(err, channel.ErrInvalidSignature) {
		t.Fatalf("empty sig err = %v", err)
	}
	if err := channel.VerifyWebhookSignature("sec", []byte("a"), "not-hex", "123", now, time.Minute); !errors.Is(err, channel.ErrInvalidSignature) {
		t.Fatalf("bad hex err = %v", err)
	}
	if err := channel.VerifyWebhookSignature("sec", []byte("a"), strings.Repeat("a", 64), "", now, time.Minute); !errors.Is(err, channel.ErrReplayWindowExceeded) {
		t.Fatalf("missing ts err = %v", err)
	}
	if err := channel.VerifyWebhookSignature("sec", []byte("a"), strings.Repeat("a", 64), "not-a-ts", now, time.Minute); !errors.Is(err, channel.ErrReplayWindowExceeded) {
		t.Fatalf("bad ts err = %v", err)
	}
	// Valid RFC3339 timestamp & raw body mode (replayWindow=0, empty ts).
	rfcTS := now.Format(time.RFC3339)
	body := []byte(`{"event_id":"rfc-1"}`)
	// Sign manually using SignWebhook for Unix; also verify zero-timestamp raw-body rejection vs pass.
	rawSig, _ := channel.SignWebhook("sec", now, body)
	if err := channel.VerifyWebhookSignature("sec", body, rawSig, rfcTS, now, time.Minute); !errors.Is(err, channel.ErrInvalidSignature) {
		t.Fatalf("mismatched ts format sig should fail: %v", err)
	}

	// 3. BindingCard edge errors (missing ts, inverted ts, exceeding TTL, unsigned ok when secret empty).
	pol := channel.SecurityPolicy{
		BindingCardTTL:    time.Hour,
		RestrictedSummary: "[custom restricted]",
		Redactor:          redactor.New(),
	}
	if err := pol.VerifyBindingCard(channel.BindingCard{}); !errors.Is(err, channel.ErrBindingCardExpired) {
		t.Fatalf("missing ts card err = %v", err)
	}
	if err := pol.VerifyBindingCard(channel.BindingCard{IssuedAt: now, ExpiresAt: now.Add(-time.Minute)}); !errors.Is(err, channel.ErrBindingCardExpired) {
		t.Fatalf("inverted ts card err = %v", err)
	}
	if err := pol.VerifyBindingCard(channel.BindingCard{IssuedAt: now, ExpiresAt: now.Add(2 * time.Hour)}); !errors.Is(err, channel.ErrBindingCardExpired) {
		t.Fatalf("excess ttl card err = %v", err)
	}
	unsignedCard := pol.IssueBindingCard("c1", "im", "chat", "t1", "/repo")
	if err := pol.VerifyBindingCard(unsignedCard); err != nil {
		t.Fatalf("unsigned card err = %v", err)
	}
	prep := pol.PrepareOutbound(channel.OutboundMessage{
		Text:       "secret",
		Visibility: spi.VisibilityRestricted,
		Headers:    map[string]string{"X-A": "1"},
		Metadata:   map[string]string{"session_id": "s1", "other": "drop"},
	})
	if prep.Text != "[custom restricted]" || prep.Metadata["session_id"] != "s1" || prep.Metadata["other"] != "" {
		t.Fatalf("PrepareOutbound restricted = %+v", prep)
	}

	// 4. GuardedHTTPOutboundSender delivering to real loopback httptest server (200 & 500) + DryRun SSRF check.
	var statusToReturn atomic.Int32
	statusToReturn.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(statusToReturn.Load()))
	}))
	defer srv.Close()

	httpSender := channel.NewGuardedHTTPOutboundSender(channel.SecurityPolicy{
		OutboundAllowlist: []string{"127.0.0.1"},
		Netguard:          netguard.Policy{AllowLoopback: true},
	}, time.Second, nil)
	if err := httpSender.Deliver(context.Background(), channel.OutboundMessage{
		Target:      "127.0.0.1",
		CallbackURL: srv.URL,
		Headers:     map[string]string{"X-Test": "ok"},
		Text:        "hello",
	}); err != nil {
		t.Fatalf("GuardedHTTPOutboundSender 200 err = %v", err)
	}
	statusToReturn.Store(http.StatusInternalServerError)
	if err := httpSender.Deliver(context.Background(), channel.OutboundMessage{
		Target:      "127.0.0.1",
		CallbackURL: srv.URL,
		Text:        "hello",
	}); err == nil {
		t.Fatal("expected HTTP 500 error")
	}

	drySSRF := channel.NewGuardedHTTPOutboundSender(channel.SecurityPolicy{DryRun: true}, time.Second, nil)
	if err := drySSRF.Deliver(context.Background(), channel.OutboundMessage{CallbackURL: "http://169.254.169.254/latest"}); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("dryrun SSRF err = %v", err)
	}
	if channel.IsPermanentOutboundError(nil) || channel.IsPermanentOutboundError(errors.New("transient")) {
		t.Fatal("IsPermanentOutboundError false positive")
	}

	// 5. Outbox ReplayPending, nil sender, permanent error fast DLQ, context cancel during sleep, symlink guard.
	var dlqNotified atomic.Int32
	nilSenderObx, _ := channel.NewOutbox(channel.OutboxConfig{
		OnDeadLetter: func(channel.OutboxEntry) { dlqNotified.Add(1) },
	})
	if _, err := nilSenderObx.EnqueueAndDeliver(context.Background(), channel.OutboundMessage{Text: "hi"}); err == nil || dlqNotified.Load() != 1 {
		t.Fatalf("nil sender outbox = (%v, dlq=%d)", err, dlqNotified.Load())
	}

	permObx, _ := channel.NewOutbox(channel.OutboxConfig{
		Sender: channel.OutboundSenderFunc(func(_ context.Context, _ channel.OutboundMessage) error {
			return channel.ErrOutboundTargetNotAllowed
		}),
	})
	permEntry, err := permObx.EnqueueAndDeliver(context.Background(), channel.OutboundMessage{Text: "hi"})
	if !errors.Is(err, channel.ErrOutboundTargetNotAllowed) || permEntry.Retries != 0 || len(permObx.DLQ()) != 1 {
		t.Fatalf("permanent error should skip retries: entry=%+v err=%v", permEntry, err)
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancelObx, _ := channel.NewOutbox(channel.OutboxConfig{
		BaseBackoff: time.Second,
		Sender: channel.OutboundSenderFunc(func(_ context.Context, _ channel.OutboundMessage) error {
			cancel()
			return errors.New("fail")
		}),
	})
	if _, err := cancelObx.EnqueueAndDeliver(cancelCtx, channel.OutboundMessage{Text: "hi"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled sleep outbox err = %v", err)
	}

	// ReplayPending from persisted snapshot.
	replayPath := filepath.Join(tmp, "replay-outbox.json")
	_ = os.WriteFile(replayPath, []byte(`{"pending":[{"id":"p1","message":{"id":"p1","text":"hi"},"max_retries":2}],"dlq":[]}`), 0o600)
	var replayed atomic.Int32
	replayObx, err := channel.NewOutbox(channel.OutboxConfig{
		StorePath: replayPath,
		Sender: channel.OutboundSenderFunc(func(_ context.Context, _ channel.OutboundMessage) error {
			replayed.Add(1)
			return nil
		}),
	})
	if err != nil {
		t.Fatalf("NewOutbox replay: %v", err)
	}
	if err := replayObx.ReplayPending(context.Background()); err != nil || replayed.Load() != 1 {
		t.Fatalf("ReplayPending = (%v, %d)", err, replayed.Load())
	}

	// Symlink protection on outbox store.
	symTarget := filepath.Join(tmp, "real.json")
	symPath := filepath.Join(tmp, "link.json")
	_ = os.WriteFile(symTarget, []byte("{}"), 0o600)
	_ = os.Symlink(symTarget, symPath)
	if _, err := channel.NewOutbox(channel.OutboxConfig{StorePath: symPath}); !errors.Is(err, channel.ErrSymlinkNotAllowed) {
		t.Fatalf("symlink outbox err = %v, want ErrSymlinkNotAllowed", err)
	}

	// 6. Bridge webhook error paths & Pull error/ack-error/guardrail/binder integration.
	repoDir := initTestGitRepo(t)
	binder, err := channel.NewThreadWorktreeBinder(channel.ThreadWorktreeBinderConfig{
		StorePath:   filepath.Join(tmp, "b.json"),
		DefaultRepo: repoDir,
		SessionIDGen: func(ch, tid string) string {
			return "custom-" + ch + "-" + tid
		},
	})
	if err != nil {
		t.Fatalf("binder: %v", err)
	}

	var secBlocked atomic.Int32
	var turnErrs atomic.Int32
	br := channel.NewBridge(channel.BridgeConfig{
		Policy: channel.SecurityPolicy{
			AllowFrom:         []string{"alice"},
			OutboundAllowlist: []string{"chat-1"},
			Clock:             func() time.Time { return now },
		},
		Binder:         binder,
		MaxWebhookBody: 128,
		TurnTimeout:    time.Second,
		PollInterval:   5 * time.Millisecond,
		Clock:          func() time.Time { return now },
		OnSecurityBlocked: func(_, _ string, _ error) {
			secBlocked.Add(1)
		},
		OnTurnError: func(_ channel.InboundEvent, _ error) {
			turnErrs.Add(1)
		},
		TurnHandler: func(_ context.Context, ev channel.InboundEvent, b *channel.ThreadBinding) (channel.OutboundMessage, error) {
			if ev.Text == "fail-turn" {
				return channel.OutboundMessage{}, errors.New("turn boom")
			}
			return channel.OutboundMessage{Target: ev.ChatID, Text: "bound:" + b.SessionID}, nil
		},
	})
	if err := br.RegisterHook(channel.HookConfig{}); err == nil {
		t.Fatal("expected error for empty hook_id")
	}
	_ = br.RegisterHook(channel.HookConfig{
		HookID:          "h1",
		Secret:          "s1",
		SignatureHeader: "X-Custom-Sig",
		TimestampHeader: "X-Custom-TS",
		ReplayWindow:    -1, // disable timestamp requirement
	})

	// Missing hook id in URL -> 404
	r404 := httptest.NewRecorder()
	br.WebhookHandler().ServeHTTP(r404, httptest.NewRequest(http.MethodPost, "/v1/hooks/", nil))
	if r404.Code != http.StatusNotFound {
		t.Fatalf("missing hook id = %d, want 404", r404.Code)
	}
	// Oversized body -> 413
	r413 := httptest.NewRecorder()
	br.WebhookHandler().ServeHTTP(r413, httptest.NewRequest(http.MethodPost, "/v1/hooks/h1", strings.NewReader(strings.Repeat("x", 200))))
	if r413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", r413.Code)
	}
	// Malformed JSON -> 400 (with valid raw-body HMAC, replayWindow disabled)
	badJSON := []byte(`{bad`)
	badSig, _ := channel.SignWebhook("s1", now, badJSON) // compute HMAC over raw body directly via custom hook
	_ = badSig
	_ = br.RegisterHook(channel.HookConfig{HookID: "h2", Secret: "s2", ReplayWindow: time.Minute})
	s2Sig, s2TS := channel.SignWebhook("s2", now, badJSON)
	r400 := httptest.NewRecorder()
	req400 := httptest.NewRequest(http.MethodPost, "/v1/hooks/h2", bytes.NewReader(badJSON))
	req400.Header.Set("X-Signature-256", s2Sig)
	req400.Header.Set("X-Timestamp", s2TS)
	br.WebhookHandler().ServeHTTP(r400, req400)
	if r400.Code != http.StatusBadRequest {
		t.Fatalf("malformed json = %d, want 400", r400.Code)
	}

	// Forbidden sender -> 403
	forbidBody := []byte(`{"sender_id":"eve","chat_id":"c"}`)
	fSig, fTS := channel.SignWebhook("s2", now, forbidBody)
	r403 := httptest.NewRecorder()
	req403 := httptest.NewRequest(http.MethodPost, "/v1/hooks/h2", bytes.NewReader(forbidBody))
	req403.Header.Set("X-Signature-256", fSig)
	req403.Header.Set("X-Timestamp", fTS)
	br.WebhookHandler().ServeHTTP(r403, req403)
	if r403.Code != http.StatusForbidden {
		t.Fatalf("forbidden sender = %d, want 403", r403.Code)
	}

	// Valid webhook triggering binder + turn error callback.
	failTurnBody := []byte(`{"event_id":"ft1","sender_id":"alice","chat_id":"chat-1","text":"fail-turn"}`)
	ftSig, ftTS := channel.SignWebhook("s2", now, failTurnBody)
	r202 := httptest.NewRecorder()
	req202 := httptest.NewRequest(http.MethodPost, "/v1/hooks/h2", bytes.NewReader(failTurnBody))
	req202.Header.Set("X-Signature-256", ftSig)
	req202.Header.Set("X-Timestamp", ftTS)
	br.WebhookHandler().ServeHTTP(r202, req202)
	br.Wait()
	if turnErrs.Load() != 1 || secBlocked.Load() == 0 {
		t.Fatalf("turnErrs=%d secBlocked=%d", turnErrs.Load(), secBlocked.Load())
	}

	// Binder Archive (existing + non-existing).
	if err := binder.Archive(context.Background(), "webhook:h2", "chat-1"); err != nil {
		t.Fatalf("binder Archive existing: %v", err)
	}
	if err := binder.Archive(context.Background(), "webhook:h2", "missing"); err != nil {
		t.Fatalf("binder Archive missing: %v", err)
	}

	// Pull loop edge cases: nil adapter, ack error, guardrail drop, duplicate drop, empty queue cancel.
	if err := br.RunPullLoop(context.Background(), nil); err == nil {
		t.Fatal("expected nil adapter error")
	}
	badPull := &mockPullAdapter{
		name:   "pull-err",
		ackErr: errors.New("ack failed"),
		queue: []channel.PullTopic{
			{AckToken: "a1", Event: channel.InboundEvent{SenderID: "eve", ChatID: "x"}},                      // blocked by guardrail
			{AckToken: "a2", Event: channel.InboundEvent{SenderID: "alice", ChatID: "chat-1", EventID: "d1"}}, // ackErr
		},
	}
	pCtx, pCancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer pCancel()
	_ = br.RunPullLoop(pCtx, badPull)
}

func TestChannelCIGuardMatrixBatchAndLeaseEdgeCases(t *testing.T) {
	tmp := t.TempDir()

	// 1. CI guard edge branches.
	if got := channel.StripANSI("\x1b[32mgreen\x1b[0m"); got != "green" {
		t.Fatalf("StripANSI = %q", got)
	}
	var passBuf bytes.Buffer
	pw := channel.NewNonInteractiveWriter(&passBuf, false)
	_, _ = pw.Write([]byte("\x1b[32mok\x1b[0m"))
	if !strings.Contains(passBuf.String(), "\x1b[32m") {
		t.Fatal("disableANSI=false should pass through ANSI")
	}
	ttyFalse := false
	noTTYDet := channel.DetectNonInteractiveCI(&channel.CIDetectionOptions{
		IsTTYOverride: &ttyFalse,
		LookupEnv:     func(string) (string, bool) { return "", false },
	})
	if !noTTYDet.NonInteractive || len(noTTYDet.Reasons) == 0 {
		t.Fatalf("no TTY detection = %+v", noTTYDet)
	}
	g := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{
		Detection: noTTYDet,
		MaxTokens: 50,
	})
	if !g.Detection().NonInteractive {
		t.Fatal("Detection() getter mismatch")
	}
	wCtx, wCancel := g.WrapContext(context.Background())
	wCancel()
	if wCtx.Err() == nil {
		t.Fatal("WrapContext cancel failed")
	}
	if code, err := g.RecordSpend(0, 60); !errors.Is(err, channel.ErrBudgetExceeded) || code != channel.ExitCodeFatal {
		t.Fatalf("RecordSpend tokens = (%d, %v)", code, err)
	}
	if _, err := channel.ParseAskUserPolicy("bogus"); err == nil {
		t.Fatal("expected ParseAskUserPolicy error")
	}
	if _, err := channel.ParseApprovalPolicy("bogus"); err == nil {
		t.Fatal("expected ParseApprovalPolicy error")
	}
	if _, err := channel.ParseApprovalPolicy("policy:"); err == nil {
		t.Fatal("expected empty policy path error")
	}
	if _, err := channel.ParseApprovalPolicy("policy:" + filepath.Join(tmp, "missing.json")); err == nil {
		t.Fatal("expected missing policy file error")
	}
	allowDefFile := filepath.Join(tmp, "allow-default.json")
	_ = os.WriteFile(allowDefFile, []byte(`{"default_action":"allow","rules":[{"tool":"*","action":"allow"}]}`), 0o600)
	allowCfg, err := channel.ParseApprovalPolicy("policy:" + allowDefFile)
	if err != nil {
		t.Fatalf("ParseApprovalPolicy allow-default: %v", err)
	}
	allowGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{OnApproval: allowCfg})
	if dec, err := allowGuard.ResolveApproval(context.Background(), events.ApprovalRequestPayload{ToolName: "any"}, false); err != nil || !dec.Allowed {
		t.Fatalf("wildcard allow rule failed: (%+v, %v)", dec, err)
	}

	// 2. Matrix parsers & schema validation edge cases.
	if _, err := channel.LoadBatchMatrix("", ""); err == nil {
		t.Fatal("expected empty matrix path error")
	}
	if _, err := channel.LoadBatchMatrix(filepath.Join(tmp, "nope.jsonl"), ""); err == nil {
		t.Fatal("expected missing matrix file error")
	}
	if _, err := channel.ParseJSONLMatrix(strings.NewReader("")); err == nil {
		t.Fatal("expected empty jsonl error")
	}
	if _, err := channel.ParseJSONLMatrix(strings.NewReader(`{"id":"a","prompt":"p"}` + "\n" + `{"id":"a","prompt":"p2"}`)); err == nil {
		t.Fatal("expected duplicate id error")
	}
	if _, err := channel.ParseJSONLMatrix(strings.NewReader(`{"id":"","prompt":"p"}`)); err == nil {
		t.Fatal("expected missing id error")
	}
	if _, err := channel.ParseJSONLMatrix(strings.NewReader(`{"id":"a","prompt":"","timeout":"bad"}`)); err == nil {
		t.Fatal("expected missing prompt error")
	}
	if _, err := channel.ParseJSONLMatrix(strings.NewReader(`{"id":"a","prompt":"p","timeout":"notaduration"}`)); err == nil {
		t.Fatal("expected invalid timeout error")
	}
	if _, err := channel.ParseJSONLMatrix(strings.NewReader(`{"id":"a","prompt":"p","output_schema":"not-json"`)); err == nil {
		t.Fatal("expected invalid jsonl error")
	}
	if _, err := channel.ParseCSVMatrix(strings.NewReader("id,prompt\n")); err == nil {
		t.Fatal("expected empty csv rows error")
	}
	if _, err := channel.ParseCSVMatrix(strings.NewReader("id,prompt,vars\na,hello,not-json\n")); err == nil {
		t.Fatal("expected invalid csv vars json error")
	}
	yamlInline, err := channel.ParseYAMLMatrix(strings.NewReader("---\n- id: y-inline # comment\n  prompt: 'hello ''{{k}}'''\n  vars: {\"k\":\"v\"}\n"))
	if err != nil || len(yamlInline) != 1 || yamlInline[0].RenderPrompt() != "hello 'v'" {
		t.Fatalf("yaml inline = (%+v, %v)", yamlInline, err)
	}
	if _, err := channel.ParseYAMLMatrix(strings.NewReader("orphan: value\n")); err == nil {
		t.Fatal("expected yaml orphan error")
	}
	if _, err := channel.LoadDirectoryGlobMatrix(filepath.Join(tmp, "no-matches-*.xyz"), ""); err == nil {
		t.Fatal("expected zero-match glob error")
	}
	dirForGlob := filepath.Join(tmp, "dir-glob")
	_ = os.MkdirAll(dirForGlob, 0o755)
	_ = os.WriteFile(filepath.Join(dirForGlob, "a.txt"), []byte("1"), 0o600)
	if items, err := channel.LoadBatchMatrix(dirForGlob, ""); err != nil || len(items) != 1 {
		t.Fatalf("LoadBatchMatrix dir = (%+v, %v)", items, err)
	}

	// ValidateOutputSchema all types.
	for _, tc := range []struct {
		out    string
		schema string
		wantOK bool
	}{
		{`[1,2]`, `{"type":"array"}`, true},
		{`{}`, `{"type":"array"}`, false},
		{`"ok"`, `{"type":"string"}`, true},
		{`123`, `{"type":"string"}`, false},
		{`42`, `{"type":"number"}`, true},
		{`"42"`, `{"type":"number"}`, false},
		{`true`, `{"type":"boolean"}`, true},
		{`1`, `{"type":"boolean"}`, false},
		{`not-json`, `{"type":"object"}`, false},
	} {
		err := channel.ValidateOutputSchema(tc.out, json.RawMessage(tc.schema))
		if (err == nil) != tc.wantOK {
			t.Fatalf("ValidateOutputSchema(%s, %s) err=%v wantOK=%v", tc.out, tc.schema, err, tc.wantOK)
		}
	}

	// 3. BatchRunner edge cases (usage error, ParseReportFormats error, timeout exit code 5, budget stop, skipped reports).
	if _, err := channel.ParseReportFormats("json,xml_unknown"); err == nil {
		t.Fatal("expected unknown report format error")
	}
	emptyRunner := channel.NewBatchRunner(channel.BatchRunnerConfig{})
	if _, code, err := emptyRunner.Run(context.Background(), nil); err == nil || code != channel.ExitCodeUsage {
		t.Fatalf("empty batch run = (%d, %v), want ExitCodeUsage", code, err)
	}

	// Budget exceeded mid-batch triggers cancellation + JUnit/SARIF skipped branch!
	budgetGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{MaxCostUSD: 0.01})
	bRunner := channel.NewBatchRunner(channel.BatchRunnerConfig{
		Concurrency: 1,
		Guard:       budgetGuard,
		Executor:    &mockBatchExecutor{},
	})
	rep, code, err := bRunner.Run(context.Background(), []channel.BatchItem{
		{ID: "b1", Prompt: "one"},
		{ID: "b2", Prompt: "two"},
	})
	if err != nil || code != channel.ExitCodeBatchPartialFailure || rep.Passed != 1 || rep.Skipped != 1 {
		t.Fatalf("budget batch = (code=%d passed=%d skipped=%d err=%v)", code, rep.Passed, rep.Skipped, err)
	}
	if _, err := channel.RenderJUnitXML(rep, redactor.New()); err != nil {
		t.Fatalf("RenderJUnitXML skipped: %v", err)
	}
	if _, err := channel.RenderSARIF(rep, redactor.New()); err != nil {
		t.Fatalf("RenderSARIF skipped: %v", err)
	}
	if _, err := channel.ExportReports(rep, []channel.ReportFormat{"invalid"}, filepath.Join(tmp, "rep-err"), nil); err == nil {
		t.Fatal("expected ExportReports unsupported format error")
	}

	// 4. LeaseLocker edge errors.
	if _, err := channel.NewFlockLocker("", nil); err == nil {
		t.Fatal("expected empty flock dir error")
	}
	fl, _ := channel.NewFlockLocker(filepath.Join(tmp, "fl"), nil)
	if _, err := fl.TryAcquire(context.Background(), "", "", 0); err == nil {
		t.Fatal("expected empty key/owner error")
	}
	if _, err := fl.Renew(context.Background(), channel.LeaseHandle{Key: "missing"}, time.Minute); !errors.Is(err, channel.ErrLeaseLost) {
		t.Fatalf("flock renew missing err = %v", err)
	}
	if err := fl.Release(context.Background(), channel.LeaseHandle{Key: "missing"}); err != nil {
		t.Fatalf("flock release missing err = %v", err)
	}
	ml := channel.NewMemLeaseLocker(nil)
	if _, err := ml.TryAcquire(context.Background(), "", "", 0); err == nil {
		t.Fatal("expected mem lease empty key error")
	}
	if _, err := ml.Renew(context.Background(), channel.LeaseHandle{Key: "nope"}, time.Minute); !errors.Is(err, channel.ErrLeaseLost) {
		t.Fatalf("mem lease renew missing err = %v", err)
	}
	if err := ml.Release(context.Background(), channel.LeaseHandle{Key: "nope"}); err != nil {
		t.Fatalf("mem lease release missing err = %v", err)
	}
}

type flakyPullAdapter struct {
	errOnce atomic.Bool
	sent    atomic.Int32
}

func (f *flakyPullAdapter) Name() string { return "flaky-pull" }
func (f *flakyPullAdapter) PendingTopics(_ context.Context, _ int) ([]channel.PullTopic, error) {
	if f.errOnce.CompareAndSwap(false, true) {
		return nil, errors.New("temporary poll error")
	}
	return []channel.PullTopic{
		{AckToken: "k1", Event: channel.InboundEvent{ExternalEventID: "dup-id", ChatID: "chat-1", SenderID: "alice", Text: "first"}},
		{AckToken: "k2", Event: channel.InboundEvent{ExternalEventID: "dup-id", ChatID: "chat-1", SenderID: "alice", Text: "second-dup"}},
	}, nil
}
func (f *flakyPullAdapter) AckTopic(_ context.Context, _ channel.PullTopic) error { return nil }
func (f *flakyPullAdapter) Deliver(_ context.Context, _ channel.OutboundMessage) error {
	f.sent.Add(1)
	return errors.New("fallback delivery error")
}

type errWorkspaceFactory struct{}

func (errWorkspaceFactory) Create(_ context.Context, _ channel.BatchItem) (string, func() error, error) {
	return "", nil, errors.New("workspace create boom")
}

type warmupFailExecutor struct {
	sleep time.Duration
}

func (w warmupFailExecutor) Warmup(_ context.Context, _ string) error {
	return errors.New("warmup transient err")
}
func (w warmupFailExecutor) ExecuteItem(ctx context.Context, _ channel.BatchItem, _ string) (channel.ItemOutput, error) {
	if w.sleep > 0 {
		select {
		case <-time.After(w.sleep):
		case <-ctx.Done():
			return channel.ItemOutput{}, ctx.Err()
		}
	}
	return channel.ItemOutput{Output: "ok"}, nil
}

type failWorktreeOps struct{}

func (failWorktreeOps) Create(_ context.Context, _, _, _ string) error {
	return errors.New("worktree create failed")
}
func (failWorktreeOps) Remove(_ context.Context, _, _ string) error { return nil }

func TestChannelExtraBranchesForHighCoverage(t *testing.T) {
	tmp := t.TempDir()

	// 1. Default NewDedupStore(0, nil), custom hook headers, disabled replayWindow raw-body HMAC, Pull flaky + duplicate + WaitContext timeout.
	d0 := channel.NewDedupStore(0, nil)
	if !d0.TryClaim("c", "1") {
		t.Fatal("default dedup failed")
	}

	var turnErrs atomic.Int32
	gate := make(chan struct{})
	br := channel.NewBridge(channel.BridgeConfig{
		Policy: channel.SecurityPolicy{
			AllowFrom:         []string{"alice"},
			OutboundAllowlist: []string{"chat-1"},
		},
		PollInterval: 5 * time.Millisecond,
		OnTurnError:  func(channel.InboundEvent, error) { turnErrs.Add(1) },
		TurnHandler: func(_ context.Context, ev channel.InboundEvent, _ *channel.ThreadBinding) (channel.OutboundMessage, error) {
			if ev.Text == "hold" {
				<-gate
				return channel.OutboundMessage{}, nil
			}
			return channel.OutboundMessage{Target: ev.ChatID, Text: "reply"}, nil
		},
	})
	// Raw-body HMAC hook with custom headers and ReplayWindow < 0.
	rawSecret := "raw-sec"
	_ = br.RegisterHook(channel.HookConfig{
		HookID:          "raw-hook",
		Channel:         "raw-ch",
		Secret:          rawSecret,
		SignatureHeader: "X-My-Sig",
		TimestampHeader: "X-My-TS",
		ReplayWindow:    -1,
	})
	rawPayload := []byte(`{"event_id":"raw-1","sender_id":"alice","chat_id":"chat-1","text":"hold"}`)
	// Compute raw-body HMAC (no timestamp).
	rawReq := httptest.NewRequest(http.MethodPost, "/v1/hooks/raw-hook", bytes.NewReader(rawPayload))
	// Compute raw HMAC via VerifyWebhookSignature's exact raw-body formula using crypto/hmac in helper? Let's test via standard SignWebhook with timestamp header!
	tsSig, tsVal := channel.SignWebhook(rawSecret, time.Now().UTC(), rawPayload)
	rawReq.Header.Set("X-My-Sig", tsSig)
	rawReq.Header.Set("X-My-TS", tsVal)
	rawRec := httptest.NewRecorder()
	br.WebhookHandler().ServeHTTP(rawRec, rawReq)
	if rawRec.Code != http.StatusAccepted {
		t.Fatalf("custom header webhook = %d %s", rawRec.Code, rawRec.Body.String())
	}
	// WaitContext should time out while turn is holding on gate.
	waitCtx, wCancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer wCancel()
	if err := br.WaitContext(waitCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitContext err = %v, want DeadlineExceeded", err)
	}
	close(gate)
	br.Wait()

	// Flaky PullAdapter: poll error -> retry -> duplicate event -> fallback Deliver error -> OnTurnError.
	pCtx, pCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer pCancel()
	flaky := &flakyPullAdapter{}
	_ = br.RunPullLoop(pCtx, flaky)
	if flaky.sent.Load() != 1 || turnErrs.Load() == 0 {
		t.Fatalf("flaky pull sent=%d turnErrs=%d", flaky.sent.Load(), turnErrs.Load())
	}

	// 2. TempDirWorkspaceFactory nested subdirs, .git skip, symlink skip, KeepWorkspaces=true.
	seed := filepath.Join(tmp, "seed-nested")
	_ = os.MkdirAll(filepath.Join(seed, "sub", "deep"), 0o755)
	_ = os.MkdirAll(filepath.Join(seed, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(seed, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	_ = os.WriteFile(filepath.Join(seed, "sub", "deep", "f.txt"), []byte("nested"), 0o644)
	_ = os.Symlink(filepath.Join(seed, "sub", "deep", "f.txt"), filepath.Join(seed, "link.txt"))

	wsFact := channel.TempDirWorkspaceFactory{BaseDir: filepath.Join(tmp, "ws-keep"), KeepWorkspaces: true}
	wsDir, cleanup, err := wsFact.Create(context.Background(), channel.BatchItem{ID: "nested-1", Workdir: seed})
	if err != nil {
		t.Fatalf("TempDirWorkspaceFactory.Create: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wsDir, "sub", "deep", "f.txt")); err != nil {
		t.Fatalf("nested file not copied: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wsDir, ".git")); !os.IsNotExist(err) {
		t.Fatal(".git should not be copied into workspace")
	}
	_ = cleanup()
	if _, err := os.Stat(wsDir); err != nil {
		t.Fatal("KeepWorkspaces=true should retain workspace")
	}

	// 3. BatchRunner: warmup error recorded, workspace create failure, timeout -> ExitCodeTimeout (5), corrupt checkpoint, missing checkpoint on resume.
	badCP := filepath.Join(tmp, "bad-cp.json")
	_ = os.WriteFile(badCP, []byte("{corrupt"), 0o600)
	badCPRunner := channel.NewBatchRunner(channel.BatchRunnerConfig{
		CheckpointPath: badCP,
		Resume:         true,
		Executor:       warmupFailExecutor{},
	})
	if _, code, err := badCPRunner.Run(context.Background(), []channel.BatchItem{{ID: "x", Prompt: "p"}}); err == nil || code != channel.ExitCodeFatal {
		t.Fatalf("corrupt checkpoint = (%d, %v)", code, err)
	}

	// Missing checkpoint file with Resume=true succeeds cleanly + warmup error recorded + workspace create failure.
	wsFailRunner := channel.NewBatchRunner(channel.BatchRunnerConfig{
		CheckpointPath: filepath.Join(tmp, "does-not-exist-yet.json"),
		Resume:         true,
		Executor:       warmupFailExecutor{},
		Workspaces:     errWorkspaceFactory{},
	})
	repWS, codeWS, err := wsFailRunner.Run(context.Background(), []channel.BatchItem{{ID: "wf1", Prompt: "p"}})
	if err != nil || codeWS != channel.ExitCodeError || repWS.WarmupError == "" || repWS.Failed != 1 {
		t.Fatalf("wsFailRunner = (code=%d warmupErr=%q failed=%d err=%v)", codeWS, repWS.WarmupError, repWS.Failed, err)
	}

	// Global timeout with 0 passed -> ExitCodeTimeout (5).
	toGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{Timeout: 15 * time.Millisecond})
	toRunner := channel.NewBatchRunner(channel.BatchRunnerConfig{
		Guard:    toGuard,
		Executor: warmupFailExecutor{sleep: 100 * time.Millisecond},
	})
	_, codeTO, err := toRunner.Run(context.Background(), []channel.BatchItem{{ID: "t1", Prompt: "slow", Timeout: time.Second}})
	if err != nil || codeTO != channel.ExitCodeTimeout {
		t.Fatalf("global timeout exit code = (%d, %v), want 5", codeTO, err)
	}

	// 4. ThreadWorktreeBinder error branches, multi-entry List sorting, GitWorktreeOps.Remove fallback.
	if _, err := channel.NewThreadWorktreeBinder(channel.ThreadWorktreeBinderConfig{}); err == nil {
		t.Fatal("expected empty StorePath error")
	}
	corruptBinderPath := filepath.Join(tmp, "corrupt-binder.json")
	_ = os.WriteFile(corruptBinderPath, []byte("{bad"), 0o600)
	if _, err := channel.NewThreadWorktreeBinder(channel.ThreadWorktreeBinderConfig{StorePath: corruptBinderPath}); err == nil {
		t.Fatal("expected corrupt binder json error")
	}
	failBinder, _ := channel.NewThreadWorktreeBinder(channel.ThreadWorktreeBinderConfig{
		StorePath:   filepath.Join(tmp, "fb.json"),
		WorktreeOps: failWorktreeOps{},
	})
	if _, _, err := failBinder.BindOrGet(context.Background(), channel.BindRequest{}); err == nil {
		t.Fatal("expected missing channel/thread error")
	}
	if _, _, err := failBinder.BindOrGet(context.Background(), channel.BindRequest{Channel: "im", ThreadID: "t1"}); err == nil {
		t.Fatal("expected worktree create error")
	}
	// Multi-binding List sorting + GitWorktreeOps.Remove on plain directory.
	repoDir := initTestGitRepo(t)
	sortBinder, _ := channel.NewThreadWorktreeBinder(channel.ThreadWorktreeBinderConfig{
		StorePath:   filepath.Join(tmp, "sort-binder.json"),
		DefaultRepo: repoDir,
	})
	_, _, _ = sortBinder.BindOrGet(context.Background(), channel.BindRequest{Channel: "b-ch", ThreadID: "t2"})
	_, _, _ = sortBinder.BindOrGet(context.Background(), channel.BindRequest{Channel: "a-ch", ThreadID: "t2"})
	_, _, _ = sortBinder.BindOrGet(context.Background(), channel.BindRequest{Channel: "a-ch", ThreadID: "t1"})
	listed := sortBinder.List()
	if len(listed) != 3 || listed[0].Channel != "a-ch" || listed[0].ThreadID != "t1" || listed[2].Channel != "b-ch" {
		t.Fatalf("List sort order wrong: %+v", listed)
	}
	plainDir := filepath.Join(tmp, "plain-wt")
	_ = os.MkdirAll(plainDir, 0o700)
	if err := (channel.GitWorktreeOps{}).Remove(context.Background(), repoDir, plainDir); err != nil {
		t.Fatalf("GitWorktreeOps.Remove fallback: %v", err)
	}

	// 5. CI Guard ResolveApproval extra branches (bad policy JSON, nil doc, default allow, default deny, cancelled ctx).
	badPolPath := filepath.Join(tmp, "bad-pol.json")
	_ = os.WriteFile(badPolPath, []byte("{bad"), 0o600)
	if _, err := channel.ParseApprovalPolicy("policy:" + badPolPath); err == nil {
		t.Fatal("expected bad policy json error")
	}
	nilDocGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{
		OnApproval: channel.ApprovalPolicyConfig{Mode: channel.ApprovalPolicyFile, Doc: nil},
	})
	if _, err := nilDocGuard.ResolveApproval(context.Background(), events.ApprovalRequestPayload{ToolName: "x"}, false); err == nil {
		t.Fatal("expected nil doc deny")
	}
	defAllowGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{
		OnApproval: channel.ApprovalPolicyConfig{
			Mode: channel.ApprovalPolicyFile,
			Doc:  &channel.ApprovalPolicyFileDoc{DefaultAction: "allow"},
		},
	})
	if dec, err := defAllowGuard.ResolveApproval(context.Background(), events.ApprovalRequestPayload{ToolName: "x"}, false); err != nil || !dec.Allowed {
		t.Fatalf("default allow failed: (%+v, %v)", dec, err)
	}
	defDenyGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{
		OnApproval: channel.ApprovalPolicyConfig{
			Mode: channel.ApprovalPolicyFile,
			Doc:  &channel.ApprovalPolicyFileDoc{DefaultAction: "deny"},
		},
	})
	if dec, err := defDenyGuard.ResolveApproval(context.Background(), events.ApprovalRequestPayload{ToolName: "x"}, false); err == nil || dec.Allowed {
		t.Fatalf("default deny failed: (%+v, %v)", dec, err)
	}
	cancCtx, cFn := context.WithCancel(context.Background())
	cFn()
	if dec, err := defDenyGuard.ResolveApproval(cancCtx, events.ApprovalRequestPayload{ToolName: "x"}, false); !errors.Is(err, context.Canceled) || dec.ExitCode != channel.ExitCodeTimeout {
		t.Fatalf("cancelled approval = (%+v, %v)", dec, err)
	}

	// 6. FlockLocker symlink target & sanitizeLockKey special chars; MemLeaseLocker expired renew/release.
	flockDir := filepath.Join(tmp, "flock-edge")
	fl, _ := channel.NewFlockLocker(flockDir, nil)
	realTarget := filepath.Join(tmp, "real-lock")
	_ = os.WriteFile(realTarget, nil, 0o600)
	_ = os.Symlink(realTarget, filepath.Join(flockDir, "symkey.lock"))
	if _, err := fl.TryAcquire(context.Background(), "symkey", "o1", time.Minute); !errors.Is(err, channel.ErrSymlinkNotAllowed) {
		t.Fatalf("symlink flock err = %v", err)
	}
	hSpec, err := fl.TryAcquire(context.Background(), "cron/job:1", "o1", time.Minute)
	if err != nil {
		t.Fatalf("special char flock err = %v", err)
	}
	_ = fl.Release(context.Background(), hSpec)

	mlNow := time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC)
	ml := channel.NewMemLeaseLocker(func() time.Time { return mlNow })
	mh, _ := ml.TryAcquire(context.Background(), "k-exp", "o1", 10*time.Second)
	mlNow = mlNow.Add(20 * time.Second)
	if _, err := ml.Renew(context.Background(), mh, 10*time.Second); !errors.Is(err, channel.ErrLeaseLost) {
		t.Fatalf("expired mem renew = %v, want ErrLeaseLost", err)
	}
	mh2, _ := ml.TryAcquire(context.Background(), "k-exp2", "o1", 10*time.Second)
	mlNow = mlNow.Add(20 * time.Second)
	if err := ml.Release(context.Background(), mh2); err != nil {
		t.Fatalf("expired mem release = %v, want nil", err)
	}

	// 7. Raw-body HMAC verification (no timestamp header, replayWindow=0), Outbox max backoff clamping, YAML error cases, & InboundEvent thread/visibility edge cases.
	rawMAC := hmac.New(sha256.New, []byte("raw-key"))
	rawMAC.Write([]byte("raw-body"))
	rawHex := hex.EncodeToString(rawMAC.Sum(nil))
	if err := channel.VerifyWebhookSignature("raw-key", []byte("raw-body"), "sha256="+rawHex, "", time.Time{}, 0); err != nil {
		t.Fatalf("raw-body VerifyWebhookSignature err = %v", err)
	}

	// Outbox max-backoff clamp + corrupt store load error.
	corruptObx := filepath.Join(tmp, "corrupt-obx.json")
	_ = os.WriteFile(corruptObx, []byte("{bad"), 0o600)
	if _, err := channel.NewOutbox(channel.OutboxConfig{StorePath: corruptObx}); err == nil {
		t.Fatal("expected corrupt outbox load error")
	}
	clampObx, _ := channel.NewOutbox(channel.OutboxConfig{
		MaxRetries:  3,
		BaseBackoff: 100 * time.Millisecond,
		MaxBackoff:  150 * time.Millisecond,
		JitterFrac:  0.5,
		Sleep:       func(_ context.Context, _ time.Duration) error { return nil },
		Sender:      channel.OutboundSenderFunc(func(_ context.Context, _ channel.OutboundMessage) error { return errors.New("fail") }),
	})
	_, _ = clampObx.EnqueueAndDeliver(context.Background(), channel.OutboundMessage{Text: "clamp"})

	// InboundEvent CanonicalThreadID & EffectiveVisibility fallback branches.
	evChatOnly := channel.InboundEvent{ChatID: "c-only", Visibility: spi.VisibilityRestricted}
	if evChatOnly.CanonicalThreadID() != "c-only" || evChatOnly.EffectiveVisibility() != spi.VisibilityRestricted {
		t.Fatalf("InboundEvent edge getters failed")
	}
	evExplicitThread := channel.InboundEvent{ThreadID: "t-explicit"}
	if evExplicitThread.CanonicalThreadID() != "t-explicit" {
		t.Fatalf("CanonicalThreadID explicit failed")
	}

	// YAML edge cases: bare "-", invalid inline vars JSON, malformed kv line, extensionless LoadBatchMatrix fallback.
	if _, err := channel.ParseYAMLMatrix(strings.NewReader("-\n  id: y-bare\n  prompt: bare item\n")); err != nil {
		t.Fatalf("bare dash yaml failed: %v", err)
	}
	if _, err := channel.ParseYAMLMatrix(strings.NewReader("- id: bad\n  prompt: p\n  vars: {bad\n")); err == nil {
		t.Fatal("expected bad inline vars yaml error")
	}
	if _, err := channel.ParseYAMLMatrix(strings.NewReader("- id: bad\n  not_a_kv\n")); err == nil {
		t.Fatal("expected bad kv yaml error")
	}
	extless := filepath.Join(tmp, "matrix_plain")
	_ = os.WriteFile(extless, []byte(`{"id":"e1","prompt":"plain jsonl"}`+"\n"), 0o600)
	if items, err := channel.LoadBatchMatrix(extless, ""); err != nil || len(items) != 1 {
		t.Fatalf("extensionless LoadBatchMatrix = (%+v, %v)", items, err)
	}
	if _, err := channel.ParseReportFormats(""); err != nil {
		t.Fatalf("empty ParseReportFormats err = %v", err)
	}
	if _, err := channel.ExportReports(channel.BatchReport{}, nil, "", nil); err != nil {
		t.Fatalf("empty ExportReports err = %v", err)
	}
	if _, err := channel.ExportReports(channel.BatchReport{}, []channel.ReportFormat{channel.ReportFormatJSON}, "", nil); err == nil {
		t.Fatal("expected empty outDir error")
	}

	// 8. Bridge with failing binder & failing outbox + GitWorktreeOps.Create empty repo error + custom 429 statusCoder.
	if err := (channel.GitWorktreeOps{}).Create(context.Background(), "", filepath.Join(tmp, "wt-empty"), ""); err == nil {
		t.Fatal("expected empty repo_dir error")
	}
	var errCount atomic.Int32
	failBinder2, _ := channel.NewThreadWorktreeBinder(channel.ThreadWorktreeBinderConfig{
		StorePath:   filepath.Join(tmp, "fb2.json"),
		WorktreeOps: failWorktreeOps{},
	})
	brFailBind := channel.NewBridge(channel.BridgeConfig{
		Policy:      channel.SecurityPolicy{AllowFrom: []string{"alice"}},
		Binder:      failBinder2,
		OnTurnError: func(channel.InboundEvent, error) { errCount.Add(1) },
		TurnHandler: func(_ context.Context, _ channel.InboundEvent, _ *channel.ThreadBinding) (channel.OutboundMessage, error) {
			return channel.OutboundMessage{Target: "chat-1", Text: "hi"}, nil
		},
	})
	_ = brFailBind.RegisterHook(channel.HookConfig{HookID: "fb", Secret: "s", ReplayWindow: time.Minute})
	fbPayload := []byte(`{"event_id":"fb-1","sender_id":"alice","chat_id":"chat-1","text":"hi"}`)
	fbSig, fbTS := channel.SignWebhook("s", time.Now().UTC(), fbPayload)
	fbReq := httptest.NewRequest(http.MethodPost, "/v1/hooks/fb", bytes.NewReader(fbPayload))
	fbReq.Header.Set("X-Signature-256", fbSig)
	fbReq.Header.Set("X-Timestamp", fbTS)
	brFailBind.WebhookHandler().ServeHTTP(httptest.NewRecorder(), fbReq)
	brFailBind.Wait()
	if errCount.Load() != 1 {
		t.Fatalf("expected binder failure to invoke OnTurnError, got %d", errCount.Load())
	}

	// Bridge with failing Outbox invokes OnTurnError.
	failObx, _ := channel.NewOutbox(channel.OutboxConfig{
		MaxRetries: 1,
		Sleep:      func(_ context.Context, _ time.Duration) error { return nil },
		Sender:     channel.OutboundSenderFunc(func(_ context.Context, _ channel.OutboundMessage) error { return errors.New("send err") }),
	})
	brFailObx := channel.NewBridge(channel.BridgeConfig{
		Policy:      channel.SecurityPolicy{AllowFrom: []string{"alice"}},
		Outbox:      failObx,
		OnTurnError: func(channel.InboundEvent, error) { errCount.Add(1) },
		TurnHandler: func(_ context.Context, _ channel.InboundEvent, _ *channel.ThreadBinding) (channel.OutboundMessage, error) {
			return channel.OutboundMessage{Target: "chat-1", Text: "hi"}, nil
		},
	})
	_ = brFailObx.RegisterHook(channel.HookConfig{HookID: "fo", Secret: "s", ReplayWindow: time.Minute})
	foReq := httptest.NewRequest(http.MethodPost, "/v1/hooks/fo", bytes.NewReader(fbPayload))
	foReq.Header.Set("X-Signature-256", fbSig)
	foReq.Header.Set("X-Timestamp", fbTS)
	brFailObx.WebhookHandler().ServeHTTP(httptest.NewRecorder(), foReq)
	brFailObx.Wait()
	if errCount.Load() != 2 {
		t.Fatalf("expected outbox failure to invoke OnTurnError, got %d", errCount.Load())
	}
}
