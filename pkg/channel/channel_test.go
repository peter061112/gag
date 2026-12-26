package channel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/channel"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

func synthTestSecret() string {
	return "sk-proj-" + "SynthChan01" + "23456789Ab" + "CdEfGhIj"
}

// --- Mock PullAdapter ---

type mockPullAdapter struct {
	name   string
	mu     sync.Mutex
	queue  []channel.PullTopic
	acked  []string
	sent   []channel.OutboundMessage
	ackErr error
}

func (m *mockPullAdapter) Name() string { return m.name }

func (m *mockPullAdapter) PendingTopics(_ context.Context, limit int) ([]channel.PullTopic, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.queue) == 0 {
		return nil, nil
	}
	if limit > len(m.queue) {
		limit = len(m.queue)
	}
	batch := append([]channel.PullTopic(nil), m.queue[:limit]...)
	m.queue = m.queue[limit:]
	return batch, nil
}

func (m *mockPullAdapter) AckTopic(_ context.Context, topic channel.PullTopic) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ackErr != nil {
		return m.ackErr
	}
	m.acked = append(m.acked, topic.AckToken)
	return nil
}

func (m *mockPullAdapter) Deliver(_ context.Context, msg channel.OutboundMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

func (m *mockPullAdapter) AckCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.acked)
}

// TC-GAG-BATCH-001 (G-01): Pull backpressure, Webhook HMAC/idempotency/202 WithoutCancel, Outbox 5x backoff -> DLQ, DryRun & Allowlist fences.
func TestChannelPullWebhookIdempotencyOutboxAndFence(t *testing.T) {
	tmp := t.TempDir()
	baseNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return baseNow }

	// 1. Pull Adapter 3-phase state machine with max_concurrency=2 backpressure.
	t.Run("PullBackpressureAndAckTurn", func(t *testing.T) {
		adapter := &mockPullAdapter{name: "queue-im"}
		for i := 0; i < 6; i++ {
			adapter.queue = append(adapter.queue, channel.PullTopic{
				AckToken: fmt.Sprintf("ack-%d", i),
				Event: channel.InboundEvent{
					Channel:         "queue-im",
					ExternalEventID: fmt.Sprintf("pull-ev-%d", i),
					ChatID:          "chat-team",
					SenderID:        "alice",
					SenderType:      "user",
					Text:            fmt.Sprintf("hello %d", i),
				},
			})
		}

		var turnsCompleted atomic.Int64
		var activeTurns atomic.Int64
		var maxObserved atomic.Int64

		pullCtx, cancelPull := context.WithCancel(context.Background())
		defer cancelPull()

		bridge := channel.NewBridge(channel.BridgeConfig{
			Policy: channel.SecurityPolicy{
				AllowFrom:         []string{"alice"},
				OutboundAllowlist: []string{"chat-team"},
				Clock:             clock,
			},
			MaxConcurrency: 2,
			PollInterval:   5 * time.Millisecond,
			Clock:          clock,
			TurnHandler: func(_ context.Context, ev channel.InboundEvent, _ *channel.ThreadBinding) (channel.OutboundMessage, error) {
				cur := activeTurns.Add(1)
				for {
					prev := maxObserved.Load()
					if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
				activeTurns.Add(-1)
				if turnsCompleted.Add(1) == 6 {
					cancelPull()
				}
				return channel.OutboundMessage{
					Channel: ev.Channel,
					Target:  ev.ChatID,
					Text:    "ack:" + ev.Text,
				}, nil
			},
		})

		err := bridge.RunPullLoop(pullCtx, adapter)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunPullLoop err = %v, want context.Canceled", err)
		}
		if turnsCompleted.Load() != 6 {
			t.Fatalf("turnsCompleted = %d, want 6", turnsCompleted.Load())
		}
		if adapter.AckCount() != 6 {
			t.Fatalf("AckCount = %d, want 6", adapter.AckCount())
		}
		if peak := bridge.PeakPullConcurrency(); peak > 2 || peak == 0 {
			t.Fatalf("PeakPullConcurrency = %d, want in [1, 2]", peak)
		}
		if maxObserved.Load() > 2 {
			t.Fatalf("maxObserved = %d, exceeds max_concurrency=2", maxObserved.Load())
		}
		if bridge.ActivePullConcurrency() != 0 {
			t.Fatalf("ActivePullConcurrency = %d, want 0", bridge.ActivePullConcurrency())
		}
	})

	// 2. Inbound Webhook: HMAC-SHA256 constant-time verify, replay window, atomic dedup, immediate 202 + context.WithoutCancel.
	t.Run("WebhookHMACDedupAnd202WithoutCancel", func(t *testing.T) {
		var turnCalls atomic.Int64
		turnFinished := make(chan string, 4)

		reg := telemetry.NewRegistry()
		metrics, err := telemetry.NewStandardMetrics(reg)
		if err != nil {
			t.Fatalf("NewStandardMetrics: %v", err)
		}
		auditSink := audit.NewMemSink()

		bridge := channel.NewBridge(channel.BridgeConfig{
			Policy: channel.SecurityPolicy{
				AllowFrom:         []string{"alice"},
				OutboundAllowlist: []string{"chat-team"},
				Clock:             clock,
			},
			AuditSink: auditSink,
			Metrics:   metrics,
			Clock:     clock,
			TurnHandler: func(ctx context.Context, ev channel.InboundEvent, _ *channel.ThreadBinding) (channel.OutboundMessage, error) {
				turnCalls.Add(1)
				// Deliberately outlive short HTTP request context (10ms client cancel vs 60ms turn).
				select {
				case <-time.After(60 * time.Millisecond):
				case <-ctx.Done():
					t.Errorf("background turn context was unexpectedly cancelled: %v", ctx.Err())
					return channel.OutboundMessage{}, ctx.Err()
				}
				turnFinished <- ev.CanonicalEventID()
				return channel.OutboundMessage{}, nil
			},
		})

		hookSecret := "wh-test-key-" + "alpha-beta"
		if err := bridge.RegisterHook(channel.HookConfig{
			HookID:       "im-hook",
			Channel:      "im",
			Secret:       hookSecret,
			ReplayWindow: 5 * time.Minute,
		}); err != nil {
			t.Fatalf("RegisterHook: %v", err)
		}

		mux := http.NewServeMux()
		mux.Handle("/v1/hooks/", bridge.WebhookHandler())

		payload := []byte(`{"event_id":"ev-100","chat_id":"chat-team","sender_id":"alice","sender_type":"user","text":"run checks"}`)
		sig, ts := channel.SignWebhook(hookSecret, baseNow, payload)

		// Invalid signature -> 401
		badReq := httptest.NewRequest(http.MethodPost, "/v1/hooks/im-hook", bytes.NewReader(payload))
		badReq.Header.Set("X-Signature-256", "sha256="+strings.Repeat("0", 64))
		badReq.Header.Set("X-Timestamp", ts)
		badRec := httptest.NewRecorder()
		mux.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusUnauthorized {
			t.Fatalf("bad signature status = %d, want 401", badRec.Code)
		}

		// Expired timestamp outside replay window -> 401
		oldSig, oldTS := channel.SignWebhook(hookSecret, baseNow.Add(-10*time.Minute), payload)
		staleReq := httptest.NewRequest(http.MethodPost, "/v1/hooks/im-hook", bytes.NewReader(payload))
		staleReq.Header.Set("X-Signature-256", oldSig)
		staleReq.Header.Set("X-Timestamp", oldTS)
		staleRec := httptest.NewRecorder()
		mux.ServeHTTP(staleRec, staleReq)
		if staleRec.Code != http.StatusUnauthorized {
			t.Fatalf("stale timestamp status = %d, want 401", staleRec.Code)
		}

		// Unknown hook -> 404; wrong method -> 405
		missRec := httptest.NewRecorder()
		mux.ServeHTTP(missRec, httptest.NewRequest(http.MethodPost, "/v1/hooks/does-not-exist", bytes.NewReader(payload)))
		if missRec.Code != http.StatusNotFound {
			t.Fatalf("unknown hook status = %d, want 404", missRec.Code)
		}
		getRec := httptest.NewRecorder()
		mux.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/v1/hooks/im-hook", nil))
		if getRec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET webhook status = %d, want 405", getRec.Code)
		}

		// Valid webhook with short client-side context that is cancelled immediately after HTTP 202.
		reqCtx, cancelReq := context.WithCancel(context.Background())
		validReq := httptest.NewRequest(http.MethodPost, "/v1/hooks/im-hook", bytes.NewReader(payload)).WithContext(reqCtx)
		validReq.Header.Set("X-Signature-256", sig)
		validReq.Header.Set("X-Timestamp", ts)
		validReq.Header.Set("Idempotency-Key", "idem-100")

		start := time.Now()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, validReq)
		elapsed := time.Since(start)
		// Immediately cancel inbound HTTP request context to simulate a strict 2s/6s platform callback timeout.
		cancelReq()

		if rec.Code != http.StatusAccepted {
			t.Fatalf("valid webhook status = %d, want 202 (body=%s)", rec.Code, rec.Body.String())
		}
		if elapsed > 40*time.Millisecond {
			t.Fatalf("webhook 202 took %v, expected immediate async return", elapsed)
		}

		// Duplicate replay with same Idempotency-Key -> 202 duplicate=true and ZERO second turn.
		dupReq := httptest.NewRequest(http.MethodPost, "/v1/hooks/im-hook", bytes.NewReader(payload))
		dupReq.Header.Set("X-Signature-256", sig)
		dupReq.Header.Set("X-Timestamp", ts)
		dupReq.Header.Set("Idempotency-Key", "idem-100")
		dupRec := httptest.NewRecorder()
		mux.ServeHTTP(dupRec, dupReq)
		if dupRec.Code != http.StatusAccepted || !strings.Contains(dupRec.Body.String(), `"duplicate":true`) {
			t.Fatalf("duplicate replay response = %d %s", dupRec.Code, dupRec.Body.String())
		}

		// Wait for detached turn to complete cleanly under context.WithoutCancel.
		select {
		case gotID := <-turnFinished:
			if gotID != "idem-100" {
				t.Fatalf("finished event_id = %q, want idem-100", gotID)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for detached background turn")
		}
		bridge.Wait()

		if turnCalls.Load() != 1 {
			t.Fatalf("turnCalls = %d, want 1 (idempotency violated)", turnCalls.Load())
		}
		if len(auditSink.Events()) < 2 {
			t.Fatalf("expected security block audit events, got %d", len(auditSink.Events()))
		}
	})

	// 3. Reliable Outbox: 5 exponential backoff retries -> persistent 0600 DLQ surviving restart.
	t.Run("OutboxFiveRetriesExponentialBackoffAndDLQ", func(t *testing.T) {
		storePath := filepath.Join(tmp, "outbox.json")
		var attempts atomic.Int32
		var sleeps []time.Duration

		obx, err := channel.NewOutbox(channel.OutboxConfig{
			StorePath:   storePath,
			MaxRetries:  5,
			BaseBackoff: 10 * time.Millisecond,
			MaxBackoff:  1 * time.Second,
			JitterFrac:  0.1,
			Clock:       clock,
			Sleep: func(_ context.Context, d time.Duration) error {
				sleeps = append(sleeps, d)
				return nil
			},
			Sender: channel.OutboundSenderFunc(func(_ context.Context, _ channel.OutboundMessage) error {
				attempts.Add(1)
				return errors.New("upstream 503 temporary error")
			}),
		})
		if err != nil {
			t.Fatalf("NewOutbox: %v", err)
		}

		entry, err := obx.EnqueueAndDeliver(context.Background(), channel.OutboundMessage{
			Channel: "im",
			Target:  "chat-team",
			Text:    "deploy status with secret " + synthTestSecret(),
		})
		if err == nil {
			t.Fatal("expected delivery exhaustion error")
		}
		if attempts.Load() != 6 {
			t.Fatalf("attempts = %d, want 6 (1 initial + 5 retries)", attempts.Load())
		}
		if entry.Retries != 5 || len(sleeps) != 5 {
			t.Fatalf("retries=%d sleeps=%d, want 5", entry.Retries, len(sleeps))
		}
		for i := 1; i < len(sleeps); i++ {
			if sleeps[i] <= sleeps[i-1] {
				t.Fatalf("expected exponential backoff growth: sleeps=%v", sleeps)
			}
		}
		if obx.PendingCount() != 0 {
			t.Fatalf("PendingCount = %d, want 0 after DLQ move", obx.PendingCount())
		}

		// Verify file permissions 0600, redaction on disk, and reload surviving restart.
		fi, err := os.Stat(storePath)
		if err != nil {
			t.Fatalf("stat outbox store: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("outbox file mode = %o, want 0600", perm)
		}
		rawDisk, _ := os.ReadFile(storePath)
		if strings.Contains(string(rawDisk), synthTestSecret()) {
			t.Fatal("raw secret leaked into persisted outbox/DLQ store")
		}

		reloaded, err := channel.NewOutbox(channel.OutboxConfig{StorePath: storePath})
		if err != nil {
			t.Fatalf("reload Outbox: %v", err)
		}
		dlq := reloaded.DLQ()
		if len(dlq) != 1 || dlq[0].Retries != 5 || dlq[0].DeadLetteredAt == nil {
			t.Fatalf("reloaded DLQ = %+v, want 1 entry with 5 retries", dlq)
		}
	})

	// 4. DryRun & Explicit Outbound Allowlist fences.
	t.Run("DryRunAndOutboundAllowlistFence", func(t *testing.T) {
		var realDeliveries atomic.Int32
		realSender := channel.OutboundSenderFunc(func(_ context.Context, _ channel.OutboundMessage) error {
			realDeliveries.Add(1)
			return nil
		})

		// DryRun: zero real deliveries, payload recorded & scrubbed.
		drySender := channel.NewGuardedHTTPOutboundSender(channel.SecurityPolicy{
			DryRun: true,
			Clock:  clock,
		}, time.Second, realSender)
		if err := drySender.Deliver(context.Background(), channel.OutboundMessage{
			Target: "prod-chat",
			Text:   "token=" + synthTestSecret(),
		}); err != nil {
			t.Fatalf("DryRun Deliver: %v", err)
		}
		if realDeliveries.Load() != 0 {
			t.Fatalf("DryRun triggered %d real deliveries, want 0", realDeliveries.Load())
		}
		recs := drySender.DryRunRecords()
		if len(recs) != 1 || strings.Contains(recs[0].Message.Text, synthTestSecret()) {
			t.Fatalf("DryRun record missing or unredacted: %+v", recs)
		}

		// Empty allowlist -> fail-closed!
		emptyFence := channel.NewGuardedHTTPOutboundSender(channel.SecurityPolicy{}, time.Second, realSender)
		if err := emptyFence.Deliver(context.Background(), channel.OutboundMessage{Target: "any-chat", Text: "hi"}); !errors.Is(err, channel.ErrOutboundAllowlistEmpty) {
			t.Fatalf("empty allowlist err = %v, want ErrOutboundAllowlistEmpty", err)
		}

		// Wildcard allowlist -> fail-closed!
		wildFence := channel.NewGuardedHTTPOutboundSender(channel.SecurityPolicy{OutboundAllowlist: []string{"*"}}, time.Second, realSender)
		if err := wildFence.Deliver(context.Background(), channel.OutboundMessage{Target: "any-chat", Text: "hi"}); !errors.Is(err, channel.ErrOutboundAllowlistEmpty) {
			t.Fatalf("wildcard allowlist err = %v, want ErrOutboundAllowlistEmpty", err)
		}

		// Explicit allowlist: non-allowed target blocked, allowed target succeeds.
		explicitFence := channel.NewGuardedHTTPOutboundSender(channel.SecurityPolicy{
			OutboundAllowlist: []string{"test-chat-1"},
		}, time.Second, realSender)
		if err := explicitFence.Deliver(context.Background(), channel.OutboundMessage{Target: "prod-chat", Text: "blocked"}); !errors.Is(err, channel.ErrOutboundTargetNotAllowed) {
			t.Fatalf("non-allowed target err = %v, want ErrOutboundTargetNotAllowed", err)
		}
		if err := explicitFence.Deliver(context.Background(), channel.OutboundMessage{Target: "test-chat-1", Text: "allowed"}); err != nil {
			t.Fatalf("allowed target err = %v, want nil", err)
		}
		if realDeliveries.Load() != 1 {
			t.Fatalf("realDeliveries = %d, want 1", realDeliveries.Load())
		}
	})
}

// TC-GAG-BATCH-002 (G-02): Fail-closed allow_from, self-bot/notification anti-loop, 24h binding card, VisibilityRestricted redaction, netguard SSRF block.
func TestChannelAntiLoopVisibilityRedactionAndSSRFBlock(t *testing.T) {
	baseNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	now := baseNow
	clock := func() time.Time { return now }

	// 1. Empty & wildcard allow_from fail closed.
	emptyPol := channel.SecurityPolicy{Clock: clock}
	if err := emptyPol.ValidateInbound(channel.InboundEvent{SenderID: "alice", ChatID: "chat-1"}); !errors.Is(err, channel.ErrAllowlistFailClosed) {
		t.Fatalf("empty allow_from err = %v, want ErrAllowlistFailClosed", err)
	}
	wildPol := channel.SecurityPolicy{AllowFrom: []string{"*"}, Clock: clock}
	if err := wildPol.ValidateInbound(channel.InboundEvent{SenderID: "alice", ChatID: "chat-1"}); !errors.Is(err, channel.ErrAllowlistFailClosed) {
		t.Fatalf("wildcard allow_from err = %v, want ErrAllowlistFailClosed", err)
	}

	pol := channel.SecurityPolicy{
		AllowFrom:         []string{"alice", "chat-dev"},
		BotID:             "bot-self-99",
		NotificationChats: []string{"chat-alerts"},
		BindingCardSecret: "card-hmac-key-" + "alpha",
		OutboundAllowlist: []string{"chat-dev", "169.254.169.254", "127.0.0.1", "192.168.1.50"},
		Clock:             clock,
	}

	// 2. Anti-loop: self-bot ID, sender_type="bot", and notification group.
	if err := pol.ValidateInbound(channel.InboundEvent{SenderID: "bot-self-99", ChatID: "chat-dev"}); !errors.Is(err, channel.ErrSelfBotLoop) {
		t.Fatalf("self-bot err = %v, want ErrSelfBotLoop", err)
	}
	if err := pol.ValidateInbound(channel.InboundEvent{SenderID: "other-bot", SenderType: "bot", ChatID: "chat-dev"}); !errors.Is(err, channel.ErrSelfBotLoop) {
		t.Fatalf("bot sender_type err = %v, want ErrSelfBotLoop", err)
	}
	if err := pol.ValidateInbound(channel.InboundEvent{SenderID: "alice", ChatID: "chat-alerts"}); !errors.Is(err, channel.ErrNotificationGroupBlocked) {
		t.Fatalf("notification chat err = %v, want ErrNotificationGroupBlocked", err)
	}
	if err := pol.ValidateInbound(channel.InboundEvent{SenderID: "alice", ChatID: "chat-dev", IsNotificationGroup: true}); !errors.Is(err, channel.ErrNotificationGroupBlocked) {
		t.Fatalf("is_notification_group err = %v, want ErrNotificationGroupBlocked", err)
	}
	if err := pol.ValidateInbound(channel.InboundEvent{SenderID: "eve", ChatID: "chat-unknown"}); !errors.Is(err, channel.ErrSenderNotAllowed) {
		t.Fatalf("unlisted sender err = %v, want ErrSenderNotAllowed", err)
	}

	// 3. 24h binding confirmation card TTL & signature validation.
	card := pol.IssueBindingCard("card-1", "im", "chat-dev", "chat-dev:msg-1", "/repo/app")
	if err := pol.ValidateInbound(channel.InboundEvent{SenderID: "alice", ChatID: "chat-dev", BindingCard: &card}); err != nil {
		t.Fatalf("fresh binding card rejected: %v", err)
	}
	tampered := card
	tampered.RepoPath = "/etc/shadow"
	if err := pol.VerifyBindingCard(tampered); !errors.Is(err, channel.ErrBindingCardExpired) {
		t.Fatalf("tampered binding card err = %v, want ErrBindingCardExpired", err)
	}
	// Advance clock by 24h + 1s -> expired!
	now = baseNow.Add(24*time.Hour + time.Second)
	if err := pol.ValidateInbound(channel.InboundEvent{SenderID: "alice", ChatID: "chat-dev", BindingCard: &card}); !errors.Is(err, channel.ErrBindingCardExpired) {
		t.Fatalf("expired >24h binding card err = %v, want ErrBindingCardExpired", err)
	}
	now = baseNow

	// 4. VisibilityRestricted safe placeholder redaction (propagated from Principal & Event).
	var delivered []channel.OutboundMessage
	bridge := channel.NewBridge(channel.BridgeConfig{
		Policy: pol,
		Clock:  clock,
		Outbox: mustNewOutbox(t, channel.OutboxConfig{
			Sender: channel.OutboundSenderFunc(func(_ context.Context, msg channel.OutboundMessage) error {
				delivered = append(delivered, msg)
				return nil
			}),
		}),
		TurnHandler: func(_ context.Context, ev channel.InboundEvent, _ *channel.ThreadBinding) (channel.OutboundMessage, error) {
			return channel.OutboundMessage{
				Target:   ev.ChatID,
				Text:     "TOP SECRET PRODUCTION CREDENTIAL REPORT",
				Metadata: map[string]string{"session_id": "s-restricted", "leak": "confidential-detail"},
			}, nil
		},
	})
	_ = bridge.RegisterHook(channel.HookConfig{
		HookID:       "sec-hook",
		Channel:      "im",
		Secret:       "hook-key-" + "beta",
		ReplayWindow: 5 * time.Minute,
	})

	restrictedBody := []byte(`{"event_id":"ev-vis-1","chat_id":"chat-dev","sender_id":"alice","text":"show report"}`)
	sig, ts := channel.SignWebhook("hook-key-"+"beta", baseNow, restrictedBody)
	reqCtx := spi.ContextWithPrincipal(context.Background(), spi.Principal{
		Subject:    "alice",
		TenantID:   "acme",
		Visibility: spi.VisibilityRestricted,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/hooks/sec-hook", bytes.NewReader(restrictedBody)).WithContext(reqCtx)
	req.Header.Set("X-Signature-256", sig)
	req.Header.Set("X-Timestamp", ts)
	rec := httptest.NewRecorder()
	bridge.WebhookHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("restricted webhook status = %d, want 202", rec.Code)
	}
	bridge.Wait()

	if len(delivered) != 1 {
		t.Fatalf("delivered = %d, want 1", len(delivered))
	}
	if strings.Contains(delivered[0].Text, "TOP SECRET") || delivered[0].Text != channel.DefaultRestrictedSummary {
		t.Fatalf("VisibilityRestricted outbound leaked body: %q", delivered[0].Text)
	}
	if _, leakedMeta := delivered[0].Metadata["leak"]; leakedMeta {
		t.Fatalf("VisibilityRestricted leaked metadata: %+v", delivered[0].Metadata)
	}

	// 5. Outbound netguard SSRF block on cloud metadata / loopback / RFC1918 private IPs.
	ssrfSender := channel.NewGuardedHTTPOutboundSender(pol, time.Second, nil)
	for _, targetURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/callback",
		"http://192.168.1.50/internal",
	} {
		err := ssrfSender.Deliver(context.Background(), channel.OutboundMessage{
			Target:      "chat-dev",
			CallbackURL: targetURL,
			Text:        "hello",
		})
		if !errors.Is(err, netguard.ErrSSRFBlocked) {
			t.Fatalf("SSRF target %q err = %v, want netguard.ErrSSRFBlocked", targetURL, err)
		}
		if !channel.IsPermanentOutboundError(err) {
			t.Fatalf("expected IsPermanentOutboundError=true for SSRF error")
		}
	}
}

func mustNewOutbox(t *testing.T, cfg channel.OutboxConfig) *channel.Outbox {
	t.Helper()
	o, err := channel.NewOutbox(cfg)
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	return o
}

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.test",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.test",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# seed repo\n"), 0o644); err != nil {
		t.Fatalf("write seed file: %v", err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "initial commit")
	return repo
}

// TC-GAG-BATCH-003 (G-03): ThreadWorktreeBinder atomic 0600 persistence & git worktree recovery across process restart.
func TestThreadWorktreeBinderPersistenceAcrossRestart(t *testing.T) {
	repoDir := initTestGitRepo(t)
	stateDir := t.TempDir()
	storePath := filepath.Join(stateDir, "thread-bindings.json")
	wtRoot := filepath.Join(stateDir, "worktrees")

	now := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Instance #1 (before restart).
	binder1, err := channel.NewThreadWorktreeBinder(channel.ThreadWorktreeBinderConfig{
		StorePath:    storePath,
		WorktreeRoot: wtRoot,
		DefaultRepo:  repoDir,
		Clock:        clock,
	})
	if err != nil {
		t.Fatalf("NewThreadWorktreeBinder #1: %v", err)
	}

	b1, created, err := binder1.BindOrGet(context.Background(), channel.BindRequest{
		Channel:       "im",
		ChatID:        "chat-42",
		RootMessageID: "root-7",
	})
	if err != nil {
		t.Fatalf("BindOrGet #1: %v", err)
	}
	if !created {
		t.Fatal("expected created=true on initial thread bind")
	}
	if b1.ThreadID != "chat-42:root-7" || b1.SessionID == "" || b1.WorktreePath == "" {
		t.Fatalf("unexpected binding: %+v", b1)
	}

	// Write uncommitted context file inside the isolated git worktree.
	wipFile := filepath.Join(b1.WorktreePath, "wip-notes.txt")
	if err := os.WriteFile(wipFile, []byte("uncommitted context preserved\n"), 0o600); err != nil {
		t.Fatalf("write wip file: %v", err)
	}

	// Verify store permissions == 0600 and `git worktree list` recognizes the worktree.
	fi, err := os.Stat(storePath)
	if err != nil {
		t.Fatalf("stat storePath: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("storePath mode = %o, want 0600", fi.Mode().Perm())
	}
	wtListOut, err := exec.Command("git", "-C", repoDir, "worktree", "list").CombinedOutput()
	if err != nil || !strings.Contains(string(wtListOut), b1.WorktreePath) {
		t.Fatalf("git worktree list missing %q: err=%v out=%s", b1.WorktreePath, err, string(wtListOut))
	}

	// Simulate process restart: instantiate brand-new ThreadWorktreeBinder from storePath.
	now = now.Add(30 * time.Minute)
	binder2, err := channel.NewThreadWorktreeBinder(channel.ThreadWorktreeBinderConfig{
		StorePath:    storePath,
		WorktreeRoot: wtRoot,
		DefaultRepo:  repoDir,
		Clock:        clock,
	})
	if err != nil {
		t.Fatalf("NewThreadWorktreeBinder #2: %v", err)
	}

	b2, created2, err := binder2.BindOrGet(context.Background(), channel.BindRequest{
		Channel:       "im",
		ChatID:        "chat-42",
		RootMessageID: "root-7",
	})
	if err != nil {
		t.Fatalf("BindOrGet #2 after restart: %v", err)
	}
	if created2 {
		t.Fatal("expected created=false after restart for existing thread")
	}
	if b2.SessionID != b1.SessionID || b2.WorktreePath != b1.WorktreePath {
		t.Fatalf("restart mismatch: before=%+v after=%+v", b1, b2)
	}

	// Verify uncommitted file survived intact.
	wipData, err := os.ReadFile(wipFile)
	if err != nil || string(wipData) != "uncommitted context preserved\n" {
		t.Fatalf("uncommitted worktree file lost after restart: err=%v data=%q", err, string(wipData))
	}
	if _, ok := binder2.Lookup("im", "chat-42:root-7"); !ok {
		t.Fatal("Lookup failed after restart")
	}
	if len(binder2.List()) != 1 {
		t.Fatalf("List len = %d, want 1", len(binder2.List()))
	}

	// PruneExpired & Archive cleanup.
	now = now.Add(48 * time.Hour)
	pruned, err := binder2.PruneExpired(context.Background(), 24*time.Hour)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpired = (%d, %v), want (1, nil)", pruned, err)
	}
	if _, statErr := os.Stat(b1.WorktreePath); !os.IsNotExist(statErr) {
		t.Fatalf("expected pruned worktree directory to be removed")
	}
}

// TC-GAG-BATCH-004 (G-04): CI non-interactive detection even under pseudo-TTY, ANSI strip, fail-closed ask_user/approval, timeout & budget hard caps.
func TestCINonInteractivePseudoTTYGuardAndFailClosedPolicies(t *testing.T) {
	// Verify real pseudo-TTY detection if /dev/ptmx is available, plus override testing.
	if ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0); err == nil {
		defer ptmx.Close()
		fd := ptmx.Fd()
		// Verify terminal ioctl detection doesn't panic even if container ptmx differs.
		_ = channel.IsTerminalFD(fd)
		det := channel.DetectNonInteractiveCI(&channel.CIDetectionOptions{
			StdinFD:  &fd,
			StdoutFD: &fd,
			LookupEnv: func(key string) (string, bool) {
				if key == "CI" {
					return "true", true
				}
				return "", false
			},
		})
		if !det.NonInteractive || !det.DisableTUI || !det.DisableANSI || !det.ForceFailClosed {
			t.Fatalf("CI=true under ptmx failed to force non-interactive: %+v", det)
		}
	}

	ttyTrue := true
	ciSignals := []struct {
		key string
		val string
	}{
		{"CI", "true"},
		{"GITLAB_CI", "true"},
		{"GITHUB_ACTIONS", "true"},
		{"JENKINS_URL", "https://ci.example.test/job/1"},
		{"BUILDKITE", "true"},
		{"TERM", "dumb"},
		{"NO_COLOR", "1"},
		{"GAG_NON_INTERACTIVE", "1"},
	}
	for _, sig := range ciSignals {
		det := channel.DetectNonInteractiveCI(&channel.CIDetectionOptions{
			IsTTYOverride: &ttyTrue,
			LookupEnv: func(k string) (string, bool) {
				if k == sig.key {
					return sig.val, true
				}
				return "", false
			},
		})
		if !det.NonInteractive || !det.DisableTUI || !det.DisableANSI || !det.ForceFailClosed || !det.PseudoTTYDetected {
			t.Fatalf("signal %s=%s under pseudo-TTY did not force fail-closed: %+v", sig.key, sig.val, det)
		}
	}

	// NonInteractiveWriter strips all ANSI escape sequences.
	var buf bytes.Buffer
	nw := channel.NewNonInteractiveWriter(&buf, true)
	_, _ = nw.Write([]byte("\x1b[31mERROR\x1b[0m plain text\x1b]0;title\x07"))
	if strings.ContainsRune(buf.String(), '\x1b') || buf.String() != "ERROR plain text" {
		t.Fatalf("NonInteractiveWriter leaked ANSI: %q", buf.String())
	}

	askReq := events.AskUserRequestPayload{
		RequestID: "ask-1",
		Questions: []events.AskUserQuestion{
			{
				ID:     "q1",
				Prompt: "Choose strategy",
				Options: []events.AskUserOption{
					{ID: "opt-a", Label: "A"},
					{ID: "opt-b", Label: "B", Recommended: true},
				},
			},
		},
	}

	// Default fail-closed ask_user completes immediately (< 100ms, never hangs).
	failGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{
		Detection: channel.CIDetectionResult{NonInteractive: true, ForceFailClosed: true},
	})
	start := time.Now()
	_, code, err := failGuard.ResolveAskUser(context.Background(), askReq)
	if err == nil || code != channel.ExitCodeFatal || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("default ask_user fail-closed = (code=%d, err=%v, elapsed=%v)", code, err, time.Since(start))
	}

	// --on-ask-user default-recommended & skip
	recPolicy, err := channel.ParseAskUserPolicy("default-recommended")
	if err != nil {
		t.Fatalf("ParseAskUserPolicy: %v", err)
	}
	recGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{OnAskUser: recPolicy})
	res, code, err := recGuard.ResolveAskUser(context.Background(), askReq)
	if err != nil || code != channel.ExitCodeOK || res.Answers["q1"] != "opt-b" {
		t.Fatalf("default-recommended = (%+v, %d, %v)", res, code, err)
	}

	skipPolicy, _ := channel.ParseAskUserPolicy("skip")
	skipGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{OnAskUser: skipPolicy})
	skipRes, code, err := skipGuard.ResolveAskUser(context.Background(), askReq)
	if err != nil || code != channel.ExitCodeOK || !skipRes.Skipped {
		t.Fatalf("skip = (%+v, %d, %v)", skipRes, code, err)
	}

	// --on-approval: deny (default), allow-readonly, policy:<file>, and tainted hard-block.
	appReq := events.ApprovalRequestPayload{RequestID: "ap-1", ToolName: "shell_exec"}
	dec, err := failGuard.ResolveApproval(context.Background(), appReq, false)
	if err == nil || dec.Allowed || dec.ExitCode != channel.ExitCodeFatal {
		t.Fatalf("default approval deny = (%+v, %v)", dec, err)
	}

	roCfg, err := channel.ParseApprovalPolicy("allow-readonly")
	if err != nil {
		t.Fatalf("ParseApprovalPolicy allow-readonly: %v", err)
	}
	roGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{OnApproval: roCfg})
	if d, e := roGuard.ResolveApproval(context.Background(), events.ApprovalRequestPayload{RequestID: "ap-ro", ToolName: "read_file"}, true); e != nil || !d.Allowed {
		t.Fatalf("allow-readonly read tool denied: (%+v, %v)", d, e)
	}
	if d, e := roGuard.ResolveApproval(context.Background(), appReq, false); e == nil || d.Allowed {
		t.Fatalf("allow-readonly mutating tool allowed: (%+v, %v)", d, e)
	}

	polFile := filepath.Join(t.TempDir(), "approval-policy.json")
	if err := os.WriteFile(polFile, []byte(`{"default_action":"deny","rules":[{"tool":"git_status","action":"allow"},{"tool":"rm_rf","action":"deny","reason":"forbidden"}]}`), 0o600); err != nil {
		t.Fatalf("write policy file: %v", err)
	}
	fileCfg, err := channel.ParseApprovalPolicy("policy:" + polFile)
	if err != nil {
		t.Fatalf("ParseApprovalPolicy file: %v", err)
	}
	polGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{OnApproval: fileCfg})
	if d, e := polGuard.ResolveApproval(context.Background(), events.ApprovalRequestPayload{RequestID: "ap-g", ToolName: "git_status"}, false); e != nil || !d.Allowed {
		t.Fatalf("policy file allow rule failed: (%+v, %v)", d, e)
	}
	if d, e := polGuard.ResolveApproval(context.Background(), events.ApprovalRequestPayload{RequestID: "ap-rm", ToolName: "rm_rf"}, false); e == nil || d.Allowed {
		t.Fatalf("policy file deny rule failed: (%+v, %v)", d, e)
	}
	// Taint hard-block overrides policy allow rule!
	if d, e := polGuard.ResolveApproval(context.Background(), events.ApprovalRequestPayload{
		RequestID:    "ap-taint",
		ToolName:     "git_status",
		TaintSources: []string{"untrusted_web_fetch"},
	}, true); e == nil || d.Allowed {
		t.Fatalf("tainted approval must fail closed: (%+v, %v)", d, e)
	}

	// Timeout & budget hard caps.
	capGuard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{
		Timeout:    20 * time.Millisecond,
		MaxCostUSD: 0.50,
		MaxTokens:  1000,
	})
	tCtx, cancel := capGuard.WrapContext(context.Background())
	defer cancel()
	time.Sleep(30 * time.Millisecond)
	if _, c, e := capGuard.ResolveAskUser(tCtx, askReq); !errors.Is(e, context.DeadlineExceeded) || c != channel.ExitCodeTimeout {
		t.Fatalf("timeout guard = (%d, %v), want ExitCodeTimeout", c, e)
	}
	if c, e := capGuard.RecordSpend(0.60, 100); !errors.Is(e, channel.ErrBudgetExceeded) || c != channel.ExitCodeFatal {
		t.Fatalf("budget cost guard = (%d, %v), want ErrBudgetExceeded", c, e)
	}
}

type mockBatchExecutor struct {
	mu           sync.Mutex
	warmupCalls  int
	warmupDoneAt time.Time
	itemCalls    map[string]int
	failIDs      map[string]error
	rateLimitIDs map[string]int // how many 429s before success
	badSchemaIDs map[string]bool
	secretInID   string
	sleepPerItem time.Duration
}

func (m *mockBatchExecutor) Warmup(_ context.Context, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.warmupCalls++
	time.Sleep(5 * time.Millisecond)
	m.warmupDoneAt = time.Now().UTC()
	return nil
}

func (m *mockBatchExecutor) ExecuteItem(ctx context.Context, item channel.BatchItem, wsDir string) (channel.ItemOutput, error) {
	if m.sleepPerItem > 0 {
		select {
		case <-time.After(m.sleepPerItem):
		case <-ctx.Done():
			return channel.ItemOutput{}, ctx.Err()
		}
	}

	// Write a marker file inside the isolated workspace to prove isolation.
	marker := filepath.Join(wsDir, "item-"+item.ID+".txt")
	if err := os.WriteFile(marker, []byte(item.RenderPrompt()), 0o600); err != nil {
		return channel.ItemOutput{}, err
	}

	m.mu.Lock()
	if m.itemCalls == nil {
		m.itemCalls = make(map[string]int)
	}
	m.itemCalls[item.ID]++
	callNum := m.itemCalls[item.ID]
	rlLimit := m.rateLimitIDs[item.ID]
	failErr := m.failIDs[item.ID]
	badSchema := m.badSchemaIDs[item.ID]
	secretID := m.secretInID
	m.mu.Unlock()

	if rlLimit > 0 && callNum <= rlLimit {
		return channel.ItemOutput{}, &llm.UpstreamError{
			StatusCode: http.StatusTooManyRequests,
			Provider:   "mock",
			Message:    "rate limit hit",
			RetryAfter: 5 * time.Millisecond,
			Retryable:  true,
		}
	}
	if failErr != nil {
		return channel.ItemOutput{}, failErr
	}
	if badSchema {
		return channel.ItemOutput{Output: `{"wrong":"field"}`, CostUSD: 0.01, Tokens: 100}, nil
	}
	out := fmt.Sprintf(`{"ok":true,"id":%q,"prompt":%q}`, item.ID, item.RenderPrompt())
	if item.ID == secretID {
		out = fmt.Sprintf(`{"ok":true,"leaked":%q}`, synthTestSecret())
	}
	return channel.ItemOutput{Output: out, CostUSD: 0.02, Tokens: 200}, nil
}

// TC-GAG-BATCH-005 (G-05): JSONL/CSV/YAML/Glob parsing, single L0 warmup before fan-out, 429 retry, exit code 6, JUnit XSD + SARIF v2.1.0 + JSON + Markdown.
func TestBatchMatrixExecutionExitCode6AndMultiFormatReports(t *testing.T) {
	tmp := t.TempDir()
	seedWorkdir := filepath.Join(tmp, "seed")
	if err := os.MkdirAll(seedWorkdir, 0o755); err != nil {
		t.Fatalf("mkdir seed: %v", err)
	}
	_ = os.WriteFile(filepath.Join(seedWorkdir, "base.txt"), []byte("baseline"), 0o644)

	// 1. JSONL matrix
	jsonlPath := filepath.Join(tmp, "m.jsonl")
	_ = os.WriteFile(jsonlPath, []byte(
		fmt.Sprintf(`{"id":"j1","prompt":"check {{env}}","workdir":%q,"vars":{"env":"staging"},"output_schema":{"type":"object","required":["ok"]},"timeout":"2s"}`+"\n"+
			`{"id":"j2-rl","prompt":"retry 429 item","workdir":%q}`+"\n", seedWorkdir, seedWorkdir),
	), 0o600)
	jsonlItems, err := channel.LoadBatchMatrix(jsonlPath, "")
	if err != nil || len(jsonlItems) != 2 {
		t.Fatalf("LoadBatchMatrix jsonl = (%d, %v)", len(jsonlItems), err)
	}

	// 2. CSV matrix
	csvPath := filepath.Join(tmp, "m.csv")
	_ = os.WriteFile(csvPath, []byte(
		"id,prompt,workdir,vars,var.lang,output_schema,timeout\n"+
			fmt.Sprintf(`c1,"audit {{lang}} {{mode}}",%s,"{""mode"":""strict""}",go,"{""type"":""object"",""required"":[""ok""]}",2s`+"\n", seedWorkdir)+
			fmt.Sprintf(`c2-fail,"failing csv item",%s,,,,2s`+"\n", seedWorkdir),
	), 0o600)
	csvItems, err := channel.LoadBatchMatrix(csvPath, "")
	if err != nil || len(csvItems) != 2 {
		t.Fatalf("LoadBatchMatrix csv = (%d, %v)", len(csvItems), err)
	}

	// 3. YAML matrix
	yamlPath := filepath.Join(tmp, "m.yaml")
	_ = os.WriteFile(yamlPath, []byte(
		"items:\n"+
			"  - id: y1\n"+
			"    prompt: \"verify {{svc}}\"\n"+
			"    workdir: "+seedWorkdir+"\n"+
			"    timeout: 2s\n"+
			"    vars:\n"+
			"      svc: gateway\n"+
			"    output_schema: '{\"type\":\"object\",\"required\":[\"ok\"]}'\n"+
			"  - id: y2-schema-fail\n"+
			"    prompt: \"bad schema item\"\n"+
			"    output_schema: '{\"type\":\"object\",\"required\":[\"ok\"]}'\n",
	), 0o600)
	yamlItems, err := channel.LoadBatchMatrix(yamlPath, "")
	if err != nil || len(yamlItems) != 2 {
		t.Fatalf("LoadBatchMatrix yaml = (%d, %v)", len(yamlItems), err)
	}

	// 4. Directory-glob matrix
	globDir := filepath.Join(tmp, "glob-targets")
	_ = os.MkdirAll(globDir, 0o755)
	_ = os.WriteFile(filepath.Join(globDir, "svc-a.go"), []byte("package a\n"), 0o644)
	_ = os.WriteFile(filepath.Join(globDir, "svc-b.go"), []byte("package b\n"), 0o644)
	globItems, err := channel.LoadBatchMatrix(filepath.Join(globDir, "*.go"), "inspect {{target}}")
	if err != nil || len(globItems) != 2 {
		t.Fatalf("LoadBatchMatrix glob = (%d, %v)", len(globItems), err)
	}

	allItems := append(append(append(jsonlItems, csvItems...), yamlItems...), globItems...)
	execMock := &mockBatchExecutor{
		failIDs:      map[string]error{"c2-fail": errors.New("intentional runtime failure")},
		rateLimitIDs: map[string]int{"j2-rl": 2},
		badSchemaIDs: map[string]bool{"y2-schema-fail": true},
		secretInID:   "y1",
	}

	reg := telemetry.NewRegistry()
	metrics, _ := telemetry.NewStandardMetrics(reg)
	runner := channel.NewBatchRunner(channel.BatchRunnerConfig{
		SuiteName:         "ci-eval-matrix",
		SharedPrefix:      "L0-static-system-prefix",
		Concurrency:       4,
		BaseRateLimitWait: 5 * time.Millisecond,
		MaxRateLimitWait:  50 * time.Millisecond,
		Executor:          execMock,
		Metrics:           metrics,
		Redactor:          redactor.New(),
	})

	report, exitCode, err := runner.Run(context.Background(), allItems)
	if err != nil {
		t.Fatalf("BatchRunner.Run err = %v", err)
	}
	if exitCode != channel.ExitCodeBatchPartialFailure || report.ExitCode != 6 {
		t.Fatalf("exitCode = %d (report=%d), want 6 (ExitCodeBatchPartialFailure)", exitCode, report.ExitCode)
	}
	if report.Passed != 6 || report.Failed != 2 || report.Total != 8 {
		t.Fatalf("counts = (total=%d passed=%d failed=%d), want (8, 6, 2)", report.Total, report.Passed, report.Failed)
	}

	// Verify L0 warmup ran ONCE strictly BEFORE any matrix item started.
	if !report.WarmupExecuted || execMock.warmupCalls != 1 || report.WarmupCompletedAt == nil {
		t.Fatalf("warmup expected once, got executed=%v calls=%d", report.WarmupExecuted, execMock.warmupCalls)
	}
	for _, r := range report.Results {
		if r.StartedAt.Before(*report.WarmupCompletedAt) {
			t.Fatalf("item %q started at %v before warmup completed at %v", r.ID, r.StartedAt, *report.WarmupCompletedAt)
		}
		if r.ID == "j2-rl" && (r.Status != channel.ItemStatusPassed || r.RateLimitTries != 2) {
			t.Fatalf("429 item j2-rl = %+v, want passed after 2 retries", r)
		}
	}

	// Export all 4 report formats concurrently and validate JUnit XML & SARIF v2.1.0 & redaction.
	formats, err := channel.ParseReportFormats("json,markdown,junit,sarif")
	if err != nil || len(formats) != 4 {
		t.Fatalf("ParseReportFormats = (%v, %v)", formats, err)
	}
	outDir := filepath.Join(tmp, "reports")
	paths, err := channel.ExportReports(report, formats, outDir, redactor.New())
	if err != nil {
		t.Fatalf("ExportReports: %v", err)
	}
	for _, f := range formats {
		raw, readErr := os.ReadFile(paths[f])
		if readErr != nil || len(raw) == 0 {
			t.Fatalf("missing report %s: %v", f, readErr)
		}
		if strings.Contains(string(raw), synthTestSecret()) {
			t.Fatalf("secret leaked into %s report!", f)
		}
	}

	// Strict JUnit XML XSD structural validation.
	junitBytes, _ := os.ReadFile(paths[channel.ReportFormatJUnit])
	var parsedJUnit struct {
		XMLName  xml.Name `xml:"testsuites"`
		Tests    int      `xml:"tests,attr"`
		Failures int      `xml:"failures,attr"`
		Suites   []struct {
			Name     string `xml:"name,attr"`
			Tests    int    `xml:"tests,attr"`
			Failures int    `xml:"failures,attr"`
			Cases    []struct {
				ClassName string `xml:"classname,attr"`
				Name      string `xml:"name,attr"`
				Time      string `xml:"time,attr"`
				Failure   *struct {
					Message string `xml:"message,attr"`
					Type    string `xml:"type,attr"`
				} `xml:"failure"`
			} `xml:"testcase"`
		} `xml:"testsuite"`
	}
	if err := xml.Unmarshal(junitBytes, &parsedJUnit); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, string(junitBytes))
	}
	if parsedJUnit.Tests != 8 || parsedJUnit.Failures != 2 || len(parsedJUnit.Suites) != 1 || len(parsedJUnit.Suites[0].Cases) != 8 {
		t.Fatalf("unexpected JUnit XML counts: %+v", parsedJUnit)
	}

	// Strict SARIF v2.1.0 structural validation.
	sarifBytes, _ := os.ReadFile(paths[channel.ReportFormatSARIF])
	var parsedSARIF struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []any  `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &parsedSARIF); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsedSARIF.Version != "2.1.0" || len(parsedSARIF.Runs) != 1 || len(parsedSARIF.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF v2.1.0 structure: %+v", parsedSARIF)
	}
}

// TC-GAG-BATCH-006 (G-06): --resume-batch checkpoint skips completed items with 0 duplicate LLM calls, --fail-fast, and flock/LeaseLocker mutual exclusion.
func TestBatchCheckpointResumeZeroDuplicateLLMAndMutexLease(t *testing.T) {
	tmp := t.TempDir()
	cpPath := filepath.Join(tmp, "checkpoint.json")

	items := make([]channel.BatchItem, 10)
	for i := 0; i < 10; i++ {
		items[i] = channel.BatchItem{
			ID:     fmt.Sprintf("item-%02d", i+1),
			Prompt: fmt.Sprintf("task %d", i+1),
		}
	}

	// Phase 1: abort cleanly after 5 items complete and persist checkpoint.
	run1Ctx, cancelRun1 := context.WithCancel(context.Background())
	var completed1 atomic.Int32
	exec1 := &mockBatchExecutor{}
	runner1 := channel.NewBatchRunner(channel.BatchRunnerConfig{
		Concurrency:    1, // sequential so exactly items 1..5 finish before abort
		CheckpointPath: cpPath,
		Executor:       exec1,
		OnItemCompleted: func(res channel.BatchItemResult) {
			if res.Status == channel.ItemStatusPassed && completed1.Add(1) == 5 {
				cancelRun1()
			}
		},
	})
	rep1, code1, err := runner1.Run(run1Ctx, items)
	if err != nil {
		t.Fatalf("Run #1 err: %v", err)
	}
	if rep1.Passed != 5 || code1 != channel.ExitCodeBatchPartialFailure {
		t.Fatalf("Run #1 = (passed=%d, code=%d), want (5, 6)", rep1.Passed, code1)
	}

	// Phase 2: resume from checkpoint -> first 5 items MUST have 0 LLM calls!
	exec2 := &mockBatchExecutor{}
	runner2 := channel.NewBatchRunner(channel.BatchRunnerConfig{
		Concurrency:    2,
		CheckpointPath: cpPath,
		Resume:         true,
		Executor:       exec2,
	})
	rep2, code2, err := runner2.Run(context.Background(), items)
	if err != nil {
		t.Fatalf("Run #2 resume err: %v", err)
	}
	if code2 != channel.ExitCodeOK || rep2.Passed != 10 || rep2.Resumed != 5 {
		t.Fatalf("Run #2 = (code=%d passed=%d resumed=%d), want (0, 10, 5)", code2, rep2.Passed, rep2.Resumed)
	}
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("item-%02d", i+1)
		if calls := exec2.itemCalls[id]; calls != 0 {
			t.Fatalf("resumed item %s invoked LLM %d times, want 0", id, calls)
		}
	}
	for i := 5; i < 10; i++ {
		id := fmt.Sprintf("item-%02d", i+1)
		if calls := exec2.itemCalls[id]; calls != 1 {
			t.Fatalf("pending item %s invoked LLM %d times, want 1", id, calls)
		}
	}

	// Phase 3: --fail-fast cancels remaining items immediately upon first failure.
	ffExec := &mockBatchExecutor{
		failIDs:      map[string]error{"item-01": errors.New("boom")},
		sleepPerItem: 10 * time.Millisecond,
	}
	ffRunner := channel.NewBatchRunner(channel.BatchRunnerConfig{
		Concurrency: 1,
		FailFast:    true,
		Executor:    ffExec,
	})
	ffRep, ffCode, err := ffRunner.Run(context.Background(), items[:5])
	if err != nil {
		t.Fatalf("FailFast err: %v", err)
	}
	if ffCode != channel.ExitCodeError || ffRep.Failed != 1 || ffRep.Skipped != 4 {
		t.Fatalf("FailFast = (code=%d failed=%d skipped=%d), want (1, 1, 4)", ffCode, ffRep.Failed, ffRep.Skipped)
	}

	// Phase 4: Single-host FlockLocker + distributed MemLeaseLocker mutual exclusion.
	flockDir := filepath.Join(tmp, "locks")
	flock, err := channel.NewFlockLocker(flockDir, nil)
	if err != nil {
		t.Fatalf("NewFlockLocker: %v", err)
	}
	h1, err := flock.TryAcquire(context.Background(), "nightly-cron", "inst-1", time.Minute)
	if err != nil {
		t.Fatalf("flock TryAcquire #1: %v", err)
	}
	// Second overlapping instance MUST be rejected with ErrLeaseHeld!
	if _, err := flock.TryAcquire(context.Background(), "nightly-cron", "inst-2", time.Minute); !errors.Is(err, channel.ErrLeaseHeld) {
		t.Fatalf("flock TryAcquire #2 = %v, want ErrLeaseHeld", err)
	}
	// BatchRunner wired with held locker also rejects overlapping run immediately.
	overlapRunner := channel.NewBatchRunner(channel.BatchRunnerConfig{
		Locker:     flock,
		LeaseKey:   "nightly-cron",
		LeaseOwner: "inst-2",
		Executor:   exec2,
	})
	if _, code, err := overlapRunner.Run(context.Background(), items[:1]); !errors.Is(err, channel.ErrLeaseHeld) || code != channel.ExitCodeFatal {
		t.Fatalf("overlapping batch run = (%d, %v), want ErrLeaseHeld", code, err)
	}
	if _, err := flock.Renew(context.Background(), h1, 2*time.Minute); err != nil {
		t.Fatalf("flock Renew: %v", err)
	}
	if err := flock.Release(context.Background(), h1); err != nil {
		t.Fatalf("flock Release: %v", err)
	}
	// After release, inst-2 acquires cleanly.
	h2, err := flock.TryAcquire(context.Background(), "nightly-cron", "inst-2", time.Minute)
	if err != nil {
		t.Fatalf("flock TryAcquire after release: %v", err)
	}
	_ = flock.Release(context.Background(), h2)

	// Distributed MemLeaseLocker TTL + fencing token checks.
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	memLocker := channel.NewMemLeaseLocker(func() time.Time { return now })
	ml1, err := memLocker.TryAcquire(context.Background(), "cron-eval", "pod-a", 30*time.Second)
	if err != nil {
		t.Fatalf("MemLeaseLocker #1: %v", err)
	}
	if _, err := memLocker.TryAcquire(context.Background(), "cron-eval", "pod-b", 30*time.Second); !errors.Is(err, channel.ErrLeaseHeld) {
		t.Fatalf("MemLeaseLocker overlap = %v, want ErrLeaseHeld", err)
	}
	if ml1, err = memLocker.Renew(context.Background(), ml1, 30*time.Second); err != nil {
		t.Fatalf("MemLeaseLocker Renew: %v", err)
	}
	// Advance past TTL -> pod-b takes over with higher fence token, pod-a stale release fails.
	now = now.Add(31 * time.Second)
	ml2, err := memLocker.TryAcquire(context.Background(), "cron-eval", "pod-b", 30*time.Second)
	if err != nil || ml2.FenceToken <= ml1.FenceToken {
		t.Fatalf("MemLeaseLocker takeover = (%+v, %v)", ml2, err)
	}
	if err := memLocker.Release(context.Background(), ml1); !errors.Is(err, channel.ErrLeaseLost) {
		t.Fatalf("stale fence release = %v, want ErrLeaseLost", err)
	}
	if err := memLocker.Release(context.Background(), ml2); err != nil {
		t.Fatalf("active fence release: %v", err)
	}
}

// TC-GAG-BATCH-007 (G-07): -race stress test: 50 concurrent webhook replay storm + 32-item isolated batch matrix + multi-format report writes.
func TestChannelAndBatchMatrixConcurrencyRegression(t *testing.T) {
	tmp := t.TempDir()
	baseNow := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	clock := func() time.Time { return baseNow }

	var deliveredCount atomic.Int64
	var turnCount atomic.Int64

	obx := mustNewOutbox(t, channel.OutboxConfig{
		StorePath: filepath.Join(tmp, "stress-outbox.json"),
		Clock:     clock,
		Sender: channel.OutboundSenderFunc(func(_ context.Context, _ channel.OutboundMessage) error {
			deliveredCount.Add(1)
			return nil
		}),
	})

	bridge := channel.NewBridge(channel.BridgeConfig{
		Policy: channel.SecurityPolicy{
			AllowFrom:         []string{"alice"},
			OutboundAllowlist: []string{"chat-stress"},
			Clock:             clock,
		},
		Outbox: obx,
		Clock:  clock,
		TurnHandler: func(_ context.Context, ev channel.InboundEvent, _ *channel.ThreadBinding) (channel.OutboundMessage, error) {
			turnCount.Add(1)
			return channel.OutboundMessage{
				Channel: ev.Channel,
				Target:  ev.ChatID,
				Text:    "ok:" + ev.CanonicalEventID(),
			}, nil
		},
	})
	hookSecret := "stress-secret-" + "omega"
	_ = bridge.RegisterHook(channel.HookConfig{
		HookID:       "stress",
		Channel:      "im",
		Secret:       hookSecret,
		ReplayWindow: 5 * time.Minute,
	})
	handler := bridge.WebhookHandler()

	// Prepare 32 batch items, each writing and reading back a unique file in its own isolated workspace.
	batchItems := make([]channel.BatchItem, 32)
	for i := 0; i < 32; i++ {
		batchItems[i] = channel.BatchItem{
			ID:     fmt.Sprintf("w-%02d", i),
			Prompt: fmt.Sprintf("isolated job %d", i),
		}
	}
	var isolatedConflicts atomic.Int64
	batchExec := &mockBatchExecutor{}
	runner := channel.NewBatchRunner(channel.BatchRunnerConfig{
		SuiteName:      "race-stress",
		Concurrency:    8,
		CheckpointPath: filepath.Join(tmp, "stress-cp.json"),
		Executor:       &isolationCheckExecutor{inner: batchExec, conflicts: &isolatedConflicts},
		Workspaces:     channel.TempDirWorkspaceFactory{BaseDir: filepath.Join(tmp, "ws")},
	})

	var outerWG sync.WaitGroup

	// Lane A: 50 concurrent webhook requests covering 10 unique events (5x replay storm each).
	outerWG.Add(1)
	go func() {
		defer outerWG.Done()
		var whWG sync.WaitGroup
		for i := 0; i < 50; i++ {
			whWG.Add(1)
			go func(idx int) {
				defer whWG.Done()
				evID := fmt.Sprintf("storm-ev-%d", idx%10)
				body := []byte(fmt.Sprintf(`{"event_id":%q,"chat_id":"chat-stress","sender_id":"alice","text":"ping %d"}`, evID, idx))
				sig, ts := channel.SignWebhook(hookSecret, baseNow, body)
				req := httptest.NewRequest(http.MethodPost, "/v1/hooks/stress", bytes.NewReader(body))
				req.Header.Set("X-Signature-256", sig)
				req.Header.Set("X-Timestamp", ts)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusAccepted {
					t.Errorf("storm req %d status = %d, want 202", idx, rec.Code)
				}
			}(i)
		}
		whWG.Wait()
	}()

	// Lane B: 32-item concurrent batch matrix + 4-format report export.
	outerWG.Add(1)
	go func() {
		defer outerWG.Done()
		rep, code, err := runner.Run(context.Background(), batchItems)
		if err != nil || code != channel.ExitCodeOK || rep.Passed != 32 {
			t.Errorf("stress batch = (code=%d passed=%d err=%v)", code, rep.Passed, err)
			return
		}
		formats, _ := channel.ParseReportFormats("json,markdown,junit,sarif")
		if _, err := channel.ExportReports(rep, formats, filepath.Join(tmp, "stress-reports"), redactor.New()); err != nil {
			t.Errorf("stress ExportReports: %v", err)
		}
	}()

	outerWG.Wait()
	if err := bridge.WaitContext(context.Background()); err != nil {
		t.Fatalf("bridge WaitContext: %v", err)
	}

	if turnCount.Load() != 10 {
		t.Fatalf("webhook dedup under 50-way replay storm: turnCount=%d, want 10", turnCount.Load())
	}
	if deliveredCount.Load() != 10 {
		t.Fatalf("outbox deliveredCount=%d, want 10", deliveredCount.Load())
	}
	if obx.PendingCount() != 0 {
		t.Fatalf("outbox PendingCount=%d, want 0", obx.PendingCount())
	}
	if isolatedConflicts.Load() != 0 {
		t.Fatalf("isolated workspace conflicts = %d, want 0", isolatedConflicts.Load())
	}
}

type isolationCheckExecutor struct {
	inner     *mockBatchExecutor
	conflicts *atomic.Int64
}

func (e *isolationCheckExecutor) Warmup(ctx context.Context, prefix string) error {
	return e.inner.Warmup(ctx, prefix)
}

func (e *isolationCheckExecutor) ExecuteItem(ctx context.Context, item channel.BatchItem, wsDir string) (channel.ItemOutput, error) {
	sharedPath := filepath.Join(wsDir, "state.txt")
	if err := os.WriteFile(sharedPath, []byte(item.ID), 0o600); err != nil {
		return channel.ItemOutput{}, err
	}
	time.Sleep(2 * time.Millisecond)
	got, err := os.ReadFile(sharedPath)
	if err != nil || string(got) != item.ID {
		e.conflicts.Add(1)
		return channel.ItemOutput{}, fmt.Errorf("workspace cross-write detected: got %q want %q", string(got), item.ID)
	}
	return e.inner.ExecuteItem(ctx, item, wsDir)
}
