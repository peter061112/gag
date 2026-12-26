package channel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// DedupStore provides transaction-safe (channel, external_event_id) idempotency with TTL expiry.
type DedupStore struct {
	ttl   time.Duration
	clock func() time.Time

	mu      sync.Mutex
	entries map[string]time.Time
}

// NewDedupStore constructs an in-memory transaction-safe DedupStore.
func NewDedupStore(ttl time.Duration, clock func() time.Time) *DedupStore {
	if ttl <= 0 {
		ttl = DefaultDedupTTL
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &DedupStore{
		ttl:     ttl,
		clock:   clock,
		entries: make(map[string]time.Time),
	}
}

// TryClaim atomically claims (channel, externalEventID). It returns true if newly claimed,
// or false if already claimed within the active TTL window.
func (d *DedupStore) TryClaim(channel, externalEventID string) bool {
	ch := strings.TrimSpace(channel)
	eid := strings.TrimSpace(externalEventID)
	if ch == "" || eid == "" {
		return true
	}
	key := ch + "\x00" + eid

	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.clock().UTC()
	if exp, exists := d.entries[key]; exists && now.Before(exp) {
		return false
	}
	// Periodic opportunistic pruning to keep memory bounded under high throughput.
	if len(d.entries) > 4096 {
		for k, exp := range d.entries {
			if !now.Before(exp) {
				delete(d.entries, k)
			}
		}
	}
	d.entries[key] = now.Add(d.ttl)
	return true
}

// Len returns the number of active non-expired dedup keys.
func (d *DedupStore) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.clock().UTC()
	count := 0
	for k, exp := range d.entries {
		if now.Before(exp) {
			count++
		} else {
			delete(d.entries, k)
		}
	}
	return count
}

// HookConfig registers one inbound webhook endpoint (/v1/hooks/{hook_id}).
type HookConfig struct {
	HookID          string
	Channel         string
	Secret          string
	SignatureHeader string        // default "X-Signature-256"
	TimestampHeader string        // default "X-Timestamp"
	ReplayWindow    time.Duration // default 5m; < 0 disables timestamp requirement
	Policy          *SecurityPolicy
}

func (h HookConfig) effectiveSigHeader() string {
	if strings.TrimSpace(h.SignatureHeader) != "" {
		return h.SignatureHeader
	}
	return "X-Signature-256"
}

func (h HookConfig) effectiveTSHeader() string {
	if strings.TrimSpace(h.TimestampHeader) != "" {
		return h.TimestampHeader
	}
	return "X-Timestamp"
}

func (h HookConfig) effectiveReplayWindow() time.Duration {
	if h.ReplayWindow == 0 {
		return DefaultReplayWindow
	}
	if h.ReplayWindow < 0 {
		return 0
	}
	return h.ReplayWindow
}

// BridgeConfig configures the bidirectional Pull + Webhook event channel bridge.
type BridgeConfig struct {
	Policy             SecurityPolicy
	Outbox             *Outbox
	Binder             *ThreadWorktreeBinder
	Dedup              *DedupStore
	TurnHandler        TurnHandler
	MaxConcurrency     int           // semaphore cap for Pull and async turns (default 4)
	PollInterval       time.Duration // Pull loop poll interval when idle (default 50ms)
	TurnTimeout        time.Duration // detached turn timeout after HTTP 202 (0 = no extra timeout)
	MaxWebhookBody     int64         // default 1 MiB
	AuditSink          audit.Sink
	Metrics            *telemetry.StandardMetrics
	Clock              func() time.Time
	OnSecurityBlocked  func(channel, reason string, err error)
	OnTurnError        func(ev InboundEvent, err error)
}

// Bridge coordinates inbound Pull loops, inbound Webhook HTTP ingestion, thread-worktree binding,
// security guardrails, atomic idempotency, and durable Outbox delivery.
type Bridge struct {
	cfg   BridgeConfig
	dedup *DedupStore
	sem   chan struct{}

	turnMu   sync.Mutex
	inFlight int
	idleCh   chan struct{}

	mu    sync.RWMutex
	hooks map[string]HookConfig

	activePull atomic.Int64
	peakPull   atomic.Int64
}

// NewBridge constructs a Bridge with configured guardrails, dedup store, and concurrency semaphore.
func NewBridge(cfg BridgeConfig) *Bridge {
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = DefaultPullConcurrency
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPullPollInterval
	}
	if cfg.MaxWebhookBody <= 0 {
		cfg.MaxWebhookBody = DefaultMaxWebhookBodyBytes
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	dedup := cfg.Dedup
	if dedup == nil {
		dedup = NewDedupStore(DefaultDedupTTL, cfg.Clock)
	}
	return &Bridge{
		cfg:   cfg,
		dedup: dedup,
		sem:   make(chan struct{}, cfg.MaxConcurrency),
		hooks: make(map[string]HookConfig),
	}
}

// RegisterHook registers a webhook hook configuration for POST /v1/hooks/{hook_id}.
func (b *Bridge) RegisterHook(cfg HookConfig) error {
	id := strings.TrimSpace(cfg.HookID)
	if id == "" {
		return errors.New("channel: hook_id is required")
	}
	if strings.TrimSpace(cfg.Channel) == "" {
		cfg.Channel = "webhook:" + id
	}
	b.mu.Lock()
	b.hooks[id] = cfg
	b.mu.Unlock()
	return nil
}

// PeakPullConcurrency returns the highest concurrent active Pull turn watermark observed.
func (b *Bridge) PeakPullConcurrency() int64 {
	return b.peakPull.Load()
}

// ActivePullConcurrency returns the number of currently executing Pull turns.
func (b *Bridge) ActivePullConcurrency() int64 {
	return b.activePull.Load()
}

func (b *Bridge) beginTurn() {
	b.turnMu.Lock()
	if b.inFlight == 0 {
		b.idleCh = make(chan struct{})
	}
	b.inFlight++
	b.turnMu.Unlock()
}

func (b *Bridge) endTurn() {
	b.turnMu.Lock()
	b.inFlight--
	if b.inFlight == 0 && b.idleCh != nil {
		close(b.idleCh)
		b.idleCh = nil
	}
	b.turnMu.Unlock()
}

// Wait blocks until all detached background webhook and pull turns complete.
func (b *Bridge) Wait() {
	_ = b.WaitContext(context.Background())
}

// WaitContext waits for all in-flight turns to complete or ctx to expire without spawning
// extra goroutines or racing with subsequent turn admissions.
func (b *Bridge) WaitContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		b.turnMu.Lock()
		ch := b.idleCh
		b.turnMu.Unlock()
		if ch == nil {
			return nil
		}
		select {
		case <-ch:
			// Re-check in case another turn started concurrently before returning.
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// RunPullLoop runs the 3-phase Pull state machine against adapter until ctx is cancelled:
//   1. Acquire concurrency semaphore slot (backpressure: pauses PendingTopics when at max_concurrency)
//   2. Fetch pending-topics up to available capacity
//   3. Atomically ack each topic (topic-ack) and execute topic-turn asynchronously
func (b *Bridge) RunPullLoop(ctx context.Context, adapter PullAdapter) error {
	if adapter == nil {
		return errors.New("channel: pull adapter is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	for {
		if ctx.Err() != nil {
			b.Wait()
			return ctx.Err()
		}

		// Acquire at least 1 semaphore slot BEFORE polling pending-topics so we never pull
		// while at max_concurrency (smooth backpressure).
		select {
		case <-ctx.Done():
			b.Wait()
			return ctx.Err()
		case b.sem <- struct{}{}:
		}

		// Determine how many additional slots are free right now (1 already held + extra).
		extraSlots := cap(b.sem) - len(b.sem)
		limit := 1 + extraSlots

		topics, err := adapter.PendingTopics(ctx, limit)
		if err != nil {
			<-b.sem
			if ctx.Err() != nil {
				b.Wait()
				return ctx.Err()
			}
			if sleepErr := sleepWithContext(ctx, b.cfg.PollInterval); sleepErr != nil {
				b.Wait()
				return sleepErr
			}
			continue
		}

		if len(topics) == 0 {
			<-b.sem
			if sleepErr := sleepWithContext(ctx, b.cfg.PollInterval); sleepErr != nil {
				b.Wait()
				return sleepErr
			}
			continue
		}

		// Use the pre-acquired slot for topics[0], and acquire additional slots for remaining topics.
		usedFirstSlot := false
		for i, topic := range topics {
			if i == 0 {
				usedFirstSlot = true
			} else {
				select {
				case <-ctx.Done():
					b.Wait()
					return ctx.Err()
				case b.sem <- struct{}{}:
				}
			}

			ev := topic.Event
			if ev.Channel == "" {
				ev.Channel = adapter.Name()
			}

			// Validate inbound security guardrails before acking / dispatching.
			if secErr := b.cfg.Policy.ValidateInbound(ev); secErr != nil {
				<-b.sem
				b.recordSecurityBlock(ev.Channel, "inbound_guardrail", secErr)
				continue
			}

			// Transaction-safe dedup.
			if eid := ev.CanonicalEventID(); eid != "" && !b.dedup.TryClaim(ev.Channel, eid) {
				<-b.sem
				continue
			}

			// Phase 2: atomic topic-ack before launching turn.
			if ackErr := adapter.AckTopic(ctx, topic); ackErr != nil {
				<-b.sem
				continue
			}

			// Phase 3: async topic-turn bounded by semaphore.
			cur := b.activePull.Add(1)
			for {
				prev := b.peakPull.Load()
				if cur <= prev || b.peakPull.CompareAndSwap(prev, cur) {
					break
				}
			}

			b.beginTurn()
			go func(inbound InboundEvent) {
				defer b.endTurn()
				defer func() {
					b.activePull.Add(-1)
					<-b.sem
				}()
				turnCtx := context.WithoutCancel(ctx)
				if b.cfg.TurnTimeout > 0 {
					var cancel context.CancelFunc
					turnCtx, cancel = context.WithTimeout(turnCtx, b.cfg.TurnTimeout)
					defer cancel()
				}
				b.executeTurnAndDeliver(turnCtx, inbound, adapter)
			}(ev)
		}

		if !usedFirstSlot {
			<-b.sem
		}
	}
}

// WebhookHandler returns an http.Handler serving POST /v1/hooks/{hook_id}.
func (b *Bridge) WebhookHandler() http.Handler {
	return http.HandlerFunc(b.serveWebhook)
}

func (b *Bridge) serveWebhook(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is supported")
		return
	}

	hookID := extractHookID(r)
	if hookID == "" {
		writeJSONError(w, http.StatusNotFound, "hook_not_found", "missing hook_id")
		return
	}

	b.mu.RLock()
	hook, ok := b.hooks[hookID]
	b.mu.RUnlock()
	if !ok {
		writeJSONError(w, http.StatusNotFound, "hook_not_found", "unknown webhook hook")
		return
	}

	// Read bounded body.
	limited := io.LimitReader(r.Body, b.cfg.MaxWebhookBody+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}
	if int64(len(body)) > b.cfg.MaxWebhookBody {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "webhook payload exceeds limit")
		return
	}

	// Constant-time HMAC-SHA256 signature & replay window validation (never leak expected signature).
	sigHeader := r.Header.Get(hook.effectiveSigHeader())
	tsHeader := r.Header.Get(hook.effectiveTSHeader())
	if err := VerifyWebhookSignature(hook.Secret, body, sigHeader, tsHeader, b.cfg.Clock(), hook.effectiveReplayWindow()); err != nil {
		b.recordSecurityBlock(hook.Channel, "webhook_signature", err)
		writeJSONError(w, http.StatusUnauthorized, "unauthorized", "webhook authentication failed")
		return
	}

	var ev InboundEvent
	if len(body) > 0 {
		if err := json.Unmarshal(body, &ev); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_json", "malformed webhook JSON payload")
			return
		}
	}
	ev.HookID = hookID
	if ev.Channel == "" {
		ev.Channel = hook.Channel
	}
	ev.RawPayload = append(json.RawMessage(nil), body...)

	// Header Idempotency-Key takes precedence over JSON payload event_id.
	if idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key")); idemKey != "" {
		ev.ExternalEventID = idemKey
	}
	if p, ok := spi.PrincipalFromContext(r.Context()); ok && ev.Principal == nil {
		cp := p.Clone()
		ev.Principal = &cp
	}

	// Enforce inbound security guardrails before dedup & async dispatch.
	policy := b.cfg.Policy
	if hook.Policy != nil {
		policy = *hook.Policy
	}
	if err := policy.ValidateInbound(ev); err != nil {
		b.recordSecurityBlock(ev.Channel, "inbound_guardrail", err)
		writeJSONError(w, http.StatusForbidden, "forbidden", err.Error())
		return
	}

	// Atomic (channel, external_event_id) idempotency claim.
	eventID := ev.CanonicalEventID()
	if eventID != "" && !b.dedup.TryClaim(ev.Channel, eventID) {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":    "accepted",
			"duplicate": true,
			"event_id":  eventID,
		})
		return
	}

	// Detach from inbound HTTP request context so slow turns survive short webhook client timeouts (e.g. 2s/6s).
	detachedCtx := context.WithoutCancel(r.Context())
	b.beginTurn()
	go func(ctx context.Context, inbound InboundEvent, pol SecurityPolicy) {
		defer b.endTurn()
		if b.cfg.TurnTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, b.cfg.TurnTimeout)
			defer cancel()
		}
		b.executeTurnAndDeliverWithPolicy(ctx, inbound, nil, pol)
	}(detachedCtx, ev, policy)

	// Immediately acknowledge with HTTP 202 Accepted.
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":    "accepted",
		"duplicate": false,
		"event_id":  eventID,
	})
}

func extractHookID(r *http.Request) string {
	if id := strings.TrimSpace(r.PathValue("hook_id")); id != "" {
		return id
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	const prefix = "/v1/hooks/"
	if idx := strings.Index(path, prefix); idx >= 0 {
		rest := path[idx+len(prefix):]
		if rest != "" && !strings.Contains(rest, "/") {
			return rest
		}
	}
	return ""
}

func (b *Bridge) executeTurnAndDeliver(ctx context.Context, ev InboundEvent, fallbackSender OutboundSender) {
	b.executeTurnAndDeliverWithPolicy(ctx, ev, fallbackSender, b.cfg.Policy)
}

func (b *Bridge) executeTurnAndDeliverWithPolicy(ctx context.Context, ev InboundEvent, fallbackSender OutboundSender, policy SecurityPolicy) {
	var bindingPtr *ThreadBinding
	if b.cfg.Binder != nil && ev.CanonicalThreadID() != "" {
		bindReq := BindRequest{
			Channel:       ev.Channel,
			ChatID:        ev.ChatID,
			RootMessageID: ev.RootMessageID,
			ThreadID:      ev.CanonicalThreadID(),
		}
		if ev.BindingCard != nil && ev.BindingCard.RepoPath != "" {
			bindReq.RepoDir = ev.BindingCard.RepoPath
		}
		binding, _, err := b.cfg.Binder.BindOrGet(ctx, bindReq)
		if err != nil {
			if b.cfg.OnTurnError != nil {
				b.cfg.OnTurnError(ev, err)
			}
			return
		}
		bindingPtr = &binding
	}

	if b.cfg.TurnHandler == nil {
		return
	}

	reply, err := b.cfg.TurnHandler(ctx, ev, bindingPtr)
	if err != nil {
		if b.cfg.OnTurnError != nil {
			b.cfg.OnTurnError(ev, err)
		}
		return
	}

	if reply.Text == "" && reply.Target == "" && reply.CallbackURL == "" {
		return
	}
	if reply.Channel == "" {
		reply.Channel = ev.Channel
	}
	if reply.Target == "" {
		reply.Target = ev.ChatID
	}
	if reply.ThreadID == "" {
		reply.ThreadID = ev.CanonicalThreadID()
	}
	if reply.CallbackURL == "" {
		reply.CallbackURL = ev.CallbackURL
	}
	// Monotonic propagation of VisibilityRestricted from inbound event/principal to outbound reply.
	if ev.EffectiveVisibility() == spi.VisibilityRestricted {
		reply.Visibility = spi.VisibilityRestricted
	}
	reply = policy.PrepareOutbound(reply)

	if b.cfg.Outbox != nil {
		if _, err := b.cfg.Outbox.EnqueueAndDeliver(ctx, reply); err != nil && b.cfg.OnTurnError != nil {
			b.cfg.OnTurnError(ev, err)
		}
		return
	}
	if fallbackSender != nil {
		if err := fallbackSender.Deliver(ctx, reply); err != nil && b.cfg.OnTurnError != nil {
			b.cfg.OnTurnError(ev, err)
		}
	}
}

func (b *Bridge) recordSecurityBlock(channelName, reason string, err error) {
	if b.cfg.Metrics != nil && b.cfg.Metrics.SecurityBlocksTotal != nil {
		b.cfg.Metrics.SecurityBlocksTotal.Inc("channel", reason)
	}
	if b.cfg.AuditSink != nil {
		_ = b.cfg.AuditSink.Record(context.Background(), audit.Event{
			EventType:           "channel.security_block",
			ToolName:            channelName,
			RedactedArgsSummary: fmt.Sprintf("reason=%s err=%v", reason, err),
		}, false)
	}
	if b.cfg.OnSecurityBlocked != nil {
		b.cfg.OnSecurityBlocked(channelName, reason, err)
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}
