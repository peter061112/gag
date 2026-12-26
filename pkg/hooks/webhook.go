package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
)

const (
	defaultAsyncQueueSize = 64
	defaultAsyncWorkers   = 2
	maxWebhookRespBytes   = 64 * 1024
)

// WebhookRunnerConfig configures the SSRF-hardened HTTP Webhook hook runner.
type WebhookRunnerConfig struct {
	// NetPolicy configures pkg/security/netguard SSRF enforcement.
	// Defaults to RequireHTTPS=true, AllowLoopback=false, MaxRedirects=-1 (no redirects).
	NetPolicy *netguard.Policy

	// ClientOverride allows injecting a custom netguard-backed *http.Client (e.g., with custom TLS root CA for tests).
	// Even when supplied, NetPolicy.ValidateURL is strictly enforced before every outbound request.
	ClientOverride *http.Client

	Redactor       *redactor.Redactor
	DefaultTimeout time.Duration
	MaxOutputBytes int
	AsyncQueueSize int
	AsyncWorkers   int
}

type asyncWebhookJob struct {
	rule  HookRule
	input HookInput
}

// WebhookRunner dispatches HTTP/Webhook lifecycle hooks strictly via pkg/security/netguard
// after redacting the entire outbound JSON payload via pkg/security/redactor.
type WebhookRunner struct {
	policy         netguard.Policy
	client         *http.Client
	redactor       *redactor.Redactor
	defaultTimeout time.Duration
	maxOutputBytes int

	mu      sync.RWMutex
	closed  bool
	asyncCh chan asyncWebhookJob
	wg      sync.WaitGroup
}

// NewWebhookRunner creates a WebhookRunner backed by netguard.NewHTTPClient.
func NewWebhookRunner(cfg WebhookRunnerConfig) *WebhookRunner {
	policy := netguard.Policy{
		Consumer:      "hooks_webhook",
		RequireHTTPS:  true,
		AllowLoopback: false,
		MaxRedirects:  -1, // disable cross-domain auto-redirects
	}
	if cfg.NetPolicy != nil {
		policy = *cfg.NetPolicy
		if policy.Consumer == "" {
			policy.Consumer = "hooks_webhook"
		}
		if policy.MaxRedirects == 0 {
			policy.MaxRedirects = -1
		}
	}

	timeout := cfg.DefaultTimeout
	if timeout <= 0 {
		timeout = DefaultHookTimeout
	}
	maxOut := cfg.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxHookOutputBytes
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}

	client := cfg.ClientOverride
	if client == nil {
		client = netguard.NewHTTPClient(policy, timeout)
	}

	qSize := cfg.AsyncQueueSize
	if qSize <= 0 {
		qSize = defaultAsyncQueueSize
	}
	workers := cfg.AsyncWorkers
	if workers <= 0 {
		workers = defaultAsyncWorkers
	}

	wr := &WebhookRunner{
		policy:         policy,
		client:         client,
		redactor:       red,
		defaultTimeout: timeout,
		maxOutputBytes: maxOut,
		asyncCh:        make(chan asyncWebhookJob, qSize),
	}
	for i := 0; i < workers; i++ {
		wr.wg.Add(1)
		go wr.worker()
	}
	return wr
}

func (w *WebhookRunner) worker() {
	defer w.wg.Done()
	for job := range w.asyncCh {
		ctx, cancel := context.WithTimeout(context.Background(), job.rule.effectiveTimeout(w.defaultTimeout))
		_, _ = w.doSync(ctx, job.rule, job.input)
		cancel()
	}
}

// Close drains pending bounded async webhook jobs and shuts down workers cleanly.
func (w *WebhookRunner) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	close(w.asyncCh)
	w.mu.Unlock()
	w.wg.Wait()
	return nil
}

// Run dispatches a Webhook HookRule synchronously or via the bounded async observation queue.
func (w *WebhookRunner) Run(ctx context.Context, rule HookRule, input HookInput) (HookOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Pre-validate URL via netguard policy before either sync or async dispatch.
	if err := w.policy.ValidateURL(rule.URL); err != nil {
		return HookOutcome{
			Decision:  DecisionDeny,
			Reason:    err.Error(),
			ErrorCode: "ssrf_blocked",
			Carrier:   "http",
		}, err
	}

	if rule.Async {
		w.mu.RLock()
		defer w.mu.RUnlock()
		if w.closed {
			return HookOutcome{Decision: DecisionAllow, Carrier: "http", Reason: "webhook runner closed"}, nil
		}
		select {
		case w.asyncCh <- asyncWebhookJob{rule: rule, input: input}:
			return HookOutcome{Decision: DecisionAllow, Carrier: "http"}, nil
		default:
			// Bounded async queue saturated: drop observation without stalling ReAct loop.
			return HookOutcome{Decision: DecisionAllow, Carrier: "http", Reason: "async webhook queue full"}, nil
		}
	}

	return w.doSync(ctx, rule, input)
}

func (w *WebhookRunner) doSync(ctx context.Context, rule HookRule, input HookInput) (HookOutcome, error) {
	start := time.Now()

	rawJSON, err := json.Marshal(input)
	if err != nil {
		return HookOutcome{Decision: DecisionDeny, Carrier: "http"}, fmt.Errorf("hooks: marshal webhook payload: %w", err)
	}
	// Mandatory outbound redaction BEFORE writing to network socket!
	redactedBody, _ := w.redactor.RedactBytes(rawJSON)

	timeout := rule.effectiveTimeout(w.defaultTimeout)
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, rule.URL, bytes.NewReader(redactedBody))
	if err != nil {
		return w.handleError(rule, start, err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range rule.Headers {
		resolved, rErr := resolveHeaderRef(v)
		if rErr != nil {
			return w.handleError(rule, start, rErr)
		}
		req.Header.Set(k, resolved)
	}

	resp, err := w.client.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrSSRFBlocked) {
			return HookOutcome{
				Decision:   DecisionDeny,
				Reason:     err.Error(),
				ErrorCode:  "ssrf_blocked",
				Carrier:    "http",
				DurationMS: time.Since(start).Milliseconds(),
			}, err
		}
		return w.handleError(rule, start, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxWebhookRespBytes))
	if err != nil {
		return w.handleError(rule, start, err)
	}

	elapsedMS := time.Since(start).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return w.handleError(rule, start, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode))
	}

	out := HookOutcome{
		Decision:   DecisionAllow,
		Carrier:    "http",
		DurationMS: elapsedMS,
	}
	trimmed := bytes.TrimSpace(respBytes)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var dec struct {
			Decision          string          `json:"decision"`
			Reason            string          `json:"reason"`
			UpdatedInput      json.RawMessage `json:"updated_input"`
			AdditionalContext string          `json:"additional_context"`
			Cancel            bool            `json:"cancel"`
			Instructions      string          `json:"instructions"`
			CustomSummary     string          `json:"custom_summary"`
		}
		if err := json.Unmarshal(trimmed, &dec); err == nil {
			switch strings.ToLower(strings.TrimSpace(dec.Decision)) {
			case "deny":
				out.Decision = DecisionDeny
			case "ask":
				out.Decision = DecisionAsk
			default:
				out.Decision = DecisionAllow
			}
			out.Reason = TruncateAndRedactOutput(w.redactor, dec.Reason, w.maxOutputBytes)
			out.UpdatedInput = dec.UpdatedInput
			out.AdditionalContext = TruncateAndRedactOutput(w.redactor, dec.AdditionalContext, w.maxOutputBytes)
			out.Cancel = dec.Cancel
			out.Instructions = TruncateAndRedactOutput(w.redactor, dec.Instructions, w.maxOutputBytes)
			out.CustomSummary = TruncateAndRedactOutput(w.redactor, dec.CustomSummary, w.maxOutputBytes)
		}
	}
	return out, nil
}

func (w *WebhookRunner) handleError(rule HookRule, start time.Time, err error) (HookOutcome, error) {
	msg := TruncateAndRedactOutput(w.redactor, err.Error(), w.maxOutputBytes)
	elapsedMS := time.Since(start).Milliseconds()
	if rule.OnError == ErrorPolicyObserveOnly {
		return HookOutcome{
			Decision:   DecisionAllow,
			Reason:     msg,
			ErrorCode:  "webhook_error_observed",
			Carrier:    "http",
			DurationMS: elapsedMS,
		}, nil
	}
	return HookOutcome{
		Decision:   DecisionDeny,
		Reason:     msg,
		ErrorCode:  "webhook_error",
		Carrier:    "http",
		DurationMS: elapsedMS,
	}, errors.New(msg)
}

// resolveHeaderRef resolves {env:VAR} and {file:/path} indirect header references (FUN-128 §2.2).
func resolveHeaderRef(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{env:") && strings.HasSuffix(trimmed, "}") {
		envName := strings.TrimSpace(trimmed[len("{env:") : len(trimmed)-1])
		val, ok := os.LookupEnv(envName)
		if !ok {
			return "", fmt.Errorf("hooks: header env var %q not set", envName)
		}
		return val, nil
	}
	if strings.HasPrefix(trimmed, "{file:") && strings.HasSuffix(trimmed, "}") {
		filePath := strings.TrimSpace(trimmed[len("{file:") : len(trimmed)-1])
		data, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("hooks: read header file %q: %w", filePath, err)
		}
		return strings.TrimSpace(string(data)), nil
	}
	return raw, nil
}
