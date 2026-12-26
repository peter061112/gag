package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

const (
	DefaultAnthropicVersion = "2023-06-01"
	DefaultIdleTimeout      = 60 * time.Second
	DefaultMaxRetries       = 3
	DefaultInitialBackoff   = 200 * time.Millisecond
	DefaultMaxBackoff       = 10 * time.Second
)

// DriverMetrics tracks driver-specific observability counters on a telemetry.Registry.
type DriverMetrics struct {
	RetriesTotal             *telemetry.CounterVec
	IdleTimeoutsTotal        *telemetry.CounterVec
	UsageAnomaliesTotal      *telemetry.CounterVec
	CountTokensFallbackTotal *telemetry.CounterVec
}

// NewDriverMetrics registers driver counters onto reg (ignoring duplicates if already registered).
func NewDriverMetrics(reg *telemetry.Registry) (*DriverMetrics, error) {
	if reg == nil {
		return nil, nil
	}
	dm := &DriverMetrics{}
	var err error
	if dm.RetriesTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_llm_retries_total",
		Help:   "Total pre-first-token upstream retries by provider and reason.",
		Labels: []string{"provider", "reason"},
	}); err != nil {
		return nil, err
	}
	if dm.IdleTimeoutsTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_llm_idle_timeouts_total",
		Help:   "Total SSE stream idle watchdog timeouts by provider.",
		Labels: []string{"provider"},
	}); err != nil {
		return nil, err
	}
	if dm.UsageAnomaliesTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_llm_usage_anomalies_total",
		Help:   "Total usage bounds guard anomalies detected by provider and anomaly type.",
		Labels: []string{"provider", "anomaly"},
	}); err != nil {
		return nil, err
	}
	if dm.CountTokensFallbackTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_llm_count_tokens_fallback_total",
		Help:   "Total non-fatal count_tokens fallbacks by provider and HTTP status.",
		Labels: []string{"provider", "status"},
	}); err != nil {
		return nil, err
	}
	return dm, nil
}

// Config configures a pure-stdlib LLM protocol client.
type Config struct {
	ProviderName           string
	Protocol               Protocol
	BaseURL                string
	APIKey                 string
	AuthMode               AuthMode
	AnthropicVersion       string
	ExtraHeaders           map[string]string
	BodyOverrides          map[string]any
	Capabilities           ModelCapabilities
	PricingLookup          PricingSnapshotFunc
	HTTPClient             *http.Client
	Transport              http.RoundTripper
	TransportWrapper       func(http.RoundTripper) http.RoundTripper
	RequestSigner          func(ctx context.Context, req *http.Request) error
	URLBuilder             func(baseURL, endpoint string, model string) string
	Redactor               *redactor.Redactor
	DisableEgressRedaction bool
	Metrics                *telemetry.StandardMetrics
	DriverMetrics          *DriverMetrics
	Tracer                 telemetry.Tracer
	IdleTimeout            time.Duration
	MaxRetries             int // 0 -> DefaultMaxRetries (3); < 0 -> disable retries (0)
	InitialBackoff         time.Duration
	MaxBackoff             time.Duration
	Clock                  func() time.Time
	Sleep                  func(ctx context.Context, d time.Duration) error
	RandFloat64            func() float64
	OnUsageAnomaly         func(model string, anomalies []string, usage CanonicalUsage)
	OnCountTokensFallback  func(model string, statusCode int, estimated int64)
}

// Option mutates Config during Client construction.
type Option func(*Config)

// WithTransport injects a custom http.RoundTripper (e.g., VCR cassette recorder/replayer).
func WithTransport(rt http.RoundTripper) Option {
	return func(c *Config) { c.Transport = rt }
}

// WithTransportWrapper wraps the underlying http.RoundTripper without altering driver logic.
func WithTransportWrapper(wrapper func(http.RoundTripper) http.RoundTripper) Option {
	return func(c *Config) { c.TransportWrapper = wrapper }
}

// WithHTTPClient provides a custom *http.Client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Config) { c.HTTPClient = hc }
}

// WithRedactor sets the egress credential redactor (FUN-143).
func WithRedactor(r *redactor.Redactor) Option {
	return func(c *Config) { c.Redactor = r }
}

// WithMetrics wires canonical telemetry metrics (FUN-144).
func WithMetrics(std *telemetry.StandardMetrics, drv *DriverMetrics) Option {
	return func(c *Config) {
		c.Metrics = std
		c.DriverMetrics = drv
	}
}

// WithTracer wires a W3C distributed tracer (FUN-144).
func WithTracer(tr telemetry.Tracer) Option {
	return func(c *Config) { c.Tracer = tr }
}

// WithIdleTimeout overrides the SSE idle watchdog duration.
func WithIdleTimeout(d time.Duration) Option {
	return func(c *Config) { c.IdleTimeout = d }
}

// WithRetryPolicy configures max retries and backoff bounds. Pass maxRetries < 0 to disable retries.
func WithRetryPolicy(maxRetries int, initial, maxBackoff time.Duration) Option {
	return func(c *Config) {
		c.MaxRetries = maxRetries
		c.InitialBackoff = initial
		c.MaxBackoff = maxBackoff
	}
}

// WithPricingLookup attaches a dynamic catalog pricing resolver frozen at request StartedAt.
func WithPricingLookup(fn PricingSnapshotFunc) Option {
	return func(c *Config) { c.PricingLookup = fn }
}

// WithRequestSigner installs a pluggable request signer hook invoked right before dispatch.
func WithRequestSigner(fn func(ctx context.Context, req *http.Request) error) Option {
	return func(c *Config) { c.RequestSigner = fn }
}

// Client implements Provider (and Compacter for OpenAI Responses) over pure Go net/http.
type Client struct {
	cfg                    Config
	httpClient             *http.Client
	redactor               *redactor.Redactor
	tracer                 telemetry.Tracer
	maxRetries             int
	clock                  func() time.Time
	sleep                  func(ctx context.Context, d time.Duration) error
	randFloat              func() float64
	countTokensUnsupported sync.Map // map[string]bool keyed by model
}

// NewClient constructs a Client for OpenAI Chat, OpenAI Responses, or Anthropic Messages.
func NewClient(cfg Config, opts ...Option) (*Client, error) {
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.BaseURL == "" {
		return nil, wrapValidationError(ErrInvalidRequest, "base_url is required")
	}
	if cfg.Protocol == "" {
		cfg.Protocol = ProtocolOpenAIChat
	}
	switch cfg.Protocol {
	case ProtocolOpenAIChat, ProtocolOpenAIResponses, ProtocolAnthropic:
	default:
		return nil, wrapValidationError(ErrInvalidRequest, "unsupported protocol %q", cfg.Protocol)
	}
	if cfg.ProviderName == "" {
		if cfg.Protocol == ProtocolAnthropic {
			cfg.ProviderName = "anthropic"
		} else {
			cfg.ProviderName = "openai"
		}
	}
	if cfg.AuthMode == "" {
		if cfg.Protocol == ProtocolAnthropic {
			cfg.AuthMode = AuthXAPIKey
		} else {
			cfg.AuthMode = AuthBearer
		}
	}
	if cfg.AnthropicVersion == "" {
		cfg.AnthropicVersion = DefaultAnthropicVersion
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = DefaultMaxRetries
	} else if maxRetries < 0 {
		maxRetries = 0
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = DefaultInitialBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = DefaultMaxBackoff
	}

	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	sleepFn := cfg.Sleep
	if sleepFn == nil {
		sleepFn = defaultSleep
	}
	randFn := cfg.RandFloat64
	if randFn == nil {
		randFn = rand.Float64
	}
	tr := cfg.Tracer
	if tr == nil {
		tr = telemetry.NoopTracer()
	}

	var red *redactor.Redactor
	if !cfg.DisableEgressRedaction {
		red = cfg.Redactor
		if red == nil {
			red = redactor.New()
		}
	}

	hc := buildClientHTTP(cfg)

	return &Client{
		cfg:        cfg,
		httpClient: hc,
		redactor:   red,
		tracer:     tr,
		maxRetries: maxRetries,
		clock:      clock,
		sleep:      sleepFn,
		randFloat:  randFn,
	}, nil
}

func buildClientHTTP(cfg Config) *http.Client {
	var baseClient *http.Client
	if cfg.HTTPClient != nil {
		cp := *cfg.HTTPClient
		baseClient = &cp
	} else {
		baseClient = &http.Client{}
	}
	rt := cfg.Transport
	if rt == nil {
		rt = baseClient.Transport
	}
	if rt == nil {
		rt = http.DefaultTransport
	}
	if cfg.TransportWrapper != nil {
		rt = cfg.TransportWrapper(rt)
	}
	baseClient.Transport = rt
	return baseClient
}

// Protocol returns the client's configured wire protocol.
func (c *Client) Protocol() Protocol { return c.cfg.Protocol }

// ProviderName returns the client's configured provider name.
func (c *Client) ProviderName() string { return c.cfg.ProviderName }

// Stream executes a streaming LLM request over the configured protocol.
// Input validation (media magic bytes, size limits, required fields) runs synchronously
// before any HTTP traffic is emitted.
func (c *Client) Stream(ctx context.Context, req Request) (<-chan StreamEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Model) == "" {
		return nil, wrapValidationError(ErrInvalidRequest, "model is required")
	}

	caps := c.effectiveCapabilities(req)
	startedAt := req.StartedAt
	if startedAt.IsZero() {
		startedAt = c.clock()
	}
	frozenPricing := c.freezePricing(req.Model, startedAt, caps)

	// Apply FUN-143 egress credential redaction on a defensive clone so caller DAG stays untouched.
	sanitizedReq, _ := RedactEgressRequest(req, c.redactor)
	sanitizedReq.StartedAt = startedAt

	// Build & validate wire payload synchronously (catches invalid/oversized media with 0 HTTP calls).
	var endpoint string
	var bodyBytes []byte
	var err error
	switch c.cfg.Protocol {
	case ProtocolOpenAIChat:
		endpoint = "/v1/chat/completions"
		bodyBytes, err = c.encodeOpenAIChatRequest(sanitizedReq, caps)
	case ProtocolOpenAIResponses:
		endpoint = "/v1/responses"
		bodyBytes, err = c.encodeOpenAIResponsesRequest(sanitizedReq, caps)
	case ProtocolAnthropic:
		endpoint = "/v1/messages"
		bodyBytes, err = c.encodeAnthropicRequest(sanitizedReq, caps, true)
	}
	if err != nil {
		return nil, err
	}

	out := make(chan StreamEvent, 32)
	go c.runStreamWithRetries(ctx, endpoint, sanitizedReq, caps, frozenPricing, bodyBytes, out)
	return out, nil
}

func (c *Client) runStreamWithRetries(
	ctx context.Context,
	endpoint string,
	req Request,
	caps ModelCapabilities,
	frozenPricing ModelPricing,
	bodyBytes []byte,
	out chan<- StreamEvent,
) {
	defer close(out)

	spanCtx, span := c.tracer.Start(ctx, "llm.stream",
		telemetry.StringAttr("llm.provider", c.cfg.ProviderName),
		telemetry.StringAttr("llm.model", req.Model),
		telemetry.StringAttr("llm.protocol", string(c.cfg.Protocol)),
	)
	defer span.End()

	modelFamily := caps.ModelFamily
	if modelFamily == "" {
		modelFamily = req.Model
	}

	reqStart := c.clock()
	var firstTokenEmitted bool
	var ttftRecorded bool

	emit := func(ev StreamEvent) bool {
		if !firstTokenEmitted {
			switch ev.Kind {
			case EventThinkDelta, EventContentDelta, EventToolCallStart, EventToolCallDelta, EventToolCallDone:
				firstTokenEmitted = true
				if !ttftRecorded {
					ttftRecorded = true
					if c.cfg.Metrics != nil && c.cfg.Metrics.LLMTTFTSeconds != nil {
						elapsed := c.clock().Sub(reqStart).Seconds()
						if elapsed < 0 {
							elapsed = 0
						}
						c.cfg.Metrics.LLMTTFTSeconds.Observe(elapsed, c.cfg.ProviderName, modelFamily)
					}
				}
			}
		}
		if ev.Kind == EventUsage && ev.Usage != nil {
			c.recordUsageMetrics(req.Model, modelFamily, *ev.Usage)
		}
		select {
		case out <- ev:
			return true
		case <-ctx.Done():
			return false
		}
	}

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if ctx.Err() != nil {
			emit(StreamEvent{Kind: EventError, Err: ctx.Err()})
			return
		}

		attemptErr := c.streamOnce(spanCtx, span, endpoint, req, caps, frozenPricing, bodyBytes, &firstTokenEmitted, emit)
		if attemptErr == nil {
			return
		}

		// Record upstream error metric.
		layer := telemetry.UpstreamLayerUpstream
		var uerr *UpstreamError
		if errors.As(attemptErr, &uerr) && uerr.FaultLayer != "" {
			layer = uerr.FaultLayer
		}
		if c.cfg.Metrics != nil && c.cfg.Metrics.UpstreamErrorsTotal != nil {
			c.cfg.Metrics.UpstreamErrorsTotal.Inc(layer)
		}

		// HARD RED LINE: NEVER retry after the first visible token has been emitted!
		if firstTokenEmitted || ctx.Err() != nil {
			span.RecordError(attemptErr)
			emit(StreamEvent{Kind: EventError, Err: attemptErr})
			return
		}

		retryable := false
		var retryAfter time.Duration
		retryReason := "transport"
		if errors.As(attemptErr, &uerr) {
			retryable = uerr.IsRetryable()
			retryAfter = uerr.RetryAfter
			if uerr.InBandSSE {
				retryReason = "sse_" + uerr.ErrorType
			} else if uerr.StatusCode > 0 {
				retryReason = "http_" + strconv.Itoa(uerr.StatusCode)
			}
		}

		if !retryable || attempt == c.maxRetries {
			span.RecordError(attemptErr)
			emit(StreamEvent{Kind: EventError, Err: attemptErr})
			return
		}

		if c.cfg.DriverMetrics != nil && c.cfg.DriverMetrics.RetriesTotal != nil {
			c.cfg.DriverMetrics.RetriesTotal.Inc(c.cfg.ProviderName, retryReason)
		}

		backoff := computeBackoff(attempt, retryAfter, c.cfg.InitialBackoff, c.cfg.MaxBackoff, c.randFloat)
		if sleepErr := c.sleep(ctx, backoff); sleepErr != nil {
			span.RecordError(sleepErr)
			emit(StreamEvent{Kind: EventError, Err: sleepErr})
			return
		}
	}
}

func (c *Client) streamOnce(
	ctx context.Context,
	span telemetry.Span,
	endpoint string,
	req Request,
	caps ModelCapabilities,
	frozenPricing ModelPricing,
	bodyBytes []byte,
	firstTokenEmitted *bool,
	emit func(StreamEvent) bool,
) error {
	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()

	var idleFired atomic.Bool
	var timer *time.Timer
	if c.cfg.IdleTimeout > 0 {
		timer = time.AfterFunc(c.cfg.IdleTimeout, func() {
			idleFired.Store(true)
			cancelAttempt()
		})
		defer timer.Stop()
	}

	httpReq, err := c.newHTTPRequest(attemptCtx, http.MethodPost, endpoint, req.Model, bodyBytes, req.ExtraHeaders)
	if err != nil {
		return err
	}
	httpReq.Header.Set("Accept", "text/event-stream")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if idleFired.Load() {
			if c.cfg.DriverMetrics != nil && c.cfg.DriverMetrics.IdleTimeoutsTotal != nil {
				c.cfg.DriverMetrics.IdleTimeoutsTotal.Inc(c.cfg.ProviderName)
			}
			return &UpstreamError{
				Provider:   c.cfg.ProviderName,
				ErrorType:  "idle_timeout",
				Message:    "idle timeout waiting for upstream response headers",
				Retryable:  false,
				FaultLayer: ClassifyFaultLayer(0, nil, err),
				Cause:      ErrStreamIdleTimeout,
			}
		}
		return &UpstreamError{
			Provider:   c.cfg.ProviderName,
			ErrorType:  "connection_error",
			Message:    err.Error(),
			Retryable:  true,
			FaultLayer: ClassifyFaultLayer(0, nil, err),
			Cause:      err,
		}
	}
	defer resp.Body.Close()

	if timer != nil {
		timer.Reset(c.cfg.IdleTimeout)
	}

	telemetry.BackfillGatewayRequestIDs(span, resp.Header)
	gwID := strings.TrimSpace(resp.Header.Get("X-Oneapi-Request-Id"))
	upID := strings.TrimSpace(resp.Header.Get("X-Request-Id"))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return c.parseHTTPError(resp, gwID, upID)
	}

	watchedBody := &idleResetReader{
		r: resp.Body,
		onBytes: func() {
			if timer != nil {
				timer.Reset(c.cfg.IdleTimeout)
			}
		},
	}

	var parseErr error
	switch c.cfg.Protocol {
	case ProtocolOpenAIChat:
		parseErr = c.parseOpenAIChatStream(watchedBody, req, caps, frozenPricing, gwID, upID, firstTokenEmitted, emit)
	case ProtocolOpenAIResponses:
		parseErr = c.parseOpenAIResponsesStream(watchedBody, req, caps, frozenPricing, gwID, upID, firstTokenEmitted, emit)
	case ProtocolAnthropic:
		parseErr = c.parseAnthropicStream(watchedBody, req, caps, frozenPricing, gwID, upID, firstTokenEmitted, emit)
	}

	if parseErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if idleFired.Load() {
			if c.cfg.DriverMetrics != nil && c.cfg.DriverMetrics.IdleTimeoutsTotal != nil {
				c.cfg.DriverMetrics.IdleTimeoutsTotal.Inc(c.cfg.ProviderName)
			}
			return &UpstreamError{
				Provider:          c.cfg.ProviderName,
				ErrorType:         "idle_timeout",
				Message:           "stream idle watchdog timeout exceeded",
				AfterFirstToken:   *firstTokenEmitted,
				Retryable:         false,
				FaultLayer:        telemetry.UpstreamLayerUpstream,
				GatewayRequestID:  gwID,
				UpstreamRequestID: upID,
				Cause:             ErrStreamIdleTimeout,
			}
		}
		var uerr *UpstreamError
		if errors.As(parseErr, &uerr) {
			if *firstTokenEmitted {
				uerr.AfterFirstToken = true
				uerr.Retryable = false
			}
			return uerr
		}
		if errors.Is(parseErr, ErrEmptyResponse) {
			return parseErr
		}
		return &UpstreamError{
			Provider:          c.cfg.ProviderName,
			ErrorType:         "stream_error",
			Message:           parseErr.Error(),
			AfterFirstToken:   *firstTokenEmitted,
			Retryable:         !*firstTokenEmitted,
			FaultLayer:        telemetry.UpstreamLayerUpstream,
			GatewayRequestID:  gwID,
			UpstreamRequestID: upID,
			Cause:             parseErr,
		}
	}
	return nil
}

// CountTokens counts input tokens. For Anthropic, calls POST /v1/messages/count_tokens
// and gracefully falls back to local estimation on HTTP 404 or 501.
func (c *Client) CountTokens(ctx context.Context, req Request) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if strings.TrimSpace(req.Model) == "" {
		return 0, wrapValidationError(ErrInvalidRequest, "model is required")
	}
	caps := c.effectiveCapabilities(req)
	sanitizedReq, _ := RedactEgressRequest(req, c.redactor)

	if c.cfg.Protocol != ProtocolAnthropic {
		return EstimateTokens(sanitizedReq, caps.TokenizerFamily), nil
	}
	return c.countAnthropicTokens(ctx, sanitizedReq, caps)
}

// ListModels queries GET /v1/models and returns discovered model metadata.
func (c *Client) ListModels(ctx context.Context) ([]ModelInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	spanCtx, span := c.tracer.Start(ctx, "llm.list_models",
		telemetry.StringAttr("llm.provider", c.cfg.ProviderName),
	)
	defer span.End()

	httpReq, err := c.newHTTPRequest(spanCtx, http.MethodGet, "/v1/models", "", nil, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		span.RecordError(err)
		return nil, err
	}
	defer resp.Body.Close()

	telemetry.BackfillGatewayRequestIDs(span, resp.Header)
	gwID := strings.TrimSpace(resp.Header.Get("X-Oneapi-Request-Id"))
	upID := strings.TrimSpace(resp.Header.Get("X-Request-Id"))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		uerr := c.parseHTTPError(resp, gwID, upID)
		span.RecordError(uerr)
		return nil, uerr
	}

	var parsed struct {
		Data []ModelInfo `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("llm: decode /v1/models response: %w", err)
	}
	return parsed.Data, nil
}

// Embed calls POST /v1/embeddings and returns ordered embeddings with normalized usage.
func (c *Client) Embed(ctx context.Context, req EmbedRequest) (*EmbedResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(req.Model) == "" {
		return nil, wrapValidationError(ErrInvalidRequest, "embed model is required")
	}
	if len(req.Input) == 0 {
		return nil, wrapValidationError(ErrInvalidRequest, "embed input is required")
	}

	spanCtx, span := c.tracer.Start(ctx, "llm.embed",
		telemetry.StringAttr("llm.provider", c.cfg.ProviderName),
		telemetry.StringAttr("llm.model", req.Model),
	)
	defer span.End()

	startedAt := req.StartedAt
	if startedAt.IsZero() {
		startedAt = c.clock()
	}
	caps := c.cfg.Capabilities
	frozenPricing := c.freezePricing(req.Model, startedAt, caps)

	inputs := make([]string, len(req.Input))
	for i, s := range req.Input {
		if c.redactor != nil {
			inputs[i], _ = c.redactor.RedactString(s)
		} else {
			inputs[i] = s
		}
	}

	payload := map[string]any{
		"model": req.Model,
		"input": inputs,
	}
	if req.Dimensions > 0 {
		payload["dimensions"] = req.Dimensions
	}
	if req.EncodingFormat != "" {
		payload["encoding_format"] = req.EncodingFormat
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("llm: marshal embed request: %w", err)
	}

	httpReq, err := c.newHTTPRequest(spanCtx, http.MethodPost, "/v1/embeddings", req.Model, bodyBytes, req.ExtraHeaders)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		span.RecordError(err)
		return nil, err
	}
	defer resp.Body.Close()

	telemetry.BackfillGatewayRequestIDs(span, resp.Header)
	gwID := strings.TrimSpace(resp.Header.Get("X-Oneapi-Request-Id"))
	upID := strings.TrimSpace(resp.Header.Get("X-Request-Id"))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		uerr := c.parseHTTPError(resp, gwID, upID)
		span.RecordError(uerr)
		return nil, uerr
	}

	var parsed struct {
		Model string `json:"model"`
		Data  []struct {
			Index     int       `json:"index"`
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
		Usage struct {
			PromptTokens int64 `json:"prompt_tokens"`
			TotalTokens  int64 `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024*1024)).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("llm: decode /v1/embeddings response: %w", err)
	}

	slices.SortFunc(parsed.Data, func(a, b struct {
		Index     int       `json:"index"`
		Embedding []float64 `json:"embedding"`
	}) int {
		return a.Index - b.Index
	})

	embeddings := make([][]float64, len(parsed.Data))
	for i, item := range parsed.Data {
		embeddings[i] = item.Embedding
	}

	usage := NormalizeOpenAIUsage(
		parsed.Usage.PromptTokens, 0, parsed.Usage.TotalTokens,
		nil, nil, nil,
		startedAt, frozenPricing, caps.ContextLimit,
	)
	return &EmbedResponse{
		Model:             parsed.Model,
		Embeddings:        embeddings,
		Usage:             usage,
		GatewayRequestID:  gwID,
		UpstreamRequestID: upID,
	}, nil
}

// Compact calls POST /v1/responses/compact for server-side conversation compaction.
func (c *Client) Compact(ctx context.Context, req CompactRequest) (*CompactResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(req.Model) == "" {
		return nil, wrapValidationError(ErrInvalidRequest, "compact model is required")
	}

	spanCtx, span := c.tracer.Start(ctx, "llm.compact",
		telemetry.StringAttr("llm.provider", c.cfg.ProviderName),
		telemetry.StringAttr("llm.model", req.Model),
	)
	defer span.End()

	startedAt := req.StartedAt
	if startedAt.IsZero() {
		startedAt = c.clock()
	}
	caps := c.cfg.Capabilities
	frozenPricing := c.freezePricing(req.Model, startedAt, caps)

	payload := map[string]any{
		"model": req.Model,
	}
	if req.PreviousResponseID != "" {
		payload["previous_response_id"] = req.PreviousResponseID
	}
	if req.Instructions != "" {
		instr := req.Instructions
		if c.redactor != nil {
			instr, _ = c.redactor.RedactString(instr)
		}
		payload["instructions"] = instr
	}
	if len(req.Messages) > 0 {
		sanitized, _ := RedactEgressRequest(Request{Messages: req.Messages}, c.redactor)
		items, err := encodeResponsesInputItems(sanitized.Messages, caps)
		if err != nil {
			return nil, err
		}
		payload["input"] = items
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("llm: marshal compact request: %w", err)
	}

	httpReq, err := c.newHTTPRequest(spanCtx, http.MethodPost, "/v1/responses/compact", req.Model, bodyBytes, req.ExtraHeaders)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		span.RecordError(err)
		return nil, err
	}
	defer resp.Body.Close()

	telemetry.BackfillGatewayRequestIDs(span, resp.Header)
	gwID := strings.TrimSpace(resp.Header.Get("X-Oneapi-Request-Id"))
	upID := strings.TrimSpace(resp.Header.Get("X-Request-Id"))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		uerr := c.parseHTTPError(resp, gwID, upID)
		span.RecordError(uerr)
		return nil, uerr
	}

	var parsed struct {
		ID     string          `json:"id"`
		Output json.RawMessage `json:"output"`
		Usage  struct {
			InputTokens        int64 `json:"input_tokens"`
			OutputTokens       int64 `json:"output_tokens"`
			TotalTokens        int64 `json:"total_tokens"`
			InputTokensDetails *struct {
				CachedTokens *int64 `json:"cached_tokens"`
			} `json:"input_tokens_details"`
		} `json:"usage"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8*1024*1024)).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("llm: decode /v1/responses/compact response: %w", err)
	}

	var cacheRead *int64
	if parsed.Usage.InputTokensDetails != nil {
		cacheRead = parsed.Usage.InputTokensDetails.CachedTokens
	}
	usage := NormalizeOpenAIUsage(
		parsed.Usage.InputTokens, parsed.Usage.OutputTokens, parsed.Usage.TotalTokens,
		cacheRead, nil, nil,
		startedAt, frozenPricing, caps.ContextLimit,
	)

	return &CompactResponse{
		ID:                parsed.ID,
		Output:            parsed.Output,
		Usage:             usage,
		GatewayRequestID:  gwID,
		UpstreamRequestID: upID,
	}, nil
}

func (c *Client) newHTTPRequest(
	ctx context.Context,
	method string,
	endpoint string,
	model string,
	body []byte,
	extraHeaders map[string]string,
) (*http.Request, error) {
	var targetURL string
	if c.cfg.URLBuilder != nil {
		targetURL = c.cfg.URLBuilder(c.cfg.BaseURL, endpoint, model)
	} else {
		targetURL = c.cfg.BaseURL + endpoint
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if c.cfg.Protocol == ProtocolAnthropic {
		req.Header.Set("anthropic-version", c.cfg.AnthropicVersion)
	}

	switch c.cfg.AuthMode {
	case AuthBearer:
		if c.cfg.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
		}
	case AuthXAPIKey:
		if c.cfg.APIKey != "" {
			req.Header.Set("x-api-key", c.cfg.APIKey)
		}
	case AuthAPIKeyHeader:
		if c.cfg.APIKey != "" {
			req.Header.Set("api-key", c.cfg.APIKey)
		}
	case AuthNone:
		// Explicitly omit any Authorization header (e.g., passwordless local Ollama/vLLM).
	}

	for k, v := range c.cfg.ExtraHeaders {
		req.Header.Set(k, v)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	// Inject W3C traceparent / tracestate (FUN-144).
	telemetry.InjectHTTP(ctx, req.Header)

	if c.cfg.RequestSigner != nil {
		if err := c.cfg.RequestSigner(ctx, req); err != nil {
			return nil, fmt.Errorf("llm: request signer failed: %w", err)
		}
	}
	return req, nil
}

func (c *Client) parseHTTPError(resp *http.Response, gwID, upID string) *UpstreamError {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	errType := ""
	errMsg := strings.TrimSpace(string(raw))

	var envelope struct {
		Error struct {
			Type    string `json:"type"`
			Code    any    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &envelope) == nil && (envelope.Error.Message != "" || envelope.Error.Type != "") {
		errType = envelope.Error.Type
		if errType == "" && envelope.Error.Code != nil {
			errType = fmt.Sprint(envelope.Error.Code)
		}
		if envelope.Error.Message != "" {
			errMsg = envelope.Error.Message
		}
	}
	if errMsg == "" {
		errMsg = http.StatusText(resp.StatusCode)
	}
	// Redact any accidentally echoed secret in upstream error text.
	if c.redactor != nil {
		errMsg, _ = c.redactor.RedactString(errMsg)
	}

	retryAfter, _ := ParseRetryAfter(resp.Header.Get("Retry-After"), c.clock())
	return &UpstreamError{
		StatusCode:        resp.StatusCode,
		Provider:          c.cfg.ProviderName,
		ErrorType:         errType,
		Message:           errMsg,
		RetryAfter:        retryAfter,
		Retryable:         IsRetryableStatus(resp.StatusCode),
		FaultLayer:        ClassifyFaultLayer(resp.StatusCode, resp.Header, nil),
		GatewayRequestID:  gwID,
		UpstreamRequestID: upID,
	}
}

func (c *Client) effectiveCapabilities(req Request) ModelCapabilities {
	if req.Capabilities != nil {
		return *req.Capabilities
	}
	return c.cfg.Capabilities
}

func (c *Client) freezePricing(model string, startedAt time.Time, caps ModelCapabilities) ModelPricing {
	if c.cfg.PricingLookup != nil {
		p := c.cfg.PricingLookup(model, startedAt)
		if p.Known {
			return p
		}
	}
	return caps.Pricing
}

func (c *Client) recordUsageMetrics(model, modelFamily string, usage CanonicalUsage) {
	if len(usage.Anomalies) > 0 {
		if c.cfg.DriverMetrics != nil && c.cfg.DriverMetrics.UsageAnomaliesTotal != nil {
			for _, a := range usage.Anomalies {
				c.cfg.DriverMetrics.UsageAnomaliesTotal.Inc(c.cfg.ProviderName, a)
			}
		}
		if c.cfg.OnUsageAnomaly != nil {
			c.cfg.OnUsageAnomaly(model, slices.Clone(usage.Anomalies), usage)
		}
	}
	if c.cfg.Metrics != nil && c.cfg.Metrics.LLMTokensTotal != nil {
		ck := strconv.FormatBool(usage.CacheKnown)
		if usage.InputTokens > 0 {
			c.cfg.Metrics.LLMTokensTotal.Add(float64(usage.InputTokens), c.cfg.ProviderName, modelFamily, "input", ck)
		}
		if usage.OutputTokens > 0 {
			c.cfg.Metrics.LLMTokensTotal.Add(float64(usage.OutputTokens), c.cfg.ProviderName, modelFamily, "output", ck)
		}
		if usage.CacheReadTokens > 0 {
			c.cfg.Metrics.LLMTokensTotal.Add(float64(usage.CacheReadTokens), c.cfg.ProviderName, modelFamily, "cache_read", ck)
		}
		if usage.CacheWriteTokens > 0 {
			c.cfg.Metrics.LLMTokensTotal.Add(float64(usage.CacheWriteTokens), c.cfg.ProviderName, modelFamily, "cache_write", ck)
		}
	}
}
