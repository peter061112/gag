package agmem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

const (
	maxResponseBodyBytes = 4 * 1024 * 1024
	maxDirRunes          = 128
	maxTrackedTurns      = 1024
)

// Client is a pure Go standard-library AGMem client with SSRF-guarded transport,
// multi-mode authentication, local agmemd failover, positive-only LRU+TTL caching,
// read-only degradation, tenant isolation, and distillation/sync hooks.
type Client struct {
	cfg Config

	remoteBaseURL string
	localBaseURL  string
	authMode      AuthMode
	localAuthMode AuthMode
	configRO      bool

	remoteHTTP *http.Client
	localHTTP  *http.Client

	searchTimeout          time.Duration
	writeTimeout           time.Duration
	healthTimeout          time.Duration
	localRetryInterval     time.Duration
	asyncDistillTimeout    time.Duration
	asyncDistillMaxRunes   int
	minPushRunes           int
	maxPushRunes           int
	maxPushesPerTurn       int
	similarityThreshold    float64
	rollingSyncInterval    int
	maxClosureSegmentRunes int

	cache    *QueryCache
	redactor *redactor.Redactor
	tracer   telemetry.Tracer
	clock    func() time.Time

	degradedReadOnly atomic.Bool

	localMu             sync.RWMutex
	localUnhealthyUntil time.Time

	turnMu     sync.Mutex
	turnCounts map[string]int

	bgCtx    context.Context
	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup
	closed   atomic.Bool
}

// NewClient constructs a configured AGMem Client.
// If neither RemoteURL nor LocalDaemonEnabled is set, the returned client has Enabled() == false
// and exposes zero tools, preserving L0 zero-overhead discipline.
func NewClient(cfg Config) (*Client, error) {
	authMode, err := resolveAuthMode(cfg)
	if err != nil {
		return nil, err
	}

	localAuthMode := cfg.LocalDaemonAuthMode
	if localAuthMode == "" {
		localAuthMode = AuthModeNone
	} else if !isValidAuthMode(localAuthMode) {
		return nil, fmt.Errorf("%w: unsupported local auth mode %q", ErrInvalidArgument, localAuthMode)
	}

	if cfg.DefaultDir != "" {
		normDir, err := ValidateDir(cfg.DefaultDir)
		if err != nil {
			return nil, err
		}
		cfg.DefaultDir = normDir
	}

	remoteBase := strings.TrimRight(strings.TrimSpace(cfg.RemoteURL), "/")
	localBase := ""
	if cfg.LocalDaemonEnabled {
		localBase = strings.TrimRight(strings.TrimSpace(cfg.LocalDaemonURL), "/")
		if localBase == "" {
			localBase = DefaultLocalDaemonURL
		}
	}

	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	searchTimeout := cfg.SearchTimeout
	if searchTimeout <= 0 {
		searchTimeout = DefaultSearchTimeout
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultWriteTimeout
	}
	healthTimeout := cfg.HealthTimeout
	if healthTimeout <= 0 {
		healthTimeout = DefaultHealthTimeout
	}
	localRetry := cfg.LocalRetryInterval
	if localRetry <= 0 {
		localRetry = DefaultLocalRetryInterval
	}
	asyncTimeout := cfg.AsyncDistillTimeout
	if asyncTimeout <= 0 {
		asyncTimeout = DefaultAsyncDistillTimeout
	}
	asyncMaxRunes := cfg.AsyncDistillMaxRunes
	if asyncMaxRunes <= 0 {
		asyncMaxRunes = DefaultAsyncDistillMaxRunes
	}
	minPush := cfg.MinPushRunes
	if minPush <= 0 {
		minPush = DefaultMinPushRunes
	}
	maxPush := cfg.MaxPushRunes
	if maxPush <= 0 {
		maxPush = DefaultMaxPushRunes
	}
	maxPerTurn := cfg.MaxPushesPerTurn
	if maxPerTurn <= 0 {
		maxPerTurn = DefaultMaxPushesPerTurn
	}
	simThreshold := cfg.SimilarityThreshold
	if simThreshold <= 0 {
		simThreshold = DefaultSimilarityThreshold
	}
	rollingInterval := cfg.RollingSyncInterval
	if rollingInterval <= 0 {
		rollingInterval = DefaultRollingSyncInterval
	}
	maxClosureRunes := cfg.MaxClosureSegmentRunes
	if maxClosureRunes <= 0 {
		maxClosureRunes = DefaultMaxClosureSegmentRunes
	}

	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	// Register configured client credentials so they can never leak into KB writes or audit logs.
	registerSecretIfPresent(red, "agmem_machine_token", cfg.MachineToken)
	registerSecretIfPresent(red, "agmem_oidc_token", cfg.OIDCToken)
	registerSecretIfPresent(red, "agmem_readonly_token", cfg.ReadOnlyToken)
	registerSecretIfPresent(red, "agmem_api_key", cfg.APIKey)

	tracer := cfg.Tracer
	if tracer == nil {
		tracer = telemetry.NoopTracer()
	}

	remotePolicy := netguard.Policy{
		Consumer:     "agmem",
		MaxRedirects: -1,
		OnDecision:   cfg.OnNetguardDecision,
	}
	if cfg.RemoteNetguardPolicy != nil {
		remotePolicy = *cfg.RemoteNetguardPolicy
		if remotePolicy.Consumer == "" {
			remotePolicy.Consumer = "agmem"
		}
		if remotePolicy.OnDecision == nil {
			remotePolicy.OnDecision = cfg.OnNetguardDecision
		}
	}

	localPorts := slices.Clone(cfg.LocalDaemonAllowedPorts)
	if len(localPorts) == 0 {
		localPorts = []uint16{DefaultLocalDaemonPort}
	}
	localPolicy := netguard.Policy{
		Consumer:             "agmem",
		AllowedLoopbackPorts: localPorts,
		MaxRedirects:         -1,
		OnDecision:           cfg.OnNetguardDecision,
	}

	var cache *QueryCache
	if !cfg.DisableCache {
		cache = NewQueryCache(cfg.CacheCapacity, cfg.CacheTTL, clock)
	}

	configRO := cfg.ReadOnly ||
		(authMode == AuthModeBearer &&
			strings.TrimSpace(cfg.ReadOnlyToken) != "" &&
			strings.TrimSpace(cfg.MachineToken) == "" &&
			strings.TrimSpace(cfg.OIDCToken) == "" &&
			cfg.TokenProvider == nil)

	bgCtx, bgCancel := context.WithCancel(context.Background())

	c := &Client{
		cfg:                    cfg,
		remoteBaseURL:          remoteBase,
		localBaseURL:           localBase,
		authMode:               authMode,
		localAuthMode:          localAuthMode,
		configRO:               configRO,
		remoteHTTP:             netguard.NewHTTPClient(remotePolicy, maxDuration(writeTimeout, asyncTimeout)+5*time.Second),
		localHTTP:              netguard.NewHTTPClient(localPolicy, maxDuration(searchTimeout, writeTimeout)+5*time.Second),
		searchTimeout:          searchTimeout,
		writeTimeout:           writeTimeout,
		healthTimeout:          healthTimeout,
		localRetryInterval:     localRetry,
		asyncDistillTimeout:    asyncTimeout,
		asyncDistillMaxRunes:   asyncMaxRunes,
		minPushRunes:           minPush,
		maxPushRunes:           maxPush,
		maxPushesPerTurn:       maxPerTurn,
		similarityThreshold:    simThreshold,
		rollingSyncInterval:    rollingInterval,
		maxClosureSegmentRunes: maxClosureRunes,
		cache:                  cache,
		redactor:               red,
		tracer:                 tracer,
		clock:                  clock,
		turnCounts:             make(map[string]int),
		bgCtx:                  bgCtx,
		bgCancel:               bgCancel,
	}
	return c, nil
}

func registerSecretIfPresent(r *redactor.Redactor, kind, val string) {
	if r != nil && strings.TrimSpace(val) != "" {
		r.RegisterLiteral(kind, strings.TrimSpace(val))
	}
}

func maxDuration(a, b time.Duration) time.Duration {
	if a >= b {
		return a
	}
	return b
}

func isValidAuthMode(m AuthMode) bool {
	return m == AuthModeBearer || m == AuthModeAPIKey || m == AuthModeNone
}

func resolveAuthMode(cfg Config) (AuthMode, error) {
	if cfg.AuthMode != "" {
		if !isValidAuthMode(cfg.AuthMode) {
			return "", fmt.Errorf("%w: unsupported auth mode %q", ErrInvalidArgument, cfg.AuthMode)
		}
		return cfg.AuthMode, nil
	}
	if strings.TrimSpace(cfg.APIKey) != "" {
		return AuthModeAPIKey, nil
	}
	if strings.TrimSpace(cfg.MachineToken) != "" ||
		strings.TrimSpace(cfg.OIDCToken) != "" ||
		strings.TrimSpace(cfg.ReadOnlyToken) != "" ||
		cfg.TokenProvider != nil {
		return AuthModeBearer, nil
	}
	return AuthModeNone, nil
}

// Enabled reports whether at least one AGMem backend (remote or local agmemd) is configured.
func (c *Client) Enabled() bool {
	if c == nil {
		return false
	}
	return c.remoteBaseURL != "" || c.localBaseURL != ""
}

// AuthMode returns the resolved remote authentication mode.
func (c *Client) AuthMode() AuthMode {
	if c == nil {
		return AuthModeNone
	}
	return c.authMode
}

// IsReadOnly reports whether write operations are currently disabled due to configuration,
// 404-masked runtime degradation, or a read-only spi.Principal in ctx.
func (c *Client) IsReadOnly(ctx context.Context) bool {
	if c == nil {
		return true
	}
	if c.configRO || c.degradedReadOnly.Load() {
		return true
	}
	if p, ok := spi.PrincipalFromContext(ctx); ok && p.IsReadOnly() {
		return true
	}
	return false
}

// FAQQuestions returns configured warm-up FAQ questions or the neutral defaults.
func (c *Client) FAQQuestions() []string {
	if c != nil && len(c.cfg.FAQQuestions) > 0 {
		return slices.Clone(c.cfg.FAQQuestions)
	}
	return FAQQuestions()
}

// Cache returns the client's positive-only QueryCache (nil when caching is disabled).
func (c *Client) Cache() *QueryCache {
	if c == nil {
		return nil
	}
	return c.cache
}

// Close cancels background warm-up/distillation work, waits for completion, and closes idle HTTP sockets.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	if c.closed.Swap(true) {
		return nil
	}
	c.bgCancel()
	c.bgWG.Wait()
	if c.remoteHTTP != nil {
		c.remoteHTTP.CloseIdleConnections()
	}
	if c.localHTTP != nil {
		c.localHTTP.CloseIdleConnections()
	}
	return nil
}

// ValidateDir validates and normalizes a single-layer KB directory scope (e.g. "ops" or "ops/" -> "ops").
// Multi-level paths, path traversal (".."), absolute paths, backslashes, URL delimiters, and control chars are rejected.
func ValidateDir(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", nil
	}
	// Allow a single optional trailing slash (e.g. "ops/").
	norm := strings.TrimSuffix(trimmed, "/")
	if norm == "" {
		return "", fmt.Errorf("%w: empty directory after slash normalization", ErrInvalidDir)
	}
	if utf8.RuneCountInString(norm) > maxDirRunes {
		return "", fmt.Errorf("%w: directory name exceeds %d runes", ErrInvalidDir, maxDirRunes)
	}
	if norm == "." || norm == ".." || strings.Contains(norm, "..") {
		return "", fmt.Errorf("%w: path traversal not allowed in %q", ErrInvalidDir, dir)
	}
	if strings.ContainsAny(norm, `/\?#%`) {
		return "", fmt.Errorf("%w: nested or unsafe characters not allowed in %q", ErrInvalidDir, dir)
	}
	for _, r := range norm {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: control character not allowed in %q", ErrInvalidDir, dir)
		}
	}
	return norm, nil
}

// SanitizeURL enforces the http:// and https:// scheme allowlist via both events.IsSafeSourceURL
// and redactor.ValidateSafeWebURL, blocking javascript:, data:, vbscript:, file:, and control chars,
// while stripping any embedded userinfo credentials.
func SanitizeURL(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	if !events.IsSafeSourceURL(trimmed) {
		return "", false
	}
	if err := redactor.ValidateSafeWebURL(trimmed); err != nil {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", false
	}
	if u.User != nil {
		u.User = nil
		return u.String(), true
	}
	return trimmed, true
}

// SanitizeHitURLs cleans SourceURL and DocURLs on hit in-place, returning the count of stripped unsafe URLs.
func SanitizeHitURLs(hit *SearchHit) int {
	if hit == nil {
		return 0
	}
	stripped := 0
	if strings.TrimSpace(hit.SourceURL) != "" {
		if safe, ok := SanitizeURL(hit.SourceURL); ok {
			hit.SourceURL = safe
		} else {
			hit.SourceURL = ""
			stripped++
		}
	}
	if len(hit.DocURLs) > 0 {
		clean := make([]string, 0, len(hit.DocURLs))
		seen := make(map[string]struct{}, len(hit.DocURLs))
		for _, raw := range hit.DocURLs {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			safe, ok := SanitizeURL(raw)
			if !ok {
				stripped++
				continue
			}
			if _, dup := seen[safe]; !dup {
				seen[safe] = struct{}{}
				clean = append(clean, safe)
			}
		}
		hit.DocURLs = clean
	}
	return stripped
}

// CosineSimilarity computes the cosine similarity in [-1, 1] between two equal-length vectors.
// Returns 0 for empty, mismatched, zero-norm, or non-finite inputs.
func CosineSimilarity(a, b []float64) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, normA, normB float64
	for i := range a {
		if math.IsNaN(a[i]) || math.IsInf(a[i], 0) || math.IsNaN(b[i]) || math.IsInf(b[i], 0) {
			return 0
		}
		dot += a[i] * b[i]
		normA += a[i] * a[i]
		normB += b[i] * b[i]
	}
	if normA <= 0 || normB <= 0 {
		return 0
	}
	return dot / (math.Sqrt(normA) * math.Sqrt(normB))
}

// TextCosineSimilarity computes a deterministic pure-Go term-frequency cosine similarity
// over normalized word tokens and CJK rune bigrams as a fallback when no Embedder is configured.
func TextCosineSimilarity(a, b string) float64 {
	va := textTermFreq(a)
	vb := textTermFreq(b)
	if len(va) == 0 || len(vb) == 0 {
		return 0
	}
	var dot, normA, normB float64
	for k, ca := range va {
		normA += ca * ca
		if cb, ok := vb[k]; ok {
			dot += ca * cb
		}
	}
	for _, cb := range vb {
		normB += cb * cb
	}
	if normA <= 0 || normB <= 0 {
		return 0
	}
	return dot / (math.Sqrt(normA) * math.Sqrt(normB))
}

func textTermFreq(s string) map[string]float64 {
	tf := make(map[string]float64)
	var word strings.Builder
	var cjk []rune
	flushWord := func() {
		if word.Len() > 0 {
			tf[word.String()]++
			word.Reset()
		}
	}
	flushCJK := func() {
		if len(cjk) == 1 {
			tf[string(cjk[0])]++
		} else {
			for i := 0; i+1 < len(cjk); i++ {
				tf[string(cjk[i:i+2])]++
			}
		}
		cjk = cjk[:0]
	}
	for _, r := range strings.ToLower(s) {
		switch {
		case unicode.Is(unicode.Han, r):
			flushWord()
			cjk = append(cjk, r)
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			flushCJK()
			word.WriteRune(r)
		default:
			flushWord()
			flushCJK()
		}
	}
	flushWord()
	flushCJK()
	return tf
}

// IsWriteBlocked enforces the unconditional write hard-block for VisibilityRestricted
// and OutcomeCancelled across all write, rolling sync, and distillation paths.
func IsWriteBlocked(ctx context.Context, vis spi.Visibility, outcome RunOutcome) (bool, string, error) {
	if vis == spi.VisibilityRestricted {
		return true, "visibility_restricted", ErrWriteBlockedRestricted
	}
	if p, ok := spi.PrincipalFromContext(ctx); ok && p.IsRestricted() {
		return true, "visibility_restricted", ErrWriteBlockedRestricted
	}
	if outcome == OutcomeCancelled {
		return true, "outcome_cancelled", ErrWriteBlockedCancelled
	}
	if ctxOutcome, ok := OutcomeFromContext(ctx); ok && ctxOutcome == OutcomeCancelled {
		return true, "outcome_cancelled", ErrWriteBlockedCancelled
	}
	return false, "", nil
}

// EnsureDirStartup idempotently ensures target KB directory exists at startup.
// Both HTTP 2xx and 409 Conflict are treated as ready; transient network failures
// emit a structured notice and return non-blockingly without failing startup.
func (c *Client) EnsureDirStartup(ctx context.Context, kb, dir string) (EnsureDirResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || !c.Enabled() {
		return EnsureDirResult{}, ErrNotConfigured
	}
	if c.closed.Load() {
		return EnsureDirResult{}, ErrClosed
	}

	resolvedKB := c.resolveKB(kb)
	if resolvedKB == "" {
		return EnsureDirResult{}, fmt.Errorf("%w: kb is required", ErrInvalidArgument)
	}
	targetDir := strings.TrimSpace(dir)
	if targetDir == "" {
		targetDir = c.cfg.DefaultDir
	}
	normDir, err := ValidateDir(targetDir)
	if err != nil {
		return EnsureDirResult{}, err
	}
	if normDir == "" {
		return EnsureDirResult{KB: resolvedKB, Ready: true}, nil
	}

	res := EnsureDirResult{KB: resolvedKB, Dir: normDir}
	if c.IsReadOnly(ctx) {
		res.Degraded = true
		res.ReadOnly = true
		return res, nil
	}

	principal, err := c.resolvePrincipal(ctx)
	if err != nil {
		return EnsureDirResult{}, err
	}

	payload := map[string]any{
		"dir":       normDir,
		"tenant_id": principal.TenantID,
		"owner_id":  principal.OwnerID(),
	}
	opCtx, cancel := context.WithTimeout(ctx, c.writeTimeout)
	defer cancel()

	endpoint := "/api/kb/" + url.PathEscape(resolvedKB) + "/dirs"
	statusCode, err := c.doJSON(opCtx, c.writeBackend(), "ensure_dir", http.MethodPost, endpoint, payload, nil, principal)
	res.StatusCode = statusCode
	if err == nil {
		res.Ready = true
		return res, nil
	}
	if errors.Is(err, netguard.ErrSSRFBlocked) {
		return res, err
	}
	var stErr *httpStatusError
	if errors.As(err, &stErr) {
		res.StatusCode = stErr.StatusCode
		if stErr.StatusCode == http.StatusConflict {
			res.Ready = true
			res.AlreadyExisted = true
			return res, nil
		}
		if stErr.StatusCode == http.StatusNotFound {
			c.handleMaskedReadOnly(ctx, "ensure_dir", stErr.StatusCode)
			res.Degraded = true
			res.ReadOnly = true
			return res, nil
		}
	}

	res.Degraded = true
	res.Error = err.Error()
	c.emitNotice(ctx, events.NoticePayload{
		Level:   "warning",
		Code:    "agmem_ensure_dir_degraded",
		Message: "AGMem startup directory check degraded; continuing startup non-blockingly",
		Details: map[string]any{
			"kb":     resolvedKB,
			"dir":    normDir,
			"reason": classifyTransportReason(err),
		},
	})
	return res, nil
}

// WarmAsync asynchronously pre-populates the positive-only query cache with FAQ questions
// without blocking startup or caller turns.
func (c *Client) WarmAsync(ctx context.Context, questions []string) <-chan WarmResult {
	ch := make(chan WarmResult, 1)
	if c == nil || !c.Enabled() || c.closed.Load() {
		close(ch)
		return ch
	}

	qs := questions
	if len(qs) == 0 {
		qs = c.FAQQuestions()
	} else {
		qs = slices.Clone(qs)
	}
	if len(qs) == 0 {
		ch <- WarmResult{}
		close(ch)
		return ch
	}

	baseCtx := context.WithoutCancel(ctx)
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	c.bgWG.Add(1)
	go func() {
		defer c.bgWG.Done()
		defer close(ch)

		warmCtx, cancel := context.WithCancel(baseCtx)
		defer cancel()
		stopBridge := context.AfterFunc(c.bgCtx, cancel)
		defer stopBridge()

		var res WarmResult
		res.Total = len(qs)
		for _, q := range qs {
			if warmCtx.Err() != nil {
				res.Failed += res.Total - (res.Succeeded + res.Failed)
				break
			}
			q = strings.TrimSpace(q)
			if q == "" {
				continue
			}
			sr, err := c.Search(warmCtx, SearchRequest{
				Query: q,
				KB:    c.cfg.DefaultKB,
				Dir:   c.cfg.DefaultDir,
				TopK:  DefaultTopK,
			})
			if err != nil || sr.Degraded {
				res.Failed++
				continue
			}
			res.Succeeded++
			if sr.CacheHit {
				res.CacheHits++
			}
		}
		ch <- res
	}()
	return ch
}

// ProbeLocalDaemon checks GET /health on local agmemd and updates its health status.
func (c *Client) ProbeLocalDaemon(ctx context.Context) bool {
	if c == nil || c.localBaseURL == "" || c.closed.Load() {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, c.healthTimeout)
	defer cancel()

	p, _ := spi.PrincipalFromContext(ctx)
	_, err := c.doJSON(probeCtx, "agmemd", "health", http.MethodGet, "/health", nil, nil, p)
	if err != nil {
		c.markLocalUnhealthy()
		return false
	}
	c.markLocalHealthy()
	return true
}

func (c *Client) isLocalEligible() bool {
	if c.localBaseURL == "" {
		return false
	}
	c.localMu.RLock()
	until := c.localUnhealthyUntil
	c.localMu.RUnlock()
	if until.IsZero() {
		return true
	}
	return !c.clock().Before(until)
}

func (c *Client) markLocalUnhealthy() {
	c.localMu.Lock()
	c.localUnhealthyUntil = c.clock().Add(c.localRetryInterval)
	c.localMu.Unlock()
}

func (c *Client) markLocalHealthy() {
	c.localMu.Lock()
	c.localUnhealthyUntil = time.Time{}
	c.localMu.Unlock()
}

func (c *Client) writeBackend() string {
	if c.remoteBaseURL != "" {
		return "remote"
	}
	return "agmemd"
}

func (c *Client) resolveKB(kb string) string {
	if v := strings.TrimSpace(kb); v != "" {
		return v
	}
	return strings.TrimSpace(c.cfg.DefaultKB)
}

func (c *Client) resolvePrincipal(ctx context.Context) (spi.Principal, error) {
	p, ok := spi.PrincipalFromContext(ctx)
	if !ok && c.cfg.RequirePrincipal {
		return spi.Principal{}, fmt.Errorf("%w: caller principal is required", ErrForbidden)
	}
	return p, nil
}

type httpStatusError struct {
	StatusCode int
	Backend    string
	Op         string
	Body       string
}

func (e *httpStatusError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("agmem: %s %s returned HTTP %d: %s", e.Backend, e.Op, e.StatusCode, e.Body)
	}
	return fmt.Sprintf("agmem: %s %s returned HTTP %d", e.Backend, e.Op, e.StatusCode)
}

type authResolveError struct {
	err error
}

func (e *authResolveError) Error() string {
	return "agmem: failed to resolve credentials: " + e.err.Error()
}

func (e *authResolveError) Unwrap() error { return e.err }

func (c *Client) doJSON(
	ctx context.Context,
	backend string,
	op string,
	method string,
	endpointPath string,
	body any,
	out any,
	principal spi.Principal,
) (int, error) {
	baseURL := c.remoteBaseURL
	httpClient := c.remoteHTTP
	if backend == "agmemd" {
		baseURL = c.localBaseURL
		httpClient = c.localHTTP
	}
	if baseURL == "" {
		return 0, ErrNotConfigured
	}

	spanCtx, span := c.tracer.Start(ctx, "agmem."+op,
		telemetry.StringAttr("agmem.op", op),
		telemetry.StringAttr("agmem.backend", backend),
	)
	defer span.End()

	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			span.RecordError(err)
			return 0, fmt.Errorf("agmem: marshal %s request: %w", op, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	fullURL := baseURL + endpointPath
	req, err := http.NewRequestWithContext(spanCtx, method, fullURL, bodyReader)
	if err != nil {
		span.RecordError(err)
		return 0, fmt.Errorf("agmem: create %s request: %w", op, err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if err := c.applyAuthHeader(spanCtx, backend, req); err != nil {
		span.RecordError(err)
		c.cfg.Metrics.recordRequest(op, backend, "auth_error", 0)
		return 0, &authResolveError{err: err}
	}

	if tid := strings.TrimSpace(principal.TenantID); tid != "" {
		req.Header.Set("X-Tenant-ID", tid)
	}
	if oid := strings.TrimSpace(principal.OwnerID()); oid != "" {
		req.Header.Set("X-Owner-ID", oid)
	}

	// Propagate W3C traceparent / tracestate on every outbound call.
	telemetry.InjectHTTP(spanCtx, req.Header)

	start := c.clock()
	resp, err := httpClient.Do(req)
	dur := c.clock().Sub(start)
	if dur < 0 {
		dur = 0
	}

	if err != nil {
		span.RecordError(err)
		statusLabel := classifyTransportReason(err)
		c.cfg.Metrics.recordRequest(op, backend, statusLabel, dur)
		if errors.Is(err, netguard.ErrSSRFBlocked) {
			c.recordAudit(ctx, audit.Event{
				EventType:           "agmem.ssrf.blocked",
				ActorID:             principal.OwnerID(),
				TenantID:            principal.TenantID,
				ToolName:            "agmem_" + op,
				RedactedArgsSummary: redactor.SanitizeURL(fullURL),
				DurationMS:          dur.Milliseconds(),
			}, true)
		}
		return 0, err
	}
	defer resp.Body.Close()

	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if readErr != nil {
		span.RecordError(readErr)
		c.cfg.Metrics.recordRequest(op, backend, "read_error", dur)
		return resp.StatusCode, readErr
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		statusLabel := fmt.Sprintf("http_%d", resp.StatusCode)
		if resp.StatusCode == http.StatusConflict && op == "ensure_dir" {
			c.cfg.Metrics.recordRequest(op, backend, "ok_conflict", dur)
		} else {
			c.cfg.Metrics.recordRequest(op, backend, statusLabel, dur)
		}
		snippet, _ := c.redactor.RedactString(strings.TrimSpace(string(respBytes)))
		if utf8.RuneCountInString(snippet) > 256 {
			snippet = TruncateRunes(snippet, 256)
		}
		stErr := &httpStatusError{
			StatusCode: resp.StatusCode,
			Backend:    backend,
			Op:         op,
			Body:       snippet,
		}
		span.RecordError(stErr)
		return resp.StatusCode, stErr
	}

	c.cfg.Metrics.recordRequest(op, backend, "ok", dur)
	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			span.RecordError(err)
			return resp.StatusCode, fmt.Errorf("agmem: decode %s response: %w", op, err)
		}
	}
	return resp.StatusCode, nil
}

func (c *Client) applyAuthHeader(ctx context.Context, backend string, req *http.Request) error {
	mode := c.authMode
	if backend == "agmemd" {
		mode = c.localAuthMode
	}
	switch mode {
	case AuthModeNone:
		return nil
	case AuthModeAPIKey:
		key := firstNonEmpty(c.cfg.APIKey, c.cfg.MachineToken, c.cfg.ReadOnlyToken)
		if key != "" {
			req.Header.Set("X-API-Key", key)
		}
		return nil
	case AuthModeBearer:
		tok, err := c.resolveBearerToken(ctx)
		if err != nil {
			return err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported auth mode %q", ErrInvalidArgument, mode)
	}
}

func (c *Client) resolveBearerToken(ctx context.Context) (string, error) {
	if v := strings.TrimSpace(c.cfg.MachineToken); v != "" {
		return v, nil
	}
	if c.cfg.TokenProvider != nil {
		tok, err := c.cfg.TokenProvider(ctx)
		if err != nil {
			return "", err
		}
		if v := strings.TrimSpace(tok); v != "" {
			return v, nil
		}
	}
	if v := strings.TrimSpace(c.cfg.OIDCToken); v != "" {
		return v, nil
	}
	return strings.TrimSpace(c.cfg.ReadOnlyToken), nil
}

func (c *Client) handleMaskedReadOnly(ctx context.Context, op string, statusCode int) {
	c.degradedReadOnly.Store(true)
	c.emitNotice(ctx, events.NoticePayload{
		Level:   "warning",
		Code:    "agmem_readonly_masked",
		Message: "AGMem write endpoint is read-only (404-masked); switching to read-only mode while keeping search available",
		Details: map[string]any{
			"op":               op,
			"status_code":      statusCode,
			"search_available": true,
		},
	})
}

func (c *Client) emitEvent(ctx context.Context, typ events.EventType, payload any) {
	if c == nil || c.cfg.Emitter == nil {
		return
	}
	c.cfg.Emitter.Emit(ctx, typ, payload)
}

func (c *Client) emitNotice(ctx context.Context, payload events.NoticePayload) {
	c.emitEvent(ctx, events.EventNotice, payload)
}

func (c *Client) recordAudit(ctx context.Context, ev audit.Event, highRisk bool) {
	if c == nil || c.cfg.AuditSink == nil {
		return
	}
	if tc, ok := telemetry.TraceFromContext(ctx); ok && ev.TraceID == "" {
		ev.TraceID = tc.TraceID
	}
	if ev.TS == "" {
		ev.TS = c.clock().UTC().Format(time.RFC3339Nano)
	}
	// Never pass a cancelled context when recording a blocking security audit entry.
	auditCtx := context.WithoutCancel(ctx)
	if auditCtx == nil {
		auditCtx = context.Background()
	}
	_ = c.cfg.AuditSink.Record(auditCtx, ev, highRisk)
}

// scanForSecrets scans title, content, and metadata string values with the unified redactor.
// Returns (detected, redactedSummary) where redactedSummary never contains raw secret plaintext.
func (c *Client) scanForSecrets(title, content string, metadata map[string]any) (bool, string) {
	var parts []string
	totalHits := 0

	if title != "" {
		red, hits := c.redactor.RedactString(title)
		totalHits += hits
		parts = append(parts, "title="+red)
	}
	if content != "" {
		red, hits := c.redactor.RedactString(content)
		totalHits += hits
		parts = append(parts, "content="+TruncateRunes(red, 200))
	}
	if len(metadata) > 0 {
		keys := make([]string, 0, len(metadata))
		for k := range metadata {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if sv, ok := metadata[k].(string); ok && sv != "" {
				red, hits := c.redactor.RedactString(sv)
				totalHits += hits
				if hits > 0 {
					parts = append(parts, k+"="+red)
				}
			}
		}
	}
	return totalHits > 0, strings.Join(parts, " ")
}

func (c *Client) recordSecretBlockAudit(ctx context.Context, toolName string, principal spi.Principal, content, redactedSummary string) {
	c.cfg.Metrics.recordBlockedWrite("secret_content")
	c.recordAudit(ctx, audit.Event{
		EventType:           "agmem.write.secret_blocked",
		ActorID:             principal.OwnerID(),
		TenantID:            principal.TenantID,
		ToolName:            toolName,
		RedactedArgsSummary: redactedSummary,
		ArgsSHA256:          ContentSHA256(content),
	}, true)
}

func classifyTransportReason(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, netguard.ErrSSRFBlocked) {
		return "ssrf_blocked"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	var authErr *authResolveError
	if errors.As(err, &authErr) {
		return "auth_failed"
	}
	var stErr *httpStatusError
	if errors.As(err, &stErr) {
		if stErr.StatusCode == http.StatusUnauthorized || stErr.StatusCode == http.StatusForbidden {
			return "auth_failed"
		}
		if stErr.StatusCode >= 500 {
			return "upstream_error"
		}
		return fmt.Sprintf("http_%d", stErr.StatusCode)
	}
	return "unreachable"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// ContentSHA256 returns the lowercase hex SHA-256 digest of text.
func ContentSHA256(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
