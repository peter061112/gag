package assist

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/router"
	"github.com/peter061112/gag/pkg/spi"
)

// Default FastCompleter operational bounds.
const (
	DefaultFastMaxConcurrent = 32
	DefaultFastTimeout       = 10 * time.Second
	DefaultFastCacheSize     = 256
	DefaultFastCacheTTL      = 60 * time.Second
)

// Sentinel errors returned by FastCompleter.
var (
	ErrFastPoolUnavailable = errors.New("assist: fast completer role pool is not configured")
	ErrFastBusy            = errors.New("assist: fast completer concurrency pool saturated")
	ErrFastEmptyResponse   = errors.New("assist: fast completer received empty response")
)

// FastCompleterConfig configures the non-thinking KV-cached fast-path engine.
type FastCompleterConfig struct {
	// RolePool supplies models.roles.fast and models.roles.title (with automatic title->fast fallback).
	// FastCompleter NEVER acquires or touches any main session spi.RunCoordinator lease.
	RolePool       *router.RolePool
	MaxConcurrent  int           // independent concurrency pool size (default 32)
	DefaultTimeout time.Duration // default 10s
	CacheSize      int           // default 256
	DefaultTTL     time.Duration // default 60s
	Clock          func() time.Time
}

// FastRequest describes a single fast-path completion using a byte-frozen system prefix
// and compact dynamic user suffix.
type FastRequest struct {
	Task            string         // e.g. "voice_correct", "suggest", "title_taxonomy"
	Role            router.AuxRole // router.RoleFast (default) or router.RoleTitle
	TemplateVersion string         // version anchor included in cache key
	SystemPrefix    string         // byte-frozen across calls for maximum upstream KV-cache hits
	UserSuffix      string         // compact bounded dynamic user prompt
	CacheKey        string         // optional explicit normalized cache key; auto-derived when empty
	CacheTTL        time.Duration  // optional per-request TTL override
	BypassCache     bool           // force_refresh=true skips cache lookup (still populates on positive LLM success)
	DisableCache    bool           // disables cache read/write completely for this request
	Timeout         time.Duration  // optional per-request hard timeout
	MaxOutputTokens int            // optional output cap
}

// FastResult captures the outcome of a FastCompleter execution.
type FastResult struct {
	Text         string              `json:"text"`
	Role         router.AuxRole      `json:"role"`
	Model        string              `json:"model"`
	Effort       spi.EffortLevel     `json:"effort"`
	FromCache    bool                `json:"from_cache"`
	PrefixSHA256 string              `json:"prefix_sha256"`
	Usage        *llm.CanonicalUsage `json:"usage,omitempty"`
}

// FastCompleter executes auxiliary fast-path completions through models.roles.fast / models.roles.title
// with forced spi.EffortNone, byte-frozen System prefixes for KV-cache reuse, an independent
// concurrency pool (zero main-session lease contention), and a positive-only bounded LRU/TTL cache.
type FastCompleter struct {
	pool           *router.RolePool
	sem            chan struct{}
	defaultTimeout time.Duration
	cache          *TTLCache[FastResult]
	clock          func() time.Time

	inFlight atomic.Int64
}

// NewFastCompleter constructs a FastCompleter with an independent execution pool and positive-only cache.
func NewFastCompleter(cfg FastCompleterConfig) *FastCompleter {
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = DefaultFastMaxConcurrent
	}
	defTimeout := cfg.DefaultTimeout
	if defTimeout <= 0 {
		defTimeout = DefaultFastTimeout
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &FastCompleter{
		pool:           cfg.RolePool,
		sem:            make(chan struct{}, maxConc),
		defaultTimeout: defTimeout,
		cache:          NewTTLCache[FastResult](cfg.CacheSize, cfg.DefaultTTL, clock),
		clock:          clock,
	}
}

// InFlight returns the current number of active fast-path completions.
func (f *FastCompleter) InFlight() int64 {
	return f.inFlight.Load()
}

// CacheLen returns the current number of positive entries resident in the LRU/TTL cache.
func (f *FastCompleter) CacheLen() int {
	return f.cache.Len()
}

// Complete executes req strictly on the requested auxiliary role (default router.RoleFast,
// or router.RoleTitle which automatically falls back to router.RoleFast if unconfigured)
// with spi.EffortNone and a byte-frozen system prefix.
// Errors, timeouts, and degraded/empty responses are NEVER written to the cache.
func (f *FastCompleter) Complete(ctx context.Context, req FastRequest) (FastResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	role := req.Role
	if role == "" {
		role = router.RoleFast
	}
	if role != router.RoleFast && role != router.RoleTitle {
		return FastResult{}, fmt.Errorf("assist: unsupported fast-path role %q", role)
	}

	prefixSHA := HashSHA256Hex(req.SystemPrefix)
	cacheKey := ""
	if !req.DisableCache {
		cacheKey = f.buildCacheKey(ctx, role, prefixSHA, req)
		if !req.BypassCache {
			if cached, ok := f.cache.Get(cacheKey); ok {
				cached.FromCache = true
				return cached, nil
			}
		}
	}

	if f.pool == nil {
		return FastResult{}, ErrFastPoolUnavailable
	}

	// Acquire independent lightweight concurrency slot (never touches spi.RunCoordinator!).
	select {
	case f.sem <- struct{}{}:
		defer func() { <-f.sem }()
	case <-ctx.Done():
		return FastResult{}, ctx.Err()
	}

	f.inFlight.Add(1)
	defer f.inFlight.Add(-1)

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = f.defaultTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Resolve effective model/provider via RolePool (handles RoleTitle -> RoleFast fallback).
	rc, err := f.pool.Resolve(role)
	if err != nil {
		return FastResult{}, err
	}

	// Assemble byte-frozen System prefix + compact dynamic User suffix, strictly forcing EffortNone.
	llmReq := llm.Request{
		Model:           rc.Model,
		Effort:          spi.EffortNone,
		MaxOutputTokens: req.MaxOutputTokens,
		PromptCacheKey:  "assist:" + strings.TrimSpace(req.Task) + ":" + prefixSHA[:16],
		SystemBlocks: []llm.SystemBlock{
			{
				Text:         req.SystemPrefix,
				CacheControl: &llm.CacheControl{Type: "ephemeral"},
			},
		},
		Messages: []llm.Message{
			{
				Role: "user",
				Content: []llm.ContentPart{
					{
						Kind: llm.PartKindText,
						Text: req.UserSuffix,
					},
				},
			},
		},
	}

	var text string
	var model string
	var usage *llm.CanonicalUsage

	// Prefer RolePool.Invoke for UsageByRole accounting when RoleConfig will not override
	// EffortNone or prematurely truncate our caller timeout.
	if (rc.Effort == "" || rc.Effort == spi.EffortNone) && rc.Timeout >= timeout {
		auxRes, invokeErr := f.pool.Invoke(callCtx, role, llmReq)
		if invokeErr != nil {
			return FastResult{}, invokeErr
		}
		if auxRes == nil || auxRes.Degraded {
			if auxRes != nil && auxRes.Err != nil {
				return FastResult{}, auxRes.Err
			}
			return FastResult{}, ErrFastEmptyResponse
		}
		text = auxRes.Text
		model = auxRes.Model
		usage = auxRes.Usage
	} else {
		// Direct provider invocation preserving strict EffortNone and caller timeout (e.g. 14s).
		ch, streamErr := rc.Provider.Stream(callCtx, llmReq)
		if streamErr != nil {
			return FastResult{}, streamErr
		}
		collected, collectErr := llm.CollectStream(callCtx, ch)
		if collectErr != nil {
			return FastResult{}, collectErr
		}
		text = collected.Text
		model = llmReq.Model
		usage = collected.Usage
	}

	if strings.TrimSpace(text) == "" {
		// Never cache empty/degraded responses.
		return FastResult{}, ErrFastEmptyResponse
	}

	result := FastResult{
		Text:         text,
		Role:         role,
		Model:        model,
		Effort:       spi.EffortNone,
		FromCache:    false,
		PrefixSHA256: prefixSHA,
		Usage:        usage,
	}

	// Positive-only cache write: only verified non-empty, non-error LLM results enter the cache.
	if !req.DisableCache && cacheKey != "" {
		f.cache.Set(cacheKey, result, req.CacheTTL)
	}
	return result, nil
}

func (f *FastCompleter) buildCacheKey(ctx context.Context, role router.AuxRole, prefixSHA string, req FastRequest) string {
	scope := TenantCacheScope(ctx)
	if strings.TrimSpace(req.CacheKey) != "" {
		return HashSHA256Hex(string(role), req.Task, req.TemplateVersion, prefixSHA, scope, req.CacheKey)
	}
	return HashSHA256Hex(string(role), req.Task, req.TemplateVersion, prefixSHA, scope, strings.TrimSpace(req.UserSuffix))
}
