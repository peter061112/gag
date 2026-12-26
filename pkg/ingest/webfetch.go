package ingest

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
)

// Default limits for web_fetch (FUN-135 §2.1).
const (
	DefaultWebFetchMaxBytes        = 5 * 1024 * 1024 // 5 MiB streaming hard stop
	DefaultWebFetchSpillBytes      = 24 * 1024       // 24 KiB preview + spill threshold
	DefaultWebFetchMaxRedirects    = 5
	DefaultWebFetchTimeout         = 30 * time.Second
	DefaultWebFetchCacheMaxEntries = 128
	DefaultWebFetchCacheTTL        = 300 * time.Second
	DefaultWebFetchUserAgent       = "gag-web-fetch/1.0"
)

// WebFetchConfig configures the SSRF-guarded WebFetcher.
type WebFetchConfig struct {
	// Policy governs SSRF dialing, scheme validation, host allowlists, and redirect hops.
	Policy netguard.Policy

	// Timeout bounds end-to-end HTTP request execution (default 30s).
	Timeout time.Duration

	// MaxBytes is the hard streaming response body limit (default 5 MiB).
	MaxBytes int64

	// SpillThresholdBytes controls when cleaned Markdown triggers UTF-8 head/tail
	// preview + disk spill (default 24 KiB; <= 0 disables spilling).
	SpillThresholdBytes int

	// SpillDir is the directory for spilled previews (defaults to os.TempDir()/gag-ingest-spill).
	SpillDir string

	// CacheMaxEntries bounds the positive-only LRU cache (default 128; < 0 disables caching).
	CacheMaxEntries int

	// CacheTTL sets positive cache entry TTL (default 300s).
	CacheTTL time.Duration

	// UserAgent overrides the outbound HTTP User-Agent header.
	UserAgent string

	// Tracker optionally marks the active session as tainted on successful fetch.
	Tracker *taint.Tracker

	// Metrics optionally records FUN-135 Prometheus metrics.
	Metrics *Metrics

	// Clock optionally overrides wall-clock time for deterministic TTL tests.
	Clock func() time.Time
}

// FetchResult holds the cleaned, nonce-fenced output of a web_fetch call.
type FetchResult struct {
	URL           string `json:"url"`
	FinalURL      string `json:"final_url"`
	StatusCode    int    `json:"status_code"`
	ContentType   string `json:"content_type"`
	Title         string `json:"title,omitempty"`
	Markdown      string `json:"markdown"`
	FencedContent string `json:"fenced_content"`
	Nonce         string `json:"nonce"`
	BytesRead     int64  `json:"bytes_read"`
	Truncated     bool   `json:"truncated,omitempty"`
	CacheHit      bool   `json:"cache_hit,omitempty"`
	Spilled       bool   `json:"spilled,omitempty"`
	SpillPath     string `json:"spill_path,omitempty"`
}

type cachedFetch struct {
	key         string
	finalURL    string
	statusCode  int
	contentType string
	title       string
	markdown    string
	bytesRead   int64
	truncated   bool
	expiresAt   time.Time
}

type fetchCache struct {
	mu      sync.Mutex
	maxSize int
	ttl     time.Duration
	clock   func() time.Time
	ll      *list.List
	entries map[string]*list.Element
}

func newFetchCache(maxSize int, ttl time.Duration, clock func() time.Time) *fetchCache {
	if maxSize <= 0 || ttl <= 0 {
		return nil
	}
	return &fetchCache{
		maxSize: maxSize,
		ttl:     ttl,
		clock:   clock,
		ll:      list.New(),
		entries: make(map[string]*list.Element, maxSize),
	}
}

func (c *fetchCache) get(key string) (cachedFetch, bool) {
	if c == nil {
		return cachedFetch{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.entries[key]
	if !ok {
		return cachedFetch{}, false
	}
	item := elem.Value.(*cachedFetch)
	if !c.clock().Before(item.expiresAt) {
		c.ll.Remove(elem)
		delete(c.entries, key)
		return cachedFetch{}, false
	}
	c.ll.MoveToFront(elem)
	return *item, true
}

func (c *fetchCache) put(item cachedFetch) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	item.expiresAt = c.clock().Add(c.ttl)
	if elem, ok := c.entries[item.key]; ok {
		elem.Value = &item
		c.ll.MoveToFront(elem)
		return
	}
	elem := c.ll.PushFront(&item)
	c.entries[item.key] = elem
	for c.ll.Len() > c.maxSize {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		oldItem := oldest.Value.(*cachedFetch)
		delete(c.entries, oldItem.key)
		c.ll.Remove(oldest)
	}
}

func (c *fetchCache) len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// WebFetcher executes SSRF-guarded HTTP(S) fetches with 5 MiB streaming caps,
// HTML-to-Markdown conversion, positive-only LRU/TTL caching, 24 KiB overflow
// spilling, and <untrusted_data> nonce fencing.
type WebFetcher struct {
	policy         netguard.Policy
	client         *http.Client
	maxBytes       int64
	spillThreshold int
	spillDir       string
	userAgent      string
	cache          *fetchCache
	tracker        *taint.Tracker
	metrics        *Metrics
	clock          func() time.Time
	spillSeq       atomic.Uint64
}

// NewWebFetcher creates a WebFetcher strictly wired through netguard.NewHTTPClient.
func NewWebFetcher(cfg WebFetchConfig) *WebFetcher {
	policy := cfg.Policy
	if policy.Consumer == "" {
		policy.Consumer = "web_fetch"
	}
	if policy.MaxRedirects == 0 {
		policy.MaxRedirects = DefaultWebFetchMaxRedirects
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultWebFetchTimeout
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultWebFetchMaxBytes
	}
	spillThreshold := cfg.SpillThresholdBytes
	if spillThreshold == 0 {
		spillThreshold = DefaultWebFetchSpillBytes
	}
	cacheMax := cfg.CacheMaxEntries
	if cacheMax == 0 {
		cacheMax = DefaultWebFetchCacheMaxEntries
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL == 0 {
		cacheTTL = DefaultWebFetchCacheTTL
	}
	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = DefaultWebFetchUserAgent
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	spillDir := strings.TrimSpace(cfg.SpillDir)
	if spillDir == "" {
		spillDir = filepath.Join(os.TempDir(), "gag-ingest-spill")
	}

	return &WebFetcher{
		policy:         policy,
		client:         netguard.NewHTTPClient(policy, timeout),
		maxBytes:       maxBytes,
		spillThreshold: spillThreshold,
		spillDir:       spillDir,
		userAgent:      ua,
		cache:          newFetchCache(cacheMax, cacheTTL, clk),
		tracker:        cfg.Tracker,
		metrics:        cfg.Metrics,
		clock:          clk,
	}
}

// CacheLen returns the current number of positive entries stored in the LRU cache.
func (f *WebFetcher) CacheLen() int {
	return f.cache.len()
}

// Fetch retrieves rawURL through netguard, converts HTML to Markdown, applies
// 24 KiB overflow spill if needed, and wraps output in taint.WrapUntrusted.
// Errors, SSRF blocks, and non-2xx statuses are NEVER written to the cache.
func (f *WebFetcher) Fetch(ctx context.Context, rawURL string) (FetchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := f.policy.ValidateURL(rawURL); err != nil {
		f.recordFetch("blocked", blockedReason(err))
		return FetchResult{}, err
	}

	if cached, ok := f.cache.get(rawURL); ok {
		if f.metrics != nil && f.metrics.WebFetchCacheHitsTotal != nil {
			f.metrics.WebFetchCacheHitsTotal.Inc()
		}
		f.recordFetch("cache_hit", "")
		return f.finalizeResult(rawURL, cached, true)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		f.recordFetch("error", "invalid_request")
		return FetchResult{}, fmt.Errorf("web_fetch build request: %w", err)
	}
	req.Header.Set("User-Agent", f.userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,text/markdown,text/plain;q=0.9,*/*;q=0.5")

	resp, err := f.client.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrSSRFBlocked) {
			f.recordFetch("blocked", blockedReason(err))
		} else {
			f.recordFetch("error", "network_error")
		}
		return FetchResult{}, err
	}
	defer resp.Body.Close()

	// Strict positive-only caching: non-2xx responses are never cached.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Drain small prefix safely to allow connection reuse without unbounded reads.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		f.recordFetch("http_error", fmt.Sprintf("http_%d", resp.StatusCode))
		return FetchResult{
			URL:        rawURL,
			FinalURL:   resp.Request.URL.String(),
			StatusCode: resp.StatusCode,
		}, fmt.Errorf("web_fetch: upstream returned HTTP %d for %s", resp.StatusCode, redactor.SanitizeURL(rawURL))
	}

	// Streaming 5 MiB hard stop: never read unbounded bodies into memory.
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes+1))
	if err != nil {
		f.recordFetch("error", "read_error")
		return FetchResult{}, fmt.Errorf("web_fetch read body: %w", err)
	}
	truncated := false
	if int64(len(body)) > f.maxBytes {
		body = body[:f.maxBytes]
		truncated = true
	}

	contentType := resp.Header.Get("Content-Type")
	mediaType, _, _ := mime.ParseMediaType(contentType)
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))

	var title, md string
	if isHTMLContent(mediaType, body) {
		md, title = HTMLToMarkdown(string(body))
	} else {
		md = strings.TrimSpace(string(body))
	}

	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	item := cachedFetch{
		key:         rawURL,
		finalURL:    finalURL,
		statusCode:  resp.StatusCode,
		contentType: mediaType,
		title:       title,
		markdown:    md,
		bytesRead:   int64(len(body)),
		truncated:   truncated,
	}
	f.cache.put(item)
	f.recordFetch("ok", "")
	return f.finalizeResult(rawURL, item, false)
}

func (f *WebFetcher) finalizeResult(rawURL string, item cachedFetch, cacheHit bool) (FetchResult, error) {
	payload := item.markdown
	spilled := false
	spillPath := ""

	if f.spillThreshold > 0 && len(payload) > f.spillThreshold {
		var err error
		spillPath, err = f.writeSpillFile(rawURL, payload)
		if err == nil {
			spilled = true
			payload = headTailUTF8Preview(payload, f.spillThreshold, spillPath)
		}
	}

	var wrappedBody strings.Builder
	wrappedBody.WriteString("url: ")
	wrappedBody.WriteString(redactor.SanitizeURL(item.finalURL))
	if item.title != "" {
		wrappedBody.WriteString("\ntitle: ")
		wrappedBody.WriteString(item.title)
	}
	if item.truncated {
		wrappedBody.WriteString(fmt.Sprintf("\n[response truncated at %d byte streaming limit]", f.maxBytes))
	}
	wrappedBody.WriteString("\n\n")
	wrappedBody.WriteString(payload)

	fenced, nonce := taint.WrapUntrusted("web_fetch", wrappedBody.String())
	if f.tracker != nil {
		f.tracker.MarkTainted("web_fetch", redactor.SanitizeURL(item.finalURL))
	}

	return FetchResult{
		URL:           rawURL,
		FinalURL:      item.finalURL,
		StatusCode:    item.statusCode,
		ContentType:   item.contentType,
		Title:         item.title,
		Markdown:      payload,
		FencedContent: fenced,
		Nonce:         nonce,
		BytesRead:     item.bytesRead,
		Truncated:     item.truncated,
		CacheHit:      cacheHit,
		Spilled:       spilled,
		SpillPath:     spillPath,
	}, nil
}

func (f *WebFetcher) writeSpillFile(rawURL, content string) (string, error) {
	if err := os.MkdirAll(f.spillDir, 0o700); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(rawURL))
	seq := f.spillSeq.Add(1)
	name := fmt.Sprintf("web_fetch_%s_%d.md", hex.EncodeToString(sum[:6]), seq)
	path := filepath.Join(f.spillDir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func headTailUTF8Preview(s string, maxBytes int, spillPath string) string {
	notice := fmt.Sprintf("\n\n... [content spilled (%d bytes total) to %s] ...\n\n", len(s), spillPath)
	avail := maxBytes - len(notice)
	if avail < 64 {
		return utf8Prefix(s, maxBytes)
	}
	headLen := avail * 2 / 3
	tailLen := avail - headLen
	head := utf8Prefix(s, headLen)
	tail := utf8Suffix(s, tailLen)
	return head + notice + tail
}

func utf8Prefix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

func utf8Suffix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := len(s) - maxBytes
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

func isHTMLContent(mediaType string, body []byte) bool {
	if mediaType == "text/html" || mediaType == "application/xhtml+xml" {
		return true
	}
	if mediaType != "" && !strings.Contains(mediaType, "html") {
		return false
	}
	trimmed := strings.ToLower(strings.TrimSpace(string(body[:min(len(body), 512)])))
	return strings.HasPrefix(trimmed, "<!doctype html") ||
		strings.HasPrefix(trimmed, "<html") ||
		strings.Contains(trimmed, "<body")
}

func blockedReason(err error) string {
	var bErr *netguard.BlockedError
	if errors.As(err, &bErr) {
		return bErr.Reason
	}
	return "blocked"
}

func (f *WebFetcher) recordFetch(status, reason string) {
	if f.metrics != nil && f.metrics.WebFetchTotal != nil {
		f.metrics.WebFetchTotal.Inc(status, reason)
	}
}
