package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
)

const (
	defaultSearchMaxResults = 10
	defaultSearchMaxBytes   = 2 * 1024 * 1024
	defaultSearchTimeout    = 15 * time.Second
)

// Query carries vendor-neutral web search parameters.
type Query struct {
	Text       string `json:"text"`
	MaxResults int    `json:"max_results,omitempty"`
	Language   string `json:"language,omitempty"`
	SafeSearch string `json:"safe_search,omitempty"`
	TimeRange  string `json:"time_range,omitempty"`
}

// SearchQuery is an alias for Query matching FUN-135 §2.2 naming.
type SearchQuery = Query

// SearchResult represents a single normalized search hit.
type SearchResult struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet"`
	Source  string `json:"source,omitempty"`
}

// SearchResponse carries both structured search results and their <untrusted_data> fenced view.
type SearchResponse struct {
	Provider      string         `json:"provider"`
	Query         string         `json:"query"`
	Results       []SearchResult `json:"results"`
	FencedContent string         `json:"fenced_content"`
	Nonce         string         `json:"nonce"`
}

// SearchProvider is the vendor-neutral SPI for pluggable web search engines.
type SearchProvider interface {
	Name() string
	Search(ctx context.Context, q Query) ([]SearchResult, error)
}

// ToolDescriptor describes an exposed tool for dynamic tool registration.
type ToolDescriptor struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// SearchRegistry manages registered SearchProviders with zero-default registration
// (no commercial vendor lock-in and 0 startup tokens when unconfigured).
type SearchRegistry struct {
	mu        sync.RWMutex
	providers map[string]SearchProvider
	order     []string
	tracker   *taint.Tracker
	metrics   *Metrics
}

// NewSearchRegistry constructs an empty SearchRegistry with zero providers registered.
func NewSearchRegistry() *SearchRegistry {
	return &SearchRegistry{
		providers: make(map[string]SearchProvider),
	}
}

// WithTracker attaches a monotonic taint tracker marked whenever web_search executes.
func (r *SearchRegistry) WithTracker(t *taint.Tracker) *SearchRegistry {
	r.mu.Lock()
	r.tracker = t
	r.mu.Unlock()
	return r
}

// WithMetrics attaches FUN-135 Prometheus metrics.
func (r *SearchRegistry) WithMetrics(m *Metrics) *SearchRegistry {
	r.mu.Lock()
	r.metrics = m
	r.mu.Unlock()
	return r
}

// Register adds or replaces a SearchProvider by its canonical lowercase Name().
func (r *SearchRegistry) Register(p SearchProvider) error {
	if p == nil {
		return fmt.Errorf("%w: nil search provider", spi.ErrInvalidArgument)
	}
	name := strings.ToLower(strings.TrimSpace(p.Name()))
	if name == "" {
		return fmt.Errorf("%w: search provider name is required", spi.ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.providers[name]; !exists {
		r.order = append(r.order, name)
	}
	r.providers[name] = p
	return nil
}

// Unregister removes a registered SearchProvider by name.
func (r *SearchRegistry) Unregister(name string) {
	key := strings.ToLower(strings.TrimSpace(name))
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.providers, key)
	r.order = slices.DeleteFunc(r.order, func(s string) bool { return s == key })
}

// Get retrieves a registered SearchProvider by name.
func (r *SearchRegistry) Get(name string) (SearchProvider, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[key]
	return p, ok
}

// List returns the registered provider names in registration order.
func (r *SearchRegistry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.order)
}

// IsEnabled reports whether at least one SearchProvider is configured.
func (r *SearchRegistry) IsEnabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.providers) > 0
}

// ToolDefinitions returns the web_search tool descriptor ONLY when at least one
// SearchProvider is registered (zero-default registration => 0 startup tokens).
func (r *SearchRegistry) ToolDefinitions() []ToolDescriptor {
	if !r.IsEnabled() {
		return nil
	}
	return []ToolDescriptor{
		{
			Name:        "web_search",
			Description: "Search the web using a configured neutral SearchProvider.",
		},
	}
}

// Search invokes the named provider (or the first registered provider when providerName == "")
// and wraps all returned snippets inside taint.WrapUntrusted("web_search", ...).
func (r *SearchRegistry) Search(ctx context.Context, providerName string, q Query) (SearchResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(q.Text) == "" {
		return SearchResponse{}, fmt.Errorf("%w: search query text is required", spi.ErrInvalidArgument)
	}
	if q.MaxResults <= 0 {
		q.MaxResults = defaultSearchMaxResults
	}

	r.mu.RLock()
	var prov SearchProvider
	var resolvedName string
	key := strings.ToLower(strings.TrimSpace(providerName))
	if key != "" {
		prov = r.providers[key]
		resolvedName = key
	} else if len(r.order) > 0 {
		resolvedName = r.order[0]
		prov = r.providers[resolvedName]
	}
	tracker := r.tracker
	metrics := r.metrics
	r.mu.RUnlock()

	if prov == nil {
		if metrics != nil && metrics.WebSearchTotal != nil {
			metrics.WebSearchTotal.Inc(resolvedName, "not_found")
		}
		return SearchResponse{}, fmt.Errorf("%w: %q", ErrProviderNotFound, providerName)
	}

	results, err := prov.Search(ctx, q)
	if err != nil {
		if metrics != nil && metrics.WebSearchTotal != nil {
			metrics.WebSearchTotal.Inc(resolvedName, "error")
		}
		return SearchResponse{}, err
	}
	if len(results) > q.MaxResults {
		results = results[:q.MaxResults]
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("provider: %s\nquery: %s\nresults: %d\n", resolvedName, q.Text, len(results)))
	for i, res := range results {
		b.WriteString(fmt.Sprintf("\n%d. %s\n   url: %s\n", i+1, strings.TrimSpace(res.Title), redactor.SanitizeURL(res.URL)))
		if snip := strings.TrimSpace(res.Snippet); snip != "" {
			b.WriteString("   snippet: ")
			b.WriteString(snip)
			b.WriteByte('\n')
		}
	}

	fenced, nonce := taint.WrapUntrusted("web_search", strings.TrimSpace(b.String()))
	if tracker != nil {
		tracker.MarkTainted("web_search", resolvedName)
	}
	if metrics != nil && metrics.WebSearchTotal != nil {
		metrics.WebSearchTotal.Inc(resolvedName, "ok")
	}

	return SearchResponse{
		Provider:      resolvedName,
		Query:         q.Text,
		Results:       results,
		FencedContent: fenced,
		Nonce:         nonce,
	}, nil
}

// Package-level default search registry (starts empty with zero commercial lock-in).
var defaultSearchRegistry = NewSearchRegistry()

// RegisterSearchProvider registers a SearchProvider in the default registry.
func RegisterSearchProvider(p SearchProvider) error {
	return defaultSearchRegistry.Register(p)
}

// UnregisterSearchProvider removes a SearchProvider from the default registry.
func UnregisterSearchProvider(name string) {
	defaultSearchRegistry.Unregister(name)
}

// GetSearchProvider looks up a SearchProvider in the default registry.
func GetSearchProvider(name string) (SearchProvider, bool) {
	return defaultSearchRegistry.Get(name)
}

// ListSearchProviders lists registered provider names in the default registry.
func ListSearchProviders() []string {
	return defaultSearchRegistry.List()
}

// DefaultSearchRegistry returns the process-wide default SearchRegistry.
func DefaultSearchRegistry() *SearchRegistry {
	return defaultSearchRegistry
}

// HTTPProviderConfig configures a caller-supplied HTTP SearchProvider adapter.
// Endpoint must ALWAYS be supplied by the caller; zero commercial endpoints are hardcoded.
type HTTPProviderConfig struct {
	Name    string
	Endpoint string
	APIKey  string
	Timeout time.Duration
	Policy  netguard.Policy
	Headers map[string]string
}

func newGuardedSearchClient(cfg HTTPProviderConfig, consumer string) (*http.Client, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, fmt.Errorf("%w: search provider endpoint is required", spi.ErrInvalidArgument)
	}
	pol := cfg.Policy
	if pol.Consumer == "" {
		pol.Consumer = consumer
	}
	if err := pol.ValidateURL(cfg.Endpoint); err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultSearchTimeout
	}
	return netguard.NewHTTPClient(pol, timeout), nil
}

// SearXNGProvider adapts any caller-configured SearXNG JSON endpoint.
type SearXNGProvider struct {
	name     string
	endpoint string
	client   *http.Client
	headers  map[string]string
}

// NewSearXNGProvider constructs a SearXNG SearchProvider dialing via netguard.
func NewSearXNGProvider(cfg HTTPProviderConfig) (*SearXNGProvider, error) {
	name := cfg.Name
	if name == "" {
		name = "searxng"
	}
	client, err := newGuardedSearchClient(cfg, "web_search_"+name)
	if err != nil {
		return nil, err
	}
	return &SearXNGProvider{
		name:     name,
		endpoint: cfg.Endpoint,
		client:   client,
		headers:  cfg.Headers,
	}, nil
}

func (p *SearXNGProvider) Name() string { return p.name }

func (p *SearXNGProvider) Search(ctx context.Context, q Query) ([]SearchResult, error) {
	u, err := url.Parse(p.endpoint)
	if err != nil {
		return nil, err
	}
	params := u.Query()
	params.Set("q", q.Text)
	params.Set("format", "json")
	if q.Language != "" {
		params.Set("language", q.Language)
	}
	u.RawQuery = params.Encode()

	body, err := doSearchRequest(ctx, p.client, http.MethodGet, u.String(), nil, p.headers)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("searxng decode: %w", err)
	}
	out := make([]SearchResult, 0, len(payload.Results))
	for _, it := range payload.Results {
		out = append(out, SearchResult{
			Title:   it.Title,
			URL:     it.URL,
			Snippet: it.Content,
			Source:  p.name,
		})
	}
	return out, nil
}

// TavilyProvider adapts any caller-configured Tavily-compatible POST JSON endpoint.
type TavilyProvider struct {
	name     string
	endpoint string
	apiKey   string
	client   *http.Client
	headers  map[string]string
}

// NewTavilyProvider constructs a Tavily-compatible SearchProvider dialing via netguard.
func NewTavilyProvider(cfg HTTPProviderConfig) (*TavilyProvider, error) {
	name := cfg.Name
	if name == "" {
		name = "tavily"
	}
	client, err := newGuardedSearchClient(cfg, "web_search_"+name)
	if err != nil {
		return nil, err
	}
	return &TavilyProvider{
		name:     name,
		endpoint: cfg.Endpoint,
		apiKey:   cfg.APIKey,
		client:   client,
		headers:  cfg.Headers,
	}, nil
}

func (p *TavilyProvider) Name() string { return p.name }

func (p *TavilyProvider) Search(ctx context.Context, q Query) ([]SearchResult, error) {
	maxRes := q.MaxResults
	if maxRes <= 0 {
		maxRes = defaultSearchMaxResults
	}
	reqBody, err := json.Marshal(map[string]any{
		"query":       q.Text,
		"max_results": maxRes,
	})
	if err != nil {
		return nil, err
	}
	hdrs := make(map[string]string, len(p.headers)+2)
	for k, v := range p.headers {
		hdrs[k] = v
	}
	hdrs["Content-Type"] = "application/json"
	if p.apiKey != "" {
		hdrs["Authorization"] = "Bearer " + p.apiKey
	}

	body, err := doSearchRequest(ctx, p.client, http.MethodPost, p.endpoint, reqBody, hdrs)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("tavily decode: %w", err)
	}
	out := make([]SearchResult, 0, len(payload.Results))
	for _, it := range payload.Results {
		out = append(out, SearchResult{
			Title:   it.Title,
			URL:     it.URL,
			Snippet: it.Content,
			Source:  p.name,
		})
	}
	return out, nil
}

// BraveProvider adapts any caller-configured Brave Search-compatible GET endpoint.
type BraveProvider struct {
	name     string
	endpoint string
	apiKey   string
	client   *http.Client
	headers  map[string]string
}

// NewBraveProvider constructs a Brave-compatible SearchProvider dialing via netguard.
func NewBraveProvider(cfg HTTPProviderConfig) (*BraveProvider, error) {
	name := cfg.Name
	if name == "" {
		name = "brave"
	}
	client, err := newGuardedSearchClient(cfg, "web_search_"+name)
	if err != nil {
		return nil, err
	}
	return &BraveProvider{
		name:     name,
		endpoint: cfg.Endpoint,
		apiKey:   cfg.APIKey,
		client:   client,
		headers:  cfg.Headers,
	}, nil
}

func (p *BraveProvider) Name() string { return p.name }

func (p *BraveProvider) Search(ctx context.Context, q Query) ([]SearchResult, error) {
	u, err := url.Parse(p.endpoint)
	if err != nil {
		return nil, err
	}
	params := u.Query()
	params.Set("q", q.Text)
	if q.MaxResults > 0 {
		params.Set("count", strconv.Itoa(q.MaxResults))
	}
	u.RawQuery = params.Encode()

	hdrs := make(map[string]string, len(p.headers)+2)
	for k, v := range p.headers {
		hdrs[k] = v
	}
	hdrs["Accept"] = "application/json"
	if p.apiKey != "" {
		hdrs["X-Subscription-Token"] = p.apiKey
	}

	body, err := doSearchRequest(ctx, p.client, http.MethodGet, u.String(), nil, hdrs)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("brave decode: %w", err)
	}
	out := make([]SearchResult, 0, len(payload.Web.Results))
	for _, it := range payload.Web.Results {
		out = append(out, SearchResult{
			Title:   it.Title,
			URL:     it.URL,
			Snippet: it.Description,
			Source:  p.name,
		})
	}
	return out, nil
}

// CustomJSONProviderConfig configures a generic JSON HTTP search adapter.
type CustomJSONProviderConfig struct {
	HTTPProviderConfig
	QueryParam   string // defaults to "q"
	ItemsField   string // defaults to "items"
	TitleField   string // defaults to "title"
	URLField     string // defaults to "url"
	SnippetField string // defaults to "snippet"
}

// CustomJSONProvider adapts any arbitrary JSON HTTP search API via field mapping.
type CustomJSONProvider struct {
	name         string
	endpoint     string
	apiKey       string
	queryParam   string
	itemsField   string
	titleField   string
	urlField     string
	snippetField string
	client       *http.Client
	headers      map[string]string
}

// NewCustomJSONProvider constructs a generic JSON HTTP SearchProvider dialing via netguard.
func NewCustomJSONProvider(cfg CustomJSONProviderConfig) (*CustomJSONProvider, error) {
	name := cfg.Name
	if name == "" {
		name = "custom_http"
	}
	client, err := newGuardedSearchClient(cfg.HTTPProviderConfig, "web_search_"+name)
	if err != nil {
		return nil, err
	}
	qParam := cfg.QueryParam
	if qParam == "" {
		qParam = "q"
	}
	itemsF := cfg.ItemsField
	if itemsF == "" {
		itemsF = "items"
	}
	titleF := cfg.TitleField
	if titleF == "" {
		titleF = "title"
	}
	urlF := cfg.URLField
	if urlF == "" {
		urlF = "url"
	}
	snipF := cfg.SnippetField
	if snipF == "" {
		snipF = "snippet"
	}
	return &CustomJSONProvider{
		name:         name,
		endpoint:     cfg.Endpoint,
		apiKey:       cfg.APIKey,
		queryParam:   qParam,
		itemsField:   itemsF,
		titleField:   titleF,
		urlField:     urlF,
		snippetField: snipF,
		client:       client,
		headers:      cfg.Headers,
	}, nil
}

func (p *CustomJSONProvider) Name() string { return p.name }

func (p *CustomJSONProvider) Search(ctx context.Context, q Query) ([]SearchResult, error) {
	u, err := url.Parse(p.endpoint)
	if err != nil {
		return nil, err
	}
	params := u.Query()
	params.Set(p.queryParam, q.Text)
	u.RawQuery = params.Encode()

	hdrs := make(map[string]string, len(p.headers)+1)
	for k, v := range p.headers {
		hdrs[k] = v
	}
	if p.apiKey != "" {
		hdrs["Authorization"] = "Bearer " + p.apiKey
	}

	body, err := doSearchRequest(ctx, p.client, http.MethodGet, u.String(), nil, hdrs)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("custom_http decode: %w", err)
	}
	itemsAny, ok := raw[p.itemsField].([]any)
	if !ok {
		return nil, nil
	}
	out := make([]SearchResult, 0, len(itemsAny))
	for _, entry := range itemsAny {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, SearchResult{
			Title:   stringField(m, p.titleField),
			URL:     stringField(m, p.urlField),
			Snippet: stringField(m, p.snippetField),
			Source:  p.name,
		})
	}
	return out, nil
}

func stringField(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// MCPInvoker bridges an external MCP Search Server tool invocation into SearchProvider.
type MCPInvoker func(ctx context.Context, q Query) ([]SearchResult, error)

// MCPSearchProvider adapts an MCP Search Server into the neutral SearchProvider SPI.
type MCPSearchProvider struct {
	name    string
	invoker MCPInvoker
}

// NewMCPSearchProvider creates an MCP-backed SearchProvider.
func NewMCPSearchProvider(name string, invoker MCPInvoker) (*MCPSearchProvider, error) {
	if invoker == nil {
		return nil, fmt.Errorf("%w: nil MCP invoker", spi.ErrInvalidArgument)
	}
	if strings.TrimSpace(name) == "" {
		name = "mcp_search"
	}
	return &MCPSearchProvider{name: name, invoker: invoker}, nil
}

func (p *MCPSearchProvider) Name() string { return p.name }

func (p *MCPSearchProvider) Search(ctx context.Context, q Query) ([]SearchResult, error) {
	res, err := p.invoker(ctx, q)
	if err != nil {
		return nil, err
	}
	for i := range res {
		if res[i].Source == "" {
			res[i].Source = p.name
		}
	}
	return res, nil
}

func doSearchRequest(ctx context.Context, client *http.Client, method, endpoint string, body []byte, headers map[string]string) ([]byte, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, defaultSearchMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("web_search: upstream HTTP %d", resp.StatusCode)
	}
	if len(raw) > defaultSearchMaxBytes {
		return nil, fmt.Errorf("web_search: response exceeded %d bytes", defaultSearchMaxBytes)
	}
	return raw, nil
}
