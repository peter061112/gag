package agmem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
)

var (
	searchToolSchema = json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"Search query text"},"kb":{"type":"string","description":"Target knowledge base identifier"},"top_k":{"type":"integer","minimum":1,"maximum":50,"description":"Maximum hits to return"},"dir":{"type":"string","description":"Optional single-layer directory scope (e.g. ops)"},"include_local":{"type":"boolean","description":"Include local read-only memory results when enabled"}},"required":["query"]}`)
	pushToolSchema   = json.RawMessage(`{"type":"object","properties":{"kb":{"type":"string","description":"Target knowledge base identifier"},"dir":{"type":"string","description":"Optional single-layer directory scope"},"title":{"type":"string","description":"Entry title"},"content":{"type":"string","minLength":20,"maxLength":2000,"description":"Structured knowledge entry (20..2000 Unicode runes)"},"turn_id":{"type":"string","description":"Current turn identifier for per-turn write cap"}},"required":["content"]}`)
	forgetToolSchema = json.RawMessage(`{"type":"object","properties":{"kb":{"type":"string","description":"Target knowledge base identifier"},"item_id":{"type":"string","description":"Knowledge item ID to delete"},"item_owner_id":{"type":"string","description":"Owner ID of the target item"},"reason":{"type":"string","description":"Reason for deletion"},"approved":{"type":"boolean","description":"Explicit approval confirmation"},"approval_id":{"type":"string","description":"Approval record identifier"}},"required":["item_id"]}`)
)

// AvailableTools returns the on-demand AGMem tool descriptors exposed for the current session.
// When unconfigured (!Enabled()), returns nil (zero context pollution).
// In read-only mode (token, principal, or 404-masked), agmem_push and agmem_forget are omitted.
func (c *Client) AvailableTools(ctx context.Context) []ToolDescriptor {
	if c == nil || !c.Enabled() {
		return nil
	}
	out := []ToolDescriptor{
		{
			Name:            ToolNameSearch,
			Description:     "Hybrid search over the AGMem knowledge base with untrusted data fencing and sanitized citations.",
			Parameters:      searchToolSchema,
			ReadOnly:        true,
			UntrustedOutput: true,
		},
	}
	if c.IsReadOnly(ctx) {
		return out
	}
	out = append(out, ToolDescriptor{
		Name:        ToolNamePush,
		Description: "Persist a curated reusable knowledge entry (20..2000 runes, secret-scanned, max 3 pushes per turn).",
		Parameters:  pushToolSchema,
		Mutating:    true,
	})
	if c.cfg.EnableForget {
		out = append(out, ToolDescriptor{
			Name:            ToolNameForget,
			Description:     "Delete an obsolete knowledge entry (requires owner authorization and explicit approval).",
			Parameters:      forgetToolSchema,
			Mutating:        true,
			Destructive:     true,
			RequireApproval: true,
		})
	}
	return out
}

// ExecuteTool dispatches a JSON tool call to agmem_search, agmem_push, or agmem_forget.
func (c *Client) ExecuteTool(ctx context.Context, name string, rawArgs json.RawMessage) (ToolOutput, error) {
	if c == nil || !c.Enabled() {
		return ToolOutput{ToolName: name, IsError: true, ErrorCode: "not_configured", Text: ErrNotConfigured.Error()}, ErrNotConfigured
	}
	switch strings.TrimSpace(name) {
	case ToolNameSearch:
		var req SearchRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			werr := fmt.Errorf("%w: %v", ErrInvalidArgument, err)
			return ToolOutput{ToolName: ToolNameSearch, IsError: true, ErrorCode: "invalid_arguments", Text: werr.Error()}, werr
		}
		res, err := c.Search(ctx, req)
		if err != nil {
			return ToolOutput{ToolName: ToolNameSearch, IsError: true, ErrorCode: errorCodeFor(err), Text: err.Error()}, err
		}
		text := res.FencedText
		if res.Degraded && text == "" && res.Notice != nil {
			text = res.Notice.Message
		}
		return ToolOutput{
			ToolName:  ToolNameSearch,
			Text:      text,
			Data:      res,
			Sources:   res.Sources,
			Artifacts: res.Artifacts,
		}, nil

	case ToolNamePush:
		var req PushRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			werr := fmt.Errorf("%w: %v", ErrInvalidArgument, err)
			return ToolOutput{ToolName: ToolNamePush, IsError: true, ErrorCode: "invalid_arguments", Text: werr.Error()}, werr
		}
		res, err := c.Push(ctx, req)
		if err != nil {
			return ToolOutput{ToolName: ToolNamePush, IsError: true, ErrorCode: errorCodeFor(err), Text: err.Error()}, err
		}
		encoded, _ := json.Marshal(res)
		return ToolOutput{ToolName: ToolNamePush, Text: string(encoded), Data: res}, nil

	case ToolNameForget:
		var req ForgetRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			werr := fmt.Errorf("%w: %v", ErrInvalidArgument, err)
			return ToolOutput{ToolName: ToolNameForget, IsError: true, ErrorCode: "invalid_arguments", Text: werr.Error()}, werr
		}
		res, err := c.Forget(ctx, req)
		if err != nil {
			return ToolOutput{ToolName: ToolNameForget, IsError: true, ErrorCode: errorCodeFor(err), Text: err.Error()}, err
		}
		encoded, _ := json.Marshal(res)
		return ToolOutput{ToolName: ToolNameForget, Text: string(encoded), Data: res}, nil

	default:
		err := fmt.Errorf("%w: unknown agmem tool %q", ErrInvalidArgument, name)
		return ToolOutput{ToolName: name, IsError: true, ErrorCode: "unknown_tool", Text: err.Error()}, err
	}
}

func errorCodeFor(err error) string {
	switch {
	case errors.Is(err, ErrDeniedSecretContent):
		return ErrCodeDeniedSecretContent
	case errors.Is(err, ErrContentTooShort):
		return "content_too_short"
	case errors.Is(err, ErrContentTooLong):
		return "content_too_long"
	case errors.Is(err, ErrTurnWriteCapExceeded):
		return "turn_write_cap_exceeded"
	case errors.Is(err, ErrReadOnlyMode):
		return "readonly_mode"
	case errors.Is(err, ErrApprovalRequired):
		return "approval_required"
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrForgetDisabled):
		return "forget_disabled"
	case errors.Is(err, ErrWriteBlockedRestricted):
		return "visibility_restricted"
	case errors.Is(err, ErrWriteBlockedCancelled):
		return "outcome_cancelled"
	case errors.Is(err, ErrInvalidDir):
		return "invalid_dir"
	case errors.Is(err, netguard.ErrSSRFBlocked):
		return "ssrf_blocked"
	default:
		return "agmem_error"
	}
}

type askRequestBody struct {
	Query    string `json:"query"`
	KB       string `json:"kb,omitempty"`
	TopK     int    `json:"top_k"`
	Dir      string `json:"dir,omitempty"`
	Mode     string `json:"mode"`
	TenantID string `json:"tenant_id,omitempty"`
	OwnerID  string `json:"owner_id,omitempty"`
}

type askResponseBody struct {
	Hits    []SearchHit `json:"hits,omitempty"`
	Results []SearchHit `json:"results,omitempty"`
}

// Search executes hybrid search against AGMem (preferring local agmemd when enabled & healthy,
// falling back seamlessly to remote), sanitizes all URLs, emits artifact cards, optionally merges
// local read-only KB hits, and wraps all returned content inside a taint.WrapUntrusted fence.
// Operational failures (timeout, unreachable, auth failure, 5xx) emit a canonical EventNotice
// without crashing the turn and are never cached (no negative caching).
func (c *Client) Search(ctx context.Context, req SearchRequest) (SearchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || !c.Enabled() {
		return SearchResult{}, ErrNotConfigured
	}
	if c.closed.Load() {
		return SearchResult{}, ErrClosed
	}

	query := strings.TrimSpace(req.Query)
	if query == "" {
		return SearchResult{}, fmt.Errorf("%w: query is required", ErrInvalidArgument)
	}
	dir := strings.TrimSpace(req.Dir)
	if dir == "" {
		dir = c.cfg.DefaultDir
	}
	normDir, err := ValidateDir(dir)
	if err != nil {
		return SearchResult{}, err
	}

	topK := req.TopK
	if topK <= 0 {
		topK = DefaultTopK
	}
	if topK > MaxTopK {
		topK = MaxTopK
	}
	kb := c.resolveKB(req.KB)

	principal, err := c.resolvePrincipal(ctx)
	if err != nil {
		return SearchResult{}, err
	}

	cacheKey := buildSearchCacheKey(principal, kb, normDir, query, topK)
	var agHits []SearchHit
	var cacheHit bool
	var backendUsed string
	var degraded bool
	var degradeReason string
	var notice *events.NoticePayload

	if !req.BypassCache && c.cache != nil {
		if cached, hit, expired := c.cache.Get(cacheKey); hit {
			agHits = cached
			cacheHit = true
			backendUsed = "cache"
			c.cfg.Metrics.recordCache("hit")
		} else {
			if expired {
				c.cfg.Metrics.recordCache("expired")
			}
			c.cfg.Metrics.recordCache("miss")
		}
	}

	if !cacheHit {
		searchCtx, cancel := context.WithTimeout(ctx, c.searchTimeout)
		defer cancel()

		var fetchErr error
		agHits, backendUsed, fetchErr = c.fetchRemoteOrLocalSearch(searchCtx, askRequestBody{
			Query:    query,
			KB:       kb,
			TopK:     topK,
			Dir:      normDir,
			Mode:     "hybrid",
			TenantID: principal.TenantID,
			OwnerID:  principal.OwnerID(),
		}, principal)

		if fetchErr != nil {
			// Security fail-closed: never swallow SSRF blocks or explicit parent cancellation.
			if errors.Is(fetchErr, netguard.ErrSSRFBlocked) {
				return SearchResult{}, fetchErr
			}
			if ctx.Err() == context.Canceled && errors.Is(fetchErr, context.Canceled) {
				return SearchResult{}, fetchErr
			}

			// No negative caching: errors/timeouts/degraded responses are never written to cache.
			c.cfg.Metrics.recordCache("skip_negative")

			degraded = true
			degradeReason = classifyTransportReason(fetchErr)
			n := events.NoticePayload{
				Level:   "warning",
				Code:    "agmem_degraded",
				Message: fmt.Sprintf("AGMem search degraded (%s); skipped remote knowledge lookup", degradeReason),
				Details: map[string]any{
					"op":         "search",
					"backend":    backendUsed,
					"reason":     degradeReason,
					"skipped_kb": true,
				},
			}
			notice = &n
			c.emitNotice(ctx, n)
		} else {
			for i := range agHits {
				if agHits[i].SourceTag == "" {
					agHits[i].SourceTag = SourceTagAGMem
				}
				if agHits[i].KB == "" {
					agHits[i].KB = kb
				}
				if agHits[i].Dir == "" {
					agHits[i].Dir = normDir
				}
			}
			// Positive-only cache population (never cache degraded or error states).
			if !req.BypassCache && c.cache != nil {
				if c.cache.Set(cacheKey, agHits) {
					c.cfg.Metrics.recordCache("evict")
				}
			}
		}
	}

	// Optional dual-layer merge with local read-only Git/workspace memory.
	mergedHits := agHits
	if (c.cfg.EnableDualLayerMerge || req.IncludeLocal) && c.cfg.LocalSearcher != nil {
		localHits, localErr := c.cfg.LocalSearcher.SearchLocal(ctx, query, topK)
		if localErr == nil && len(localHits) > 0 {
			mergedHits = mergeDualLayerHits(agHits, localHits, topK)
		}
	}

	// Mandatory Go-side URL sanitization (strip javascript:, data:, vbscript:, file:, etc.).
	strippedTotal := 0
	for i := range mergedHits {
		strippedTotal += SanitizeHitURLs(&mergedHits[i])
		if mergedHits[i].SourceTag == "" {
			mergedHits[i].SourceTag = SourceTagAGMem
		}
	}

	sources, artifacts := buildCitationsAndArtifacts(mergedHits)
	for _, art := range artifacts {
		c.emitEvent(ctx, events.EventArtifactUpsert, art)
	}
	if len(sources) > 0 {
		c.emitEvent(ctx, events.EventStepUpdate, events.StepUpdatePayload{
			ToolName:      ToolNameSearch,
			Status:        "completed",
			ResultSummary: fmt.Sprintf("retrieved %d knowledge hits", len(mergedHits)),
			Sources:       sources,
		})
	}

	var fencedText, fenceNonce string
	if len(mergedHits) > 0 {
		rendered := renderHitsForModel(mergedHits)
		fencedText, fenceNonce = taint.WrapUntrusted(ToolNameSearch, rendered)
		if c.cfg.TaintTracker != nil {
			c.cfg.TaintTracker.MarkTainted(ToolNameSearch, ToolNameSearch)
		}
	}

	return SearchResult{
		Hits:             mergedHits,
		FencedText:       fencedText,
		FenceNonce:       fenceNonce,
		Sources:          sources,
		Artifacts:        artifacts,
		CacheHit:         cacheHit,
		Backend:          backendUsed,
		Degraded:         degraded,
		DegradeReason:    degradeReason,
		Notice:           notice,
		StrippedURLCount: strippedTotal,
	}, nil
}

func (c *Client) fetchRemoteOrLocalSearch(
	ctx context.Context,
	body askRequestBody,
	principal spi.Principal,
) ([]SearchHit, string, error) {
	if c.isLocalEligible() {
		var resp askResponseBody
		_, err := c.doJSON(ctx, "agmemd", "search", http.MethodPost, "/api/ask", body, &resp, principal)
		if err == nil {
			c.markLocalHealthy()
			return extractAskHits(resp), "agmemd", nil
		}
		if errors.Is(err, netguard.ErrSSRFBlocked) {
			return nil, "agmemd", err
		}
		c.markLocalUnhealthy()
		if c.remoteBaseURL == "" {
			return nil, "agmemd", err
		}
	}

	if c.remoteBaseURL == "" {
		return nil, "agmemd", ErrNotConfigured
	}
	var resp askResponseBody
	_, err := c.doJSON(ctx, "remote", "search", http.MethodPost, "/api/ask", body, &resp, principal)
	if err != nil {
		return nil, "remote", err
	}
	return extractAskHits(resp), "remote", nil
}

func extractAskHits(resp askResponseBody) []SearchHit {
	if len(resp.Hits) > 0 {
		return resp.Hits
	}
	return resp.Results
}

func buildSearchCacheKey(p spi.Principal, kb, dir, query string, topK int) string {
	var b strings.Builder
	b.Grow(len(p.TenantID) + len(p.OwnerID()) + len(kb) + len(dir) + len(query) + 16)
	b.WriteString(strings.TrimSpace(p.TenantID))
	b.WriteByte('\x00')
	b.WriteString(strings.TrimSpace(p.OwnerID()))
	b.WriteByte('\x00')
	b.WriteString(kb)
	b.WriteByte('\x00')
	b.WriteString(dir)
	b.WriteByte('\x00')
	b.WriteString(strconv.Itoa(topK))
	b.WriteByte('\x00')
	b.WriteString(query)
	return b.String()
}

// PreTurnPrefetch performs optional pre-turn prefetching anchored into a structured think.delta frame.
// Strictly OFF by default (cfg.EnablePreTurnPrefetch == false -> 0 network calls, 0 events).
func (c *Client) PreTurnPrefetch(ctx context.Context, query string) (PrefetchResult, error) {
	if c == nil || !c.Enabled() || !c.cfg.EnablePreTurnPrefetch {
		return PrefetchResult{Enabled: false, Skipped: true}, nil
	}
	sr, err := c.Search(ctx, SearchRequest{
		Query: query,
		KB:    c.cfg.DefaultKB,
		Dir:   c.cfg.DefaultDir,
		TopK:  DefaultTopK,
	})
	if err != nil {
		return PrefetchResult{Enabled: true, Skipped: true}, err
	}
	if sr.Degraded || len(sr.Hits) == 0 {
		return PrefetchResult{Enabled: true, Skipped: true, Search: sr}, nil
	}
	anchored := "[agmem_prefetch]\n" + sr.FencedText
	c.emitEvent(ctx, events.EventThinkDelta, events.ThinkDeltaPayload{
		Delta: anchored,
	})
	return PrefetchResult{
		Enabled:      true,
		Skipped:      false,
		AnchoredText: anchored,
		Search:       sr,
	}, nil
}

func mergeDualLayerHits(agHits []SearchHit, localHits []LocalHit, topK int) []SearchHit {
	all := make([]SearchHit, 0, len(agHits)+len(localHits))
	for _, h := range agHits {
		cp := h
		cp.SourceTag = SourceTagAGMem
		all = append(all, cp)
	}
	for _, lh := range localHits {
		all = append(all, SearchHit{
			ID:        lh.ID,
			Title:     lh.Title,
			Content:   lh.Content,
			Snippet:   lh.Snippet,
			Score:     lh.Score,
			SourceURL: lh.SourceURL,
			DocURLs:   slices.Clone(lh.DocURLs),
			SourceID:  lh.SourceID,
			SourceTag: SourceTagLocal,
		})
	}

	// Deterministic dedup by canonical normalized source identifier AND normalized content digest.
	// Sort first so winner selection is deterministic independent of input order.
	slices.SortFunc(all, compareSearchHits)

	dedup := make([]SearchHit, 0, len(all))
	bySource := make(map[string]int, len(all))
	byDigest := make(map[string]int, len(all))

	for _, hit := range all {
		srcKey := canonicalSourceKey(hit)
		digKey := canonicalContentDigest(hit)

		existingIdx := -1
		if srcKey != "" {
			if idx, ok := bySource[srcKey]; ok {
				existingIdx = idx
			}
		}
		if existingIdx < 0 && digKey != "" {
			if idx, ok := byDigest[digKey]; ok {
				existingIdx = idx
			}
		}

		if existingIdx >= 0 {
			// Merge any additional DocURLs into the winning entry deterministically.
			if len(hit.DocURLs) > 0 {
				dedup[existingIdx].DocURLs = appendUniqueStrings(dedup[existingIdx].DocURLs, hit.DocURLs)
			}
			if dedup[existingIdx].SourceURL == "" && hit.SourceURL != "" {
				dedup[existingIdx].SourceURL = hit.SourceURL
			}
			continue
		}

		idx := len(dedup)
		dedup = append(dedup, hit)
		if srcKey != "" {
			bySource[srcKey] = idx
		}
		if digKey != "" {
			byDigest[digKey] = idx
		}
	}

	if topK > 0 && len(dedup) > topK {
		dedup = dedup[:topK]
	}
	return dedup
}

func compareSearchHits(a, b SearchHit) int {
	if a.Score > b.Score {
		return -1
	}
	if a.Score < b.Score {
		return 1
	}
	if a.SourceTag != b.SourceTag {
		return strings.Compare(a.SourceTag, b.SourceTag)
	}
	if a.ID != b.ID {
		return strings.Compare(a.ID, b.ID)
	}
	return strings.Compare(a.Title, b.Title)
}

func canonicalSourceKey(h SearchHit) string {
	if s := strings.TrimSpace(h.SourceID); s != "" {
		return "src:" + strings.ToLower(strings.TrimSuffix(s, "/"))
	}
	if raw := strings.TrimSpace(h.SourceURL); raw != "" {
		if safe, ok := SanitizeURL(raw); ok {
			u, err := url.Parse(safe)
			if err == nil {
				u.Scheme = strings.ToLower(u.Scheme)
				u.Host = strings.ToLower(u.Host)
				u.Fragment = ""
				return "url:" + strings.TrimSuffix(u.String(), "/")
			}
		}
	}
	return ""
}

func canonicalContentDigest(h SearchHit) string {
	body := firstNonEmpty(h.Content, h.Snippet, h.Title)
	norm := strings.Join(strings.Fields(strings.ToLower(body)), " ")
	if norm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

func appendUniqueStrings(dst, src []string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, s := range dst {
		seen[s] = struct{}{}
	}
	for _, s := range src {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			dst = append(dst, s)
		}
	}
	return dst
}

func buildCitationsAndArtifacts(hits []SearchHit) ([]events.SourceRef, []events.ArtifactUpsertPayload) {
	var rawSources []events.SourceRef
	seenURL := make(map[string]struct{})
	artifacts := make([]events.ArtifactUpsertPayload, 0, len(hits))

	for i, h := range hits {
		primaryURL := h.SourceURL
		if primaryURL == "" && len(h.DocURLs) > 0 {
			primaryURL = h.DocURLs[0]
		}
		allURLs := make([]string, 0, 1+len(h.DocURLs))
		if h.SourceURL != "" {
			allURLs = append(allURLs, h.SourceURL)
		}
		allURLs = appendUniqueStrings(allURLs, h.DocURLs)

		for _, u := range allURLs {
			if _, dup := seenURL[u]; dup {
				continue
			}
			seenURL[u] = struct{}{}
			rawSources = append(rawSources, events.SourceRef{
				Title:   firstNonEmpty(h.Title, h.ID, "KB Reference"),
				URL:     u,
				Snippet: TruncateRunes(firstNonEmpty(h.Snippet, h.Content), 240),
			})
		}

		if primaryURL != "" || len(allURLs) > 0 {
			artID := h.ID
			if artID == "" {
				artID = fmt.Sprintf("agmem-ref-%d", i+1)
			}
			meta := map[string]any{
				"source_tag": h.SourceTag,
				"score":      h.Score,
			}
			if h.KB != "" {
				meta["kb"] = h.KB
			}
			if h.Dir != "" {
				meta["dir"] = h.Dir
			}
			if len(allURLs) > 0 {
				meta["doc_urls"] = allURLs
			}
			artifacts = append(artifacts, events.ArtifactUpsertPayload{
				ID:       artID,
				Kind:     "kb_reference",
				Title:    firstNonEmpty(h.Title, artID),
				URL:      primaryURL,
				Metadata: meta,
			})
		}
	}

	return events.FilterSafeSources(rawSources), artifacts
}

func renderHitsForModel(hits []SearchHit) string {
	var b strings.Builder
	for i, h := range hits {
		if i > 0 {
			b.WriteString("\n---\n")
		}
		tag := h.SourceTag
		if tag == "" {
			tag = SourceTagAGMem
		}
		b.WriteString(tag)
		if h.Title != "" {
			b.WriteByte(' ')
			b.WriteString(h.Title)
		}
		if h.ID != "" {
			b.WriteString(" (id=")
			b.WriteString(h.ID)
			b.WriteByte(')')
		}
		b.WriteByte('\n')
		body := firstNonEmpty(h.Content, h.Snippet)
		b.WriteString(body)
		if h.SourceURL != "" {
			b.WriteString("\nsource_url: ")
			b.WriteString(h.SourceURL)
		}
		if len(h.DocURLs) > 0 {
			b.WriteString("\ndoc_urls: ")
			b.WriteString(strings.Join(h.DocURLs, ", "))
		}
	}
	return b.String()
}

type writeDocPayload struct {
	Title    string         `json:"title,omitempty"`
	Content  string         `json:"content"`
	Dir      string         `json:"dir,omitempty"`
	SHA256   string         `json:"sha256,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
	TenantID string         `json:"tenant_id,omitempty"`
	OwnerID  string         `json:"owner_id,omitempty"`
}

type writeDocResponse struct {
	ID     string `json:"id,omitempty"`
	ItemID string `json:"item_id,omitempty"`
}

func (r writeDocResponse) resolvedID() string {
	return firstNonEmpty(r.ItemID, r.ID)
}

// Push executes agmem_push with strict pre-network guardrails:
//   - Hard write block under VisibilityRestricted or OutcomeCancelled (0 HTTP calls)
//   - Read-only enforcement (0 HTTP calls)
//   - Secret scanning via pkg/security/redactor BEFORE any network call (ErrDeniedSecretContent + audit log)
//   - Unicode rune bounds [20, 2000]
//   - Per-turn write cap <= 3
//   - Optional cosine similarity >= 0.80 clustering with in-place LLM merge/update
func (c *Client) Push(ctx context.Context, req PushRequest) (PushResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || !c.Enabled() {
		return PushResult{}, ErrNotConfigured
	}
	if c.closed.Load() {
		return PushResult{}, ErrClosed
	}

	// 1. Hard write block (VisibilityRestricted / OutcomeCancelled) BEFORE any network call.
	if blocked, reason, blockErr := IsWriteBlocked(ctx, req.Visibility, req.Outcome); blocked {
		c.cfg.Metrics.recordBlockedWrite(reason)
		return PushResult{}, blockErr
	}

	principal, err := c.resolvePrincipal(ctx)
	if err != nil {
		return PushResult{}, err
	}

	// 2. Read-only mode enforcement BEFORE any network call.
	if c.IsReadOnly(ctx) {
		c.cfg.Metrics.recordBlockedWrite("readonly")
		if principal.IsReadOnly() {
			return PushResult{}, fmt.Errorf("%w: %w", ErrReadOnlyMode, spi.ErrReadOnlyAccount)
		}
		return PushResult{}, ErrReadOnlyMode
	}

	// 3. Validate KB and single-layer dir.
	kb := c.resolveKB(req.KB)
	if kb == "" {
		return PushResult{}, fmt.Errorf("%w: kb is required", ErrInvalidArgument)
	}
	dir := strings.TrimSpace(req.Dir)
	if dir == "" {
		dir = c.cfg.DefaultDir
	}
	normDir, err := ValidateDir(dir)
	if err != nil {
		return PushResult{}, err
	}

	// 4. Secret scan BEFORE any network call (zero HTTP calls on secret detection).
	if found, redactedSummary := c.scanForSecrets(req.Title, req.Content, req.Metadata); found {
		c.recordSecretBlockAudit(ctx, ToolNamePush, principal, req.Content, redactedSummary)
		return PushResult{}, ErrDeniedSecretContent
	}

	// 5. Unicode rune bounds [20, 2000].
	content := strings.TrimSpace(req.Content)
	runeLen := utf8.RuneCountInString(content)
	if runeLen < c.minPushRunes {
		c.cfg.Metrics.recordBlockedWrite("content_too_short")
		return PushResult{}, fmt.Errorf("%w: got %d runes, min %d", ErrContentTooShort, runeLen, c.minPushRunes)
	}
	if runeLen > c.maxPushRunes {
		c.cfg.Metrics.recordBlockedWrite("content_too_long")
		return PushResult{}, fmt.Errorf("%w: got %d runes, max %d", ErrContentTooLong, runeLen, c.maxPushRunes)
	}

	// 6. Per-turn write cap <= 3.
	turnID := firstNonEmpty(req.TurnID)
	if turnID == "" {
		if ctxTurn, ok := TurnIDFromContext(ctx); ok {
			turnID = ctxTurn
		} else {
			turnID = "default"
		}
	}
	if !c.reserveTurnSlot(turnID) {
		c.cfg.Metrics.recordBlockedWrite("turn_cap")
		return PushResult{}, fmt.Errorf("%w: max %d pushes per turn", ErrTurnWriteCapExceeded, c.maxPushesPerTurn)
	}

	// Release slot if the remote write fails so transient errors don't permanently consume turn budget.
	committed := false
	defer func() {
		if !committed {
			c.releaseTurnSlot(turnID)
		}
	}()

	// 7. Optional cosine similarity >= 0.80 clustering & in-place merge/update.
	if c.cfg.EnableClustering {
		mergedRes, didMerge, clusterErr := c.tryClusterAndMerge(ctx, kb, normDir, req, content, principal)
		if clusterErr != nil {
			return PushResult{}, clusterErr
		}
		if didMerge {
			committed = true
			return mergedRes, nil
		}
	}

	// 8. Standalone create via POST /api/kb/{kb}/docs.
	digest := ContentSHA256(content)
	payload := writeDocPayload{
		Title:    strings.TrimSpace(req.Title),
		Content:  content,
		Dir:      normDir,
		SHA256:   digest,
		Metadata: req.Metadata,
		TenantID: principal.TenantID,
		OwnerID:  principal.OwnerID(),
	}

	opCtx, cancel := context.WithTimeout(ctx, c.writeTimeout)
	defer cancel()

	var resp writeDocResponse
	endpoint := "/api/kb/" + url.PathEscape(kb) + "/docs"
	_, err = c.doJSON(opCtx, c.writeBackend(), "push", http.MethodPost, endpoint, payload, &resp, principal)
	if err != nil {
		var stErr *httpStatusError
		if errors.As(err, &stErr) && stErr.StatusCode == http.StatusNotFound {
			c.handleMaskedReadOnly(ctx, "push", stErr.StatusCode)
			return PushResult{}, fmt.Errorf("%w: %w", ErrReadOnlyMode, ErrWriteEndpointMasked)
		}
		return PushResult{}, err
	}

	committed = true
	return PushResult{
		ItemID:  resp.resolvedID(),
		KB:      kb,
		Dir:     normDir,
		Content: content,
		SHA256:  digest,
	}, nil
}

func (c *Client) tryClusterAndMerge(
	ctx context.Context,
	kb, normDir string,
	req PushRequest,
	content string,
	principal spi.Principal,
) (PushResult, bool, error) {
	searchCtx, cancel := context.WithTimeout(ctx, c.searchTimeout)
	defer cancel()

	candidates, _, err := c.fetchRemoteOrLocalSearch(searchCtx, askRequestBody{
		Query:    content,
		KB:       kb,
		TopK:     5,
		Dir:      normDir,
		Mode:     "hybrid",
		TenantID: principal.TenantID,
		OwnerID:  principal.OwnerID(),
	}, principal)
	if err != nil {
		if errors.Is(err, netguard.ErrSSRFBlocked) {
			return PushResult{}, false, err
		}
		// Candidate lookup degradation should not block a valid standalone push.
		return PushResult{}, false, nil
	}
	if len(candidates) == 0 {
		return PushResult{}, false, nil
	}

	var incomingVec []float64
	if len(req.Embedding) > 0 {
		incomingVec = req.Embedding
	} else if c.cfg.Embedder != nil {
		vec, embErr := c.cfg.Embedder.Embed(ctx, content)
		if embErr == nil && len(vec) > 0 {
			incomingVec = vec
		}
	}

	var bestHit SearchHit
	var bestSim float64
	foundMatch := false

	for _, cand := range candidates {
		if cand.ID == "" {
			continue
		}
		if normDir != "" && cand.Dir != "" && cand.Dir != normDir {
			continue
		}
		candBody := firstNonEmpty(cand.Content, cand.Snippet)
		if candBody == "" {
			continue
		}

		var sim float64
		switch {
		case len(incomingVec) > 0 && len(cand.Embedding) > 0:
			sim = CosineSimilarity(incomingVec, cand.Embedding)
		case len(incomingVec) > 0 && c.cfg.Embedder != nil:
			candVec, embErr := c.cfg.Embedder.Embed(ctx, candBody)
			if embErr == nil && len(candVec) > 0 {
				sim = CosineSimilarity(incomingVec, candVec)
			}
		case cand.CosineScore > 0:
			sim = cand.CosineScore
		default:
			sim = TextCosineSimilarity(content, candBody)
		}

		if sim >= c.similarityThreshold && (!foundMatch || sim > bestSim) {
			bestHit = cand
			bestSim = sim
			foundMatch = true
		}
	}

	if !foundMatch {
		return PushResult{}, false, nil
	}

	existingBody := firstNonEmpty(bestHit.Content, bestHit.Snippet)
	var mergedContent string
	if c.cfg.Merger != nil {
		merged, mErr := c.cfg.Merger.Merge(ctx, existingBody, content)
		if mErr != nil {
			return PushResult{}, false, fmt.Errorf("agmem: clustering merge failed: %w", mErr)
		}
		mergedContent = strings.TrimSpace(merged)
	} else {
		mergedContent = defaultMergeContent(existingBody, content, c.maxPushRunes)
	}

	// Defense-in-depth: re-scan merged output before sending to server.
	if found, redactedSummary := c.scanForSecrets(req.Title, mergedContent, req.Metadata); found {
		c.recordSecretBlockAudit(ctx, ToolNamePush, principal, mergedContent, redactedSummary)
		return PushResult{}, false, ErrDeniedSecretContent
	}
	if utf8.RuneCountInString(mergedContent) > c.maxPushRunes {
		mergedContent = TruncateRunes(mergedContent, c.maxPushRunes)
	}

	digest := ContentSHA256(mergedContent)
	updatePayload := writeDocPayload{
		Title:    firstNonEmpty(req.Title, bestHit.Title),
		Content:  mergedContent,
		Dir:      normDir,
		SHA256:   digest,
		Metadata: req.Metadata,
		TenantID: principal.TenantID,
		OwnerID:  principal.OwnerID(),
	}

	opCtx, opCancel := context.WithTimeout(ctx, c.writeTimeout)
	defer opCancel()

	endpoint := "/api/kb/" + url.PathEscape(kb) + "/items/" + url.PathEscape(bestHit.ID)
	var resp writeDocResponse
	_, err = c.doJSON(opCtx, c.writeBackend(), "update", http.MethodPut, endpoint, updatePayload, &resp, principal)
	if err != nil {
		var stErr *httpStatusError
		if errors.As(err, &stErr) && stErr.StatusCode == http.StatusNotFound {
			c.handleMaskedReadOnly(ctx, "update", stErr.StatusCode)
			return PushResult{}, false, fmt.Errorf("%w: %w", ErrReadOnlyMode, ErrWriteEndpointMasked)
		}
		return PushResult{}, false, err
	}

	itemID := firstNonEmpty(resp.resolvedID(), bestHit.ID)
	c.recordAudit(ctx, audit.Event{
		EventType:           "agmem.push.merged_in_place",
		ActorID:             principal.OwnerID(),
		TenantID:            principal.TenantID,
		ToolName:            ToolNamePush,
		RedactedArgsSummary: fmt.Sprintf("kb=%s dir=%s item_id=%s similarity=%.4f", kb, normDir, itemID, bestSim),
		ArgsSHA256:          digest,
	}, false)

	return PushResult{
		ItemID:         itemID,
		KB:             kb,
		Dir:            normDir,
		Content:        mergedContent,
		SHA256:         digest,
		Merged:         true,
		UpdatedInPlace: true,
		Similarity:     bestSim,
	}, true, nil
}

func defaultMergeContent(existing, incoming string, maxRunes int) string {
	existing = strings.TrimSpace(existing)
	incoming = strings.TrimSpace(incoming)
	if existing == "" {
		return TruncateRunes(incoming, maxRunes)
	}
	if incoming == "" || strings.Contains(existing, incoming) {
		return TruncateRunes(existing, maxRunes)
	}
	if strings.Contains(incoming, existing) {
		return TruncateRunes(incoming, maxRunes)
	}
	return TruncateRunes(existing+"\n"+incoming, maxRunes)
}

func (c *Client) reserveTurnSlot(turnID string) bool {
	c.turnMu.Lock()
	defer c.turnMu.Unlock()
	if c.turnCounts[turnID] >= c.maxPushesPerTurn {
		return false
	}
	if len(c.turnCounts) >= maxTrackedTurns {
		clear(c.turnCounts)
	}
	c.turnCounts[turnID]++
	return true
}

func (c *Client) releaseTurnSlot(turnID string) {
	c.turnMu.Lock()
	defer c.turnMu.Unlock()
	if n := c.turnCounts[turnID]; n > 1 {
		c.turnCounts[turnID] = n - 1
	} else {
		delete(c.turnCounts, turnID)
	}
}

// ResetTurnCounter clears the tracked push count for turnID.
func (c *Client) ResetTurnCounter(turnID string) {
	if c == nil {
		return
	}
	c.turnMu.Lock()
	delete(c.turnCounts, turnID)
	c.turnMu.Unlock()
}

// Forget executes owner- and approval-gated deletion via DELETE /api/kb/{kb}/items/{id}.
func (c *Client) Forget(ctx context.Context, req ForgetRequest) (ForgetResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || !c.Enabled() {
		return ForgetResult{}, ErrNotConfigured
	}
	if c.closed.Load() {
		return ForgetResult{}, ErrClosed
	}

	// 1. Hard write block (VisibilityRestricted / OutcomeCancelled).
	if blocked, reason, blockErr := IsWriteBlocked(ctx, req.Visibility, req.Outcome); blocked {
		c.cfg.Metrics.recordBlockedWrite(reason)
		return ForgetResult{}, blockErr
	}

	// 2. Must be explicitly enabled.
	if !c.cfg.EnableForget {
		c.cfg.Metrics.recordBlockedWrite("forget_disabled")
		return ForgetResult{}, ErrForgetDisabled
	}

	// 3. Read-only mode enforcement.
	if c.IsReadOnly(ctx) {
		c.cfg.Metrics.recordBlockedWrite("readonly")
		return ForgetResult{}, ErrReadOnlyMode
	}

	kb := c.resolveKB(req.KB)
	itemID := strings.TrimSpace(req.ItemID)
	if kb == "" || itemID == "" {
		return ForgetResult{}, fmt.Errorf("%w: kb and item_id are required", ErrInvalidArgument)
	}
	if strings.ContainsAny(itemID, `/\?#`) || strings.Contains(itemID, "..") {
		return ForgetResult{}, fmt.Errorf("%w: unsafe item_id %q", ErrInvalidArgument, itemID)
	}

	// 4. Owner verification via spi.PrincipalFromContext(ctx).
	principal, ok := spi.PrincipalFromContext(ctx)
	if !ok || strings.TrimSpace(principal.OwnerID()) == "" {
		c.cfg.Metrics.recordBlockedWrite("forbidden")
		return ForgetResult{}, fmt.Errorf("%w: authenticated owner principal required for agmem_forget", ErrForbidden)
	}
	if principal.IsReadOnly() {
		c.cfg.Metrics.recordBlockedWrite("readonly")
		return ForgetResult{}, fmt.Errorf("%w: %w", ErrForbidden, spi.ErrReadOnlyAccount)
	}
	if req.ItemOwnerID != "" && req.ItemOwnerID != principal.OwnerID() && !principal.HasRole(spi.RoleGlobalAdmin) {
		c.cfg.Metrics.recordBlockedWrite("forbidden")
		c.recordAudit(ctx, audit.Event{
			EventType:           "agmem.forget.forbidden",
			ActorID:             principal.OwnerID(),
			TenantID:            principal.TenantID,
			ToolName:            ToolNameForget,
			RedactedArgsSummary: fmt.Sprintf("kb=%s item_id=%s owner_mismatch", kb, itemID),
		}, true)
		return ForgetResult{}, fmt.Errorf("%w: caller %q does not own item %q", ErrForbidden, principal.OwnerID(), itemID)
	}

	// 5. Explicit approval gate BEFORE issuing any DELETE request.
	approvalID := strings.TrimSpace(req.ApprovalID)
	approver := principal.OwnerID()
	if c.cfg.ApprovalGate != nil {
		dec, gErr := c.cfg.ApprovalGate.ApproveForget(ctx, req, principal)
		if gErr != nil || !dec.Approved {
			c.cfg.Metrics.recordBlockedWrite("approval_required")
			c.emitApprovalRequest(ctx, kb, itemID, req.Reason)
			c.recordAudit(ctx, audit.Event{
				EventType:           "agmem.forget.approval_denied",
				ActorID:             principal.OwnerID(),
				TenantID:            principal.TenantID,
				ToolName:            ToolNameForget,
				ApprovalDecision:    "denied",
				RedactedArgsSummary: fmt.Sprintf("kb=%s item_id=%s", kb, itemID),
			}, true)
			if gErr != nil {
				return ForgetResult{}, fmt.Errorf("%w: %v", ErrApprovalRequired, gErr)
			}
			return ForgetResult{}, ErrApprovalRequired
		}
		if dec.ApprovalID != "" {
			approvalID = dec.ApprovalID
		}
		if dec.Approver != "" {
			approver = dec.Approver
		}
	} else if !req.Approved {
		c.cfg.Metrics.recordBlockedWrite("approval_required")
		c.emitApprovalRequest(ctx, kb, itemID, req.Reason)
		c.recordAudit(ctx, audit.Event{
			EventType:           "agmem.forget.approval_required",
			ActorID:             principal.OwnerID(),
			TenantID:            principal.TenantID,
			ToolName:            ToolNameForget,
			ApprovalDecision:    "pending",
			RedactedArgsSummary: fmt.Sprintf("kb=%s item_id=%s", kb, itemID),
		}, true)
		return ForgetResult{}, ErrApprovalRequired
	}

	opCtx, cancel := context.WithTimeout(ctx, c.writeTimeout)
	defer cancel()

	endpoint := "/api/kb/" + url.PathEscape(kb) + "/items/" + url.PathEscape(itemID)
	_, err := c.doJSON(opCtx, c.writeBackend(), "forget", http.MethodDelete, endpoint, nil, nil, principal)
	if err != nil {
		var stErr *httpStatusError
		if errors.As(err, &stErr) && stErr.StatusCode == http.StatusNotFound {
			c.handleMaskedReadOnly(ctx, "forget", stErr.StatusCode)
			return ForgetResult{}, fmt.Errorf("%w: %w", ErrReadOnlyMode, ErrWriteEndpointMasked)
		}
		return ForgetResult{}, err
	}

	c.recordAudit(ctx, audit.Event{
		EventType:           "agmem.forget.deleted",
		ActorID:             principal.OwnerID(),
		TenantID:            principal.TenantID,
		ToolName:            ToolNameForget,
		ApprovalID:          approvalID,
		ApprovalDecision:    "approved",
		ApprovalActor:       approver,
		RedactedArgsSummary: fmt.Sprintf("kb=%s item_id=%s", kb, itemID),
	}, true)

	return ForgetResult{
		ItemID:     itemID,
		KB:         kb,
		Deleted:    true,
		ApprovalID: approvalID,
	}, nil
}

func (c *Client) emitApprovalRequest(ctx context.Context, kb, itemID, reason string) {
	if reason == "" {
		reason = "Deleting a knowledge base entry requires explicit owner approval"
	}
	c.emitEvent(ctx, events.EventApprovalRequest, events.ApprovalRequestPayload{
		RequestID: fmt.Sprintf("agmem-forget-%s-%s", kb, itemID),
		ToolName:  ToolNameForget,
		Reason:    reason,
		RiskLevel: "high",
		Items: []events.ApprovalItem{
			{
				ID:        itemID,
				Resource:  kb + "/" + itemID,
				Action:    "delete",
				RiskLevel: "high",
				Summary:   reason,
			},
		},
	})
}
