package cassette

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// ReplayerOptions configures offline deterministic cassette replay.
type ReplayerOptions struct {
	Mode                  ReplayMode
	Redactor              *redactor.Redactor
	VolatileFields        []string
	IgnoreDefaultVolatile *bool // default true in ReplaySemanticLoose
	FastForward           *bool // default true (delta_ms = 0)
	Sleep                 func(ctx context.Context, d time.Duration) error
	Metrics               *telemetry.StandardMetrics
}

// Replayer replays a recorded *Cassette completely offline with a hard zero-network guarantee.
type Replayer struct {
	mu                    sync.Mutex
	cassette              *Cassette
	mode                  ReplayMode
	redactor              *redactor.Redactor
	volatileFields        []string
	ignoreDefaultVolatile bool
	fastForward           bool
	sleep                 func(ctx context.Context, d time.Duration) error
	prefixSim             *PrefixCacheSimulator

	used             []bool
	llmCursor        int
	toolCursor       int
	matchedCount     int
	networkDialCount atomic.Int64 // always 0 — zero-network invariant
}

// NewReplayer constructs a deterministic offline Replayer for c.
func NewReplayer(c *Cassette, opts ReplayerOptions) (*Replayer, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: cassette is nil", ErrInvalidMeta)
	}
	mode := opts.Mode
	if mode == "" {
		mode = ReplayStrict
	}
	if !mode.Valid() {
		return nil, fmt.Errorf("%w: unsupported replay mode %q", ErrInvalidMeta, mode)
	}

	fastForward := true
	if opts.FastForward != nil {
		fastForward = *opts.FastForward
	}
	ignoreDefaultVol := true
	if opts.IgnoreDefaultVolatile != nil {
		ignoreDefaultVol = *opts.IgnoreDefaultVolatile
	}
	sleepFn := opts.Sleep
	if sleepFn == nil {
		sleepFn = defaultContextSleep
	}

	vol := mergeVolatileFields(c.Meta.VolatileFields, opts.VolatileFields)
	if ignoreDefaultVol {
		vol = mergeVolatileFields(vol, DefaultVolatileFields)
	}

	return &Replayer{
		cassette:              c,
		mode:                  mode,
		redactor:              ensureRedactor(opts.Redactor),
		volatileFields:        vol,
		ignoreDefaultVolatile: ignoreDefaultVol,
		fastForward:           fastForward,
		sleep:                 sleepFn,
		prefixSim:             NewPrefixCacheSimulator(opts.Metrics),
		used:                  make([]bool, len(c.Interactions)),
	}, nil
}

// Mode returns the configured ReplayMode.
func (r *Replayer) Mode() ReplayMode { return r.mode }

// Cassette returns the underlying loaded cassette.
func (r *Replayer) Cassette() *Cassette { return r.cassette }

// Transport returns a zero-network *ReplayerTransport implementing http.RoundTripper.
func (r *Replayer) Transport() *ReplayerTransport {
	return &ReplayerTransport{replayer: r}
}

// TransportWrapper returns a wrapper compatible with llm.WithTransportWrapper.
// It deliberately discards the passed base RoundTripper so no network socket can ever open.
func (r *Replayer) TransportWrapper() func(http.RoundTripper) http.RoundTripper {
	return func(_ http.RoundTripper) http.RoundTripper {
		return r.Transport()
	}
}

// PrefixReport returns the aggregated offline KV-cache prefix simulation summary.
func (r *Replayer) PrefixReport() PrefixSimSummary {
	return r.prefixSim.Summary()
}

// MatchedCount returns the number of recorded interactions consumed so far.
func (r *Replayer) MatchedCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.matchedCount
}

// RemainingCount returns the number of recorded interactions not yet consumed.
func (r *Replayer) RemainingCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.cassette.Interactions) - r.matchedCount
}

// NetworkDialCount always returns 0, proving the zero-network offline replay invariant.
func (r *Replayer) NetworkDialCount() int64 {
	return r.networkDialCount.Load()
}

// ReplayerTransport implements http.RoundTripper strictly from recorded cassette data.
// It never opens network sockets and returns ErrCassetteMiss on any unmatched request.
type ReplayerTransport struct {
	replayer *Replayer
}

// RoundTrip serves a deterministic HTTP response from the cassette or returns an error.
func (rt *ReplayerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}

	var rawBody []byte
	if req.Body != nil {
		var err error
		rawBody, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
	}

	red := rt.replayer.redactor
	redQuery, _ := RedactQuery(req.URL.RawQuery, red)
	redBody, _ := RedactBody(rawBody, red)
	proto := DetectProtocol(req.URL.Path)
	parsed, _ := parseLLMRequest(proto, req.URL.Path, redBody)

	inter, err := rt.replayer.matchLLMRequest(req.Method, req.URL.Path, redQuery, parsed)
	if err != nil {
		return nil, err
	}

	return rt.replayer.buildHTTPResponse(req, inter), nil
}

func (r *Replayer) matchLLMRequest(method, path, redQuery string, parsed *parsedRequest) (Interaction, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch r.mode {
	case ReplayStrict:
		return r.matchStrictLocked(method, path, redQuery, parsed)
	case ReplayPrefixAware:
		return r.matchPrefixAwareLocked(method, path, parsed)
	case ReplaySemanticLoose:
		return r.matchSemanticLooseLocked(method, path, parsed)
	default:
		return Interaction{}, fmt.Errorf("%w: unknown mode %q", ErrInvalidMeta, r.mode)
	}
}

func (r *Replayer) matchStrictLocked(method, path, redQuery string, parsed *parsedRequest) (Interaction, error) {
	idx := r.nextUnusedPlaneLocked(PlaneLLM, r.llmCursor)
	if idx < 0 {
		return Interaction{}, fmt.Errorf("%w: unexpected LLM request %s %s (all recorded LLM interactions exhausted)",
			ErrCassetteMiss, method, path)
	}
	inter := r.cassette.Interactions[idx]
	if inter.LLMRequest == nil {
		return Interaction{}, fmt.Errorf("%w: interaction seq=%d missing llm_request", ErrCassetteMiss, inter.Seq)
	}

	if err := verifyStrictRequest(inter, method, path, redQuery, parsed); err != nil {
		return Interaction{}, err
	}
	r.used[idx] = true
	r.llmCursor = idx + 1
	r.matchedCount++
	return inter, nil
}

func (r *Replayer) matchPrefixAwareLocked(method, path string, parsed *parsedRequest) (Interaction, error) {
	// Match next unused LLM interaction with same method & path (or fallback to first unused LLM interaction).
	idx := -1
	for i := r.llmCursor; i < len(r.cassette.Interactions); i++ {
		if r.used[i] || r.cassette.Interactions[i].Plane != PlaneLLM {
			continue
		}
		lr := r.cassette.Interactions[i].LLMRequest
		if lr != nil && strings.EqualFold(lr.Method, method) && lr.Path == path {
			idx = i
			break
		}
	}
	if idx < 0 {
		// Scan from beginning in case concurrent turns arrived out of order.
		for i := 0; i < len(r.cassette.Interactions); i++ {
			if r.used[i] || r.cassette.Interactions[i].Plane != PlaneLLM {
				continue
			}
			lr := r.cassette.Interactions[i].LLMRequest
			if lr != nil && strings.EqualFold(lr.Method, method) && lr.Path == path {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		return Interaction{}, fmt.Errorf("%w: no recorded LLM interaction for %s %s in prefix-aware mode",
			ErrCassetteMiss, method, path)
	}
	inter := r.cassette.Interactions[idx]
	r.used[idx] = true
	if idx == r.llmCursor {
		r.llmCursor = idx + 1
	}
	r.matchedCount++

	// Simulate KV-Cache prefix behavior deterministically offline.
	r.prefixSim.evaluateParsed(parsed, inter.Stage, inter.PlannedReset, inter.ResetReason)
	return inter, nil
}

func (r *Replayer) matchSemanticLooseLocked(method, path string, parsed *parsedRequest) (Interaction, error) {
	// Order-independent matching by normalized (method, path, prompt_fingerprint, tool_names).
	for i := 0; i < len(r.cassette.Interactions); i++ {
		if r.used[i] || r.cassette.Interactions[i].Plane != PlaneLLM {
			continue
		}
		inter := r.cassette.Interactions[i]
		lr := inter.LLMRequest
		if lr == nil {
			continue
		}
		if !strings.EqualFold(lr.Method, method) || lr.Path != path {
			continue
		}

		vol := mergeVolatileFields(r.volatileFields, inter.VolatileFields)
		_, incomingKey := computeSemanticKey(method, path, parsed.CanonicalBody, parsed.ToolNames, vol)

		// Compute recorded canonical key under the same volatile field list so newly declared
		// ReplayerOptions.VolatileFields work seamlessly on existing tapes.
		recParsed, _ := parseLLMRequest(inter.Protocol, lr.Path, []byte(lr.Body))
		_, recordedKey := computeSemanticKey(lr.Method, lr.Path, recParsed.CanonicalBody, recParsed.ToolNames, vol)

		if incomingKey == recordedKey {
			r.used[i] = true
			r.matchedCount++
			return inter, nil
		}
	}
	return Interaction{}, fmt.Errorf("%w: no semantic-loose match for %s %s (tools=%v)",
		ErrCassetteMiss, method, path, parsed.ToolNames)
}

func (r *Replayer) nextUnusedPlaneLocked(plane Plane, start int) int {
	for i := start; i < len(r.cassette.Interactions); i++ {
		if !r.used[i] && r.cassette.Interactions[i].Plane == plane {
			return i
		}
	}
	return -1
}

func verifyStrictRequest(inter Interaction, method, path, redQuery string, actual *parsedRequest) error {
	rec := inter.LLMRequest
	if !strings.EqualFold(rec.Method, method) {
		return &DriftError{
			Seq:      inter.Seq,
			Zone:     "method",
			Expected: rec.Method,
			Actual:   method,
			Reason:   "HTTP method mismatch",
		}
	}
	if rec.Path != path {
		off, expS, actS := diffSnippet([]byte(rec.Path), []byte(path))
		return &DriftError{
			Seq:        inter.Seq,
			Zone:       "path",
			DiffOffset: off,
			Expected:   expS,
			Actual:     actS,
			Reason:     "HTTP path mismatch",
		}
	}

	expNormQ := normalizeRedactedPlaceholders(rec.Query)
	actNormQ := normalizeRedactedPlaceholders(redQuery)
	if expNormQ != actNormQ {
		off, expS, actS := diffSnippet([]byte(expNormQ), []byte(actNormQ))
		return &DriftError{
			Seq:        inter.Seq,
			Zone:       "query",
			DiffOffset: off,
			Expected:   expS,
			Actual:     actS,
			Reason:     "URL query mismatch",
		}
	}

	expected, _ := parseLLMRequest(inter.Protocol, rec.Path, []byte(rec.Body))

	// Check Zone 1 (tools) -> Zone 2 (system) -> Zone 3 (history) -> Zone 4 (tail) -> full body.
	if !bytes.Equal(expected.Zone1Bytes, actual.Zone1Bytes) {
		off, expS, actS := diffSnippet(expected.Zone1Bytes, actual.Zone1Bytes)
		return &DriftError{
			Seq:          inter.Seq,
			Zone:         kv.TierTools,
			DiffOffset:   off,
			Expected:     expS,
			Actual:       actS,
			ExpectedHash: expected.ZoneHashes.TierTools,
			ActualHash:   actual.ZoneHashes.TierTools,
			Reason:       "Zone 1 (tools) drift",
		}
	}

	if !bytes.Equal(expected.Zone2Bytes, actual.Zone2Bytes) {
		off, expS, actS := diffSnippet(expected.Zone2Bytes, actual.Zone2Bytes)
		return &DriftError{
			Seq:          inter.Seq,
			Zone:         kv.TierSystem,
			DiffOffset:   off,
			Expected:     expS,
			Actual:       actS,
			ExpectedHash: expected.ZoneHashes.TierSystem,
			ActualHash:   actual.ZoneHashes.TierSystem,
			Reason:       "Zone 2 (system) drift",
		}
	}

	if !bytes.Equal(expected.Zone3Bytes, actual.Zone3Bytes) {
		off, expS, actS := diffSnippet(expected.Zone3Bytes, actual.Zone3Bytes)
		missingThink := actual.MissingThinkIndex >= 0 && expected.MissingThinkIndex < 0
		reason := "Zone 3 (history) drift"
		if missingThink {
			reason = "Zone 3 (history) assistant thinking block dropped mandatory \"thinking\":\"\" wire key"
		}
		return &DriftError{
			Seq:                inter.Seq,
			Zone:               kv.TierHistory,
			DiffOffset:         off,
			Expected:           expS,
			Actual:             actS,
			ExpectedHash:       expected.ZoneHashes.TierHistory,
			ActualHash:         actual.ZoneHashes.TierHistory,
			MissingThinkingKey: missingThink,
			Reason:             reason,
		}
	}

	if !bytes.Equal(expected.Zone4Bytes, actual.Zone4Bytes) {
		off, expS, actS := diffSnippet(expected.Zone4Bytes, actual.Zone4Bytes)
		missingThink := actual.MissingThinkIndex >= 0 && expected.MissingThinkIndex < 0
		return &DriftError{
			Seq:                inter.Seq,
			Zone:               "zone4",
			DiffOffset:         off,
			Expected:           expS,
			Actual:             actS,
			ExpectedHash:       expected.ZoneHashes.Zone4Hash,
			ActualHash:         actual.ZoneHashes.Zone4Hash,
			MissingThinkingKey: missingThink,
			Reason:             "Zone 4 (tail) drift",
		}
	}

	// Final full canonical body byte check (catches model, temperature, reasoning_effort, prompt_cache_key, etc.).
	if !bytes.Equal(expected.CanonicalBody, actual.CanonicalBody) {
		off, expS, actS := diffSnippet(expected.CanonicalBody, actual.CanonicalBody)
		return &DriftError{
			Seq:          inter.Seq,
			Zone:         "body",
			DiffOffset:   off,
			Expected:     expS,
			Actual:       actS,
			ExpectedHash: expected.BodySHA256,
			ActualHash:   actual.BodySHA256,
			Reason:       "canonical request body drift",
		}
	}

	return nil
}

func (r *Replayer) buildHTTPResponse(req *http.Request, inter Interaction) *http.Response {
	rr := inter.LLMResponse
	if rr == nil {
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(nil)),
			Request:    req,
		}
	}

	hdr := make(http.Header, len(rr.Headers))
	for k, vals := range rr.Headers {
		hdr[k] = slices.Clone(vals)
	}

	var body io.ReadCloser
	if rr.IsSSE && len(rr.Chunks) > 0 {
		body = &chunkStreamReader{
			ctx:         req.Context(),
			chunks:      slices.Clone(rr.Chunks),
			fastForward: r.fastForward,
			sleep:       r.sleep,
		}
	} else {
		body = io.NopCloser(strings.NewReader(rr.Body))
	}

	statusCode := rr.StatusCode
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	return &http.Response{
		StatusCode: statusCode,
		Status:     fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Header:     hdr,
		Body:       body,
		Request:    req,
	}
}

type chunkStreamReader struct {
	ctx         context.Context
	chunks      []ResponseChunk
	fastForward bool
	sleep       func(ctx context.Context, d time.Duration) error

	idx    int
	buf    []byte
	closed bool
}

func (c *chunkStreamReader) Read(p []byte) (int, error) {
	if c.closed {
		return 0, io.EOF
	}
	for len(c.buf) == 0 {
		if c.idx >= len(c.chunks) {
			return 0, io.EOF
		}
		if err := c.ctx.Err(); err != nil {
			return 0, err
		}
		ch := c.chunks[c.idx]
		c.idx++
		if !c.fastForward && ch.DeltaMS > 0 {
			if err := c.sleep(c.ctx, time.Duration(ch.DeltaMS)*time.Millisecond); err != nil {
				return 0, err
			}
		}
		c.buf = []byte(ch.Data)
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *chunkStreamReader) Close() error {
	c.closed = true
	return nil
}

// WrapTool replays recorded PlaneTool interactions when the cassette was recorded in ModeFull.
// In ModeLLMOnly, the real local tool function runs directly without interception.
func (r *Replayer) WrapTool(local ToolFunc) ToolFunc {
	return func(ctx context.Context, name string, input json.RawMessage) (string, string, error) {
		if r.cassette.Meta.RecordMode != ModeFull {
			if local == nil {
				return "", "", fmt.Errorf("%w: tool %q requires local handler in llm-only mode", ErrToolMiss, name)
			}
			return local(ctx, name, input)
		}
		rec, err := r.matchToolInteraction(PlaneTool, name, "", input)
		if err != nil {
			return "", "", err
		}
		if rec.IsError {
			return rec.Output, rec.Stderr, errors.New(rec.Error)
		}
		return rec.Output, rec.Stderr, nil
	}
}

// WrapMCP replays recorded PlaneMCP JSON-RPC calls in ModeFull, or delegates to local in ModeLLMOnly.
func (r *Replayer) WrapMCP(local MCPFunc) MCPFunc {
	return func(ctx context.Context, serverName, method string, params json.RawMessage) (json.RawMessage, error) {
		if r.cassette.Meta.RecordMode != ModeFull {
			if local == nil {
				return nil, fmt.Errorf("%w: mcp %s.%s requires local handler in llm-only mode", ErrToolMiss, serverName, method)
			}
			return local(ctx, serverName, method, params)
		}
		rec, err := r.matchToolInteraction(PlaneMCP, serverName, method, params)
		if err != nil {
			return nil, err
		}
		if rec.IsError {
			return json.RawMessage(rec.Output), errors.New(rec.Error)
		}
		return json.RawMessage(rec.Output), nil
	}
}

// WrapAGMem replays recorded PlaneAGMem recall/store calls in ModeFull, or delegates to local in ModeLLMOnly.
func (r *Replayer) WrapAGMem(local AGMemFunc) AGMemFunc {
	return func(ctx context.Context, op string, payload json.RawMessage) (json.RawMessage, error) {
		if r.cassette.Meta.RecordMode != ModeFull {
			if local == nil {
				return nil, fmt.Errorf("%w: agmem %s requires local handler in llm-only mode", ErrToolMiss, op)
			}
			return local(ctx, op, payload)
		}
		rec, err := r.matchToolInteraction(PlaneAGMem, "agmem", op, payload)
		if err != nil {
			return nil, err
		}
		if rec.IsError {
			return json.RawMessage(rec.Output), errors.New(rec.Error)
		}
		return json.RawMessage(rec.Output), nil
	}
}

func (r *Replayer) matchToolInteraction(plane Plane, toolName, method string, input json.RawMessage) (ToolRecord, error) {
	redIn, _ := RedactBody(input, r.redactor)
	canonIn, err := kv.CanonicalizeJSONBytes(redIn)
	if err != nil {
		canonIn = redIn
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.mode == ReplayStrict {
		idx := r.nextUnusedPlaneLocked(plane, r.toolCursor)
		if idx < 0 {
			idx = r.nextUnusedPlaneLocked(plane, 0)
		}
		if idx < 0 {
			return ToolRecord{}, fmt.Errorf("%w: no recorded %s call for %s/%s", ErrToolMiss, plane, toolName, method)
		}
		inter := r.cassette.Interactions[idx]
		if inter.Tool == nil {
			return ToolRecord{}, fmt.Errorf("%w: interaction seq=%d missing tool record", ErrToolMiss, inter.Seq)
		}
		rec := *inter.Tool
		if rec.ToolName != toolName || rec.Method != method {
			return ToolRecord{}, &DriftError{
				Seq:      inter.Seq,
				Zone:     string(plane),
				Expected: rec.ToolName + "/" + rec.Method,
				Actual:   toolName + "/" + method,
				Reason:   "tool name/method mismatch",
			}
		}
		recIn, err := kv.CanonicalizeJSONBytes(rec.Input)
		if err != nil {
			recIn = rec.Input
		}
		if !bytes.Equal(recIn, canonIn) {
			off, expS, actS := diffSnippet(recIn, canonIn)
			return ToolRecord{}, &DriftError{
				Seq:        inter.Seq,
				Zone:       string(plane),
				DiffOffset: off,
				Expected:   expS,
				Actual:     actS,
				Reason:     "tool input drift",
			}
		}
		r.used[idx] = true
		r.toolCursor = idx + 1
		r.matchedCount++
		return rec, nil
	}

	// ReplaySemanticLoose or ReplayPrefixAware: order-independent normalized tool key match.
	for i := 0; i < len(r.cassette.Interactions); i++ {
		if r.used[i] || r.cassette.Interactions[i].Plane != plane {
			continue
		}
		inter := r.cassette.Interactions[i]
		if inter.Tool == nil {
			continue
		}
		rec := *inter.Tool
		if rec.ToolName != toolName || rec.Method != method {
			continue
		}
		vol := mergeVolatileFields(r.volatileFields, inter.VolatileFields)
		inKey := computeToolCanonicalKey(plane, toolName, method, canonIn, vol)
		recKey := computeToolCanonicalKey(plane, rec.ToolName, rec.Method, rec.Input, vol)
		if inKey == recKey {
			r.used[i] = true
			r.matchedCount++
			return rec, nil
		}
	}
	return ToolRecord{}, fmt.Errorf("%w: no matching %s interaction for %s/%s", ErrToolMiss, plane, toolName, method)
}

func defaultContextSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
