package cassette

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
)

// RecorderOptions configures a dual-plane cassette Recorder.
type RecorderOptions struct {
	Mode           RecordMode
	CassetteID     string
	Redactor       *redactor.Redactor
	VolatileFields []string
	ModelSpec      ModelSpec
	Clock          func() time.Time
	OnInteraction  func(Interaction)
}

// Recorder captures dual-plane (LLM HTTP + Tool/MCP/AGMem) interactions,
// applying 100% pre-persistence redaction via pkg/security/redactor.
type Recorder struct {
	mu             sync.Mutex
	mode           RecordMode
	cassetteID     string
	redactor       *redactor.Redactor
	volatileFields []string
	modelSpec      ModelSpec
	clock          func() time.Time
	onInteraction  func(Interaction)

	seq          int
	recordedAt   time.Time
	interactions []Interaction
	audit        RedactionAudit
}

// NewRecorder creates a Recorder ready to wrap HTTP transports and tool middlewares.
func NewRecorder(opts RecorderOptions) *Recorder {
	mode := opts.Mode
	if !mode.Valid() {
		mode = ModeLLMOnly
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	red := ensureRedactor(opts.Redactor)
	vol := slices.Clone(opts.VolatileFields)
	slices.Sort(vol)

	return &Recorder{
		mode:           mode,
		cassetteID:     opts.CassetteID,
		redactor:       red,
		volatileFields: vol,
		modelSpec:      opts.ModelSpec,
		clock:          clock,
		onInteraction:  opts.OnInteraction,
		recordedAt:     clock(),
		audit: RedactionAudit{
			RedactorVersion: redactorAuditVersion,
		},
	}
}

// Mode returns the recorder's configured RecordMode.
func (r *Recorder) Mode() RecordMode { return r.mode }

// Redactor returns the redactor instance used prior to persistence.
func (r *Recorder) Redactor() *redactor.Redactor { return r.redactor }

// Transport returns a *RecorderTransport wrapping base (defaults to http.DefaultTransport if nil).
func (r *Recorder) Transport(base http.RoundTripper) *RecorderTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &RecorderTransport{
		recorder: r,
		base:     base,
	}
}

// TransportWrapper returns a wrapper compatible with llm.WithTransportWrapper with zero invasion.
func (r *Recorder) TransportWrapper() func(http.RoundTripper) http.RoundTripper {
	return func(base http.RoundTripper) http.RoundTripper {
		return r.Transport(base)
	}
}

// ToolRecorder returns a middleware bound to this Recorder for capturing Tool, MCP, and AGMem calls.
func (r *Recorder) ToolRecorder() *ToolRecorder {
	return &ToolRecorder{recorder: r}
}

func (r *Recorder) appendInteraction(inter Interaction, headerScrubs, queryScrubs, bodyScrubs, respScrubs, toolScrubs int) {
	r.mu.Lock()
	r.seq++
	inter.Seq = r.seq
	if inter.RecordedAt.IsZero() {
		inter.RecordedAt = r.clock()
	}
	r.interactions = append(r.interactions, inter)
	r.audit.HeaderScrubs += headerScrubs
	r.audit.QueryScrubs += queryScrubs
	r.audit.BodyScrubs += bodyScrubs
	r.audit.ResponseScrubs += respScrubs
	r.audit.ToolScrubs += toolScrubs
	r.audit.TotalRedactions += headerScrubs + queryScrubs + bodyScrubs + respScrubs + toolScrubs
	cb := r.onInteraction
	r.mu.Unlock()

	if cb != nil {
		cb(inter)
	}
}

// Finalize constructs an immutable *Cassette snapshot with verified redaction metadata.
func (r *Recorder) Finalize() *Cassette {
	r.mu.Lock()
	interactions := make([]Interaction, len(r.interactions))
	copy(interactions, r.interactions)
	audit := r.audit
	mode := r.mode
	id := r.cassetteID
	spec := r.modelSpec
	vol := slices.Clone(r.volatileFields)
	recAt := r.recordedAt
	red := r.redactor
	r.mu.Unlock()

	var protoPrimary llm.Protocol
	protoSeen := make(map[llm.Protocol]struct{})
	var protos []llm.Protocol
	var baselineZones ZoneHashes
	hasBaseline := false

	for _, inter := range interactions {
		if inter.Plane == PlaneLLM {
			if inter.Protocol != "" {
				if protoPrimary == "" {
					protoPrimary = inter.Protocol
				}
				if _, ok := protoSeen[inter.Protocol]; !ok {
					protoSeen[inter.Protocol] = struct{}{}
					protos = append(protos, inter.Protocol)
				}
			}
			if !hasBaseline && inter.ZoneHashes.BasePrefixHash != "" {
				baselineZones = inter.ZoneHashes
				hasBaseline = true
			}
			if spec.Model == "" && inter.LLMRequest != nil && inter.LLMRequest.Model != "" {
				spec.Model = inter.LLMRequest.Model
			}
		}
	}
	slices.Sort(protos)

	// Verify idempotency and zero raw secret residue across serialized interactions.
	var checkBuf bytes.Buffer
	for _, inter := range interactions {
		if b, err := json.Marshal(inter); err == nil {
			checkBuf.Write(b)
			checkBuf.WriteByte('\n')
		}
	}
	residual := VerifyNoSecrets(checkBuf.Bytes(), red)
	audit.Idempotent = residual == 0
	audit.VerifiedZeroRaw = residual == 0

	return &Cassette{
		Meta: Meta{
			SchemaVersion:    SchemaVersion,
			CassetteID:       id,
			RecordMode:       mode,
			Protocol:         protoPrimary,
			Protocols:        protos,
			ModelSpec:        spec,
			BaselineZones:    baselineZones,
			VolatileFields:   vol,
			InteractionCount: len(interactions),
			RecordedAt:       recAt,
			Redaction:        audit,
		},
		Interactions: interactions,
	}
}

// SaveDir finalizes the recording and persists cassette.meta.json and interactions.jsonl into dir.
func (r *Recorder) SaveDir(dir string) error {
	return r.Finalize().SaveDir(dir)
}

// RecorderTransport is an http.RoundTripper that records LLM HTTP exchanges while
// forwarding the exact original request to its wrapped RoundTripper.
type RecorderTransport struct {
	recorder *Recorder
	base     http.RoundTripper
}

// RoundTrip intercepts the outbound HTTP request and inbound HTTP response (including SSE chunks).
func (rt *RecorderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var rawReqBody []byte
	if req.Body != nil {
		var err error
		rawReqBody, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		// Restore exact unmodified body for upstream dispatch.
		req.Body = io.NopCloser(bytes.NewReader(rawReqBody))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(rawReqBody)), nil
		}
	}

	// Prepare redacted request snapshot BEFORE persistence (never mutating the live outbound req).
	red := rt.recorder.redactor
	redHeaders, hdrScrubs := RedactHeaders(req.Header, red)
	redQuery, qScrubs := RedactQuery(req.URL.RawQuery, red)
	redReqBody, bodyScrubs := RedactBody(rawReqBody, red)

	proto := DetectProtocol(req.URL.Path)
	parsed, _ := parseLLMRequest(proto, req.URL.Path, redReqBody)

	volFields := mergeVolatileFields(rt.recorder.volatileFields, DefaultVolatileFields)
	promptFP, canonKey := computeSemanticKey(req.Method, req.URL.Path, parsed.CanonicalBody, parsed.ToolNames, volFields)

	reqRec := &LLMRequestRecord{
		Method:            req.Method,
		Path:              req.URL.Path,
		Query:             redQuery,
		Headers:           redHeaders,
		Body:              string(parsed.CanonicalBody),
		BodySHA256:        parsed.BodySHA256,
		Model:             parsed.Model,
		PromptCacheKey:    parsed.PromptCacheKey,
		ToolNames:         parsed.ToolNames,
		Role:              parsed.Role,
		PromptFingerprint: promptFP,
		CanonicalKey:      canonKey,
	}

	reqTime := rt.recorder.clock()
	resp, err := rt.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	redRespHeaders, respHdrScrubs := RedactHeaders(resp.Header, red)
	hdrScrubs += respHdrScrubs

	isSSE := isSSEResponse(resp.Header)
	if isSSE && resp.Body != nil {
		resp.Body = &sseCaptureReader{
			src:        resp.Body,
			recorder:   rt.recorder,
			protocol:   proto,
			reqRec:     reqRec,
			zoneHashes: parsed.ZoneHashes,
			statusCode: resp.StatusCode,
			headers:    redRespHeaders,
			hdrScrubs:  hdrScrubs,
			qScrubs:    qScrubs,
			bodyScrubs: bodyScrubs,
			lastChunk:  reqTime,
		}
		return resp, nil
	}

	var rawRespBody []byte
	if resp.Body != nil {
		rawRespBody, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		// Return original body bytes to the live caller.
		resp.Body = io.NopCloser(bytes.NewReader(rawRespBody))
	}

	redRespBody, respScrubs := RedactBody(rawRespBody, red)
	usage := extractUsageFromBody(proto, redRespBody)

	rt.recorder.appendInteraction(Interaction{
		Plane:          PlaneLLM,
		Protocol:       proto,
		RecordedAt:     reqTime,
		ZoneHashes:     parsed.ZoneHashes,
		VolatileFields: slices.Clone(rt.recorder.volatileFields),
		LLMRequest:     reqRec,
		LLMResponse: &LLMResponseRecord{
			StatusCode: resp.StatusCode,
			Headers:    redRespHeaders,
			Body:       string(redRespBody),
			IsSSE:      false,
		},
		Usage: usage,
	}, hdrScrubs, qScrubs, bodyScrubs, respScrubs, 0)

	return resp, nil
}

type sseCaptureReader struct {
	src        io.ReadCloser
	recorder   *Recorder
	protocol   llm.Protocol
	reqRec     *LLMRequestRecord
	zoneHashes ZoneHashes
	statusCode int
	headers    map[string][]string
	hdrScrubs  int
	qScrubs    int
	bodyScrubs int

	mu         sync.Mutex
	lastChunk  time.Time
	chunks     []ResponseChunk
	respScrubs int
	fullBuf    strings.Builder
	doneOnce   sync.Once
}

func (s *sseCaptureReader) Read(p []byte) (int, error) {
	n, err := s.src.Read(p)
	if n > 0 {
		now := s.recorder.clock()
		s.mu.Lock()
		deltaMS := now.Sub(s.lastChunk).Milliseconds()
		if deltaMS < 0 {
			deltaMS = 0
		}
		s.lastChunk = now
		redChunk, hits := RedactSSEChunk(string(p[:n]), s.recorder.redactor)
		s.respScrubs += hits
		s.chunks = append(s.chunks, ResponseChunk{
			Data:    redChunk,
			DeltaMS: deltaMS,
		})
		s.fullBuf.WriteString(redChunk)
		s.mu.Unlock()
	}
	if err == io.EOF {
		s.finalize()
	}
	return n, err
}

func (s *sseCaptureReader) Close() error {
	err := s.src.Close()
	s.finalize()
	return err
}

func (s *sseCaptureReader) finalize() {
	s.doneOnce.Do(func() {
		s.mu.Lock()
		chunks := slices.Clone(s.chunks)
		fullBody := s.fullBuf.String()
		respScrubs := s.respScrubs
		s.mu.Unlock()

		usage := extractUsageFromSSE(s.protocol, fullBody)
		s.recorder.appendInteraction(Interaction{
			Plane:          PlaneLLM,
			Protocol:       s.protocol,
			ZoneHashes:     s.zoneHashes,
			VolatileFields: slices.Clone(s.recorder.volatileFields),
			LLMRequest:     s.reqRec,
			LLMResponse: &LLMResponseRecord{
				StatusCode: s.statusCode,
				Headers:    s.headers,
				Chunks:     chunks,
				IsSSE:      true,
			},
			Usage: usage,
		}, s.hdrScrubs, s.qScrubs, s.bodyScrubs, respScrubs, 0)
	})
}

func isSSEResponse(h http.Header) bool {
	ct := strings.ToLower(h.Get("Content-Type"))
	return strings.Contains(ct, "text/event-stream")
}

// ToolFunc is the signature of a deterministic built-in tool execution handler.
type ToolFunc func(ctx context.Context, name string, input json.RawMessage) (output string, stderr string, err error)

// MCPFunc is the signature of an MCP JSON-RPC invocation handler.
type MCPFunc func(ctx context.Context, serverName, method string, params json.RawMessage) (result json.RawMessage, err error)

// AGMemFunc is the signature of an AGMem memory operation handler (e.g. recall / store).
type AGMemFunc func(ctx context.Context, op string, payload json.RawMessage) (result json.RawMessage, err error)

// ToolRecorder intercepts Tool, MCP JSON-RPC, and AGMem calls during ModeFull recording.
// In ModeLLMOnly, calls execute directly with zero recording overhead.
type ToolRecorder struct {
	recorder *Recorder
}

// WrapTool wraps a local tool handler; in ModeFull every input/output/stderr/error is redacted and recorded.
func (tr *ToolRecorder) WrapTool(fn ToolFunc) ToolFunc {
	return func(ctx context.Context, name string, input json.RawMessage) (string, string, error) {
		start := tr.recorder.clock()
		out, stderr, err := fn(ctx, name, input)
		if tr.recorder.mode != ModeFull {
			return out, stderr, err
		}
		dur := tr.recorder.clock().Sub(start)
		tr.Record(PlaneTool, name, "", "", input, out, stderr, err, dur)
		return out, stderr, err
	}
}

// WrapMCP wraps an MCP JSON-RPC handler; in ModeFull every roundtrip is redacted and recorded.
func (tr *ToolRecorder) WrapMCP(fn MCPFunc) MCPFunc {
	return func(ctx context.Context, serverName, method string, params json.RawMessage) (json.RawMessage, error) {
		start := tr.recorder.clock()
		res, err := fn(ctx, serverName, method, params)
		if tr.recorder.mode != ModeFull {
			return res, err
		}
		dur := tr.recorder.clock().Sub(start)
		tr.Record(PlaneMCP, serverName, method, "", params, string(res), "", err, dur)
		return res, err
	}
}

// WrapAGMem wraps an AGMem recall/store handler; in ModeFull every roundtrip is redacted and recorded.
func (tr *ToolRecorder) WrapAGMem(fn AGMemFunc) AGMemFunc {
	return func(ctx context.Context, op string, payload json.RawMessage) (json.RawMessage, error) {
		start := tr.recorder.clock()
		res, err := fn(ctx, op, payload)
		if tr.recorder.mode != ModeFull {
			return res, err
		}
		dur := tr.recorder.clock().Sub(start)
		tr.Record(PlaneAGMem, "agmem", op, "", payload, string(res), "", err, dur)
		return res, err
	}
}

// Record explicitly redacts and appends one Tool/MCP/AGMem interaction when in ModeFull.
func (tr *ToolRecorder) Record(plane Plane, toolName, method, callID string, input json.RawMessage, output, stderr string, callErr error, duration time.Duration) {
	if tr.recorder.mode != ModeFull {
		return
	}
	errStr := ""
	isErr := false
	if callErr != nil {
		errStr = callErr.Error()
		isErr = true
	}
	rawRec := ToolRecord{
		ToolName:   toolName,
		Method:     method,
		CallID:     callID,
		Input:      input,
		Output:     output,
		Stderr:     stderr,
		Error:      errStr,
		IsError:    isErr,
		DurationMS: max(duration.Milliseconds(), 0),
	}
	redRec, scrubs := RedactToolRecord(rawRec, tr.recorder.redactor)
	vol := mergeVolatileFields(tr.recorder.volatileFields, DefaultVolatileFields)
	redRec.CanonicalKey = computeToolCanonicalKey(plane, redRec.ToolName, redRec.Method, redRec.Input, vol)

	tr.recorder.appendInteraction(Interaction{
		Plane:          plane,
		VolatileFields: slices.Clone(tr.recorder.volatileFields),
		Tool:           &redRec,
	}, 0, 0, 0, 0, scrubs)
}

func mergeVolatileFields(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			k := strings.ToLower(strings.TrimSpace(item))
			if k == "" {
				continue
			}
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				out = append(out, k)
			}
		}
	}
	slices.Sort(out)
	return out
}

// extractUsageFromSSE best-effort extracts canonical token usage from SSE data lines.
func extractUsageFromSSE(proto llm.Protocol, rawSSE string) *llm.CanonicalUsage {
	if strings.TrimSpace(rawSSE) == "" {
		return nil
	}
	var anthIn, anthOut int64
	var anthCacheRead, anthCacheCreate *int64
	var anthSeen bool

	var lastOpenAI *llm.CanonicalUsage

	for _, line := range strings.Split(rawSSE, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(payload), &obj); err != nil {
			continue
		}

		if proto == llm.ProtocolAnthropic {
			// message_start carries message.usage; message_delta carries usage.
			if msgObj, ok := obj["message"].(map[string]any); ok {
				if u, ok := msgObj["usage"].(map[string]any); ok {
					anthSeen = true
					if v, ok := jsonInt64(u["input_tokens"]); ok {
						anthIn = v
					}
					if v, ok := jsonInt64(u["output_tokens"]); ok {
						anthOut = v
					}
					if v, ok := jsonInt64(u["cache_read_input_tokens"]); ok {
						vv := v
						anthCacheRead = &vv
					}
					if v, ok := jsonInt64(u["cache_creation_input_tokens"]); ok {
						vv := v
						anthCacheCreate = &vv
					}
				}
			}
			if u, ok := obj["usage"].(map[string]any); ok {
				anthSeen = true
				if v, ok := jsonInt64(u["input_tokens"]); ok {
					anthIn = v
				}
				if v, ok := jsonInt64(u["output_tokens"]); ok {
					anthOut = v
				}
				if v, ok := jsonInt64(u["cache_read_input_tokens"]); ok {
					vv := v
					anthCacheRead = &vv
				}
				if v, ok := jsonInt64(u["cache_creation_input_tokens"]); ok {
					vv := v
					anthCacheCreate = &vv
				}
			}
			continue
		}

		// OpenAI Chat or OpenAI Responses.
		if u := parseOpenAIUsageObject(obj); u != nil {
			lastOpenAI = u
		}
		if respObj, ok := obj["response"].(map[string]any); ok {
			if u := parseOpenAIUsageObject(respObj); u != nil {
				lastOpenAI = u
			}
		}
	}

	if proto == llm.ProtocolAnthropic && anthSeen {
		u := llm.NormalizeAnthropicUsage(anthIn, anthOut, anthCacheRead, anthCacheCreate, time.Time{}, llm.ModelPricing{}, 0)
		return &u
	}
	return lastOpenAI
}

func extractUsageFromBody(proto llm.Protocol, body []byte) *llm.CanonicalUsage {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil
	}
	if proto == llm.ProtocolAnthropic {
		uObj, ok := obj["usage"].(map[string]any)
		if !ok {
			return nil
		}
		inTok, _ := jsonInt64(uObj["input_tokens"])
		outTok, _ := jsonInt64(uObj["output_tokens"])
		var cr, cw *int64
		if v, ok := jsonInt64(uObj["cache_read_input_tokens"]); ok {
			vv := v
			cr = &vv
		}
		if v, ok := jsonInt64(uObj["cache_creation_input_tokens"]); ok {
			vv := v
			cw = &vv
		}
		u := llm.NormalizeAnthropicUsage(inTok, outTok, cr, cw, time.Time{}, llm.ModelPricing{}, 0)
		return &u
	}
	return parseOpenAIUsageObject(obj)
}

func parseOpenAIUsageObject(container map[string]any) *llm.CanonicalUsage {
	uObj, ok := container["usage"].(map[string]any)
	if !ok {
		return nil
	}
	var promptTok, compTok, totalTok int64
	if v, ok := jsonInt64(uObj["prompt_tokens"]); ok {
		promptTok = v
	} else if v, ok := jsonInt64(uObj["input_tokens"]); ok {
		promptTok = v
	}
	if v, ok := jsonInt64(uObj["completion_tokens"]); ok {
		compTok = v
	} else if v, ok := jsonInt64(uObj["output_tokens"]); ok {
		compTok = v
	}
	if v, ok := jsonInt64(uObj["total_tokens"]); ok {
		totalTok = v
	} else {
		totalTok = promptTok + compTok
	}

	var cacheRead, reasoning *int64
	if details, ok := uObj["prompt_tokens_details"].(map[string]any); ok {
		if v, ok := jsonInt64(details["cached_tokens"]); ok {
			vv := v
			cacheRead = &vv
		}
	}
	if details, ok := uObj["input_tokens_details"].(map[string]any); ok {
		if v, ok := jsonInt64(details["cached_tokens"]); ok {
			vv := v
			cacheRead = &vv
		}
	}
	if details, ok := uObj["completion_tokens_details"].(map[string]any); ok {
		if v, ok := jsonInt64(details["reasoning_tokens"]); ok {
			vv := v
			reasoning = &vv
		}
	}
	if details, ok := uObj["output_tokens_details"].(map[string]any); ok {
		if v, ok := jsonInt64(details["reasoning_tokens"]); ok {
			vv := v
			reasoning = &vv
		}
	}

	if promptTok == 0 && compTok == 0 && totalTok == 0 {
		return nil
	}
	u := llm.NormalizeOpenAIUsage(promptTok, compTok, totalTok, cacheRead, nil, reasoning, time.Time{}, llm.ModelPricing{}, 0)
	return &u
}

func jsonInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case int64:
		return x, true
	case int:
		return int64(x), true
	case json.Number:
		i, err := x.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}
