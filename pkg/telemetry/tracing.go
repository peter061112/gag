package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrInvalidTraceParent indicates a malformed W3C traceparent header value.
var ErrInvalidTraceParent = errors.New("telemetry: invalid W3C traceparent")

// TraceContext holds W3C Trace Context propagation identifiers.
type TraceContext struct {
	TraceID    string
	SpanID     string
	Flags      byte
	TraceState string
}

// IsValid reports whether TraceID (32 lowercase hex, non-zero) and SpanID
// (16 lowercase hex, non-zero) conform to W3C Trace Context.
func (tc TraceContext) IsValid() bool {
	return isValidLowerHex(tc.TraceID, 32) && !isAllZeroHex(tc.TraceID) &&
		isValidLowerHex(tc.SpanID, 16) && !isAllZeroHex(tc.SpanID)
}

// IsSampled reports whether the W3C sampled bit (0x01) is set.
func (tc TraceContext) IsSampled() bool {
	return tc.Flags&0x01 == 0x01
}

// TraceParent formats tc as a W3C traceparent header ("00-<trace_id>-<span_id>-<flags>").
func (tc TraceContext) TraceParent() string {
	return FormatTraceParent(tc)
}

// ParseTraceParent strictly parses W3C traceparent version 00:
// "00-<32 lowercase hex>-<16 lowercase hex>-<2 lowercase hex>".
func ParseTraceParent(raw string) (TraceContext, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 55 {
		return TraceContext{}, fmt.Errorf("%w: unexpected length %d", ErrInvalidTraceParent, len(s))
	}
	if s[2] != '-' || s[35] != '-' || s[52] != '-' {
		return TraceContext{}, fmt.Errorf("%w: invalid delimiter positions", ErrInvalidTraceParent)
	}
	version := s[0:2]
	if version != "00" {
		return TraceContext{}, fmt.Errorf("%w: unsupported version %q", ErrInvalidTraceParent, version)
	}
	traceID := s[3:35]
	spanID := s[36:52]
	flagsHex := s[53:55]

	if !isValidLowerHex(traceID, 32) || isAllZeroHex(traceID) {
		return TraceContext{}, fmt.Errorf("%w: invalid trace_id", ErrInvalidTraceParent)
	}
	if !isValidLowerHex(spanID, 16) || isAllZeroHex(spanID) {
		return TraceContext{}, fmt.Errorf("%w: invalid span_id", ErrInvalidTraceParent)
	}
	if !isValidLowerHex(flagsHex, 2) {
		return TraceContext{}, fmt.Errorf("%w: invalid trace_flags", ErrInvalidTraceParent)
	}
	flagsVal, err := strconv.ParseUint(flagsHex, 16, 8)
	if err != nil {
		return TraceContext{}, fmt.Errorf("%w: %v", ErrInvalidTraceParent, err)
	}
	return TraceContext{
		TraceID: traceID,
		SpanID:  spanID,
		Flags:   byte(flagsVal),
	}, nil
}

// FormatTraceParent formats a valid TraceContext as "00-<32hex>-<16hex>-<2hex>".
// Returns an empty string if tc is invalid.
func FormatTraceParent(tc TraceContext) string {
	if !tc.IsValid() {
		return ""
	}
	var buf [55]byte
	buf[0] = '0'
	buf[1] = '0'
	buf[2] = '-'
	copy(buf[3:35], tc.TraceID)
	buf[35] = '-'
	copy(buf[36:52], tc.SpanID)
	buf[52] = '-'
	const hexDigits = "0123456789abcdef"
	buf[53] = hexDigits[tc.Flags>>4]
	buf[54] = hexDigits[tc.Flags&0x0f]
	return string(buf[:])
}

func isValidLowerHex(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAllZeroHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

type traceContextKey struct{}

// ContextWithTrace attaches tc onto ctx.
func ContextWithTrace(ctx context.Context, tc TraceContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, traceContextKey{}, tc)
}

// TraceFromContext extracts a valid TraceContext from ctx.
func TraceFromContext(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceContextKey{}).(TraceContext)
	if !ok || !tc.IsValid() {
		return TraceContext{}, false
	}
	return tc, true
}

// InjectHTTP injects W3C traceparent and optional tracestate into HTTP headers.
func InjectHTTP(ctx context.Context, h http.Header) {
	if h == nil {
		return
	}
	tc, ok := TraceFromContext(ctx)
	if !ok {
		return
	}
	h.Set("traceparent", FormatTraceParent(tc))
	if tc.TraceState != "" {
		h.Set("tracestate", tc.TraceState)
	}
}

// ExtractHTTP extracts W3C traceparent and optional tracestate from HTTP headers into ctx.
func ExtractHTTP(ctx context.Context, h http.Header) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if h == nil {
		return ctx
	}
	tp := h.Get("traceparent")
	if tp == "" {
		return ctx
	}
	tc, err := ParseTraceParent(tp)
	if err != nil {
		return ctx
	}
	tc.TraceState = strings.TrimSpace(h.Get("tracestate"))
	return ContextWithTrace(ctx, tc)
}

// InjectRPCMeta injects W3C traceparent and optional tracestate into an RPC metadata map
// (used by MCP JSON-RPC _meta, Isolated Worker UDS _trace, and Remote Worker headers —
// never via host environment variables).
func InjectRPCMeta(ctx context.Context, meta map[string]any) {
	if meta == nil {
		return
	}
	tc, ok := TraceFromContext(ctx)
	if !ok {
		return
	}
	meta["traceparent"] = FormatTraceParent(tc)
	if tc.TraceState != "" {
		meta["tracestate"] = tc.TraceState
	}
}

// ExtractRPCMeta extracts W3C traceparent and optional tracestate from an RPC metadata map.
func ExtractRPCMeta(ctx context.Context, meta map[string]any) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if meta == nil {
		return ctx
	}
	rawTP, ok := meta["traceparent"].(string)
	if !ok || rawTP == "" {
		return ctx
	}
	tc, err := ParseTraceParent(rawTP)
	if err != nil {
		return ctx
	}
	if rawTS, ok := meta["tracestate"].(string); ok {
		tc.TraceState = strings.TrimSpace(rawTS)
	}
	return ContextWithTrace(ctx, tc)
}

// BackfillGatewayRequestIDs extracts x-oneapi-request-id and x-request-id from
// upstream LLM gateway response headers and attaches them to span as
// llm.gateway.request_id and llm.upstream.request_id.
func BackfillGatewayRequestIDs(span Span, headers http.Header) {
	if span == nil || headers == nil {
		return
	}
	if gwID := strings.TrimSpace(headers.Get("X-Oneapi-Request-Id")); gwID != "" {
		span.SetAttr(StringAttr("llm.gateway.request_id", gwID))
	}
	if upID := strings.TrimSpace(headers.Get("X-Request-Id")); upID != "" {
		span.SetAttr(StringAttr("llm.upstream.request_id", upID))
	}
}

// AttrKind enumerates strongly typed span attribute value kinds (avoiding interface boxing).
type AttrKind uint8

const (
	AttrKindString AttrKind = iota
	AttrKindInt
	AttrKindFloat
	AttrKindBool
)

// Attribute is an allocation-free typed key/value span attribute.
type Attribute struct {
	Key   string
	Kind  AttrKind
	Str   string
	Int   int64
	Float float64
	Bool  bool
}

// StringAttr constructs a string Attribute without interface boxing.
func StringAttr(key, val string) Attribute {
	return Attribute{Key: key, Kind: AttrKindString, Str: val}
}

// IntAttr constructs an int64 Attribute without interface boxing.
func IntAttr(key string, val int64) Attribute {
	return Attribute{Key: key, Kind: AttrKindInt, Int: val}
}

// FloatAttr constructs a float64 Attribute without interface boxing.
func FloatAttr(key string, val float64) Attribute {
	return Attribute{Key: key, Kind: AttrKindFloat, Float: val}
}

// BoolAttr constructs a bool Attribute without interface boxing.
func BoolAttr(key string, val bool) Attribute {
	return Attribute{Key: key, Kind: AttrKindBool, Bool: val}
}

// Span represents an active distributed trace span.
type Span interface {
	TraceContext() TraceContext
	SetAttr(attr Attribute)
	SetAttributes(attrs ...Attribute)
	RecordError(err error)
	End()
}

// Tracer creates child or root Spans carrying W3C TraceContext.
type Tracer interface {
	Start(ctx context.Context, name string, attrs ...Attribute) (context.Context, Span)
}

type noopSpan struct{}

func (noopSpan) TraceContext() TraceContext     { return TraceContext{} }
func (noopSpan) SetAttr(Attribute)              {}
func (noopSpan) SetAttributes(...Attribute)     {}
func (noopSpan) RecordError(error)              {}
func (noopSpan) End()                           {}

type noopTracer struct{}

var (
	sharedNoopSpan   Span   = noopSpan{}
	sharedNoopTracer Tracer = noopTracer{}
)

func (noopTracer) Start(ctx context.Context, _ string, _ ...Attribute) (context.Context, Span) {
	return ctx, sharedNoopSpan
}

// NoopTracer returns the default zero-allocation, zero-I/O Tracer.
func NoopTracer() Tracer {
	return sharedNoopTracer
}

// SpanData is an immutable completed span handed to a SpanExporter.
type SpanData struct {
	TraceID           string
	SpanID            string
	ParentSpanID      string
	Name              string
	StartTimeUnixNano int64
	EndTimeUnixNano   int64
	Attributes        []Attribute
	ErrorMessage      string
}

// SpanExporter exports finished spans (e.g. to OTLP/HTTP or in-memory test collector).
type SpanExporter interface {
	ExportSpans(ctx context.Context, spans []SpanData) error
}

// MemSpanExporter collects finished spans in memory for tests.
type MemSpanExporter struct {
	mu    sync.Mutex
	spans []SpanData
}

// ExportSpans appends spans to the in-memory slice.
func (m *MemSpanExporter) ExportSpans(_ context.Context, spans []SpanData) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.spans = append(m.spans, spans...)
	return nil
}

// Spans returns a copy of all exported spans.
func (m *MemSpanExporter) Spans() []SpanData {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SpanData, len(m.spans))
	copy(out, m.spans)
	return out
}

// TracerConfig configures a recording W3C Tracer.
type TracerConfig struct {
	Exporter        SpanExporter
	AllowRawContent bool // default false: strips raw prompt / tool output / secret attributes
	Clock           func() time.Time
}

type sdkTracer struct {
	exporter        SpanExporter
	allowRawContent bool
	clock           func() time.Time
}

// NewTracer creates an active W3C Tracer that emits completed spans to cfg.Exporter.
// If cfg.Exporter is nil, NoopTracer() is returned.
func NewTracer(cfg TracerConfig) Tracer {
	if cfg.Exporter == nil {
		return NoopTracer()
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &sdkTracer{
		exporter:        cfg.Exporter,
		allowRawContent: cfg.AllowRawContent,
		clock:           clock,
	}
}

func (t *sdkTracer) Start(ctx context.Context, name string, attrs ...Attribute) (context.Context, Span) {
	if ctx == nil {
		ctx = context.Background()
	}
	var traceID, parentSpanID, traceState string
	if parent, ok := TraceFromContext(ctx); ok {
		traceID = parent.TraceID
		parentSpanID = parent.SpanID
		traceState = parent.TraceState
	} else {
		traceID = randomHex(16)
	}
	spanID := randomHex(8)
	tc := TraceContext{
		TraceID:    traceID,
		SpanID:     spanID,
		Flags:      0x01,
		TraceState: traceState,
	}

	sp := &sdkSpan{
		tracer:       t,
		tc:           tc,
		parentSpanID: parentSpanID,
		name:         name,
		startNano:    t.clock().UnixNano(),
	}
	for _, attr := range attrs {
		sp.SetAttr(attr)
	}
	return ContextWithTrace(ctx, tc), sp
}

type sdkSpan struct {
	mu           sync.Mutex
	tracer       *sdkTracer
	tc           TraceContext
	parentSpanID string
	name         string
	startNano    int64
	attrs        []Attribute
	errMsg       string
	ended        bool
}

func (s *sdkSpan) TraceContext() TraceContext {
	return s.tc
}

func (s *sdkSpan) SetAttr(attr Attribute) {
	if !s.tracer.allowRawContent && isDisallowedRawAttribute(attr.Key) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
	s.attrs = append(s.attrs, attr)
}

func (s *sdkSpan) SetAttributes(attrs ...Attribute) {
	for _, attr := range attrs {
		s.SetAttr(attr)
	}
}

func (s *sdkSpan) RecordError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
	s.errMsg = err.Error()
}

func (s *sdkSpan) End() {
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	data := SpanData{
		TraceID:           s.tc.TraceID,
		SpanID:            s.tc.SpanID,
		ParentSpanID:      s.parentSpanID,
		Name:              s.name,
		StartTimeUnixNano: s.startNano,
		EndTimeUnixNano:   s.tracer.clock().UnixNano(),
		Attributes:        append([]Attribute(nil), s.attrs...),
		ErrorMessage:      s.errMsg,
	}
	s.mu.Unlock()

	_ = s.tracer.exporter.ExportSpans(context.Background(), []SpanData{data})
}

func randomHex(numBytes int) string {
	var b [16]byte
	buf := b[:numBytes]
	_, _ = rand.Read(buf)
	// Ensure non-zero per W3C Trace Context spec.
	allZero := true
	for _, v := range buf {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		buf[len(buf)-1] = 1
	}
	return hex.EncodeToString(buf)
}

// IsDisallowedRawAttribute reports whether a span attribute key would leak raw
// prompt text, raw tool output, or sensitive credentials.
func IsDisallowedRawAttribute(key string) bool {
	return isDisallowedRawAttribute(key)
}

func isDisallowedRawAttribute(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "prompt", "llm.prompt", "llm.prompts", "gen_ai.prompt", "gen_ai.input.messages",
		"gen_ai.completion", "input.prompt", "raw_prompt", "prompt.raw",
		"tool.output", "tool.raw_output", "tool.stdout", "tool.stderr", "tool.result",
		"tool.args", "tool.raw_args", "raw_output", "raw_content",
		"authorization", "cookie", "set-cookie", "x-api-key", "api_key", "secret", "password", "token":
		return true
	}
	return strings.HasSuffix(k, ".raw_prompt") ||
		strings.HasSuffix(k, ".raw_output") ||
		strings.HasSuffix(k, ".prompt_text") ||
		strings.HasSuffix(k, ".tool_output")
}

// OTLPHTTPExporterConfig configures OTLP/HTTP JSON span export.
type OTLPHTTPExporterConfig struct {
	Endpoint        string
	ServiceName     string
	Client          *http.Client // optional custom client (e.g. netguard-wrapped Dialer)
	Headers         map[string]string
	AllowRawContent bool // default false: defense-in-depth stripping of raw prompt/tool output attrs
}

// OTLPHTTPExporter exports spans in OTLP/HTTP JSON format without external dependencies.
type OTLPHTTPExporter struct {
	endpoint        string
	serviceName     string
	client          *http.Client
	headers         map[string]string
	allowRawContent bool
}

// NewOTLPHTTPExporter creates an OTLPHTTPExporter.
func NewOTLPHTTPExporter(cfg OTLPHTTPExporterConfig) (*OTLPHTTPExporter, error) {
	ep := strings.TrimSpace(cfg.Endpoint)
	if ep == "" {
		return nil, errors.New("telemetry: OTLP endpoint is required")
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	svc := strings.TrimSpace(cfg.ServiceName)
	if svc == "" {
		svc = "gag"
	}
	hdrs := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		hdrs[k] = v
	}
	return &OTLPHTTPExporter{
		endpoint:        ep,
		serviceName:     svc,
		client:          client,
		headers:         hdrs,
		allowRawContent: cfg.AllowRawContent,
	}, nil
}

type otlpExportPayload struct {
	ResourceSpans []otlpResourceSpan `json:"resourceSpans"`
}

type otlpResourceSpan struct {
	Resource   otlpResource    `json:"resource"`
	ScopeSpans []otlpScopeSpan `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}

type otlpScopeSpan struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpScope struct {
	Name string `json:"name"`
}

type otlpSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	ParentSpanID      string         `json:"parentSpanId,omitempty"`
	Name              string         `json:"name"`
	Kind              int            `json:"kind"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes,omitempty"`
	Status            *otlpStatus    `json:"status,omitempty"`
}

type otlpStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string  `json:"stringValue,omitempty"`
	IntValue    *string  `json:"intValue,omitempty"`
	DoubleValue *float64 `json:"doubleValue,omitempty"`
	BoolValue   *bool    `json:"boolValue,omitempty"`
}

// ExportSpans marshals spans into OTLP JSON (stripping disallowed raw attributes by default)
// and POSTs them to the configured collector endpoint.
func (e *OTLPHTTPExporter) ExportSpans(ctx context.Context, spans []SpanData) error {
	if len(spans) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	otlpSpans := make([]otlpSpan, 0, len(spans))
	for _, sp := range spans {
		attrs := make([]otlpKeyValue, 0, len(sp.Attributes))
		for _, a := range sp.Attributes {
			if !e.allowRawContent && isDisallowedRawAttribute(a.Key) {
				continue
			}
			attrs = append(attrs, toOTLPKeyValue(a))
		}
		os := otlpSpan{
			TraceID:           sp.TraceID,
			SpanID:            sp.SpanID,
			ParentSpanID:      sp.ParentSpanID,
			Name:              sp.Name,
			Kind:              1, // SPAN_KIND_INTERNAL
			StartTimeUnixNano: strconv.FormatInt(sp.StartTimeUnixNano, 10),
			EndTimeUnixNano:   strconv.FormatInt(sp.EndTimeUnixNano, 10),
			Attributes:        attrs,
		}
		if sp.ErrorMessage != "" {
			os.Status = &otlpStatus{Code: 2, Message: sp.ErrorMessage}
		}
		otlpSpans = append(otlpSpans, os)
	}

	svcName := e.serviceName
	payload := otlpExportPayload{
		ResourceSpans: []otlpResourceSpan{
			{
				Resource: otlpResource{
					Attributes: []otlpKeyValue{
						{Key: "service.name", Value: otlpAnyValue{StringValue: &svcName}},
					},
				},
				ScopeSpans: []otlpScopeSpan{
					{
						Scope: otlpScope{Name: "gag/pkg/telemetry"},
						Spans: otlpSpans,
					},
				},
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("telemetry: marshal OTLP payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("telemetry: build OTLP request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return fmt.Errorf("telemetry: OTLP HTTP post failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telemetry: OTLP collector returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func toOTLPKeyValue(a Attribute) otlpKeyValue {
	kv := otlpKeyValue{Key: a.Key}
	switch a.Kind {
	case AttrKindInt:
		s := strconv.FormatInt(a.Int, 10)
		kv.Value.IntValue = &s
	case AttrKindFloat:
		v := a.Float
		kv.Value.DoubleValue = &v
	case AttrKindBool:
		v := a.Bool
		kv.Value.BoolValue = &v
	default:
		v := a.Str
		kv.Value.StringValue = &v
	}
	return kv
}
