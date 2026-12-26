package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TC-GAG-OBS-001: Multi-replica aggregatable StandardMetrics contract and StreamBroker 7 metrics.
func TestMetricsContractMultiReplicaAggregationAndStreamBroker(t *testing.T) {
	regA := NewRegistry()
	mA, err := NewStandardMetrics(regA)
	if err != nil {
		t.Fatalf("NewStandardMetrics A failed: %v", err)
	}
	regB := NewRegistry()
	mB, err := NewStandardMetrics(regB)
	if err != nil {
		t.Fatalf("NewStandardMetrics B failed: %v", err)
	}

	// Simulate workload across two replicas.
	for _, m := range []*StandardMetrics{mA, mB} {
		m.RunsTotal.Inc("serve", "completed")
		m.RunsActive.Set(2, "serve")
		m.TurnsTotal.Add(3, "serve", "ok")
		m.TurnDurationSeconds.Observe(0.45, "serve", "ok")
		m.LLMTTFTSeconds.Observe(0.12, "openai", "gpt-5")
		m.LLMTokensTotal.Add(1000, "openai", "gpt-5", "input", "true")
		m.LLMTokensTotal.Add(800, "openai", "gpt-5", "cache_read", "true")
		m.PrefixDriftTotal.Inc("history")
		m.WarmupRequestsTotal.Inc("success")
		m.PrefixWarmupDurationSeconds.Observe(0.08, "success")
		m.CompactionTotal.Inc("stage2", "success")
		m.CompactionTokensSavedTotal.Add(4000)
		m.CompactionTokensBeforeTotal.Add(10000)
		m.CompactionRatio.Observe(0.6)
		m.ToolCallsTotal.Inc("workspace_ro", "ok")
		m.ToolExecutionDurationSeconds.Observe(0.02, "workspace_ro")
		m.SecurityBlocksTotal.Inc("netguard", "ssrf_blocked")
		m.SubagentsActive.Set(3)
		m.SubagentSpawnLatencySeconds.Observe(0.002, "lightweight", "goroutine")
		m.SubagentTurn1TokensTotal.Add(500, "input")
		m.SubagentTurn1TokensTotal.Add(450, "cache_read")
		m.ClusterSlotsUsed.Set(4)
		m.ClusterSlotsCapacity.Set(16)
		m.QuotaUsed.Set(1200, "user", "tokens")
		m.QuotaLimit.Set(10000, "user", "tokens")
		m.QuotaRejectionsTotal.Inc("user", "token_limit")

		// All 7 StreamBroker metrics.
		m.StreamSubscribersActive.Set(5)
		m.StreamFramesPublishedTotal.Add(100)
		m.StreamFramesCoalescedTotal.Add(7)
		m.StreamFramesDroppedTotal.Add(2)
		m.StreamSubscribersLagged.Inc()
		m.StreamRingBytes.Set(4096)
		m.StreamRingOverflowsTotal.Inc()

		// All 4 canonical upstream fault layers.
		m.UpstreamErrorsTotal.Inc(UpstreamLayerLocalProxy)
		m.UpstreamErrorsTotal.Inc(UpstreamLayerEgressProxy)
		m.UpstreamErrorsTotal.Inc(UpstreamLayerGateway)
		m.UpstreamErrorsTotal.Inc(UpstreamLayerUpstream)

		// Meta metrics.
		m.SetBuildInfo("0.2.0-dev", "abc1234", "go1.27.3")
		m.AuditEventsDroppedTotal.Add(1)
	}

	// Verify HTTP handler output format & headers.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	regA.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics handler status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("unexpected Cache-Control: %q", cc)
	}
	body := rec.Body.String()

	requiredFamilies := []string{
		"gag_runs_total",
		"gag_runs_active",
		"gag_turns_total",
		"gag_turn_duration_seconds",
		"gag_llm_ttft_seconds",
		"gag_llm_tokens_total",
		"gag_prefix_drift_total",
		"gag_warmup_requests_total",
		"gag_prefix_warmup_duration_seconds",
		"gag_compaction_total",
		"gag_compaction_tokens_saved_total",
		"gag_compaction_tokens_before_total",
		"gag_compaction_ratio",
		"gag_tool_calls_total",
		"gag_tool_execution_duration_seconds",
		"gag_security_blocks_total",
		"gag_subagents_active",
		"gag_subagent_spawn_latency_seconds",
		"gag_subagent_turn1_tokens_total",
		"gag_cluster_slots_used",
		"gag_cluster_slots_capacity",
		"gag_quota_used",
		"gag_quota_limit",
		"gag_quota_rejections_total",
		"gag_stream_subscribers_active",
		"gag_stream_frames_published_total",
		"gag_stream_frames_coalesced_total",
		"gag_stream_frames_dropped_total",
		"gag_stream_subscribers_lagged_total",
		"gag_stream_ring_bytes",
		"gag_stream_ring_overflows_total",
		"gag_upstream_errors_total",
		"gag_build_info",
		"gag_audit_events_dropped_total",
	}
	for _, fam := range requiredFamilies {
		if !strings.Contains(body, "# TYPE "+fam+" ") {
			t.Fatalf("missing canonical metric family %q in /metrics output", fam)
		}
	}
	// Ensure zero bare *_ratio gauges exist in standard output.
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "# TYPE ") && strings.Contains(line, "_ratio gauge") {
			t.Fatalf("forbidden bare *_ratio gauge found: %s", line)
		}
	}

	// Verify cross-replica mathematical additivity (numerator/denominator counters).
	totalInput := mA.SubagentTurn1TokensTotal.Value("input") + mB.SubagentTurn1TokensTotal.Value("input")
	totalCache := mA.SubagentTurn1TokensTotal.Value("cache_read") + mB.SubagentTurn1TokensTotal.Value("cache_read")
	if totalInput != 1000 || totalCache != 900 {
		t.Fatalf("cross-replica subagent token aggregation mismatch: input=%v cache=%v", totalInput, totalCache)
	}
	if mA.RunsActive.Value("serve")+mB.RunsActive.Value("serve") != 4 {
		t.Fatalf("cross-replica active runs mismatch")
	}
	mA.RunsActive.Inc("serve")
	mA.RunsActive.Dec("serve")
	if mA.RunsActive.Value("serve") != 2 {
		t.Fatalf("gauge Inc/Dec mismatch: %v", mA.RunsActive.Value("serve"))
	}
}

// TC-GAG-OBS-002: Registration-time high-cardinality ban + runtime "other" folding.
func TestMetricsCardinalityGuardRegistrationAndRuntimeFold(t *testing.T) {
	reg := NewRegistry()

	banned := []string{
		"session_id", "run_id", "user_id", "subject",
		"trace_id", "span_id", "url", "raw_url", "client_ip",
	}
	for _, lbl := range banned {
		if _, err := reg.RegisterCounterVec(MetricOpts{
			Name:   "gag_test_" + lbl + "_total",
			Help:   "should fail",
			Labels: []string{lbl},
		}); !errors.Is(err, ErrForbiddenHighCardinalityLabel) {
			t.Fatalf("expected ErrForbiddenHighCardinalityLabel for %q, got %v", lbl, err)
		}
	}

	// Bare *_ratio gauge must be rejected at registration time.
	if _, err := reg.RegisterGaugeVec(MetricOpts{
		Name: "gag_cache_hit_ratio",
		Help: "forbidden",
	}); !errors.Is(err, ErrRatioGaugeForbidden) {
		t.Fatalf("expected ErrRatioGaugeForbidden, got %v", err)
	}

	// Invalid names, labels, and duplicate registrations rejected.
	if _, err := reg.RegisterCounterVec(MetricOpts{Name: "123bad"}); !errors.Is(err, ErrInvalidMetricName) {
		t.Fatalf("expected ErrInvalidMetricName, got %v", err)
	}
	if _, err := reg.RegisterCounterVec(MetricOpts{Name: "gag_ok", Labels: []string{"__reserved"}}); !errors.Is(err, ErrInvalidLabelName) {
		t.Fatalf("expected ErrInvalidLabelName, got %v", err)
	}
	if _, err := reg.RegisterCounterVec(MetricOpts{Name: "gag_dup_lbl", Labels: []string{"a", "a"}}); !errors.Is(err, ErrInvalidLabelName) {
		t.Fatalf("expected duplicate label error, got %v", err)
	}
	cv, err := reg.RegisterCounterVec(MetricOpts{
		Name:   "gag_dynamic_tool_total",
		Help:   "guarded dynamic label test",
		Labels: []string{"tool_group"},
	})
	if err != nil {
		t.Fatalf("RegisterCounterVec failed: %v", err)
	}
	if _, err := reg.RegisterCounterVec(MetricOpts{Name: "gag_dynamic_tool_total"}); !errors.Is(err, ErrDuplicateMetric) {
		t.Fatalf("expected ErrDuplicateMetric, got %v", err)
	}

	// Inject 200 distinct dynamic label values; first 64 kept, remaining 136 fold to "other".
	for i := 0; i < 200; i++ {
		cv.Inc(fmt.Sprintf("unknown_tool_%03d", i))
	}
	if got := cv.SeriesCount(); got != DefaultMaxLabelCardinality+1 {
		t.Fatalf("SeriesCount() = %d, want %d (64 + other)", got, DefaultMaxLabelCardinality+1)
	}
	if otherVal := cv.Value(OverflowLabelValue); otherVal != 136 {
		t.Fatalf("folded \"other\" value = %v, want 136", otherVal)
	}
	if knownVal := cv.Value("unknown_tool_000"); knownVal != 1 {
		t.Fatalf("known value = %v, want 1", knownVal)
	}
	// Non-positive/NaN counter updates ignored.
	cv.Add(-5, "unknown_tool_000")
	cv.Add(math.NaN(), "unknown_tool_000")
	if cv.Value("unknown_tool_000") != 1 {
		t.Fatalf("negative/NaN delta mutated counter")
	}

	// Verify histogram dynamic label folding too.
	hv, err := reg.RegisterHistogramVec(MetricOpts{
		Name:           "gag_dynamic_latency_seconds",
		Help:           "guarded hist",
		Labels:         []string{"tool_group"},
		MaxCardinality: 4,
	})
	if err != nil {
		t.Fatalf("RegisterHistogramVec failed: %v", err)
	}
	for i := 0; i < 10; i++ {
		hv.Observe(0.1, fmt.Sprintf("grp_%d", i))
	}
	if hv.SeriesCount() != 5 {
		t.Fatalf("histogram SeriesCount() = %d, want 5 (4 + other)", hv.SeriesCount())
	}
	text := reg.GatherText()
	if !strings.Contains(text, `tool_group="other"`) {
		t.Fatalf("expected tool_group=\"other\" in Prometheus text output")
	}
}

// TC-GAG-OBS-003: 0 allocs/op NoopTracer + 6-hop W3C propagation (zero env vars) + Gateway Request IDs + OTLP JSON.
func TestOTelSixHopW3CPropagationNoEnvAndGatewayRequestID(t *testing.T) {
	// Part 1: Assert NoopTracer hot path is strictly 0 allocs/op.
	noop := NoopTracer()
	baseCtx := context.Background()
	errSample := errors.New("sample")
	allocs := testing.AllocsPerRun(100, func() {
		c, sp := noop.Start(baseCtx, "hot.path.op")
		sp.SetAttr(StringAttr("hop", "3"))
		sp.SetAttr(IntAttr("turn", 1))
		sp.RecordError(errSample)
		_ = sp.TraceContext()
		sp.End()
		_ = c
	})
	if allocs != 0 {
		t.Fatalf("NoopTracer hot path allocated %.2f allocs/op, want 0", allocs)
	}
	if NewTracer(TracerConfig{}) != NoopTracer() {
		t.Fatalf("NewTracer without exporter must return NoopTracer")
	}

	// Part 2: W3C traceparent parsing & formatting validation.
	validTP := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	tc, err := ParseTraceParent(validTP)
	if err != nil || !tc.IsValid() || !tc.IsSampled() || tc.TraceParent() != validTP {
		t.Fatalf("ParseTraceParent(%q) = (%+v, %v)", validTP, tc, err)
	}
	for _, bad := range []string{
		"",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-ZZ",
		"00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	} {
		if _, err := ParseTraceParent(bad); !errors.Is(err, ErrInvalidTraceParent) {
			t.Fatalf("expected ErrInvalidTraceParent for %q, got %v", bad, err)
		}
	}
	if FormatTraceParent(TraceContext{}) != "" {
		t.Fatalf("invalid TraceContext should format as empty string")
	}

	// Part 3: Full 6-hop propagation + OTLP/HTTP Mock Collector + raw prompt stripping.
	var recvMu sync.Mutex
	var receivedPayloads []otlpExportPayload
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Custom-Auth") != "collector-ok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var p otlpExportPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		recvMu.Lock()
		receivedPayloads = append(receivedPayloads, p)
		recvMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:    collector.URL,
		ServiceName: "gag-test",
		Client:      collector.Client(),
		Headers:     map[string]string{"X-Custom-Auth": "collector-ok"},
	})
	if err != nil {
		t.Fatalf("NewOTLPHTTPExporter failed: %v", err)
	}
	tracer := NewTracer(TracerConfig{Exporter: exporter})

	// Hop 1: Client -> HTTP header injection.
	ctx1, sp1 := tracer.Start(context.Background(), "hop1.client",
		StringAttr("hop", "1"),
		StringAttr("llm.prompt", "SECRET RAW USER PROMPT MUST BE STRIPPED"),
	)
	sp1.SetAttributes(BoolAttr("client.ok", true), FloatAttr("ratio", 0.9), IntAttr("seq", 1))
	httpHdr := make(http.Header)
	InjectHTTP(ctx1, httpHdr)

	// Hop 2: Coordinator / gag serve extracts HTTP header.
	ctx2, sp2 := tracer.Start(ExtractHTTP(context.Background(), httpHdr), "hop2.serve")

	// Hop 3: ReAct Turn / Tool.
	ctx3, sp3 := tracer.Start(ctx2, "hop3.react.tool",
		StringAttr("tool.name", "read_file"),
		StringAttr("tool.output", "RAW TOOL OUTPUT MUST BE STRIPPED"),
	)

	// Hop 4: Isolated Worker via UDS RPC _trace (NEVER env vars!).
	udsTrace := make(map[string]any)
	InjectRPCMeta(ctx3, udsTrace)
	ctx4, sp4 := tracer.Start(ExtractRPCMeta(context.Background(), udsTrace), "hop4.isolated.worker")

	// Hop 5: Remote Worker via RPC frame metadata.
	remoteMeta := make(map[string]any)
	InjectRPCMeta(ctx4, remoteMeta)
	ctx5, sp5 := tracer.Start(ExtractRPCMeta(context.Background(), remoteMeta), "hop5.remote.worker")

	// Hop 6a: MCP stdio JSON-RPC _meta.traceparent + Hop 6b: Upstream LLM Gateway response ID backfill.
	mcpMeta := make(map[string]any)
	InjectRPCMeta(ctx5, mcpMeta)
	_, sp6 := tracer.Start(ExtractRPCMeta(context.Background(), mcpMeta), "hop6.upstream.llm")
	gwRespHeaders := http.Header{}
	gwRespHeaders.Set("x-oneapi-request-id", "gw-req-98765")
	gwRespHeaders.Set("x-request-id", "up-req-12345")
	BackfillGatewayRequestIDs(sp6, gwRespHeaders)
	sp6.RecordError(errors.New("transient"))

	// End all 6 spans in reverse order.
	sp6.End()
	sp5.End()
	sp4.End()
	sp3.End()
	sp2.End()
	sp1.End()

	recvMu.Lock()
	if len(receivedPayloads) != 6 {
		recvMu.Unlock()
		t.Fatalf("expected 6 exported OTLP spans, got %d", len(receivedPayloads))
	}

	rootTraceID := sp1.TraceContext().TraceID
	byName := make(map[string]otlpSpan, 6)
	for _, p := range receivedPayloads {
		sp := p.ResourceSpans[0].ScopeSpans[0].Spans[0]
		if sp.TraceID != rootTraceID {
			recvMu.Unlock()
			t.Fatalf("span %q broke W3C trace_id chain: got %s want %s", sp.Name, sp.TraceID, rootTraceID)
		}
		for _, attr := range sp.Attributes {
			if IsDisallowedRawAttribute(attr.Key) {
				recvMu.Unlock()
				t.Fatalf("raw sensitive attribute %q leaked into exported OTLP span %q", attr.Key, sp.Name)
			}
		}
		byName[sp.Name] = sp
	}
	recvMu.Unlock()

	// Verify continuous parent->child span tree across all 6 hops.
	if byName["hop2.serve"].ParentSpanID != byName["hop1.client"].SpanID ||
		byName["hop3.react.tool"].ParentSpanID != byName["hop2.serve"].SpanID ||
		byName["hop4.isolated.worker"].ParentSpanID != byName["hop3.react.tool"].SpanID ||
		byName["hop5.remote.worker"].ParentSpanID != byName["hop4.isolated.worker"].SpanID ||
		byName["hop6.upstream.llm"].ParentSpanID != byName["hop5.remote.worker"].SpanID {
		t.Fatalf("6-hop parent->child span chain is discontinuous: %+v", byName)
	}

	// Verify Gateway & Upstream request ID backfill on hop6.
	hop6Attrs := make(map[string]string)
	for _, a := range byName["hop6.upstream.llm"].Attributes {
		if a.Value.StringValue != nil {
			hop6Attrs[a.Key] = *a.Value.StringValue
		}
	}
	if hop6Attrs["llm.gateway.request_id"] != "gw-req-98765" || hop6Attrs["llm.upstream.request_id"] != "up-req-12345" {
		t.Fatalf("missing backfilled gateway request IDs: %+v", hop6Attrs)
	}

	// Verify defense-in-depth stripping directly inside OTLPHTTPExporter even if SpanData contains raw attrs.
	if err := exporter.ExportSpans(context.Background(), []SpanData{{
		TraceID:           rootTraceID,
		SpanID:            "1122334455667788",
		Name:              "direct.export",
		StartTimeUnixNano: time.Now().UnixNano(),
		EndTimeUnixNano:   time.Now().UnixNano(),
		Attributes: []Attribute{
			StringAttr("prompt", "must strip"),
			StringAttr("custom.raw_output", "must strip"),
			StringAttr("safe.key", "kept"),
		},
	}}); err != nil {
		t.Fatalf("direct ExportSpans failed: %v", err)
	}
	recvMu.Lock()
	last := receivedPayloads[len(receivedPayloads)-1].ResourceSpans[0].ScopeSpans[0].Spans[0]
	recvMu.Unlock()
	if len(last.Attributes) != 1 || last.Attributes[0].Key != "safe.key" {
		t.Fatalf("exporter failed to strip raw attributes: %+v", last.Attributes)
	}

	// Exporter error paths & MemSpanExporter smoke check.
	if _, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{}); err == nil {
		t.Fatalf("expected error for empty OTLP endpoint")
	}
	badExp, _ := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{Endpoint: collector.URL, Client: collector.Client()})
	if err := badExp.ExportSpans(context.Background(), []SpanData{{TraceID: rootTraceID, SpanID: "1122334455667788", Name: "unauth"}}); err == nil {
		t.Fatalf("expected HTTP 401 error from OTLP collector")
	}
	memExp := &MemSpanExporter{}
	memTr := NewTracer(TracerConfig{Exporter: memExp})
	_, ms := memTr.Start(context.Background(), "mem.span")
	ms.End()
	ms.End() // idempotent End
	ms.SetAttr(StringAttr("after_end", "ignored"))
	ms.RecordError(errors.New("ignored"))
	ms.RecordError(nil)
	if len(memExp.Spans()) != 1 {
		t.Fatalf("expected 1 span in MemSpanExporter, got %d", len(memExp.Spans()))
	}
}

func TestTelemetryEdgeCasesAndNilSafety(t *testing.T) {
	// Registry & StandardMetrics edge cases.
	reg := NewRegistryWithLimit(0)
	sm, err := NewStandardMetrics(nil)
	if err != nil || sm == nil {
		t.Fatalf("NewStandardMetrics(nil) failed: %v", err)
	}
	var nilSM *StandardMetrics
	nilSM.SetBuildInfo("v", "c", "g")

	// Pre-register a conflicting standard metric to cover registration error path.
	if _, err := reg.RegisterCounterVec(MetricOpts{Name: "gag_runs_total"}); err != nil {
		t.Fatalf("pre-register failed: %v", err)
	}
	if _, err := NewStandardMetrics(reg); !errors.Is(err, ErrDuplicateMetric) {
		t.Fatalf("expected ErrDuplicateMetric from NewStandardMetrics, got %v", err)
	}

	// Nil receiver guards and missing series lookups.
	var nilC *CounterVec
	var nilG *GaugeVec
	var nilH *HistogramVec
	if nilC.Value() != 0 || nilC.SeriesCount() != 0 || nilG.Value() != 0 || nilH.SeriesCount() != 0 {
		t.Fatalf("nil metric receivers must return 0")
	}

	reg2 := NewRegistryWithLimit(2)
	cv, _ := reg2.RegisterCounterVec(MetricOpts{Name: "test_c", Help: "line1\nline2\\x", Labels: []string{"k"}})
	if cv.Value("missing") != 0 {
		t.Fatalf("missing counter series should return 0")
	}
	cv.Inc("other")
	cv.Inc("a\"b\\c\nd")
	if cv.Value("other") != 1 {
		t.Fatalf("expected other=1")
	}

	gv0, _ := reg2.RegisterGaugeVec(MetricOpts{Name: "test_g0", Help: "no labels"})
	if gv0.Value() != 0 {
		t.Fatalf("uninitialized gauge should be 0")
	}
	gv0.Add(3.5)
	if gv0.Value() != 3.5 {
		t.Fatalf("gv0.Value() = %v", gv0.Value())
	}

	gv, _ := reg2.RegisterGaugeVec(MetricOpts{Name: "test_g", Help: "with labels", Labels: []string{"k"}})
	if gv.Value("unseen") != 0 {
		t.Fatalf("unseen gauge series should be 0")
	}
	gv.Set(math.Inf(1), "posinf")
	gv.Set(math.Inf(-1), "neginf")
	gv.Set(1.0, "other")
	gv.Add(2.0, "overflowed")
	gv.Set(math.NaN(), "posinf")
	if gv.Value("other") != 3.0 {
		t.Fatalf("expected other gauge = 3.0, got %v", gv.Value("other"))
	}
	if formatFloat(math.NaN()) != "NaN" {
		t.Fatalf("formatFloat(NaN) mismatch")
	}

	hv, _ := reg2.RegisterHistogramVec(MetricOpts{Name: "test_h", Help: "h"})
	hv.Observe(math.NaN())
	hv.Observe(0.5)
	out := reg2.GatherText()
	if !strings.Contains(out, "+Inf") || !strings.Contains(out, "-Inf") || !strings.Contains(out, `a\"b\\c\nd`) {
		t.Fatalf("unexpected Prometheus output:\n%s", out)
	}

	// Propagation & OTLP edge cases.
	if _, ok := TraceFromContext(nil); ok {
		t.Fatalf("TraceFromContext(nil) must be false")
	}
	tc := TraceContext{
		TraceID:    "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:     "00f067aa0ba902b7",
		Flags:      0x01,
		TraceState: "vendor=1",
	}
	ctx := ContextWithTrace(nil, tc)
	h := make(http.Header)
	InjectHTTP(nil, h)
	InjectHTTP(ctx, nil)
	InjectHTTP(ctx, h)
	if h.Get("tracestate") != "vendor=1" {
		t.Fatalf("expected tracestate injected into HTTP header")
	}
	exCtx := ExtractHTTP(nil, h)
	if got, ok := TraceFromContext(exCtx); !ok || got.TraceState != "vendor=1" {
		t.Fatalf("ExtractHTTP tracestate mismatch: %+v %v", got, ok)
	}
	_ = ExtractHTTP(context.Background(), nil)
	_ = ExtractHTTP(context.Background(), http.Header{"Traceparent": {"invalid"}})

	meta := map[string]any{}
	InjectRPCMeta(nil, meta)
	InjectRPCMeta(ctx, nil)
	InjectRPCMeta(ctx, meta)
	if meta["tracestate"] != "vendor=1" {
		t.Fatalf("expected tracestate in RPC meta")
	}
	exRPC := ExtractRPCMeta(nil, meta)
	if got, ok := TraceFromContext(exRPC); !ok || got.TraceState != "vendor=1" {
		t.Fatalf("ExtractRPCMeta tracestate mismatch: %+v %v", got, ok)
	}
	_ = ExtractRPCMeta(context.Background(), nil)
	_ = ExtractRPCMeta(context.Background(), map[string]any{"traceparent": "invalid"})
	BackfillGatewayRequestIDs(nil, nil)

	// NoopTracer SetAttributes.
	_, nsp := NoopTracer().Start(context.Background(), "noop")
	nsp.SetAttributes(StringAttr("a", "b"))

	// OTLP empty spans & AllowRawContent + network error.
	exp, _ := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{Endpoint: "http://127.0.0.1:1", AllowRawContent: true})
	if err := exp.ExportSpans(nil, nil); err != nil {
		t.Fatalf("empty ExportSpans should succeed, got %v", err)
	}
	if err := exp.ExportSpans(nil, []SpanData{{TraceID: tc.TraceID, SpanID: tc.SpanID, Name: "fail", Attributes: []Attribute{StringAttr("prompt", "allowed")}}}); err == nil {
		t.Fatalf("expected connection failure to unreachable OTLP port")
	}
}
