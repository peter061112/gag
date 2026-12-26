package telemetry

// Canonical upstream error fault attribution layers (4-layer open-source contract).
const (
	UpstreamLayerLocalProxy  = "local-proxy"
	UpstreamLayerEgressProxy = "egress-proxy"
	UpstreamLayerGateway     = "gateway"
	UpstreamLayerUpstream    = "upstream"
)

// StandardMetrics registers every canonical multi-replica aggregatable Prometheus
// metric family defined by the observability contract (FUN-144 §2.1).
// Zero bare *_ratio gauges exist; ratios are derived from numerator/denominator
// counters/gauges or observed via Histogram (gag_compaction_ratio).
type StandardMetrics struct {
	// Run / Turn
	RunsTotal           *CounterVec
	RunsActive          *GaugeVec
	TurnsTotal          *CounterVec
	TurnDurationSeconds *HistogramVec

	// LLM TTFT & Tokens
	LLMTTFTSeconds *HistogramVec
	LLMTokensTotal *CounterVec

	// KV Prefix Drift & Warmup
	PrefixDriftTotal            *CounterVec
	WarmupRequestsTotal         *CounterVec
	PrefixWarmupDurationSeconds *HistogramVec

	// Context Compaction
	CompactionTotal             *CounterVec
	CompactionTokensSavedTotal  *CounterVec
	CompactionTokensBeforeTotal *CounterVec
	CompactionRatio             *HistogramVec

	// Tool & Security Blocks
	ToolCallsTotal               *CounterVec
	ToolExecutionDurationSeconds *HistogramVec
	SecurityBlocksTotal          *CounterVec

	// Subagent & Cluster Capacity
	SubagentsActive             *GaugeVec
	SubagentSpawnLatencySeconds *HistogramVec
	SubagentTurn1TokensTotal    *CounterVec
	ClusterSlotsUsed            *GaugeVec
	ClusterSlotsCapacity        *GaugeVec

	// Quota & Budget Governance
	QuotaUsed            *GaugeVec
	QuotaLimit           *GaugeVec
	QuotaRejectionsTotal *CounterVec

	// StreamBroker (7 canonical metrics)
	StreamSubscribersActive    *GaugeVec
	StreamFramesPublishedTotal *CounterVec
	StreamFramesCoalescedTotal *CounterVec
	StreamFramesDroppedTotal   *CounterVec
	StreamSubscribersLagged    *CounterVec
	StreamRingBytes            *GaugeVec
	StreamRingOverflowsTotal   *CounterVec

	// Upstream 4-Layer Fault Attribution
	UpstreamErrorsTotal *CounterVec

	// Meta Metrics
	BuildInfo               *GaugeVec
	AuditEventsDroppedTotal *CounterVec
}

// NewStandardMetrics registers all canonical metric families onto reg.
func NewStandardMetrics(reg *Registry) (*StandardMetrics, error) {
	if reg == nil {
		reg = NewRegistry()
	}
	m := &StandardMetrics{}
	var err error

	regCounter := func(opts MetricOpts) *CounterVec {
		if err != nil {
			return nil
		}
		var cv *CounterVec
		cv, err = reg.RegisterCounterVec(opts)
		return cv
	}
	regGauge := func(opts MetricOpts) *GaugeVec {
		if err != nil {
			return nil
		}
		var gv *GaugeVec
		gv, err = reg.RegisterGaugeVec(opts)
		return gv
	}
	regHist := func(opts MetricOpts) *HistogramVec {
		if err != nil {
			return nil
		}
		var hv *HistogramVec
		hv, err = reg.RegisterHistogramVec(opts)
		return hv
	}

	// Run / Turn
	m.RunsTotal = regCounter(MetricOpts{
		Name:   "gag_runs_total",
		Help:   "Total number of agent runs completed or terminated.",
		Labels: []string{"surface", "status"},
	})
	m.RunsActive = regGauge(MetricOpts{
		Name:   "gag_runs_active",
		Help:   "Current number of active agent runs.",
		Labels: []string{"surface"},
	})
	m.TurnsTotal = regCounter(MetricOpts{
		Name:   "gag_turns_total",
		Help:   "Total number of ReAct turns executed.",
		Labels: []string{"surface", "status"},
	})
	m.TurnDurationSeconds = regHist(MetricOpts{
		Name:    "gag_turn_duration_seconds",
		Help:    "End-to-end duration of individual ReAct turns in seconds.",
		Labels:  []string{"surface", "status"},
		Buckets: DefaultLatencyBuckets,
	})

	// LLM TTFT & Tokens
	m.LLMTTFTSeconds = regHist(MetricOpts{
		Name:    "gag_llm_ttft_seconds",
		Help:    "Time to first token from upstream LLM requests in seconds.",
		Labels:  []string{"provider", "model_family"},
		Buckets: DefaultLatencyBuckets,
	})
	m.LLMTokensTotal = regCounter(MetricOpts{
		Name:   "gag_llm_tokens_total",
		Help:   "Total LLM tokens processed by provider, model family, direction, and cache_known.",
		Labels: []string{"provider", "model_family", "direction", "cache_known"},
	})

	// KV Prefix Drift & Warmup
	m.PrefixDriftTotal = regCounter(MetricOpts{
		Name:   "gag_prefix_drift_total",
		Help:   "Total unplanned KV-cache prefix drift events by tier.",
		Labels: []string{"tier"},
	})
	m.WarmupRequestsTotal = regCounter(MetricOpts{
		Name:   "gag_warmup_requests_total",
		Help:   "Total KV-cache prefix warmup requests by result.",
		Labels: []string{"result"},
	})
	m.PrefixWarmupDurationSeconds = regHist(MetricOpts{
		Name:    "gag_prefix_warmup_duration_seconds",
		Help:    "Duration of KV-cache prefix warmup calls in seconds.",
		Labels:  []string{"result"},
		Buckets: DefaultLatencyBuckets,
	})

	// Context Compaction
	m.CompactionTotal = regCounter(MetricOpts{
		Name:   "gag_compaction_total",
		Help:   "Total context compaction executions by stage and result.",
		Labels: []string{"stage", "result"},
	})
	m.CompactionTokensSavedTotal = regCounter(MetricOpts{
		Name: "gag_compaction_tokens_saved_total",
		Help: "Cumulative tokens reclaimed by context compaction.",
	})
	m.CompactionTokensBeforeTotal = regCounter(MetricOpts{
		Name: "gag_compaction_tokens_before_total",
		Help: "Cumulative input tokens prior to context compaction.",
	})
	m.CompactionRatio = regHist(MetricOpts{
		Name:    "gag_compaction_ratio",
		Help:    "Observed post-compaction to pre-compaction token ratio distribution.",
		Buckets: DefaultRatioBuckets,
	})

	// Tool & Security Blocks
	m.ToolCallsTotal = regCounter(MetricOpts{
		Name:   "gag_tool_calls_total",
		Help:   "Total tool calls executed by low-cardinality tool_group and status.",
		Labels: []string{"tool_group", "status"},
	})
	m.ToolExecutionDurationSeconds = regHist(MetricOpts{
		Name:    "gag_tool_execution_duration_seconds",
		Help:    "Tool execution latency distribution in seconds by tool_group.",
		Labels:  []string{"tool_group"},
		Buckets: DefaultLatencyBuckets,
	})
	m.SecurityBlocksTotal = regCounter(MetricOpts{
		Name:   "gag_security_blocks_total",
		Help:   "Total security interceptions by enforcement layer and reason.",
		Labels: []string{"layer", "reason"},
	})

	// Subagent & Cluster Capacity
	m.SubagentsActive = regGauge(MetricOpts{
		Name: "gag_subagents_active",
		Help: "Current number of active subagents across all isolation modes.",
	})
	m.SubagentSpawnLatencySeconds = regHist(MetricOpts{
		Name:    "gag_subagent_spawn_latency_seconds",
		Help:    "Subagent spawn-to-loop-start latency in seconds by isolation and backend.",
		Labels:  []string{"isolation", "backend"},
		Buckets: DefaultLatencyBuckets,
	})
	m.SubagentTurn1TokensTotal = regCounter(MetricOpts{
		Name:   "gag_subagent_turn1_tokens_total",
		Help:   "Subagent Turn 1 tokens partitioned by kind (input|cache_read) for aggregatable hit rate.",
		Labels: []string{"kind"},
	})
	m.ClusterSlotsUsed = regGauge(MetricOpts{
		Name: "gag_cluster_slots_used",
		Help: "Current number of occupied cluster execution slots.",
	})
	m.ClusterSlotsCapacity = regGauge(MetricOpts{
		Name: "gag_cluster_slots_capacity",
		Help: "Verified total cluster execution slot capacity.",
	})

	// Quota & Budget Governance
	m.QuotaUsed = regGauge(MetricOpts{
		Name:   "gag_quota_used",
		Help:   "Current consumed quota amount by scope and dimension.",
		Labels: []string{"scope", "dimension"},
	})
	m.QuotaLimit = regGauge(MetricOpts{
		Name:   "gag_quota_limit",
		Help:   "Configured quota ceiling by scope and dimension.",
		Labels: []string{"scope", "dimension"},
	})
	m.QuotaRejectionsTotal = regCounter(MetricOpts{
		Name:   "gag_quota_rejections_total",
		Help:   "Total quota admission rejections by scope and reason.",
		Labels: []string{"scope", "reason"},
	})

	// StreamBroker (7 canonical metrics)
	m.StreamSubscribersActive = regGauge(MetricOpts{
		Name: "gag_stream_subscribers_active",
		Help: "Current number of active streaming subscribers.",
	})
	m.StreamFramesPublishedTotal = regCounter(MetricOpts{
		Name: "gag_stream_frames_published_total",
		Help: "Total immutable frames published through StreamBroker.",
	})
	m.StreamFramesCoalescedTotal = regCounter(MetricOpts{
		Name: "gag_stream_frames_coalesced_total",
		Help: "Total delta frames coalesced under subscriber backpressure.",
	})
	m.StreamFramesDroppedTotal = regCounter(MetricOpts{
		Name: "gag_stream_frames_dropped_total",
		Help: "Total delta frames dropped under subscriber backpressure.",
	})
	m.StreamSubscribersLagged = regCounter(MetricOpts{
		Name: "gag_stream_subscribers_lagged_total",
		Help: "Total slow subscribers disconnected with ErrSubscriberLagged.",
	})
	m.StreamRingBytes = regGauge(MetricOpts{
		Name: "gag_stream_ring_bytes",
		Help: "Current bytes resident in StreamBroker replay ring buffers.",
	})
	m.StreamRingOverflowsTotal = regCounter(MetricOpts{
		Name: "gag_stream_ring_overflows_total",
		Help: "Total cursor replays falling outside the ring window triggering ring_overflow.",
	})

	// Upstream 4-Layer Fault Attribution
	m.UpstreamErrorsTotal = regCounter(MetricOpts{
		Name:   "gag_upstream_errors_total",
		Help:   "Total upstream request failures attributed across local-proxy, egress-proxy, gateway, and upstream.",
		Labels: []string{"layer"},
	})

	// Meta Metrics
	m.BuildInfo = regGauge(MetricOpts{
		Name:   "gag_build_info",
		Help:   "Constant 1 gauge exposing binary version, commit, and Go runtime version.",
		Labels: []string{"version", "commit", "go_version"},
	})
	m.AuditEventsDroppedTotal = regCounter(MetricOpts{
		Name: "gag_audit_events_dropped_total",
		Help: "Total non-high-risk audit events dropped due to bounded async queue saturation.",
	})

	if err != nil {
		return nil, err
	}
	return m, nil
}

// SetBuildInfo sets the constant 1 gag_build_info gauge.
func (m *StandardMetrics) SetBuildInfo(version, commit, goVersion string) {
	if m == nil || m.BuildInfo == nil {
		return
	}
	m.BuildInfo.Set(1, version, commit, goVersion)
}
