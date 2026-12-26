package telemetry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// DefaultMaxLabelCardinality is the runtime per-label distinct value cap before
// dynamic label values fold into OverflowLabelValue ("other").
const (
	DefaultMaxLabelCardinality = 64
	OverflowLabelValue         = "other"
)

// Sentinel errors returned during metric registration.
var (
	ErrForbiddenHighCardinalityLabel = errors.New("telemetry: forbidden high-cardinality label")
	ErrRatioGaugeForbidden           = errors.New("telemetry: bare *_ratio gauge is forbidden; use numerator/denominator counters or histogram")
	ErrInvalidMetricName             = errors.New("telemetry: invalid metric name")
	ErrInvalidLabelName              = errors.New("telemetry: invalid label name")
	ErrDuplicateMetric               = errors.New("telemetry: duplicate metric name")
)

var (
	metricNamePattern = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelNamePattern  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

	forbiddenLabels = map[string]struct{}{
		"session_id": {},
		"run_id":     {},
		"user_id":    {},
		"subject":    {},
		"trace_id":   {},
		"span_id":    {},
		"url":        {},
		"raw_url":    {},
		"client_ip":  {},
	}

	// DefaultLatencyBuckets provides Prometheus-compatible seconds buckets.
	DefaultLatencyBuckets = []float64{
		0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60,
	}

	// DefaultRatioBuckets provides [0, 1] ratio histogram buckets (e.g. compaction ratio).
	DefaultRatioBuckets = []float64{
		0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0,
	}
)

// MetricOpts configures metric registration metadata and optional cardinality limit.
type MetricOpts struct {
	Name           string
	Help           string
	Labels         []string
	Buckets        []float64 // histogram only
	MaxCardinality int       // <= 0 uses registry default (64)
}

type metricFamily interface {
	writePrometheus(w *bytes.Buffer)
}

// Registry is a pure-Go Prometheus text format 0.0.4 registry enforcing
// registration-time high-cardinality label bans and runtime "other" folding.
type Registry struct {
	mu             sync.RWMutex
	maxCardinality int
	families       map[string]metricFamily
}

// NewRegistry creates a Registry with DefaultMaxLabelCardinality (64).
func NewRegistry() *Registry {
	return NewRegistryWithLimit(DefaultMaxLabelCardinality)
}

// NewRegistryWithLimit creates a Registry with a custom runtime per-label cardinality limit.
func NewRegistryWithLimit(maxCardinality int) *Registry {
	if maxCardinality <= 0 {
		maxCardinality = DefaultMaxLabelCardinality
	}
	return &Registry{
		maxCardinality: maxCardinality,
		families:       make(map[string]metricFamily),
	}
}

func (r *Registry) validateRegistrationLocked(opts MetricOpts, isGauge bool) (int, error) {
	if !metricNamePattern.MatchString(opts.Name) {
		return 0, fmt.Errorf("%w: %q", ErrInvalidMetricName, opts.Name)
	}
	if isGauge && strings.HasSuffix(opts.Name, "_ratio") {
		return 0, fmt.Errorf("%w: %q", ErrRatioGaugeForbidden, opts.Name)
	}
	if _, exists := r.families[opts.Name]; exists {
		return 0, fmt.Errorf("%w: %q", ErrDuplicateMetric, opts.Name)
	}
	seenLabel := make(map[string]struct{}, len(opts.Labels))
	for _, lbl := range opts.Labels {
		if !labelNamePattern.MatchString(lbl) || strings.HasPrefix(lbl, "__") {
			return 0, fmt.Errorf("%w: %q", ErrInvalidLabelName, lbl)
		}
		if _, banned := forbiddenLabels[strings.ToLower(lbl)]; banned {
			return 0, fmt.Errorf("%w: %q on metric %q", ErrForbiddenHighCardinalityLabel, lbl, opts.Name)
		}
		if _, dup := seenLabel[lbl]; dup {
			return 0, fmt.Errorf("%w: duplicate label %q", ErrInvalidLabelName, lbl)
		}
		seenLabel[lbl] = struct{}{}
	}
	limit := opts.MaxCardinality
	if limit <= 0 {
		limit = r.maxCardinality
	}
	return limit, nil
}

// RegisterCounterVec registers a new CounterVec with cardinality enforcement.
func (r *Registry) RegisterCounterVec(opts MetricOpts) (*CounterVec, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	limit, err := r.validateRegistrationLocked(opts, false)
	if err != nil {
		return nil, err
	}
	cv := &CounterVec{
		name:   opts.Name,
		help:   opts.Help,
		labels: slices.Clone(opts.Labels),
		guard:  newLabelGuard(len(opts.Labels), limit),
		series: make(map[string]*scalarSeries),
	}
	r.families[opts.Name] = cv
	return cv, nil
}

// RegisterGaugeVec registers a new GaugeVec, rejecting forbidden labels and bare *_ratio gauges.
func (r *Registry) RegisterGaugeVec(opts MetricOpts) (*GaugeVec, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	limit, err := r.validateRegistrationLocked(opts, true)
	if err != nil {
		return nil, err
	}
	gv := &GaugeVec{
		name:   opts.Name,
		help:   opts.Help,
		labels: slices.Clone(opts.Labels),
		guard:  newLabelGuard(len(opts.Labels), limit),
		series: make(map[string]*scalarSeries),
	}
	r.families[opts.Name] = gv
	return gv, nil
}

// RegisterHistogramVec registers a new HistogramVec with cardinality enforcement.
func (r *Registry) RegisterHistogramVec(opts MetricOpts) (*HistogramVec, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	limit, err := r.validateRegistrationLocked(opts, false)
	if err != nil {
		return nil, err
	}
	buckets := slices.Clone(opts.Buckets)
	if len(buckets) == 0 {
		buckets = slices.Clone(DefaultLatencyBuckets)
	}
	slices.Sort(buckets)
	buckets = slices.Compact(buckets)

	hv := &HistogramVec{
		name:    opts.Name,
		help:    opts.Help,
		labels:  slices.Clone(opts.Labels),
		buckets: buckets,
		guard:   newLabelGuard(len(opts.Labels), limit),
		series:  make(map[string]*histSeries),
	}
	r.families[opts.Name] = hv
	return hv, nil
}

// WriteText renders all registered metrics in Prometheus text exposition format 0.0.4.
func (r *Registry) WriteText(w io.Writer) error {
	r.mu.RLock()
	names := make([]string, 0, len(r.families))
	for name := range r.families {
		names = append(names, name)
	}
	slices.Sort(names)
	fams := make([]metricFamily, 0, len(names))
	for _, name := range names {
		fams = append(fams, r.families[name])
	}
	r.mu.RUnlock()

	var buf bytes.Buffer
	for _, fam := range fams {
		fam.writePrometheus(&buf)
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// GatherText renders all registered metrics to a Prometheus text format string.
func (r *Registry) GatherText() string {
	var buf bytes.Buffer
	_ = r.WriteText(&buf)
	return buf.String()
}

// Handler returns an http.Handler serving Prometheus text format 0.0.4 with no-store caching.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = r.WriteText(w)
	})
}

type labelGuard struct {
	limit int
	seen  []map[string]struct{}
}

func newLabelGuard(labelCount, limit int) *labelGuard {
	seen := make([]map[string]struct{}, labelCount)
	for i := range seen {
		seen[i] = make(map[string]struct{})
	}
	return &labelGuard{limit: limit, seen: seen}
}

// normalizeLocked must be called under the owning metric's mutex.
func (g *labelGuard) normalizeLocked(vals []string) (string, []string) {
	if len(g.seen) == 0 {
		return "", nil
	}
	norm := make([]string, len(g.seen))
	for i := range g.seen {
		v := ""
		if i < len(vals) {
			v = vals[i]
		}
		if v == OverflowLabelValue {
			norm[i] = OverflowLabelValue
			continue
		}
		if _, ok := g.seen[i][v]; ok {
			norm[i] = v
			continue
		}
		if len(g.seen[i]) < g.limit {
			g.seen[i][v] = struct{}{}
			norm[i] = v
		} else {
			norm[i] = OverflowLabelValue
		}
	}
	return encodeSeriesKey(norm), norm
}

func encodeSeriesKey(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	var b strings.Builder
	for i, v := range vals {
		if i > 0 {
			b.WriteByte('\x00')
		}
		b.WriteString(v)
	}
	return b.String()
}

type scalarSeries struct {
	vals  []string
	value float64
}

// CounterVec is a thread-safe monotonically increasing counter family.
type CounterVec struct {
	mu     sync.RWMutex
	name   string
	help   string
	labels []string
	guard  *labelGuard
	series map[string]*scalarSeries
}

// Inc increments the counter for labelValues by 1.
func (c *CounterVec) Inc(labelValues ...string) {
	c.Add(1, labelValues...)
}

// Add adds delta (>= 0) to the counter for labelValues. Negative or NaN deltas are ignored.
func (c *CounterVec) Add(delta float64, labelValues ...string) {
	if c == nil || delta < 0 || math.IsNaN(delta) || math.IsInf(delta, 0) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	key, norm := c.guard.normalizeLocked(labelValues)
	s, ok := c.series[key]
	if !ok {
		s = &scalarSeries{vals: norm}
		c.series[key] = s
	}
	s.value += delta
}

// Value returns the current counter value for labelValues (after guard normalization).
func (c *CounterVec) Value(labelValues ...string) float64 {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	key := c.lookupKeyRLocked(labelValues)
	if s, ok := c.series[key]; ok {
		return s.value
	}
	return 0
}

// SeriesCount returns the number of distinct time series currently tracked.
func (c *CounterVec) SeriesCount() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.series)
}

func (c *CounterVec) lookupKeyRLocked(vals []string) string {
	if len(c.labels) == 0 {
		return ""
	}
	norm := make([]string, len(c.labels))
	for i := range c.labels {
		v := ""
		if i < len(vals) {
			v = vals[i]
		}
		if v == OverflowLabelValue {
			norm[i] = OverflowLabelValue
		} else if _, ok := c.guard.seen[i][v]; ok {
			norm[i] = v
		} else {
			norm[i] = OverflowLabelValue
		}
	}
	return encodeSeriesKey(norm)
}

func (c *CounterVec) writePrometheus(w *bytes.Buffer) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	writeScalarFamily(w, c.name, c.help, "counter", c.labels, c.series)
}

// GaugeVec is a thread-safe arbitrary numeric gauge family.
type GaugeVec struct {
	mu     sync.RWMutex
	name   string
	help   string
	labels []string
	guard  *labelGuard
	series map[string]*scalarSeries
}

// Set sets the gauge value for labelValues.
func (g *GaugeVec) Set(val float64, labelValues ...string) {
	if g == nil || math.IsNaN(val) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	key, norm := g.guard.normalizeLocked(labelValues)
	s, ok := g.series[key]
	if !ok {
		s = &scalarSeries{vals: norm}
		g.series[key] = s
	}
	s.value = val
}

// Add adds delta (positive or negative) to the gauge for labelValues.
func (g *GaugeVec) Add(delta float64, labelValues ...string) {
	if g == nil || math.IsNaN(delta) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	key, norm := g.guard.normalizeLocked(labelValues)
	s, ok := g.series[key]
	if !ok {
		s = &scalarSeries{vals: norm}
		g.series[key] = s
	}
	s.value += delta
}

// Inc increments the gauge by 1.
func (g *GaugeVec) Inc(labelValues ...string) { g.Add(1, labelValues...) }

// Dec decrements the gauge by 1.
func (g *GaugeVec) Dec(labelValues ...string) { g.Add(-1, labelValues...) }

// Value returns the current gauge value for labelValues.
func (g *GaugeVec) Value(labelValues ...string) float64 {
	if g == nil {
		return 0
	}
	g.mu.RLock()
	defer g.mu.RUnlock()

	if len(g.labels) == 0 {
		if s, ok := g.series[""]; ok {
			return s.value
		}
		return 0
	}
	norm := make([]string, len(g.labels))
	for i := range g.labels {
		v := ""
		if i < len(labelValues) {
			v = labelValues[i]
		}
		if v == OverflowLabelValue {
			norm[i] = OverflowLabelValue
		} else if _, ok := g.guard.seen[i][v]; ok {
			norm[i] = v
		} else {
			norm[i] = OverflowLabelValue
		}
	}
	if s, ok := g.series[encodeSeriesKey(norm)]; ok {
		return s.value
	}
	return 0
}

func (g *GaugeVec) writePrometheus(w *bytes.Buffer) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	writeScalarFamily(w, g.name, g.help, "gauge", g.labels, g.series)
}

type histSeries struct {
	vals         []string
	bucketCounts []uint64
	sum          float64
	count        uint64
}

// HistogramVec is a thread-safe cumulative histogram family.
type HistogramVec struct {
	mu      sync.RWMutex
	name    string
	help    string
	labels  []string
	buckets []float64
	guard   *labelGuard
	series  map[string]*histSeries
}

// Observe records a sample value v into the histogram for labelValues.
func (h *HistogramVec) Observe(v float64, labelValues ...string) {
	if h == nil || math.IsNaN(v) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	key, norm := h.guard.normalizeLocked(labelValues)
	s, ok := h.series[key]
	if !ok {
		s = &histSeries{
			vals:         norm,
			bucketCounts: make([]uint64, len(h.buckets)),
		}
		h.series[key] = s
	}
	s.count++
	s.sum += v
	for i, bound := range h.buckets {
		if v <= bound {
			s.bucketCounts[i]++
		}
	}
}

// SeriesCount returns the number of distinct histogram label sets tracked.
func (h *HistogramVec) SeriesCount() int {
	if h == nil {
		return 0
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.series)
}

func (h *HistogramVec) writePrometheus(w *bytes.Buffer) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	writeHeader(w, h.name, h.help, "histogram")
	keys := make([]string, 0, len(h.series))
	for k := range h.series {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		s := h.series[k]
		for i, bound := range h.buckets {
			w.WriteString(h.name)
			w.WriteString("_bucket{")
			writeLabelPairs(w, h.labels, s.vals)
			if len(h.labels) > 0 {
				w.WriteByte(',')
			}
			w.WriteString(`le="`)
			w.WriteString(formatFloat(bound))
			w.WriteString(`"} `)
			w.WriteString(strconv.FormatUint(s.bucketCounts[i], 10))
			w.WriteByte('\n')
		}
		w.WriteString(h.name)
		w.WriteString("_bucket{")
		writeLabelPairs(w, h.labels, s.vals)
		if len(h.labels) > 0 {
			w.WriteByte(',')
		}
		w.WriteString(`le="+Inf"} `)
		w.WriteString(strconv.FormatUint(s.count, 10))
		w.WriteByte('\n')

		w.WriteString(h.name)
		w.WriteString("_sum")
		writeLabelsBraced(w, h.labels, s.vals)
		w.WriteByte(' ')
		w.WriteString(formatFloat(s.sum))
		w.WriteByte('\n')

		w.WriteString(h.name)
		w.WriteString("_count")
		writeLabelsBraced(w, h.labels, s.vals)
		w.WriteByte(' ')
		w.WriteString(strconv.FormatUint(s.count, 10))
		w.WriteByte('\n')
	}
}

func writeScalarFamily(w *bytes.Buffer, name, help, typ string, labels []string, series map[string]*scalarSeries) {
	writeHeader(w, name, help, typ)
	keys := make([]string, 0, len(series))
	for k := range series {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		s := series[k]
		w.WriteString(name)
		writeLabelsBraced(w, labels, s.vals)
		w.WriteByte(' ')
		w.WriteString(formatFloat(s.value))
		w.WriteByte('\n')
	}
}

func writeHeader(w *bytes.Buffer, name, help, typ string) {
	w.WriteString("# HELP ")
	w.WriteString(name)
	w.WriteByte(' ')
	w.WriteString(escapeHelp(help))
	w.WriteByte('\n')
	w.WriteString("# TYPE ")
	w.WriteString(name)
	w.WriteByte(' ')
	w.WriteString(typ)
	w.WriteByte('\n')
}

func writeLabelsBraced(w *bytes.Buffer, labels, vals []string) {
	if len(labels) == 0 {
		return
	}
	w.WriteByte('{')
	writeLabelPairs(w, labels, vals)
	w.WriteByte('}')
}

func writeLabelPairs(w *bytes.Buffer, labels, vals []string) {
	for i, lbl := range labels {
		if i > 0 {
			w.WriteByte(',')
		}
		w.WriteString(lbl)
		w.WriteString(`="`)
		if i < len(vals) {
			w.WriteString(escapeLabelValue(vals[i]))
		}
		w.WriteByte('"')
	}
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

func escapeLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	default:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
}
