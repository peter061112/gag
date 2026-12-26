package ingest

import (
	"errors"

	"github.com/peter061112/gag/pkg/telemetry"
)

// Canonical error code constants.
const (
	ErrCodeSecurityBlocked = "SECURITY_BLOCKED"
)

// Sentinel errors returned by pkg/ingest components.
var (
	// ErrSecurityBlocked is returned when a path traversal, symlink escape, or
	// sensitive file reference is blocked by workspace boundaries.
	ErrSecurityBlocked = errors.New(ErrCodeSecurityBlocked + ": path traversal or sensitive file blocked")

	// ErrZipBomb is returned when an OOXML/ZIP archive trips entry count,
	// uncompressed size, or compression ratio limits.
	ErrZipBomb = errors.New("ingest: zip-bomb safety limit exceeded")

	// ErrMagicMismatch is returned when file magic bytes do not match the declared
	// file extension or supported formats.
	ErrMagicMismatch = errors.New("ingest: file magic bytes do not match declared format")

	// ErrModalityUnsupported is returned when the active model lacks required
	// multimodal capabilities (e.g. vision) and no text fallback applies.
	ErrModalityUnsupported = errors.New("ingest: active model does not support required media modality")

	// ErrClipboardUnavailable is returned gracefully in headless/SSH environments
	// or when no system clipboard utility is available.
	ErrClipboardUnavailable = errors.New("ingest: clipboard image unavailable in current environment")

	// ErrUnsupportedFormat is returned for unrecognized or unsupported document formats.
	ErrUnsupportedFormat = errors.New("ingest: unsupported document format")

	// ErrFileTooLarge is returned when an input file exceeds MaxFileBytes.
	ErrFileTooLarge = errors.New("ingest: input file exceeds maximum allowed size")

	// ErrProviderNotFound is returned when a requested search provider is not registered.
	ErrProviderNotFound = errors.New("ingest: search provider not registered")

	// ErrInvalidAtRef is returned when an @-reference syntax is malformed.
	ErrInvalidAtRef = errors.New("ingest: invalid @-reference syntax")
)

// Metrics holds Prometheus metrics for FUN-135 web_fetch, web_search, document
// ingestion, and @-reference resolution.
type Metrics struct {
	WebFetchTotal               *telemetry.CounterVec
	WebFetchCacheHitsTotal      *telemetry.CounterVec
	WebSearchTotal              *telemetry.CounterVec
	IngestFilesTotal            *telemetry.CounterVec
	AtRefResolveDurationSeconds *telemetry.HistogramVec
}

// RegisterMetrics registers FUN-135 Prometheus metrics onto reg.
func RegisterMetrics(reg *telemetry.Registry) (*Metrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	fetchTotal, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_web_fetch_total",
		Help:   "Total web_fetch requests by status and blocked_reason.",
		Labels: []string{"status", "blocked_reason"},
	})
	if err != nil {
		return nil, err
	}
	cacheHits, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name: "gag_web_fetch_cache_hits_total",
		Help: "Total web_fetch positive TTL cache hits.",
	})
	if err != nil {
		return nil, err
	}
	searchTotal, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_web_search_total",
		Help:   "Total web_search requests by provider and status.",
		Labels: []string{"provider", "status"},
	})
	if err != nil {
		return nil, err
	}
	ingestTotal, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_ingest_files_total",
		Help:   "Total multimodal document ingestion attempts by kind and status.",
		Labels: []string{"kind", "status"},
	})
	if err != nil {
		return nil, err
	}
	atrefDur, err := reg.RegisterHistogramVec(telemetry.MetricOpts{
		Name:    "gag_atref_resolve_duration_seconds",
		Help:    "Duration of @-reference resolution calls in seconds.",
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	if err != nil {
		return nil, err
	}
	return &Metrics{
		WebFetchTotal:               fetchTotal,
		WebFetchCacheHitsTotal:      cacheHits,
		WebSearchTotal:              searchTotal,
		IngestFilesTotal:            ingestTotal,
		AtRefResolveDurationSeconds: atrefDur,
	}, nil
}
