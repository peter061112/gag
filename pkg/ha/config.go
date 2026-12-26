package ha

import (
	"fmt"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// RecoveryPolicy controls how LeaseReaper handles expired zombie runs.
type RecoveryPolicy string

const (
	// PolicyMarkInterrupted marks expired running leases as interrupted_recoverable,
	// frees the concurrency slot, and emits a resumable run.error event.
	PolicyMarkInterrupted RecoveryPolicy = "mark_interrupted"

	// PolicyAutoResume atomically claims a fresh lease on a healthy replica and
	// resumes execution from the latest RunCheckpoint.
	PolicyAutoResume RecoveryPolicy = "auto_resume"
)

// Valid reports whether p is a supported RecoveryPolicy.
func (p RecoveryPolicy) Valid() bool {
	return p == PolicyMarkInterrupted || p == PolicyAutoResume
}

// Coordinator driver identifiers.
const (
	DriverMemory   = "memory"
	DriverPostgres = "postgres"
	DriverRedis    = "redis"
)

// Bridge transport identifiers.
const (
	TransportMemory   = "memory"
	TransportRedis    = "redis"
	TransportPostgres = "postgres"
)

// Default HA timing constants (FUN-140 §3).
const (
	DefaultLeaseTTL       = spi.DefaultLeaseTTL // 30s
	DefaultReaperInterval = 15 * time.Second
	DefaultIdempotencyTTL = 24 * time.Hour
	DefaultReaperBatch    = 64
	DefaultJitterFraction = 0.10
)

// Config holds high-availability runtime configuration keys (FUN-140 §3).
type Config struct {
	NodeID            string          `toml:"node_id" json:"node_id"`
	CoordinatorDriver string          `toml:"coordinator_driver" json:"coordinator_driver"`
	LeaseTTL          time.Duration   `toml:"lease_ttl" json:"lease_ttl"`
	Quota             spi.LeaseLimits `toml:"quota" json:"quota"`
	BridgeTransport   string          `toml:"bridge_transport" json:"bridge_transport"`
	ReaperInterval    time.Duration   `toml:"reaper_interval" json:"reaper_interval"`
	RecoveryPolicy    RecoveryPolicy  `toml:"recovery_policy" json:"recovery_policy"`
	IdempotencyTTL    time.Duration   `toml:"idempotency_ttl" json:"idempotency_ttl"`
}

// DefaultConfig returns a Config initialized with FUN-140 safe defaults.
func DefaultConfig() Config {
	return Config{
		NodeID:            "node-local",
		CoordinatorDriver: DriverMemory,
		LeaseTTL:          DefaultLeaseTTL,
		BridgeTransport:   TransportMemory,
		ReaperInterval:    DefaultReaperInterval,
		RecoveryPolicy:    PolicyMarkInterrupted,
		IdempotencyTTL:    DefaultIdempotencyTTL,
	}
}

// Validate checks Config fields and rejects invalid driver, transport, TTL, or policy settings.
func (c Config) Validate() error {
	if strings.TrimSpace(c.NodeID) == "" {
		return fmt.Errorf("%w: ha.node_id is required", spi.ErrInvalidArgument)
	}
	switch c.CoordinatorDriver {
	case DriverMemory, DriverPostgres, DriverRedis:
	default:
		return fmt.Errorf("%w: unsupported ha.coordinator.driver %q", spi.ErrInvalidArgument, c.CoordinatorDriver)
	}
	switch c.BridgeTransport {
	case TransportMemory, TransportRedis, TransportPostgres:
	default:
		return fmt.Errorf("%w: unsupported ha.bridge.transport %q", spi.ErrInvalidArgument, c.BridgeTransport)
	}
	if c.LeaseTTL <= 0 {
		return fmt.Errorf("%w: ha.lease.ttl must be positive", spi.ErrInvalidArgument)
	}
	if c.ReaperInterval <= 0 {
		return fmt.Errorf("%w: ha.reaper.interval must be positive", spi.ErrInvalidArgument)
	}
	if !c.RecoveryPolicy.Valid() {
		return fmt.Errorf("%w: unsupported ha.reaper.recovery_policy %q", spi.ErrInvalidArgument, c.RecoveryPolicy)
	}
	if c.IdempotencyTTL <= 0 {
		return fmt.Errorf("%w: ha.idempotency.ttl must be positive", spi.ErrInvalidArgument)
	}
	if c.Quota.MaxUserConcurrent < 0 || c.Quota.HourlyRuns < 0 || c.Quota.DailyRuns < 0 {
		return fmt.Errorf("%w: ha.quota limits must be non-negative", spi.ErrInvalidArgument)
	}
	return nil
}
