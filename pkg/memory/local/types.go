package local

import (
	"context"
	"errors"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Hard limits and defaults for the local persistent auto-memory index (MEMORY.md).
const (
	HardIndexMaxLines = 200
	HardIndexMaxBytes = 4096

	DefaultExtractTimeout = 15 * time.Second
	DefaultMaxReadBytes   = 64 * 1024

	IndexFileName = "MEMORY.md"
	LockFileName  = ".memory.lock"

	SourceTagLocal = "[local-memory]"
	SourceTagAGMem = "[agmem]"

	ErrCodeDeniedSecretContent = "DeniedSecretContent"
	ErrCodeSecurityBlocked     = "SECURITY_BLOCKED"
)

// Sentinel errors returned by the local memory engine.
var (
	// ErrSecretInMemoryRejected is returned when a secret or credential is detected
	// before writing or promoting a memory entry. Zero secret bytes ever hit disk.
	ErrSecretInMemoryRejected = errors.New(ErrCodeDeniedSecretContent + ": secret or credential detected in memory content")

	// ErrSecurityBlocked is returned when a filename, path traversal, or symlink
	// escape violates memory storage boundaries.
	ErrSecurityBlocked = errors.New(ErrCodeSecurityBlocked + ": invalid memory path or symlink escape")

	// ErrMemoryDisabled is returned when local memory is disabled (--no-memory).
	ErrMemoryDisabled = errors.New("local memory: disabled")

	// ErrEphemeralReadOnly is returned when a mutating operation is attempted in --ephemeral mode.
	ErrEphemeralReadOnly = errors.New("local memory: writes forbidden in ephemeral mode")

	// ErrGitignoreRequired is returned when repo_gitignored mode is requested without .gitignore coverage.
	ErrGitignoreRequired = errors.New("local memory: .gag/memory/ must be covered by .gitignore before writing")

	// ErrConfirmationRequired is returned when a destructive operation lacks explicit confirmation.
	ErrConfirmationRequired = errors.New("local memory: explicit confirmation required")

	// ErrNotFound mirrors spi.ErrNotFound for missing topic entries.
	ErrNotFound = spi.ErrNotFound
)

// Scope identifies which storage namespace a memory entry belongs to.
type Scope string

const (
	ScopeUser    Scope = "user"
	ScopeProject Scope = "project"
	ScopeAll     Scope = "all"
)

// Category classifies a memory topic file by its canonical filename prefix.
type Category string

const (
	CategoryUser      Category = "user"
	CategoryFeedback  Category = "feedback"
	CategoryProject   Category = "project"
	CategoryReference Category = "reference"
)

// ProjectStorageMode determines where project-scoped memory is persisted.
type ProjectStorageMode string

const (
	// ProjectStorageXDGHash stores project memory outside the git repository at
	// <ConfigHome>/projects/<sha256(canonical_repo_root)[:16]>/memory/.
	ProjectStorageXDGHash ProjectStorageMode = "xdg_hash"

	// ProjectStorageRepoGitignored stores project memory inside <repo_root>/.gag/memory/
	// only when .gitignore explicitly covers it.
	ProjectStorageRepoGitignored ProjectStorageMode = "repo_gitignored"
)

// Config configures the local persistent auto-memory engine.
type Config struct {
	// ConfigHome is the root config directory (defaults to $XDG_CONFIG_HOME/gag or ~/.config/gag).
	ConfigHome string

	// RepoRoot is the workspace or git repository root used to derive the project scope hash.
	RepoRoot string

	// ProjectStorage chooses between xdg_hash (default, zero git status pollution)
	// and repo_gitignored.
	ProjectStorage ProjectStorageMode

	// Disabled corresponds to --no-memory: 0 startup tokens, 0 disk I/O.
	Disabled bool

	// Ephemeral corresponds to --ephemeral: writes and async distillation are forbidden,
	// and reads are disabled unless EphemeralAllowRead is explicitly true.
	Ephemeral          bool
	EphemeralAllowRead bool

	// IndexMaxLines caps MEMORY.md lines (default & hard ceiling: 200).
	IndexMaxLines int

	// IndexMaxBytes caps MEMORY.md byte size (default & hard ceiling: 4096).
	IndexMaxBytes int

	// MaxReadBytes caps bytes returned by memory_read (default: 64 KiB).
	MaxReadBytes int

	// AutoExtract enables non-blocking background distillation after turns finish.
	AutoExtract bool

	// ExtractTimeout bounds background distillation execution (default: 15s).
	ExtractTimeout time.Duration

	// Redactor scans content prior to persistence and on defensive reads (defaults to redactor.New()).
	Redactor *redactor.Redactor

	// Distiller is an injectable hook (wired to models.roles.memory in upper layers).
	Distiller Distiller

	// Promoter is an optional explicit-only promotion target (e.g. remote AGMem KB).
	// It is NEVER invoked automatically during normal local memory operations.
	Promoter Promoter

	// Metrics optionally records Prometheus metrics via pkg/telemetry.
	Metrics *Metrics

	// Clock optionally overrides wall-clock time for deterministic tests.
	Clock func() time.Time
}

// DefaultConfig returns a Config populated with standard defaults.
func DefaultConfig(configHome, repoRoot string) Config {
	return Config{
		ConfigHome:     configHome,
		RepoRoot:       repoRoot,
		ProjectStorage: ProjectStorageXDGHash,
		IndexMaxLines:  HardIndexMaxLines,
		IndexMaxBytes:  HardIndexMaxBytes,
		MaxReadBytes:   DefaultMaxReadBytes,
		ExtractTimeout: DefaultExtractTimeout,
	}
}

// Entry represents a single persisted memory topic file.
type Entry struct {
	Scope     Scope     `json:"scope"`
	Category  Category  `json:"category"`
	Name      string    `json:"name"`
	Title     string    `json:"title"`
	Summary   string    `json:"summary"`
	Content   string    `json:"content,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	SizeBytes int       `json:"size_bytes"`
	SourceTag string    `json:"source_tag"`
}

// IndexSnapshot holds the loaded and cap-enforced MEMORY.md content for one scope.
type IndexSnapshot struct {
	Scope      Scope  `json:"scope"`
	Content    string `json:"content"`
	LineCount  int    `json:"line_count"`
	ByteCount  int    `json:"byte_count"`
	Truncated  bool   `json:"truncated"`
	PruneHint  string `json:"prune_hint,omitempty"`
	EntryCount int    `json:"entry_count"`
}

// FrozenSnapshot is the immutable L0/Zone-2 memory index snapshot captured at session start.
// Mid-session writes NEVER mutate FrozenSnapshot, preserving KV-cache prefix stability.
type FrozenSnapshot struct {
	User            IndexSnapshot `json:"user"`
	Project         IndexSnapshot `json:"project"`
	Zone2Block      string        `json:"zone2_block"`
	PrefixSHA256    string        `json:"prefix_sha256"`
	EstimatedTokens int           `json:"estimated_tokens"`
	PruneHints      []string      `json:"prune_hints,omitempty"`
	FrozenAt        time.Time     `json:"frozen_at"`
}

// Zone2 returns the immutable Zone-2 index block for prompt prefix assembly.
func (f *FrozenSnapshot) Zone2() string {
	if f == nil {
		return ""
	}
	return f.Zone2Block
}

// PrefixHash returns the SHA-256 hex digest of the immutable Zone-2 block.
func (f *FrozenSnapshot) PrefixHash() string {
	if f == nil {
		return ""
	}
	return f.PrefixSHA256
}

// WriteRequest specifies parameters for memory_write.
type WriteRequest struct {
	Scope    Scope    `json:"scope"`
	Category Category `json:"category"`
	Name     string   `json:"name"`
	Title    string   `json:"title"`
	Summary  string   `json:"summary,omitempty"`
	Content  string   `json:"content"`
}

// WriteResult reports the outcome of memory_write along with a compact Zone-4 delta notice.
type WriteResult struct {
	Entry      Entry  `json:"entry"`
	Zone4Delta string `json:"zone4_delta"`
	IndexBytes int    `json:"index_bytes"`
	IndexLines int    `json:"index_lines"`
}

// ReadRequest specifies parameters for memory_read.
type ReadRequest struct {
	Scope Scope  `json:"scope,omitempty"`
	Name  string `json:"name"`
}

// ReadResult holds the lazy-loaded topic body intended strictly for Zone 4.
type ReadResult struct {
	Entry       Entry  `json:"entry"`
	Zone4Block  string `json:"zone4_block"`
	Truncated   bool   `json:"truncated,omitempty"`
	RedactedHit int    `json:"redacted_hits,omitempty"`
}

// DeleteRequest specifies parameters for memory_delete.
type DeleteRequest struct {
	Scope Scope  `json:"scope"`
	Name  string `json:"name"`
}

// DeleteResult reports the outcome of memory_delete along with a compact Zone-4 delta notice.
type DeleteResult struct {
	Scope      Scope  `json:"scope"`
	Name       string `json:"name"`
	Zone4Delta string `json:"zone4_delta"`
}

// SearchRequest specifies parameters for memory_search.
type SearchRequest struct {
	Query    string   `json:"query"`
	Scope    Scope    `json:"scope,omitempty"`
	Category Category `json:"category,omitempty"`
	Limit    int      `json:"limit,omitempty"`
}

// SearchHit represents a single ranked search result tagged with its provenance source.
type SearchHit struct {
	Scope     Scope    `json:"scope"`
	Category  Category `json:"category,omitempty"`
	Name      string   `json:"name"`
	Title     string   `json:"title"`
	Snippet   string   `json:"snippet"`
	Score     float64  `json:"score"`
	SourceTag string   `json:"source_tag"`
}

// ListRequest specifies filters for memory_list.
type ListRequest struct {
	Scope    Scope    `json:"scope,omitempty"`
	Category Category `json:"category,omitempty"`
}

// PruneOptions controls MEMORY.md index compaction and stale entry cleanup.
type PruneOptions struct {
	Scope  Scope `json:"scope,omitempty"`
	DryRun bool  `json:"dry_run"`
}

// ScopePruneReport summarizes index prune changes for a single scope.
type ScopePruneReport struct {
	Scope           Scope `json:"scope"`
	BeforeLines     int   `json:"before_lines"`
	BeforeBytes     int   `json:"before_bytes"`
	AfterLines      int   `json:"after_lines"`
	AfterBytes      int   `json:"after_bytes"`
	RetainedEntries int   `json:"retained_entries"`
	Compacted       bool  `json:"compacted"`
	DryRun          bool  `json:"dry_run"`
}

// PruneResult aggregates prune reports across processed scopes.
type PruneResult struct {
	Reports []ScopePruneReport `json:"reports"`
}

// DistillMessage represents a single turn message passed to the async Distiller.
type DistillMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// DistillInput supplies conversation context to the background memory distiller.
type DistillInput struct {
	SessionID string           `json:"session_id"`
	TurnID    string           `json:"turn_id"`
	Messages  []DistillMessage `json:"messages"`
}

// DistillCandidate is a single durable memory item proposed by a Distiller.
type DistillCandidate struct {
	Scope    Scope    `json:"scope"`
	Category Category `json:"category"`
	Name     string   `json:"name"`
	Title    string   `json:"title"`
	Summary  string   `json:"summary,omitempty"`
	Content  string   `json:"content"`
}

// Distiller extracts durable user preferences, feedback, or project facts asynchronously.
// Upper layers wire this to models.roles.memory without blocking main turns.
type Distiller interface {
	Distill(ctx context.Context, input DistillInput) ([]DistillCandidate, error)
}

// DistillOutcome reports the result of an asynchronous distillation run.
type DistillOutcome struct {
	Skipped       bool          `json:"skipped"`
	Written       []string      `json:"written,omitempty"`
	RejectedCount int           `json:"rejected_count,omitempty"`
	Err           error         `json:"-"`
	Duration      time.Duration `json:"duration"`
}

// PromoteRequest triggers an explicit, user-confirmed promotion of a single local memory
// entry to a remote team knowledge base (e.g. AGMem).
type PromoteRequest struct {
	Scope         Scope  `json:"scope"`
	Name          string `json:"name"`
	KnowledgeBase string `json:"knowledge_base"`
	Confirmed     bool   `json:"confirmed"`
}

// Promoter pushes a single explicitly selected entry to a remote knowledge base.
type Promoter interface {
	Promote(ctx context.Context, kb string, entry Entry) error
}

// RemoteHit represents a search hit returned by an external L3 knowledge base (AGMem).
type RemoteHit struct {
	Name    string  `json:"name"`
	Title   string  `json:"title"`
	Snippet string  `json:"snippet"`
	Score   float64 `json:"score"`
}

// RemoteSearcher queries an external L3 knowledge base for combined search.
type RemoteSearcher interface {
	SearchRemote(ctx context.Context, query string, limit int) ([]RemoteHit, error)
}

// Metrics holds Prometheus metrics for local persistent memory (FUN-134 §3).
type Metrics struct {
	OpsTotal               *telemetry.CounterVec
	SecretBlocksTotal      *telemetry.CounterVec
	IndexBytes             *telemetry.GaugeVec
	ExtractDurationSeconds *telemetry.HistogramVec
}

// RegisterMetrics registers FUN-134 Prometheus metrics onto reg.
func RegisterMetrics(reg *telemetry.Registry) (*Metrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	ops, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_local_memory_ops_total",
		Help:   "Total local persistent memory operations by op, scope, and status.",
		Labels: []string{"op", "scope", "status"},
	})
	if err != nil {
		return nil, err
	}
	blocks, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name: "gag_local_memory_secret_blocks_total",
		Help: "Total local memory write or promote attempts rejected due to secret detection.",
	})
	if err != nil {
		return nil, err
	}
	idxBytes, err := reg.RegisterGaugeVec(telemetry.MetricOpts{
		Name:   "gag_local_memory_index_bytes",
		Help:   "Current byte size of MEMORY.md index per scope.",
		Labels: []string{"scope"},
	})
	if err != nil {
		return nil, err
	}
	extractDur, err := reg.RegisterHistogramVec(telemetry.MetricOpts{
		Name:    "gag_local_memory_extract_duration_seconds",
		Help:    "Duration of asynchronous local memory distillation runs in seconds.",
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	if err != nil {
		return nil, err
	}
	return &Metrics{
		OpsTotal:               ops,
		SecretBlocksTotal:      blocks,
		IndexBytes:             idxBytes,
		ExtractDurationSeconds: extractDur,
	}, nil
}
