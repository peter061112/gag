package agmem

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Canonical defaults, limits, tool names, and provenance tags for pkg/agmem.
const (
	DefaultLocalDaemonURL  = "http://127.0.0.1:8377"
	DefaultLocalDaemonPort = uint16(8377)

	DefaultCacheCapacity      = 256
	DefaultCacheTTL           = 600 * time.Second
	DefaultSearchTimeout      = 1200 * time.Millisecond
	DefaultWriteTimeout       = 10 * time.Second
	DefaultHealthTimeout      = 300 * time.Millisecond
	DefaultLocalRetryInterval = 5 * time.Second

	DefaultAsyncDistillTimeout  = 30 * time.Second
	DefaultAsyncDistillMaxRunes = 150

	DefaultMinPushRunes        = 20
	DefaultMaxPushRunes        = 2000
	DefaultMaxPushesPerTurn    = 3
	DefaultSimilarityThreshold = 0.80

	DefaultRollingSyncInterval    = 5
	DefaultMaxClosureSegmentRunes = 3200

	DefaultTopK = 5
	MaxTopK     = 50

	SourceTagAGMem = "[agmem]"
	SourceTagLocal = "[local-memory]"

	ToolNameSearch = "agmem_search"
	ToolNamePush   = "agmem_push"
	ToolNameForget = "agmem_forget"

	ErrCodeDeniedSecretContent = "DeniedSecretContent"
)

// Sentinel errors returned by pkg/agmem operations.
var (
	// ErrNotConfigured is returned when neither remote nor local AGMem endpoint is configured.
	ErrNotConfigured = errors.New("agmem: endpoint not configured")

	// ErrDeniedSecretContent is returned when secret/credential scanning intercepts content
	// prior to any outbound network call.
	ErrDeniedSecretContent = errors.New(ErrCodeDeniedSecretContent + ": secret or credential detected in content")

	// ErrContentTooShort is returned when agmem_push content is shorter than MinPushRunes (default 20).
	ErrContentTooShort = errors.New("agmem: content shorter than minimum rune limit")

	// ErrContentTooLong is returned when agmem_push content exceeds MaxPushRunes (default 2000).
	ErrContentTooLong = errors.New("agmem: content exceeds maximum rune limit")

	// ErrTurnWriteCapExceeded is returned when per-turn push count exceeds MaxPushesPerTurn (default 3).
	ErrTurnWriteCapExceeded = errors.New("agmem: per-turn push limit exceeded")

	// ErrInvalidDir is returned when dir contains path traversal, nested segments, or invalid characters.
	ErrInvalidDir = errors.New("agmem: invalid single-layer directory scope")

	// ErrInvalidArgument is returned for malformed or missing required parameters.
	ErrInvalidArgument = errors.New("agmem: invalid argument")

	// ErrReadOnlyMode is returned when a write operation is attempted in read-only mode.
	ErrReadOnlyMode = errors.New("agmem: read-only mode active; write operations disabled")

	// ErrWriteEndpointMasked indicates the server returned HTTP 404 for a write endpoint
	// (404-masked read-only protection), which triggers smooth read-only degradation.
	ErrWriteEndpointMasked = errors.New("agmem: write endpoint 404-masked as read-only")

	// ErrForgetDisabled is returned when agmem_forget is invoked while disabled.
	ErrForgetDisabled = errors.New("agmem: forget tool is disabled")

	// ErrApprovalRequired is returned when agmem_forget lacks explicit approval.
	ErrApprovalRequired = errors.New("agmem: explicit approval required for deletion")

	// ErrForbidden is returned when caller identity lacks ownership or permission.
	ErrForbidden = errors.New("agmem: forbidden")

	// ErrWriteBlockedRestricted is returned when VisibilityRestricted hard-blocks a write path.
	ErrWriteBlockedRestricted = errors.New("agmem: writes hard-blocked under VisibilityRestricted")

	// ErrWriteBlockedCancelled is returned when OutcomeCancelled hard-blocks a write path.
	ErrWriteBlockedCancelled = errors.New("agmem: writes hard-blocked under OutcomeCancelled")

	// ErrClosed is returned when operations are attempted on a closed Client.
	ErrClosed = errors.New("agmem: client closed")
)

// AuthMode selects how outbound AGMem HTTP requests authenticate.
type AuthMode string

const (
	AuthModeBearer AuthMode = "bearer"
	AuthModeAPIKey AuthMode = "api_key"
	AuthModeNone   AuthMode = "none"
)

// RunOutcome classifies the terminal state of a turn or session for write gating.
type RunOutcome string

const (
	OutcomeCompleted RunOutcome = "completed"
	OutcomeCancelled RunOutcome = "cancelled"
	OutcomeFailed    RunOutcome = "failed"
)

type outcomeContextKey struct{}
type turnIDContextKey struct{}

// ContextWithOutcome attaches a RunOutcome onto ctx so write paths enforce cancellation blocks.
func ContextWithOutcome(ctx context.Context, outcome RunOutcome) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, outcomeContextKey{}, outcome)
}

// OutcomeFromContext extracts RunOutcome from ctx if present.
func OutcomeFromContext(ctx context.Context) (RunOutcome, bool) {
	if ctx == nil {
		return "", false
	}
	v, ok := ctx.Value(outcomeContextKey{}).(RunOutcome)
	return v, ok
}

// ContextWithTurnID attaches a turn identifier onto ctx for per-turn push capping.
func ContextWithTurnID(ctx context.Context, turnID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, turnIDContextKey{}, turnID)
}

// TurnIDFromContext extracts a turn identifier from ctx if present.
func TurnIDFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	v, ok := ctx.Value(turnIDContextKey{}).(string)
	return v, ok && v != ""
}

// EventEmitter receives canonical pkg/events wire events emitted by pkg/agmem
// (notice, artifact.upsert, step.update, think.delta, approval.request).
type EventEmitter interface {
	Emit(ctx context.Context, typ events.EventType, payload any)
}

// EventEmitterFunc adapts a function to EventEmitter.
type EventEmitterFunc func(ctx context.Context, typ events.EventType, payload any)

// Emit invokes f(ctx, typ, payload).
func (f EventEmitterFunc) Emit(ctx context.Context, typ events.EventType, payload any) {
	if f != nil {
		f(ctx, typ, payload)
	}
}

// TokenProvider dynamically supplies a fresh bearer/OIDC token per request.
type TokenProvider func(ctx context.Context) (string, error)

// LocalHit represents a hit from a local read-only Git or workspace knowledge base
// used during optional dual-layer merged search.
type LocalHit struct {
	ID        string
	Title     string
	Content   string
	Snippet   string
	Score     float64
	SourceURL string
	DocURLs   []string
	SourceID  string
}

// LocalSearcher queries a local read-only knowledge store for optional dual-layer merge.
type LocalSearcher interface {
	SearchLocal(ctx context.Context, query string, topK int) ([]LocalHit, error)
}

// Embedder computes dense vector embeddings for cosine similarity clustering.
type Embedder interface {
	Embed(ctx context.Context, text string) ([]float64, error)
}

// ContentMerger invokes an LLM or summarizer to merge an existing KB entry with incoming content.
type ContentMerger interface {
	Merge(ctx context.Context, existing, incoming string) (string, error)
}

// ApprovalDecision captures the outcome of an owner/approval gate check for agmem_forget.
type ApprovalDecision struct {
	Approved   bool
	ApprovalID string
	Approver   string
	Reason     string
}

// ApprovalGate enforces interactive or policy approval before destructive deletion.
type ApprovalGate interface {
	ApproveForget(ctx context.Context, req ForgetRequest, principal spi.Principal) (ApprovalDecision, error)
}

// Distiller distills conversation context into concise reusable knowledge text.
type Distiller interface {
	Distill(ctx context.Context, input DistillInput) (string, error)
}

// Config configures the AGMem capability client, security policies, caching, and hooks.
type Config struct {
	// RemoteURL is the base URL of the remote AGMem HTTP service (e.g. "https://kb.example.com").
	RemoteURL string

	// DefaultKB is the default knowledge base identifier when omitted in requests.
	DefaultKB string

	// DefaultDir is the optional default single-layer directory scope (e.g. "ops").
	DefaultDir string

	// AuthMode selects bearer, api_key, or none. When empty, inferred from provided credentials.
	AuthMode AuthMode

	// Credentials (priority for bearer mode: MachineToken > TokenProvider > OIDCToken > ReadOnlyToken).
	MachineToken  string
	OIDCToken     string
	ReadOnlyToken string
	APIKey        string
	TokenProvider TokenProvider

	// ReadOnly forces read-only mode regardless of credentials.
	ReadOnly bool

	// EnableForget explicitly enables the approval-gated agmem_forget tool (default false).
	EnableForget bool

	// LocalDaemonEnabled enables local agmemd routing (127.0.0.1:8377 by default) with automatic remote failover.
	LocalDaemonEnabled      bool
	LocalDaemonURL          string
	LocalDaemonAuthMode     AuthMode
	LocalDaemonAllowedPorts []uint16 // defaults strictly to []uint16{8377}
	LocalRetryInterval      time.Duration

	// RemoteNetguardPolicy optionally overrides remote SSRF policy (nil enforces strict default netguard.Policy).
	RemoteNetguardPolicy *netguard.Policy
	OnNetguardDecision   func(netguard.DecisionEvent)

	// RequirePrincipal rejects requests lacking spi.Principal in context when true.
	RequirePrincipal bool

	// Timeouts & cache bounds.
	SearchTimeout       time.Duration // default 1200ms
	WriteTimeout        time.Duration // default 10s
	HealthTimeout       time.Duration // default 300ms
	CacheCapacity       int           // default 256
	CacheTTL            time.Duration // default 600s
	DisableCache        bool
	FAQQuestions        []string

	// Write guardrails & clustering.
	MinPushRunes        int     // default 20
	MaxPushRunes        int     // default 2000
	MaxPushesPerTurn    int     // default 3
	EnableClustering    bool
	SimilarityThreshold float64 // default 0.80
	Embedder            Embedder
	Merger              ContentMerger

	// Optional dual-layer search & pre-turn prefetch (default strictly OFF).
	EnableDualLayerMerge  bool
	LocalSearcher         LocalSearcher
	EnablePreTurnPrefetch bool

	// Async distillation, rolling sync, and closure segmentation.
	EnableAsyncDistill      bool
	AsyncDistillTimeout     time.Duration // default 30s
	AsyncDistillMaxRunes    int           // default 150
	RollingSyncInterval     int           // default 5 turns
	MaxClosureSegmentRunes  int           // default 3200
	Distiller               Distiller

	// Security, audit, events, and telemetry integrations.
	Redactor     *redactor.Redactor
	TaintTracker *taint.Tracker
	ApprovalGate ApprovalGate
	Emitter      EventEmitter
	AuditSink    audit.Sink
	Metrics      *Metrics
	Tracer       telemetry.Tracer
	Clock        func() time.Time
}

// FAQQuestions returns the neutral default FAQ list used by WarmAsync when no custom list is supplied.
func FAQQuestions() []string {
	return []string{
		"deployment rollback procedure",
		"service health check troubleshooting",
		"authentication token refresh flow",
		"cache invalidation policy",
	}
}

// SearchRequest specifies parameters for agmem_search.
type SearchRequest struct {
	Query        string `json:"query"`
	KB           string `json:"kb,omitempty"`
	TopK         int    `json:"top_k,omitempty"`
	Dir          string `json:"dir,omitempty"`
	IncludeLocal bool   `json:"include_local,omitempty"`
	BypassCache  bool   `json:"bypass_cache,omitempty"`
}

// SearchHit represents a single knowledge retrieval hit.
type SearchHit struct {
	ID          string         `json:"id,omitempty"`
	Title       string         `json:"title,omitempty"`
	Content     string         `json:"content,omitempty"`
	Snippet     string         `json:"snippet,omitempty"`
	Score       float64        `json:"score"`
	CosineScore float64        `json:"cosine_score,omitempty"`
	KB          string         `json:"kb,omitempty"`
	Dir         string         `json:"dir,omitempty"`
	SourceURL   string         `json:"source_url,omitempty"`
	DocURLs     []string       `json:"doc_urls,omitempty"`
	SourceID    string         `json:"source_id,omitempty"`
	SourceTag   string         `json:"source_tag,omitempty"`
	Embedding   []float64      `json:"embedding,omitempty"`
	SHA256      string         `json:"sha256,omitempty"`
	OwnerID     string         `json:"owner_id,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// SearchResult carries retrieved hits, untrusted-fenced model text, sanitized sources,
// artifact cards, and degradation status.
type SearchResult struct {
	Hits             []SearchHit                    `json:"hits,omitempty"`
	FencedText       string                         `json:"fenced_text,omitempty"`
	FenceNonce       string                         `json:"fence_nonce,omitempty"`
	Sources          []events.SourceRef             `json:"sources,omitempty"`
	Artifacts        []events.ArtifactUpsertPayload `json:"artifacts,omitempty"`
	CacheHit         bool                           `json:"cache_hit,omitempty"`
	Backend          string                         `json:"backend,omitempty"`
	Degraded         bool                           `json:"degraded,omitempty"`
	DegradeReason    string                         `json:"degrade_reason,omitempty"`
	Notice           *events.NoticePayload          `json:"notice,omitempty"`
	StrippedURLCount int                            `json:"stripped_url_count,omitempty"`
}

// PrefetchResult summarizes an optional pre-turn prefetch execution.
type PrefetchResult struct {
	Enabled      bool         `json:"enabled"`
	Skipped      bool         `json:"skipped"`
	AnchoredText string       `json:"anchored_text,omitempty"`
	Search       SearchResult `json:"search,omitempty"`
}

// PushRequest specifies parameters for agmem_push.
type PushRequest struct {
	KB         string         `json:"kb,omitempty"`
	Dir        string         `json:"dir,omitempty"`
	Title      string         `json:"title,omitempty"`
	Content    string         `json:"content"`
	TurnID     string         `json:"turn_id,omitempty"`
	Embedding  []float64      `json:"embedding,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	Visibility spi.Visibility `json:"visibility,omitempty"`
	Outcome    RunOutcome     `json:"outcome,omitempty"`
}

// PushResult reports the outcome of agmem_push.
type PushResult struct {
	ItemID         string  `json:"item_id"`
	KB             string  `json:"kb"`
	Dir            string  `json:"dir,omitempty"`
	Content        string  `json:"content"`
	SHA256         string  `json:"sha256"`
	Merged         bool    `json:"merged,omitempty"`
	UpdatedInPlace bool    `json:"updated_in_place,omitempty"`
	Similarity     float64 `json:"similarity,omitempty"`
}

// ForgetRequest specifies parameters for agmem_forget.
type ForgetRequest struct {
	KB          string         `json:"kb,omitempty"`
	ItemID      string         `json:"item_id"`
	ItemOwnerID string         `json:"item_owner_id,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	Approved    bool           `json:"approved,omitempty"`
	ApprovalID  string         `json:"approval_id,omitempty"`
	Visibility  spi.Visibility `json:"visibility,omitempty"`
	Outcome     RunOutcome     `json:"outcome,omitempty"`
}

// ForgetResult reports the outcome of agmem_forget.
type ForgetResult struct {
	ItemID     string `json:"item_id"`
	KB         string `json:"kb"`
	Deleted    bool   `json:"deleted"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// EnsureDirResult summarizes startup idempotent directory initialization.
type EnsureDirResult struct {
	KB             string `json:"kb"`
	Dir            string `json:"dir"`
	StatusCode     int    `json:"status_code,omitempty"`
	Ready          bool   `json:"ready"`
	AlreadyExisted bool   `json:"already_existed,omitempty"`
	Degraded       bool   `json:"degraded,omitempty"`
	ReadOnly       bool   `json:"read_only,omitempty"`
	Error          string `json:"error,omitempty"`
}

// WarmResult summarizes an asynchronous FAQ cache warm-up batch.
type WarmResult struct {
	Total     int `json:"total"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"`
	CacheHits int `json:"cache_hits"`
}

// TurnRecord captures one turn summary for rolling document synchronization.
type TurnRecord struct {
	TurnNumber int    `json:"turn_number"`
	User       string `json:"user,omitempty"`
	Assistant  string `json:"assistant,omitempty"`
}

// PushDocumentRequest specifies a rolling sync document push with SHA-256 idempotency
// and automatic 5-turn shard rolling.
type PushDocumentRequest struct {
	KB         string         `json:"kb,omitempty"`
	Dir        string         `json:"dir,omitempty"`
	SessionID  string         `json:"session_id,omitempty"`
	TaskID     string         `json:"task_id,omitempty"`
	TurnNumber int            `json:"turn_number,omitempty"`
	Title      string         `json:"title,omitempty"`
	Content    string         `json:"content"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	Visibility spi.Visibility `json:"visibility,omitempty"`
	Outcome    RunOutcome     `json:"outcome,omitempty"`
}

// PushDocumentResult reports the outcome of PushDocument.
type PushDocumentResult struct {
	ItemID      string `json:"item_id,omitempty"`
	ShardIndex  int    `json:"shard_index"`
	ShardKey    string `json:"shard_key"`
	SHA256      string `json:"sha256"`
	Skipped     bool   `json:"skipped,omitempty"`
	Updated     bool   `json:"updated,omitempty"`
	Created     bool   `json:"created,omitempty"`
	Blocked     bool   `json:"blocked,omitempty"`
	BlockReason string `json:"block_reason,omitempty"`
}

// DistillInput supplies context to post-answer asynchronous distillation.
type DistillInput struct {
	SessionID  string         `json:"session_id,omitempty"`
	RunID      string         `json:"run_id,omitempty"`
	TurnID     string         `json:"turn_id,omitempty"`
	KB         string         `json:"kb,omitempty"`
	Dir        string         `json:"dir,omitempty"`
	Question   string         `json:"question,omitempty"`
	Answer     string         `json:"answer,omitempty"`
	Visibility spi.Visibility `json:"visibility,omitempty"`
	Outcome    RunOutcome     `json:"outcome,omitempty"`
}

// DistillResult reports the outcome of post-answer asynchronous distillation.
type DistillResult struct {
	ItemID      string `json:"item_id,omitempty"`
	Summary     string `json:"summary,omitempty"`
	Written     bool   `json:"written,omitempty"`
	Merged      bool   `json:"merged,omitempty"`
	Skipped     bool   `json:"skipped,omitempty"`
	Blocked     bool   `json:"blocked,omitempty"`
	BlockReason string `json:"block_reason,omitempty"`
	Err         error  `json:"-"`
}

// CloseDistillRequest specifies inputs for ticket/session closure distillation
// with rune segmentation and push-new-first then delete-old replacement.
type CloseDistillRequest struct {
	KB             string         `json:"kb,omitempty"`
	Dir            string         `json:"dir,omitempty"`
	SessionID      string         `json:"session_id,omitempty"`
	TaskID         string         `json:"task_id,omitempty"`
	Title          string         `json:"title,omitempty"`
	Summary        string         `json:"summary"`
	ReplaceItemIDs []string       `json:"replace_item_ids,omitempty"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	Visibility     spi.Visibility `json:"visibility,omitempty"`
	Outcome        RunOutcome     `json:"outcome,omitempty"`
}

// CloseDistillResult reports the segments pushed and old entries deleted on closure.
type CloseDistillResult struct {
	Segments        []string `json:"segments,omitempty"`
	CreatedIDs      []string `json:"created_ids,omitempty"`
	DeletedIDs      []string `json:"deleted_ids,omitempty"`
	FailedDeleteIDs []string `json:"failed_delete_ids,omitempty"`
	Blocked         bool     `json:"blocked,omitempty"`
	BlockReason     string   `json:"block_reason,omitempty"`
}

// ToolDescriptor describes an on-demand AGMem tool exposed to the host registry.
type ToolDescriptor struct {
	Name            string          `json:"name"`
	Description     string          `json:"description"`
	Parameters      json.RawMessage `json:"parameters"`
	ReadOnly        bool            `json:"read_only,omitempty"`
	Mutating        bool            `json:"mutating,omitempty"`
	Destructive     bool            `json:"destructive,omitempty"`
	RequireApproval bool            `json:"require_approval,omitempty"`
	UntrustedOutput bool            `json:"untrusted_output,omitempty"`
}

// ToolOutput is the structured result returned by ExecuteTool.
type ToolOutput struct {
	ToolName  string                         `json:"tool_name"`
	Text      string                         `json:"text,omitempty"`
	Data      any                            `json:"data,omitempty"`
	Sources   []events.SourceRef             `json:"sources,omitempty"`
	Artifacts []events.ArtifactUpsertPayload `json:"artifacts,omitempty"`
	IsError   bool                           `json:"is_error,omitempty"`
	ErrorCode string                         `json:"error_code,omitempty"`
}
