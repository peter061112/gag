package channel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// Deterministic CLI / runner exit codes (FUN-145 §2.2 / §2.3).
const (
	ExitCodeOK                  = 0
	ExitCodeError               = 1
	ExitCodeUsage               = 2
	ExitCodeAuth                = 3
	ExitCodeFatal               = 4
	ExitCodeTimeout             = 5
	ExitCodeBatchPartialFailure = 6
)

// Default operational constants for channel bridge and batch execution.
const (
	DefaultMaxWebhookBodyBytes = 1 << 20 // 1 MiB
	DefaultReplayWindow        = 5 * time.Minute
	DefaultDedupTTL            = 24 * time.Hour
	DefaultBindingCardTTL      = 24 * time.Hour
	DefaultOutboxMaxRetries    = 5
	DefaultOutboxBaseBackoff   = 50 * time.Millisecond
	DefaultOutboxMaxBackoff    = 10 * time.Second
	DefaultPullConcurrency     = 4
	DefaultPullPollInterval    = 50 * time.Millisecond
	DefaultRestrictedSummary   = "[Restricted session output suppressed; view full response in authorized console]"
)

// Sentinel errors returned by pkg/channel components.
var (
	ErrInvalidSignature         = errors.New("channel: invalid webhook signature")
	ErrReplayWindowExceeded     = errors.New("channel: webhook timestamp outside replay window")
	ErrMissingSecret            = errors.New("channel: webhook secret not configured")
	ErrHookNotFound             = errors.New("channel: webhook hook_id not registered")
	ErrAllowlistFailClosed      = errors.New("channel: allow_from allowlist is empty or wildcard; fail-closed")
	ErrSenderNotAllowed         = errors.New("channel: inbound sender/chat not in allow_from")
	ErrSelfBotLoop              = errors.New("channel: self-bot or bot-originated message blocked to prevent loop")
	ErrNotificationGroupBlocked = errors.New("channel: notification-only chat blocked")
	ErrBindingCardExpired       = errors.New("channel: binding confirmation card expired or invalid")
	ErrOutboundTargetNotAllowed = errors.New("channel: outbound target not in explicit allowlist")
	ErrOutboundAllowlistEmpty   = errors.New("channel: outbound allowlist is empty or wildcard; fail-closed")
	ErrSymlinkNotAllowed        = errors.New("channel: symlink path is forbidden")
	ErrLeaseHeld                = errors.New("channel: mutex lease already held by another instance")
	ErrLeaseLost                = errors.New("channel: lease expired or owned by another fence token")
	ErrNonInteractiveAbort      = errors.New("channel: blocked interactive prompt in non-interactive CI mode")
	ErrApprovalDenied           = errors.New("channel: approval denied by non-interactive policy")
	ErrBudgetExceeded           = errors.New("channel: execution cost or token budget exceeded")
	ErrInvalidMatrix            = errors.New("channel: invalid batch matrix")
)

// BindingCard represents a time-bounded (24h TTL) thread/repo binding confirmation card.
type BindingCard struct {
	CardID    string    `json:"card_id"`
	Channel   string    `json:"channel"`
	ChatID    string    `json:"chat_id"`
	ThreadID  string    `json:"thread_id"`
	RepoPath  string    `json:"repo_path,omitempty"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Signature string    `json:"signature"`
}

// InboundEvent represents a normalized inbound message or webhook event.
type InboundEvent struct {
	Channel             string            `json:"channel"`
	ExternalEventID     string            `json:"external_event_id,omitempty"`
	EventID             string            `json:"event_id,omitempty"`
	HookID              string            `json:"hook_id,omitempty"`
	ChatID              string            `json:"chat_id,omitempty"`
	RootMessageID       string            `json:"root_message_id,omitempty"`
	ThreadID            string            `json:"thread_id,omitempty"`
	SenderID            string            `json:"sender_id,omitempty"`
	SenderType          string            `json:"sender_type,omitempty"`
	Text                string            `json:"text,omitempty"`
	Timestamp           time.Time         `json:"timestamp,omitempty"`
	IsNotificationGroup bool              `json:"is_notification_group,omitempty"`
	BindingCard         *BindingCard      `json:"binding_card,omitempty"`
	CallbackURL         string            `json:"callback_url,omitempty"`
	Visibility          spi.Visibility    `json:"visibility,omitempty"`
	Principal           *spi.Principal    `json:"principal,omitempty"`
	Metadata            map[string]string `json:"metadata,omitempty"`
	RawPayload          json.RawMessage   `json:"raw_payload,omitempty"`
}

// CanonicalEventID returns ExternalEventID if set, falling back to EventID.
func (e InboundEvent) CanonicalEventID() string {
	if id := strings.TrimSpace(e.ExternalEventID); id != "" {
		return id
	}
	return strings.TrimSpace(e.EventID)
}

// CanonicalThreadID returns ThreadID if set, or "<chat_id>:<root_message_id>" when both are set,
// or ChatID as a fallback.
func (e InboundEvent) CanonicalThreadID() string {
	if tid := strings.TrimSpace(e.ThreadID); tid != "" {
		return tid
	}
	chat := strings.TrimSpace(e.ChatID)
	root := strings.TrimSpace(e.RootMessageID)
	if chat != "" && root != "" {
		return chat + ":" + root
	}
	return chat
}

// EffectiveVisibility returns VisibilityRestricted if either the event or its Principal is restricted.
func (e InboundEvent) EffectiveVisibility() spi.Visibility {
	if e.Visibility == spi.VisibilityRestricted {
		return spi.VisibilityRestricted
	}
	if e.Principal != nil && e.Principal.IsRestricted() {
		return spi.VisibilityRestricted
	}
	return spi.VisibilityDefault
}

// OutboundMessage represents a normalized outbound reply, card update, or webhook callback.
type OutboundMessage struct {
	ID          string            `json:"id"`
	Channel     string            `json:"channel"`
	Target      string            `json:"target,omitempty"`
	ThreadID    string            `json:"thread_id,omitempty"`
	Text        string            `json:"text,omitempty"`
	CallbackURL string            `json:"callback_url,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Visibility  spi.Visibility    `json:"visibility,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	CreatedAt   time.Time         `json:"created_at,omitempty"`
}

// PullTopic is one pending work item fetched by a PullAdapter before atomic acknowledgement.
type PullTopic struct {
	Event    InboundEvent
	AckToken string
}

// OutboundSender delivers a validated, scrubbed outbound message to its destination.
type OutboundSender interface {
	Deliver(ctx context.Context, msg OutboundMessage) error
}

// OutboundSenderFunc adapts a function into an OutboundSender.
type OutboundSenderFunc func(ctx context.Context, msg OutboundMessage) error

// Deliver implements OutboundSender.
func (f OutboundSenderFunc) Deliver(ctx context.Context, msg OutboundMessage) error {
	return f(ctx, msg)
}

// PullAdapter implements the 3-phase Pull ingestion contract:
// pending-topics -> bounded concurrency semaphore -> topic-ack -> topic-turn.
type PullAdapter interface {
	Name() string
	PendingTopics(ctx context.Context, limit int) ([]PullTopic, error)
	AckTopic(ctx context.Context, topic PullTopic) error
	OutboundSender
}

// ThreadBinding records the persistent 3-way mapping:
// (channel, chat_id:root_message_id) <-> session_id <-> isolated git worktree path.
type ThreadBinding struct {
	Channel       string    `json:"channel"`
	ThreadID      string    `json:"thread_id"`
	ChatID        string    `json:"chat_id,omitempty"`
	RootMessageID string    `json:"root_message_id,omitempty"`
	SessionID     string    `json:"session_id"`
	WorktreePath  string    `json:"worktree_path"`
	RepoDir       string    `json:"repo_dir,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	LastActiveAt  time.Time `json:"last_active_at"`
}

// TurnHandler processes an authenticated, deduplicated inbound event and returns
// an optional OutboundMessage to be reliably delivered via the Outbox.
// Returning an empty OutboundMessage (empty Target and CallbackURL and Text) skips outbound delivery.
type TurnHandler func(ctx context.Context, ev InboundEvent, binding *ThreadBinding) (OutboundMessage, error)
