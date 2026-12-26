package roles

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/subagent/lightweight"
)

const (
	// DefaultMaxMailboxDepth caps unconsumed messages per agent inbox (FUN-136 §2.4.2).
	DefaultMaxMailboxDepth = 64
	// DefaultMaxMessageBytes caps serialized mailbox message payload size (64 KiB).
	DefaultMaxMessageBytes = 64 * 1024
	// DefaultDedupWindow retains message_id deduplication records for idempotent delivery.
	DefaultDedupWindow = 10 * time.Minute
)

// MessageKind classifies structured inter-agent mailbox messages (FUN-136 §2.4.1).
type MessageKind string

const (
	MessageKindRequest MessageKind = "request"
	MessageKindReply   MessageKind = "reply"
	MessageKindStatus  MessageKind = "status"
	MessageKindReview  MessageKind = "review"
	MessageKindAlert   MessageKind = "alert"
)

// Valid reports whether k is one of the 5 canonical MessageKind values.
func (k MessageKind) Valid() bool {
	switch k {
	case MessageKindRequest, MessageKindReply, MessageKindStatus, MessageKindReview, MessageKindAlert:
		return true
	default:
		return false
	}
}

// ArtifactLink references a shared artifact attached to a mailbox message or handoff.
type ArtifactLink struct {
	ID          string `json:"id,omitempty"`
	URI         string `json:"uri"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	MimeType    string `json:"mime_type,omitempty"`
}

// AgentScope binds an agent identity to its owning session, team, and execution node
// for hard cross-session/cross-team isolation and transparent local/remote routing.
type AgentScope struct {
	AgentID   string `json:"agent_id"`
	SessionID string `json:"session_id"`
	TeamID    string `json:"team_id,omitempty"`
	NodeID    string `json:"node_id,omitempty"` // "" or "local" for in-process; remote worker node ID otherwise
	RoleName  string `json:"role_name,omitempty"`
}

// IsRemote reports whether the agent resides on a remote coordinator/MCP worker node.
func (s AgentScope) IsRemote() bool {
	n := strings.TrimSpace(s.NodeID)
	return n != "" && !strings.EqualFold(n, "local")
}

// SameScope reports whether sender and target belong to the same authorized session or
// coordinator-bound team. Fail-closed on empty scopes or mismatched session/team IDs.
func SameScope(sender, target AgentScope) bool {
	sTeam := strings.TrimSpace(sender.TeamID)
	tTeam := strings.TrimSpace(target.TeamID)
	sSess := strings.TrimSpace(sender.SessionID)
	tSess := strings.TrimSpace(target.SessionID)

	if sTeam != "" || tTeam != "" {
		return sTeam != "" && sTeam == tTeam
	}
	return sSess != "" && sSess == tSess
}

// MailboxMessage is the isomorphic wire payload carried across local in-process
// and remote /mcp + Coordinator transports.
type MailboxMessage struct {
	MessageID string         `json:"message_id"`
	From      string         `json:"from"`
	To        string         `json:"to"`
	SessionID string         `json:"session_id,omitempty"`
	TeamID    string         `json:"team_id,omitempty"`
	Kind      MessageKind    `json:"kind"`
	Content   string         `json:"content"`
	Artifacts []ArtifactLink `json:"artifacts,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// DeliveryReceipt is returned by SendMessage across both local and remote transports.
type DeliveryReceipt struct {
	MessageID       string `json:"message_id"`
	Status          string `json:"status"` // "delivered" | "already_delivered"
	Deduplicated    bool   `json:"deduplicated,omitempty"`
	WokeDormant     bool   `json:"woke_dormant,omitempty"`
	Transport       string `json:"transport"` // "local" | "remote_mcp"
	QueueDepthAfter int    `json:"queue_depth_after,omitempty"`
}

// ResumeRequest is the isomorphic request payload for resume_subagent.
type ResumeRequest struct {
	FromID    string        `json:"from_id"`
	TargetID  string        `json:"target_id"`
	SessionID string        `json:"session_id,omitempty"`
	TeamID    string        `json:"team_id,omitempty"`
	Prompt    string        `json:"prompt"`
	Timeout   time.Duration `json:"timeout,omitempty"`
}

// ResumeReceipt is returned by ResumeSubagent across local and remote transports.
type ResumeReceipt struct {
	TargetID    string         `json:"target_id"`
	State       LifecycleState `json:"state"`
	ResumeCount int            `json:"resume_count"`
	HistoryLen  int            `json:"history_len"`
	Transport   string         `json:"transport"`
}

// RemoteBridge provides transparent cross-node forwarding (simulating FUN-112 /mcp
// and FUN-121 Coordinator RPC) with 100% isomorphic request/response contracts.
type RemoteBridge interface {
	SendMessageRemote(ctx context.Context, msg MailboxMessage) (DeliveryReceipt, error)
	ResumeSubagentRemote(ctx context.Context, req ResumeRequest) (ResumeReceipt, error)
	ForwardHandoffRemote(ctx context.Context, req HandoffRequest) (HandoffReceipt, error)
}

// MailboxConfig configures a MailboxBroker instance.
type MailboxConfig struct {
	MaxDepth        int
	MaxMessageBytes int
	DedupWindow     time.Duration
	Lifecycle       *LifecycleManager
	Registry        *RoleRegistry
	WriteLeases     *lightweight.WriteLeaseManager
	RemoteBridge    RemoteBridge
	Redactor        *redactor.Redactor
	Metrics         *Metrics
	Audit           *AuditLogger
	Clock           func() time.Time
}

// MailboxBroker implements local/remote isomorphic SendMessage, ResumeSubagent, and Handoff
// with hard session/team scope isolation, idempotent message_id deduplication, bounded
// queue backpressure, automatic dormant wakeup, and credential redaction.
type MailboxBroker struct {
	cfg      MailboxConfig
	redactor *redactor.Redactor
	clock    func() time.Time
	msgSeq   atomic.Uint64

	mu       sync.Mutex
	scopes   map[string]AgentScope
	inboxes  map[string][]MailboxMessage
	dedup    map[string]map[string]time.Time // targetID -> messageID -> seenAt
	handoffs map[string][]HandoffEnvelope    // targetID -> received handoffs
}

// NewMailboxBroker creates a MailboxBroker with validated defaults.
func NewMailboxBroker(cfg MailboxConfig) *MailboxBroker {
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = DefaultMaxMailboxDepth
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if cfg.DedupWindow <= 0 {
		cfg.DedupWindow = DefaultDedupWindow
	}
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &MailboxBroker{
		cfg:      cfg,
		redactor: cfg.Redactor,
		clock:    cfg.Clock,
		scopes:   make(map[string]AgentScope),
		inboxes:  make(map[string][]MailboxMessage),
		dedup:    make(map[string]map[string]time.Time),
		handoffs: make(map[string][]HandoffEnvelope),
	}
}

// RegisterAgent registers an agent's session/team/node scope with the broker.
func (b *MailboxBroker) RegisterAgent(scope AgentScope) error {
	if strings.TrimSpace(scope.AgentID) == "" {
		return fmt.Errorf("%w: agent_id is required", spi.ErrInvalidArgument)
	}
	if strings.TrimSpace(scope.SessionID) == "" && strings.TrimSpace(scope.TeamID) == "" {
		return fmt.Errorf("%w: session_id or team_id is required", spi.ErrInvalidArgument)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.scopes[scope.AgentID] = scope
	return nil
}

// AgentScope returns the registered scope for agentID if present.
func (b *MailboxBroker) AgentScope(agentID string) (AgentScope, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	sc, ok := b.scopes[agentID]
	return sc, ok
}

// SendMessage validates scope, size, and message_id idempotency, redacts secrets,
// enforces bounded inbox backpressure (ErrMailboxFull), wakes dormant targets, and
// transparently routes to RemoteBridge when the target resides on a remote node.
func (b *MailboxBroker) SendMessage(ctx context.Context, msg MailboxMessage) (DeliveryReceipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return DeliveryReceipt{}, err
	}
	if strings.TrimSpace(msg.From) == "" || strings.TrimSpace(msg.To) == "" {
		return DeliveryReceipt{}, fmt.Errorf("%w: from and to are required", spi.ErrInvalidArgument)
	}
	if msg.Kind == "" {
		msg.Kind = MessageKindRequest
	}
	if !msg.Kind.Valid() {
		return DeliveryReceipt{}, fmt.Errorf("%w: invalid message kind %q", spi.ErrInvalidArgument, msg.Kind)
	}

	// Verify caller and target belong to the same session or team (fail-closed).
	senderScope, targetScope, err := b.verifyScope(ctx, msg.From, msg.To, msg.SessionID, msg.TeamID, "send_message")
	if err != nil {
		transport := "local"
		if targetScope.IsRemote() {
			transport = "remote_mcp"
		}
		if b.cfg.Metrics != nil {
			b.cfg.Metrics.IncMailboxMessage(transport, string(msg.Kind), "scope_denied")
		}
		return DeliveryReceipt{}, err
	}

	if strings.TrimSpace(msg.MessageID) == "" {
		msg.MessageID = fmt.Sprintf("msg-%d", b.msgSeq.Add(1))
	}
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = b.clock().UTC()
	}
	if msg.SessionID == "" {
		msg.SessionID = senderScope.SessionID
	}
	if msg.TeamID == "" {
		msg.TeamID = senderScope.TeamID
	}

	// Enforce 64 KiB payload size cap BEFORE queueing or forwarding.
	encoded, mErr := json.Marshal(msg)
	if mErr != nil {
		return DeliveryReceipt{}, mErr
	}
	if len(encoded) > b.cfg.MaxMessageBytes {
		if b.cfg.Metrics != nil {
			b.cfg.Metrics.IncMailboxMessage("local", string(msg.Kind), "too_large")
		}
		return DeliveryReceipt{}, &CodedError{
			Code:    CodeMailboxMessageTooLarge,
			Message: fmt.Sprintf("message %q size %d exceeds max_message_bytes %d", msg.MessageID, len(encoded), b.cfg.MaxMessageBytes),
		}
	}

	// Redact secrets across content and artifact metadata via pkg/security/redactor.
	msg.Content, _ = b.redactor.RedactString(msg.Content)
	msg.Artifacts = redactArtifacts(b.redactor, msg.Artifacts)

	// Transparent remote forwarding when target lives on a remote worker node.
	if targetScope.IsRemote() && b.cfg.RemoteBridge != nil {
		rec, rErr := b.cfg.RemoteBridge.SendMessageRemote(ctx, msg)
		if rErr != nil {
			status := "error"
			if ErrorCode(rErr) == CodeMailboxFull {
				status = "full"
			} else if ErrorCode(rErr) == CodeMailboxScopeDenied {
				status = "scope_denied"
			}
			if b.cfg.Metrics != nil {
				b.cfg.Metrics.IncMailboxMessage("remote_mcp", string(msg.Kind), status)
			}
			return DeliveryReceipt{}, rErr
		}
		rec.Transport = "remote_mcp"
		status := "delivered"
		if rec.Deduplicated {
			status = "deduplicated"
		}
		if b.cfg.Metrics != nil {
			b.cfg.Metrics.IncMailboxMessage("remote_mcp", string(msg.Kind), status)
		}
		return rec, nil
	}

	// Local delivery with idempotent message_id dedup and bounded queue backpressure.
	now := b.clock().UTC()
	b.mu.Lock()
	b.pruneDedupLocked(msg.To, now)
	if seenMap, ok := b.dedup[msg.To]; ok {
		if _, dup := seenMap[msg.MessageID]; dup {
			depth := len(b.inboxes[msg.To])
			b.mu.Unlock()
			if b.cfg.Metrics != nil {
				b.cfg.Metrics.IncMailboxMessage("local", string(msg.Kind), "deduplicated")
			}
			return DeliveryReceipt{
				MessageID:       msg.MessageID,
				Status:          "already_delivered",
				Deduplicated:    true,
				Transport:       "local",
				QueueDepthAfter: depth,
			}, nil
		}
	}

	if len(b.inboxes[msg.To]) >= b.cfg.MaxDepth {
		b.mu.Unlock()
		if b.cfg.Metrics != nil {
			b.cfg.Metrics.IncMailboxMessage("local", string(msg.Kind), "full")
		}
		return DeliveryReceipt{}, &CodedError{
			Code:    CodeMailboxFull,
			Message: fmt.Sprintf("mailbox for %q is full (%d/%d pending)", msg.To, b.cfg.MaxDepth, b.cfg.MaxDepth),
			Details: map[string]string{"target_id": msg.To},
		}
	}

	b.inboxes[msg.To] = append(b.inboxes[msg.To], cloneMessage(msg))
	if b.dedup[msg.To] == nil {
		b.dedup[msg.To] = make(map[string]time.Time)
	}
	b.dedup[msg.To][msg.MessageID] = now
	depthAfter := len(b.inboxes[msg.To])
	b.mu.Unlock()

	// Automatically wake dormant local target upon message arrival.
	woke := false
	if b.cfg.Lifecycle != nil {
		if rec, gErr := b.cfg.Lifecycle.Get(msg.To); gErr == nil && rec.State == StateDormant {
			if _, resErr := b.cfg.Lifecycle.Resume(ctx, msg.To, fmt.Sprintf("[mailbox:%s from %s] %s", msg.Kind, msg.From, msg.Content)); resErr == nil {
				woke = true
			}
		}
	}

	if b.cfg.Metrics != nil {
		b.cfg.Metrics.IncMailboxMessage("local", string(msg.Kind), "delivered")
	}
	return DeliveryReceipt{
		MessageID:       msg.MessageID,
		Status:          "delivered",
		Deduplicated:    false,
		WokeDormant:     woke,
		Transport:       "local",
		QueueDepthAfter: depthAfter,
	}, nil
}

// ReceiveMessages drains up to max messages from agentID's local inbox (all if max <= 0).
func (b *MailboxBroker) ReceiveMessages(agentID string, max int) []MailboxMessage {
	b.mu.Lock()
	defer b.mu.Unlock()
	q := b.inboxes[agentID]
	if len(q) == 0 {
		return nil
	}
	n := len(q)
	if max > 0 && max < n {
		n = max
	}
	out := make([]MailboxMessage, n)
	for i := 0; i < n; i++ {
		out[i] = cloneMessage(q[i])
	}
	if n == len(q) {
		delete(b.inboxes, agentID)
	} else {
		b.inboxes[agentID] = append([]MailboxMessage(nil), q[n:]...)
	}
	return out
}

// PendingCount returns the number of unconsumed messages currently queued for agentID.
func (b *MailboxBroker) PendingCount(agentID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.inboxes[agentID])
}

// ResumeSubagent explicitly wakes a dormant subagent after enforcing same-session/team scope.
func (b *MailboxBroker) ResumeSubagent(ctx context.Context, req ResumeRequest) (ResumeReceipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ResumeReceipt{}, err
	}
	_, targetScope, err := b.verifyScope(ctx, req.FromID, req.TargetID, req.SessionID, req.TeamID, "resume_subagent")
	if err != nil {
		return ResumeReceipt{}, err
	}

	req.Prompt, _ = b.redactor.RedactString(req.Prompt)

	if targetScope.IsRemote() && b.cfg.RemoteBridge != nil {
		rec, rErr := b.cfg.RemoteBridge.ResumeSubagentRemote(ctx, req)
		if rErr != nil {
			return ResumeReceipt{}, rErr
		}
		rec.Transport = "remote_mcp"
		return rec, nil
	}

	if b.cfg.Lifecycle == nil {
		return ResumeReceipt{}, fmt.Errorf("%w: lifecycle manager not configured", spi.ErrInvalidArgument)
	}
	rec, err := b.cfg.Lifecycle.Resume(ctx, req.TargetID, req.Prompt)
	if err != nil {
		return ResumeReceipt{}, err
	}
	return ResumeReceipt{
		TargetID:    rec.ID,
		State:       rec.State,
		ResumeCount: rec.ResumeCount,
		HistoryLen:  len(rec.History),
		Transport:   "local",
	}, nil
}

func (b *MailboxBroker) verifyScope(
	ctx context.Context,
	fromID, toID, reqSessionID, reqTeamID, action string,
) (AgentScope, AgentScope, error) {
	b.mu.Lock()
	sender, hasSender := b.scopes[fromID]
	target, hasTarget := b.scopes[toID]
	b.mu.Unlock()

	if !hasSender {
		sender = AgentScope{AgentID: fromID, SessionID: reqSessionID, TeamID: reqTeamID}
	}
	if !hasTarget {
		// Fall back to LifecycleManager metadata when target was registered there.
		if b.cfg.Lifecycle != nil {
			if rec, err := b.cfg.Lifecycle.Get(toID); err == nil {
				target = AgentScope{
					AgentID:   rec.ID,
					SessionID: rec.SessionID,
					TeamID:    rec.TeamID,
					RoleName:  rec.RoleName,
				}
				hasTarget = true
			}
		}
	}
	if !hasTarget || !SameScope(sender, target) {
		b.cfg.Audit.Record(ctx, "subagent.mailbox.scope_denied", sender.SessionID, fromID,
			fmt.Sprintf("action=%s from=%s to=%s sender_team=%s target_team=%s", action, fromID, toID, sender.TeamID, target.TeamID), true)
		if b.cfg.Metrics != nil && b.cfg.Metrics.Standard != nil && b.cfg.Metrics.Standard.SecurityBlocksTotal != nil {
			b.cfg.Metrics.Standard.SecurityBlocksTotal.Inc("mailbox", "scope_denied")
		}
		return sender, target, &CodedError{
			Code: CodeMailboxScopeDenied,
			Message: fmt.Sprintf("%s denied: %q (session=%q team=%q) cannot access %q (session=%q team=%q)",
				action, fromID, sender.SessionID, sender.TeamID, toID, target.SessionID, target.TeamID),
			Details: map[string]string{
				"action":    action,
				"from_id":   fromID,
				"target_id": toID,
			},
		}
	}
	return sender, target, nil
}

func (b *MailboxBroker) pruneDedupLocked(targetID string, now time.Time) {
	m := b.dedup[targetID]
	if len(m) == 0 {
		return
	}
	cutoff := now.Add(-b.cfg.DedupWindow)
	for mid, ts := range m {
		if ts.Before(cutoff) {
			delete(m, mid)
		}
	}
}

func cloneMessage(m MailboxMessage) MailboxMessage {
	cp := m
	cp.Artifacts = slices.Clone(m.Artifacts)
	return cp
}

func redactArtifacts(red *redactor.Redactor, in []ArtifactLink) []ArtifactLink {
	if len(in) == 0 {
		return nil
	}
	out := make([]ArtifactLink, len(in))
	for i, a := range in {
		cp := a
		cp.URI, _ = red.RedactString(a.URI)
		cp.Title, _ = red.RedactString(a.Title)
		cp.Description, _ = red.RedactString(a.Description)
		out[i] = cp
	}
	return out
}

// RemoteMCPBridge is an isomorphic simulated FUN-112 /mcp + FUN-121 Coordinator RPC
// transport that JSON-encodes and dispatches calls to a remote MailboxBroker, guaranteeing
// wire-level isomorphism between local in-process and cross-node invocations.
type RemoteMCPBridge struct {
	RemoteBroker *MailboxBroker
	RemoteBoard  *TaskBoard
	RPCLog       []string
	mu           sync.Mutex
}

// NewRemoteMCPBridge creates a simulated /mcp + Coordinator RPC bridge targeting remoteBroker.
func NewRemoteMCPBridge(remoteBroker *MailboxBroker, remoteBoard *TaskBoard) *RemoteMCPBridge {
	return &RemoteMCPBridge{
		RemoteBroker: remoteBroker,
		RemoteBoard:  remoteBoard,
	}
}

func (r *RemoteMCPBridge) logRPC(method string) {
	r.mu.Lock()
	r.RPCLog = append(r.RPCLog, method)
	r.mu.Unlock()
}

// CallLog returns a snapshot of recorded simulated /mcp JSON-RPC methods.
func (r *RemoteMCPBridge) CallLog() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.RPCLog)
}

// SendMessageRemote marshals msg over the JSON-RPC boundary and invokes RemoteBroker.
func (r *RemoteMCPBridge) SendMessageRemote(ctx context.Context, msg MailboxMessage) (DeliveryReceipt, error) {
	r.logRPC("mcp:/mcp/send_message")
	wire, err := json.Marshal(msg)
	if err != nil {
		return DeliveryReceipt{}, err
	}
	var decoded MailboxMessage
	if err := json.Unmarshal(wire, &decoded); err != nil {
		return DeliveryReceipt{}, err
	}
	return r.RemoteBroker.SendMessage(ctx, decoded)
}

// ResumeSubagentRemote marshals req over the JSON-RPC boundary and invokes RemoteBroker.
func (r *RemoteMCPBridge) ResumeSubagentRemote(ctx context.Context, req ResumeRequest) (ResumeReceipt, error) {
	r.logRPC("mcp:/mcp/resume_subagent")
	wire, err := json.Marshal(req)
	if err != nil {
		return ResumeReceipt{}, err
	}
	var decoded ResumeRequest
	if err := json.Unmarshal(wire, &decoded); err != nil {
		return ResumeReceipt{}, err
	}
	return r.RemoteBroker.ResumeSubagent(ctx, decoded)
}

// ForwardHandoffRemote marshals req over the JSON-RPC boundary and invokes RemoteBroker.
func (r *RemoteMCPBridge) ForwardHandoffRemote(ctx context.Context, req HandoffRequest) (HandoffReceipt, error) {
	r.logRPC("mcp:/mcp/handoff")
	wire, err := json.Marshal(req)
	if err != nil {
		return HandoffReceipt{}, err
	}
	var decoded HandoffRequest
	if err := json.Unmarshal(wire, &decoded); err != nil {
		return HandoffReceipt{}, err
	}
	return r.RemoteBroker.Handoff(ctx, decoded)
}
