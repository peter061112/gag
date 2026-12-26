package react

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SteerMessage represents a single live user mid-run steering directive.
type SteerMessage struct {
	ID        string            `json:"id"`
	SessionID string            `json:"session_id,omitempty"`
	Content   string            `json:"content"`
	TargetKey string            `json:"target_key,omitempty"` // Optional conflict scope key; later messages override earlier ones.
	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

// SteerSource is the pluggable live-steer queue interface (FUN-109 §2.3) supporting
// both single-host in-memory CLI sessions and distributed multi-replica backends.
type SteerSource interface {
	PeekPending(ctx context.Context, sessionID string) ([]SteerMessage, error)
	DrainPending(ctx context.Context, sessionID string) ([]SteerMessage, error)
	Ack(ctx context.Context, sessionID string, messageIDs []string) error
}

// MergedSteerIntent is the deterministic output of MergeSteerIntentContract, merging
// one or more concurrent backlog steer messages into a single structured Zone 4 block
// while preserving non-conflicting increments, applying last-write-wins for conflicting
// constraints/targets, and retaining full original message_ids provenance.
type MergedSteerIntent struct {
	MessageIDs      []string          `json:"message_ids"`
	Directives      []string          `json:"directives"`
	Constraints     map[string]string `json:"constraints,omitempty"`
	SupersededIDs   []string          `json:"superseded_ids,omitempty"`
	Summary         string            `json:"summary"`
	FormattedBlock  string            `json:"formatted_block"`
}

// MergeSteerIntentContract deterministically merges a batch of concurrently buffered
// steer messages into a single structured Zone 4 intent block (FUN-109 §2.3 & G-10).
//
// Resolution rules:
//  1. Messages are ordered chronologically by CreatedAt (arrival order breaks ties).
//  2. Non-conflicting directives are preserved in chronological order.
//  3. When two messages target the same explicit TargetKey OR declare the same
//     structured constraint key ("key: value" / "key=value" lines), the later
//     directive supersedes the earlier conflicting value while keeping all
//     original message_ids in provenance.
func MergeSteerIntentContract(msgs []SteerMessage) MergedSteerIntent {
	if len(msgs) == 0 {
		return MergedSteerIntent{}
	}

	type indexedMsg struct {
		msg SteerMessage
		idx int
	}
	ordered := make([]indexedMsg, len(msgs))
	for i, m := range msgs {
		ordered[i] = indexedMsg{msg: m, idx: i}
	}
	slices.SortStableFunc(ordered, func(a, b indexedMsg) int {
		if !a.msg.CreatedAt.IsZero() && !b.msg.CreatedAt.IsZero() {
			if a.msg.CreatedAt.Before(b.msg.CreatedAt) {
				return -1
			}
			if a.msg.CreatedAt.After(b.msg.CreatedAt) {
				return 1
			}
		}
		return a.idx - b.idx
	})

	allIDs := make([]string, 0, len(ordered))
	targetOrder := make([]string, 0)
	targetContent := make(map[string]string)
	targetMsgID := make(map[string]string)

	constraintOrder := make([]string, 0)
	constraints := make(map[string]string)
	constraintMsgID := make(map[string]string)

	supersededSet := make(map[string]struct{})
	var freeDirectives []string

	for i, item := range ordered {
		m := item.msg
		id := strings.TrimSpace(m.ID)
		if id == "" {
			id = fmt.Sprintf("steer-%d", i+1)
		}
		allIDs = append(allIDs, id)

		content := strings.TrimSpace(m.Content)
		if content == "" {
			continue
		}

		// Explicit TargetKey conflict resolution (last-write-wins).
		tKey := strings.ToLower(strings.TrimSpace(m.TargetKey))
		if tKey != "" {
			if prevID, exists := targetMsgID[tKey]; exists && prevID != id {
				supersededSet[prevID] = struct{}{}
			} else if !exists {
				targetOrder = append(targetOrder, tKey)
			}
			targetContent[tKey] = content
			targetMsgID[tKey] = id
			continue
		}

		// Inspect lines for structured "key: value" / "key=value" constraints vs free-form directives.
		lines := strings.Split(content, "\n")
		var nonKVLines []string
		for _, rawLine := range lines {
			line := strings.TrimSpace(rawLine)
			if line == "" {
				continue
			}
			if k, v, ok := parseSteerConstraintLine(line); ok {
				if prevID, exists := constraintMsgID[k]; exists && prevID != id {
					supersededSet[prevID] = struct{}{}
				} else if !exists {
					constraintOrder = append(constraintOrder, k)
				}
				constraints[k] = v
				constraintMsgID[k] = id
			} else {
				nonKVLines = append(nonKVLines, line)
			}
		}
		if len(nonKVLines) > 0 {
			joined := strings.Join(nonKVLines, " ")
			if !slices.Contains(freeDirectives, joined) {
				freeDirectives = append(freeDirectives, joined)
			}
		}
	}

	directives := make([]string, 0, len(freeDirectives)+len(targetOrder)+len(constraintOrder))
	directives = append(directives, freeDirectives...)
	for _, tk := range targetOrder {
		directives = append(directives, fmt.Sprintf("[%s] %s", tk, targetContent[tk]))
	}
	for _, ck := range constraintOrder {
		directives = append(directives, fmt.Sprintf("%s: %s", ck, constraints[ck]))
	}

	superseded := make([]string, 0, len(supersededSet))
	for _, id := range allIDs {
		if _, ok := supersededSet[id]; ok {
			superseded = append(superseded, id)
		}
	}

	var b strings.Builder
	b.WriteString(`<steer_intent message_ids="`)
	b.WriteString(strings.Join(allIDs, ","))
	b.WriteString(`">`)
	for _, d := range directives {
		b.WriteByte('\n')
		b.WriteString("- ")
		b.WriteString(d)
	}
	b.WriteString("\n</steer_intent>")

	summary := strings.Join(directives, "; ")
	if len(summary) > 200 {
		summary = summary[:200] + "..."
	}

	out := MergedSteerIntent{
		MessageIDs:     allIDs,
		Directives:     directives,
		SupersededIDs:  superseded,
		Summary:        summary,
		FormattedBlock: b.String(),
	}
	if len(constraints) > 0 {
		out.Constraints = constraints
	}
	return out
}

// parseSteerConstraintLine extracts a normalized "key: value" or "key=value" constraint
// when key is a compact identifier token (e.g. "format", "target_branch", "output-mode").
func parseSteerConstraintLine(line string) (string, string, bool) {
	sepIdx := -1
	for i := 0; i < len(line); i++ {
		if line[i] == ':' || line[i] == '=' {
			sepIdx = i
			break
		}
		if line[i] == ' ' || line[i] == '\t' {
			return "", "", false
		}
	}
	if sepIdx <= 0 || sepIdx >= len(line)-1 {
		return "", "", false
	}
	rawKey := strings.TrimSpace(line[:sepIdx])
	rawVal := strings.TrimSpace(line[sepIdx+1:])
	if rawKey == "" || rawVal == "" || len(rawKey) > 32 {
		return "", "", false
	}
	// Avoid misinterpreting URLs like "https://..." as key/value constraints.
	if strings.HasPrefix(rawVal, "//") {
		return "", "", false
	}
	for i := 0; i < len(rawKey); i++ {
		c := rawKey[i]
		valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-'
		if !valid {
			return "", "", false
		}
	}
	return strings.ToLower(rawKey), rawVal, true
}

// MemSteerSource is a thread-safe in-memory SteerSource implementation for single-node
// CLI, SDK, and test environments.
type MemSteerSource struct {
	mu       sync.Mutex
	pending  map[string][]SteerMessage
	acked    map[string][]string
	seq      atomic.Uint64
	onQueued func(sessionID string, msg SteerMessage)
}

// NewMemSteerSource constructs an empty MemSteerSource.
func NewMemSteerSource(onQueued ...func(sessionID string, msg SteerMessage)) *MemSteerSource {
	var cb func(sessionID string, msg SteerMessage)
	if len(onQueued) > 0 {
		cb = onQueued[0]
	}
	return &MemSteerSource{
		pending:  make(map[string][]SteerMessage),
		acked:    make(map[string][]string),
		onQueued: cb,
	}
}

// Enqueue appends a live steer message for sessionID, assigning a deterministic ID
// and timestamp if omitted, and returns the queued SteerMessage.
func (s *MemSteerSource) Enqueue(sessionID string, msg SteerMessage) SteerMessage {
	if strings.TrimSpace(msg.ID) == "" {
		msg.ID = fmt.Sprintf("steer-%d", s.seq.Add(1))
	}
	if msg.SessionID == "" {
		msg.SessionID = sessionID
	}
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = time.Now().UTC()
	}

	s.mu.Lock()
	s.pending[sessionID] = append(s.pending[sessionID], msg)
	cb := s.onQueued
	s.mu.Unlock()

	if cb != nil {
		cb(sessionID, msg)
	}
	return msg
}

// PeekPending returns a defensive copy of pending steer messages without consuming them.
func (s *MemSteerSource) PeekPending(ctx context.Context, sessionID string) ([]SteerMessage, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.pending[sessionID]
	if len(list) == 0 {
		return nil, nil
	}
	out := make([]SteerMessage, len(list))
	copy(out, list)
	return out, nil
}

// DrainPending atomically consumes and returns all pending steer messages for sessionID.
func (s *MemSteerSource) DrainPending(ctx context.Context, sessionID string) ([]SteerMessage, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.pending[sessionID]
	if len(list) == 0 {
		return nil, nil
	}
	delete(s.pending, sessionID)
	return list, nil
}

// Ack records acknowledgment for consumed steer message IDs.
func (s *MemSteerSource) Ack(ctx context.Context, sessionID string, messageIDs []string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acked[sessionID] = append(s.acked[sessionID], messageIDs...)
	return nil
}

// AckedIDs returns all message IDs acknowledged for sessionID (useful for verification).
func (s *MemSteerSource) AckedIDs(sessionID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.acked[sessionID])
}

// FollowUpItem represents a queued post-completion user turn.
type FollowUpItem struct {
	ID        string            `json:"id"`
	Prompt    string            `json:"prompt"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

// FollowUpQueue is a thread-safe FIFO queue of post-idle follow-up turns strictly
// isolated from mid-run SteerSource interrupts (FUN-109 §2.3).
type FollowUpQueue struct {
	mu    sync.Mutex
	items []FollowUpItem
	seq   atomic.Uint64
}

// NewFollowUpQueue creates an empty FIFO FollowUpQueue.
func NewFollowUpQueue() *FollowUpQueue {
	return &FollowUpQueue{}
}

// Enqueue appends a follow-up turn to the back of the FIFO queue.
func (q *FollowUpQueue) Enqueue(prompt string, meta map[string]string) FollowUpItem {
	item := FollowUpItem{
		ID:        fmt.Sprintf("followup-%d", q.seq.Add(1)),
		Prompt:    prompt,
		Metadata:  meta,
		CreatedAt: time.Now().UTC(),
	}
	q.mu.Lock()
	q.items = append(q.items, item)
	q.mu.Unlock()
	return item
}

// Dequeue removes and returns the oldest queued FollowUpItem, or (zero, false) if empty.
func (q *FollowUpQueue) Dequeue() (FollowUpItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return FollowUpItem{}, false
	}
	item := q.items[0]
	q.items = q.items[1:]
	return item, true
}

// Len returns the number of waiting follow-up items.
func (q *FollowUpQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}
