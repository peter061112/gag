package server

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/spi"
)

type trackedMCPSubagent struct {
	ID        string
	OwnerID   string
	SessionID string // child session backing the real tracked subagent run
	ParentSID string // optional caller-supplied parent session ID
	Isolation string
	Run       *gag.RunHandle
	Status    spi.SubagentStatus
	Summary   string
	Error     string
}

// runtimeMCPBackend wires pkg/mcp.Server's 9 canonical orchestration tools directly
// to the server's shared *gag.Runtime so /mcp and REST/SSE/WS see identical live state.
// Every method enforces authenticated principal presence and strict OwnerID isolation (H-8).
type runtimeMCPBackend struct {
	srv *Server
	rt  *gag.Runtime

	mu        sync.RWMutex
	subagents map[string]*trackedMCPSubagent
}

var _ mcp.OrchestrationBackend = (*runtimeMCPBackend)(nil)

func newRuntimeMCPBackend(s *Server) *runtimeMCPBackend {
	return &runtimeMCPBackend{
		srv:       s,
		rt:        s.rt,
		subagents: make(map[string]*trackedMCPSubagent),
	}
}

func requireMCPPrincipal(ctx context.Context, requireWrite bool) (spi.Principal, error) {
	p, ok := spi.PrincipalFromContext(ctx)
	if !ok || strings.TrimSpace(p.OwnerID()) == "" {
		return spi.Principal{}, errUnauthorized
	}
	if requireWrite && p.IsReadOnly() {
		return spi.Principal{}, spi.ErrReadOnlyAccount
	}
	return p, nil
}

func (b *runtimeMCPBackend) AgentRun(ctx context.Context, req mcp.AgentRunRequest) (mcp.AgentRunResponse, error) {
	if _, err := requireMCPPrincipal(ctx, true); err != nil {
		return mcp.AgentRunResponse{}, err
	}
	var (
		sess *gag.Session
		err  error
	)
	if strings.TrimSpace(req.SessionID) != "" {
		sess, err = b.rt.OpenSession(ctx, req.SessionID)
	} else {
		sess, err = b.rt.CreateSession(ctx, gag.SessionSpec{Model: req.Model})
	}
	if err != nil {
		return mcp.AgentRunResponse{}, mapGagErrToMCP(err)
	}
	b.srv.recordSessionMeta(sess.Meta())

	rh, err := sess.StartRun(ctx, gag.PromptInput{
		Text:  req.Prompt,
		Model: req.Model,
	})
	if err != nil {
		return mcp.AgentRunResponse{}, mapGagErrToMCP(err)
	}
	snap, waitErr := rh.Wait(ctx)
	if waitErr != nil {
		return mcp.AgentRunResponse{
			RunID:     rh.ID(),
			SessionID: sess.ID(),
			Status:    string(snap.Status),
		}, waitErr
	}
	return mcp.AgentRunResponse{
		RunID:        rh.ID(),
		SessionID:    sess.ID(),
		Status:       string(snap.Status),
		Output:       snap.FinalText,
		InputTokens:  snap.ContextUsage.InputTokens,
		OutputTokens: snap.ContextUsage.OutputTokens,
	}, nil
}

func (b *runtimeMCPBackend) SessionStart(ctx context.Context, req mcp.SessionStartRequest) (mcp.SessionStartResponse, error) {
	if _, err := requireMCPPrincipal(ctx, true); err != nil {
		return mcp.SessionStartResponse{}, err
	}
	vis := gag.SessionVisibilityPrivate
	if req.IsPublic {
		vis = gag.SessionVisibilityPublic
	}
	sess, err := b.rt.CreateSession(ctx, gag.SessionSpec{
		Title:        req.Title,
		WorkspaceDir: req.WorkspaceDir,
		Visibility:   vis,
	})
	if err != nil {
		return mcp.SessionStartResponse{}, mapGagErrToMCP(err)
	}
	meta := sess.Meta()
	b.srv.recordSessionMeta(meta)
	return mcp.SessionStartResponse{
		SessionID: meta.ID,
		Status:    "idle",
		OwnerID:   meta.OwnerID,
	}, nil
}

func (b *runtimeMCPBackend) SessionPrompt(ctx context.Context, req mcp.SessionPromptRequest) (mcp.SessionPromptResponse, error) {
	if _, err := requireMCPPrincipal(ctx, true); err != nil {
		return mcp.SessionPromptResponse{}, err
	}
	sess, err := b.rt.OpenSession(ctx, req.SessionID)
	if err != nil {
		return mcp.SessionPromptResponse{}, mapGagErrToMCP(err)
	}
	if req.Steer {
		active := sess.ActiveRun()
		if active == nil {
			return mcp.SessionPromptResponse{}, spi.ErrNotFound
		}
		if err := active.Steer(ctx, req.Prompt); err != nil {
			return mcp.SessionPromptResponse{}, mapGagErrToMCP(err)
		}
		return mcp.SessionPromptResponse{
			SessionID: sess.ID(),
			RunID:     active.ID(),
			Status:    "steered",
		}, nil
	}
	rh, err := sess.StartRun(ctx, gag.PromptInput{Text: req.Prompt})
	if err != nil {
		return mcp.SessionPromptResponse{}, mapGagErrToMCP(err)
	}
	snap, waitErr := rh.Wait(ctx)
	if waitErr != nil {
		return mcp.SessionPromptResponse{
			SessionID: sess.ID(),
			RunID:     rh.ID(),
			Status:    string(snap.Status),
		}, waitErr
	}
	return mcp.SessionPromptResponse{
		SessionID: sess.ID(),
		RunID:     rh.ID(),
		Status:    string(snap.Status),
		Output:    snap.FinalText,
	}, nil
}

func (b *runtimeMCPBackend) SessionStatus(ctx context.Context, req mcp.SessionStatusRequest) (mcp.SessionStatusResponse, error) {
	if _, err := requireMCPPrincipal(ctx, false); err != nil {
		return mcp.SessionStatusResponse{}, err
	}
	sess, err := b.rt.OpenSession(ctx, req.SessionID)
	if err != nil {
		return mcp.SessionStatusResponse{}, mapGagErrToMCP(err)
	}
	meta := sess.Meta()
	status := "idle"
	turnCount := 0
	var pressure float64
	if active := sess.ActiveRun(); active != nil {
		snap := active.Snapshot()
		status = string(snap.Status)
		turnCount = snap.Turn
		pressure = snap.ContextUsage.WindowRatio
	}
	subs := sess.Subagents()
	activeSubs := make([]string, 0, len(subs))
	for _, sv := range subs {
		if sv.Status == spi.SubagentStatusRunning {
			activeSubs = append(activeSubs, sv.ID)
		}
	}
	return mcp.SessionStatusResponse{
		SessionID:       meta.ID,
		Status:          status,
		OwnerID:         meta.OwnerID,
		ActiveSubagents: activeSubs,
		ContextPressure: pressure,
		TurnCount:       turnCount,
		IsPublic:        meta.IsPublic,
	}, nil
}

func (b *runtimeMCPBackend) SessionCancel(ctx context.Context, req mcp.SessionCancelRequest) (mcp.SessionCancelResponse, error) {
	if _, err := requireMCPPrincipal(ctx, true); err != nil {
		return mcp.SessionCancelResponse{}, err
	}
	sess, err := b.rt.OpenSession(ctx, req.SessionID)
	if err != nil {
		return mcp.SessionCancelResponse{}, mapGagErrToMCP(err)
	}
	if active := sess.ActiveRun(); active != nil {
		active.Cancel()
		return mcp.SessionCancelResponse{
			SessionID: sess.ID(),
			Cancelled: true,
			Status:    "cancelled",
		}, nil
	}
	return mcp.SessionCancelResponse{
		SessionID: sess.ID(),
		Cancelled: false,
		Status:    "idle",
	}, nil
}

func (b *runtimeMCPBackend) SubagentSpawn(ctx context.Context, req mcp.SubagentSpawnRequest) (mcp.SubagentSpawnResponse, error) {
	p, err := requireMCPPrincipal(ctx, true)
	if err != nil {
		return mcp.SubagentSpawnResponse{}, err
	}
	iso := strings.TrimSpace(req.Isolation)
	if iso == "" {
		iso = string(spi.IsolationLightweight)
	}
	if req.SessionID != "" {
		if _, err := b.rt.OpenSession(ctx, req.SessionID); err != nil {
			return mcp.SubagentSpawnResponse{}, mapGagErrToMCP(err)
		}
	}

	subID := "sub-" + randomSecureHex(6)
	title := strings.TrimSpace(req.Name)
	if title == "" {
		title = subID
	}
	childSess, err := b.rt.CreateSession(ctx, gag.SessionSpec{
		Title:      "subagent:" + title,
		Visibility: gag.SessionVisibilityPrivate,
	})
	if err != nil {
		return mcp.SubagentSpawnResponse{}, mapGagErrToMCP(err)
	}
	b.srv.recordSessionMeta(childSess.Meta())

	rh, err := childSess.StartRun(ctx, gag.PromptInput{
		Text: req.Prompt,
	})
	if err != nil {
		return mcp.SubagentSpawnResponse{}, mapGagErrToMCP(err)
	}

	respSessID := req.SessionID
	if respSessID == "" {
		respSessID = childSess.ID()
	}

	rec := &trackedMCPSubagent{
		ID:        subID,
		OwnerID:   p.OwnerID(),
		SessionID: childSess.ID(),
		ParentSID: respSessID,
		Isolation: iso,
		Run:       rh,
		Status:    spi.SubagentStatusRunning,
	}
	b.mu.Lock()
	b.subagents[subID] = rec
	b.mu.Unlock()

	if req.Async {
		return mcp.SubagentSpawnResponse{
			SubagentID: subID,
			SessionID:  respSessID,
			Isolation:  iso,
			Status:     string(spi.SubagentStatusRunning),
			TaskID:     rh.ID(),
		}, nil
	}

	snap, waitErr := rh.Wait(ctx)
	status := mapRunStatusToSubagentStatus(snap.Status)
	b.mu.Lock()
	rec.Status = status
	rec.Summary = snap.FinalText
	rec.Error = snap.Error
	b.mu.Unlock()

	if waitErr != nil {
		return mcp.SubagentSpawnResponse{
			SubagentID: subID,
			SessionID:  respSessID,
			Isolation:  iso,
			Status:     string(status),
			Summary:    snap.FinalText,
			TaskID:     rh.ID(),
		}, waitErr
	}
	return mcp.SubagentSpawnResponse{
		SubagentID: subID,
		SessionID:  respSessID,
		Isolation:  iso,
		Status:     string(status),
		Summary:    snap.FinalText,
		TaskID:     rh.ID(),
	}, nil
}

func (b *runtimeMCPBackend) lookupOwnedTrackedSubagent(p spi.Principal, subID string) (*trackedMCPSubagent, bool) {
	b.mu.RLock()
	rec, ok := b.subagents[subID]
	b.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if rec.OwnerID != p.OwnerID() && !p.HasRole(spi.RoleGlobalAdmin) {
		return nil, false
	}
	return rec, true
}

func (b *runtimeMCPBackend) snapshotTrackedSubagent(rec *trackedMCPSubagent) mcp.SubagentStatusResponse {
	if rec.Run != nil {
		snap := rec.Run.Snapshot()
		return mcp.SubagentStatusResponse{
			SubagentID: rec.ID,
			SessionID:  rec.ParentSID,
			Status:     string(mapRunStatusToSubagentStatus(snap.Status)),
			Steps:      snap.Turn,
			Summary:    snap.FinalText,
			Error:      snap.Error,
		}
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return mcp.SubagentStatusResponse{
		SubagentID: rec.ID,
		SessionID:  rec.ParentSID,
		Status:     string(rec.Status),
		Summary:    rec.Summary,
		Error:      rec.Error,
	}
}

func (b *runtimeMCPBackend) SubagentStatus(ctx context.Context, req mcp.SubagentStatusRequest) (mcp.SubagentStatusResponse, error) {
	p, err := requireMCPPrincipal(ctx, false)
	if err != nil {
		return mcp.SubagentStatusResponse{}, err
	}
	if rec, ok := b.lookupOwnedTrackedSubagent(p, req.SubagentID); ok {
		return b.snapshotTrackedSubagent(rec), nil
	}
	list, err := b.rt.ListSessions(ctx, gag.SessionFilter{})
	if err != nil {
		return mcp.SubagentStatusResponse{}, err
	}
	for _, meta := range list {
		if sess, oErr := b.rt.OpenSession(ctx, meta.ID); oErr == nil {
			if sv, ok := sess.Subagent(req.SubagentID); ok {
				return mcp.SubagentStatusResponse{
					SubagentID: sv.ID,
					SessionID:  sv.SessionID,
					Status:     string(sv.Status),
					Steps:      sv.Steps,
					Summary:    sv.Summary,
					Error:      sv.Error,
				}, nil
			}
		}
	}
	return mcp.SubagentStatusResponse{}, spi.ErrNotFound
}

// SubagentGet retrieves a caller-owned subagent by ID with anti-enumeration not-found isolation.
func (b *runtimeMCPBackend) SubagentGet(ctx context.Context, req mcp.SubagentStatusRequest) (mcp.SubagentStatusResponse, error) {
	return b.SubagentStatus(ctx, req)
}

// SubagentList lists all caller-owned tracked and session-attached subagents.
func (b *runtimeMCPBackend) SubagentList(ctx context.Context) ([]mcp.SubagentStatusResponse, error) {
	p, err := requireMCPPrincipal(ctx, false)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	out := make([]mcp.SubagentStatusResponse, 0)

	b.mu.RLock()
	owned := make([]*trackedMCPSubagent, 0, len(b.subagents))
	for _, rec := range b.subagents {
		if rec.OwnerID == p.OwnerID() || p.HasRole(spi.RoleGlobalAdmin) {
			owned = append(owned, rec)
		}
	}
	b.mu.RUnlock()

	for _, rec := range owned {
		seen[rec.ID] = struct{}{}
		out = append(out, b.snapshotTrackedSubagent(rec))
	}

	if list, err := b.rt.ListSessions(ctx, gag.SessionFilter{}); err == nil {
		for _, meta := range list {
			if sess, oErr := b.rt.OpenSession(ctx, meta.ID); oErr == nil {
				for _, sv := range sess.Subagents() {
					if _, dup := seen[sv.ID]; dup {
						continue
					}
					seen[sv.ID] = struct{}{}
					out = append(out, mcp.SubagentStatusResponse{
						SubagentID: sv.ID,
						SessionID:  sv.SessionID,
						Status:     string(sv.Status),
						Steps:      sv.Steps,
						Summary:    sv.Summary,
						Error:      sv.Error,
					})
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].SubagentID < out[j].SubagentID })
	return out, nil
}

func (b *runtimeMCPBackend) SubagentSteer(ctx context.Context, req mcp.SubagentSteerRequest) (mcp.SubagentSteerResponse, error) {
	p, err := requireMCPPrincipal(ctx, true)
	if err != nil {
		return mcp.SubagentSteerResponse{}, err
	}
	if rec, ok := b.lookupOwnedTrackedSubagent(p, req.SubagentID); ok {
		if rec.Run == nil {
			return mcp.SubagentSteerResponse{}, spi.ErrNotFound
		}
		if err := rec.Run.Steer(ctx, req.Instruction); err != nil {
			return mcp.SubagentSteerResponse{}, mapGagErrToMCP(err)
		}
		return mcp.SubagentSteerResponse{
			SubagentID: req.SubagentID,
			Accepted:   true,
			Status:     string(spi.SubagentStatusRunning),
		}, nil
	}

	// Owner-isolated fallback for session-attached subagents.
	list, err := b.rt.ListSessions(ctx, gag.SessionFilter{})
	if err != nil {
		return mcp.SubagentSteerResponse{}, err
	}
	for _, meta := range list {
		if sess, oErr := b.rt.OpenSession(ctx, meta.ID); oErr == nil {
			if sv, ok := sess.Subagent(req.SubagentID); ok {
				if act := sess.ActiveRun(); act != nil {
					if err := act.Steer(ctx, req.Instruction); err != nil {
						return mcp.SubagentSteerResponse{}, mapGagErrToMCP(err)
					}
					return mcp.SubagentSteerResponse{
						SubagentID: req.SubagentID,
						Accepted:   true,
						Status:     string(spi.SubagentStatusRunning),
					}, nil
				}
				if err := sess.FollowUp(ctx, req.Instruction); err != nil {
					return mcp.SubagentSteerResponse{}, mapGagErrToMCP(err)
				}
				return mcp.SubagentSteerResponse{
					SubagentID: req.SubagentID,
					Accepted:   true,
					Status:     string(sv.Status),
				}, nil
			}
		}
	}
	return mcp.SubagentSteerResponse{}, spi.ErrNotFound
}

func (b *runtimeMCPBackend) SubagentCancel(ctx context.Context, req mcp.SubagentCancelRequest) (mcp.SubagentCancelResponse, error) {
	p, err := requireMCPPrincipal(ctx, true)
	if err != nil {
		return mcp.SubagentCancelResponse{}, err
	}
	if rec, ok := b.lookupOwnedTrackedSubagent(p, req.SubagentID); ok {
		if rec.Run != nil {
			rec.Run.Cancel()
		}
		b.mu.Lock()
		rec.Status = spi.SubagentStatusCancelled
		b.mu.Unlock()
		return mcp.SubagentCancelResponse{
			SubagentID:         req.SubagentID,
			Cancelled:          true,
			ResourcesReclaimed: true,
			Status:             string(spi.SubagentStatusCancelled),
		}, nil
	}

	list, err := b.rt.ListSessions(ctx, gag.SessionFilter{})
	if err != nil {
		return mcp.SubagentCancelResponse{}, err
	}
	for _, meta := range list {
		if sess, oErr := b.rt.OpenSession(ctx, meta.ID); oErr == nil {
			if _, ok := sess.Subagent(req.SubagentID); ok {
				if cErr := sess.CancelSubagent(ctx, req.SubagentID); cErr != nil {
					return mcp.SubagentCancelResponse{}, cErr
				}
				return mcp.SubagentCancelResponse{
					SubagentID:         req.SubagentID,
					Cancelled:          true,
					ResourcesReclaimed: true,
					Status:             string(spi.SubagentStatusCancelled),
				}, nil
			}
		}
	}
	return mcp.SubagentCancelResponse{}, spi.ErrNotFound
}

func mapRunStatusToSubagentStatus(st gag.RunStatus) spi.SubagentStatus {
	switch st {
	case gag.RunStatusCompleted:
		return spi.SubagentStatusCompleted
	case gag.RunStatusCancelled:
		return spi.SubagentStatusCancelled
	case gag.RunStatusFailed:
		return spi.SubagentStatusFailed
	default:
		return spi.SubagentStatusRunning
	}
}

func mapGagErrToMCP(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gag.ErrSessionNotFound) || errors.Is(err, gag.ErrRunNotFound) || errors.Is(err, spi.ErrNotFound) {
		return fmt.Errorf("not_found: %w", spi.ErrNotFound)
	}
	return err
}
