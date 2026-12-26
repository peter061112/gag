package roles

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/tools"
)

// WorkspaceRef carries workspace coordinates, WriteLease transfer requests, or an
// isolated WorkspaceDiff transferred during a structured Handoff.
type WorkspaceRef struct {
	WorkspaceDir       string             `json:"workspace_dir,omitempty"`
	WriteLeasePaths    []string           `json:"write_lease_paths,omitempty"`
	TransferWriteLease bool               `json:"transfer_write_lease,omitempty"`
	Diff               *spi.WorkspaceDiff `json:"diff,omitempty"`
}

// HandoffRequest carries structured responsibility transfer data between subagents.
type HandoffRequest struct {
	FromID        string         `json:"from_id"`
	ToRoleOrID    string         `json:"to_role_or_id"`
	TargetRole    string         `json:"target_role,omitempty"`
	SessionID     string         `json:"session_id,omitempty"`
	TeamID        string         `json:"team_id,omitempty"`
	Summary       string         `json:"summary"`
	Artifacts     []ArtifactLink `json:"artifacts,omitempty"`
	WorkspaceRef  *WorkspaceRef  `json:"workspace_ref,omitempty"`
	OpenQuestions []string       `json:"open_questions,omitempty"`
	// Payload holds optional domain-specific structured fields merged with Summary,
	// Artifacts, and OpenQuestions during handoff_schema JSON Schema validation.
	Payload map[string]any `json:"payload,omitempty"`
}

// HandoffEnvelope is the sanitized, schema-validated handoff delivered to the target agent.
type HandoffEnvelope struct {
	HandoffID        string         `json:"handoff_id"`
	FromID           string         `json:"from_id"`
	ToID             string         `json:"to_id"`
	TargetRole       string         `json:"target_role,omitempty"`
	SessionID        string         `json:"session_id,omitempty"`
	TeamID           string         `json:"team_id,omitempty"`
	Summary          string         `json:"summary"`
	Artifacts        []ArtifactLink `json:"artifacts,omitempty"`
	WorkspaceRef     *WorkspaceRef  `json:"workspace_ref,omitempty"`
	OpenQuestions    []string       `json:"open_questions,omitempty"`
	Payload          map[string]any `json:"payload,omitempty"`
	TransferredLease []string       `json:"transferred_lease,omitempty"`
	RedactionsCount  int            `json:"redactions_count,omitempty"`
	CreatedAt        time.Time      `json:"created_at"`
}

// HandoffReceipt is returned by Handoff across both local and remote transports.
type HandoffReceipt struct {
	HandoffID        string          `json:"handoff_id"`
	FromID           string          `json:"from_id"`
	ToID             string          `json:"to_id"`
	SourceFinalState LifecycleState  `json:"source_final_state,omitempty"`
	TargetWoke       bool            `json:"target_woke,omitempty"`
	TransferredLease []string        `json:"transferred_lease,omitempty"`
	RedactionsCount  int             `json:"redactions_count,omitempty"`
	Transport        string          `json:"transport"`
	Envelope         HandoffEnvelope `json:"envelope"`
}

// Handoff performs structured responsibility transfer (FUN-136 §2.4.1):
//  1. Enforces same-session / same-team scope isolation (ERR_MAILBOX_SCOPE_DENIED).
//  2. Validates the handoff payload strictly against the target role's handoff_schema
//     BEFORE mutating source state (ERR_HANDOFF_SCHEMA_INVALID).
//  3. Deep-redacts ALL fields (Summary, OpenQuestions, Artifacts, Payload, WorkspaceRef)
//     through pkg/security/redactor so zero credentials cross role boundaries.
//  4. Atomically transfers held WriteLeases when requested.
//  5. Delivers the sanitized HandoffEnvelope (waking dormant target or forwarding via
//     RemoteBridge) and gracefully transitions the source subagent to dormant or closed.
func (b *MailboxBroker) Handoff(ctx context.Context, req HandoffRequest) (HandoffReceipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return HandoffReceipt{}, err
	}
	if strings.TrimSpace(req.FromID) == "" || strings.TrimSpace(req.ToRoleOrID) == "" {
		return HandoffReceipt{}, fmt.Errorf("%w: from_id and to_role_or_id are required", spi.ErrInvalidArgument)
	}

	// 1. Scope isolation check (fail-closed before any validation or mutation).
	senderScope, targetScope, err := b.verifyScope(ctx, req.FromID, req.ToRoleOrID, req.SessionID, req.TeamID, "handoff")
	if err != nil {
		if b.cfg.Metrics != nil {
			b.cfg.Metrics.IncHandoff("scope_denied")
		}
		return HandoffReceipt{}, err
	}

	// 2. Resolve target role handoff_schema and validate strictly BEFORE mutating source state!
	targetRoleName := strings.TrimSpace(req.TargetRole)
	if targetRoleName == "" {
		targetRoleName = strings.TrimSpace(targetScope.RoleName)
	}
	if targetRoleName == "" {
		targetRoleName = strings.TrimSpace(req.ToRoleOrID)
	}
	if b.cfg.Registry != nil && targetRoleName != "" {
		if roleSpec, rErr := b.cfg.Registry.Get(targetRoleName); rErr == nil && len(roleSpec.HandoffSchema) > 0 {
			if sErr := validateHandoffAgainstSchema(req, roleSpec.HandoffSchema); sErr != nil {
				if b.cfg.Metrics != nil {
					b.cfg.Metrics.IncHandoff("rejected_schema")
				}
				b.cfg.Audit.Record(ctx, "subagent.handoff.schema_rejected", senderScope.SessionID, req.FromID,
					fmt.Sprintf("to=%s role=%s err=%v", req.ToRoleOrID, targetRoleName, sErr), true)
				return HandoffReceipt{}, &CodedError{
					Code:    CodeHandoffSchemaInvalid,
					Message: fmt.Sprintf("handoff to role %q failed handoff_schema validation: %v", targetRoleName, sErr),
					Cause:   sErr,
					Details: map[string]string{
						"from_id":     req.FromID,
						"target_role": targetRoleName,
					},
				}
			}
		}
	}

	// 3. Redact ALL handoff fields via pkg/security/redactor.
	redactions := 0
	cleanSummary, hits := b.redactor.RedactString(req.Summary)
	redactions += hits

	var cleanQuestions []string
	if len(req.OpenQuestions) > 0 {
		cleanQuestions = make([]string, len(req.OpenQuestions))
		for i, q := range req.OpenQuestions {
			cq, h := b.redactor.RedactString(q)
			cleanQuestions[i] = cq
			redactions += h
		}
	}

	cleanArtifacts, artHits := redactArtifactsWithCount(b.redactor, req.Artifacts)
	redactions += artHits

	cleanPayload, payHits := redactAnyMap(b.redactor, req.Payload)
	redactions += payHits

	cleanWS, wsHits := redactWorkspaceRef(b.redactor, req.WorkspaceRef)
	redactions += wsHits

	// Forward transparently over RemoteBridge when target lives on a remote worker node.
	if targetScope.IsRemote() && b.cfg.RemoteBridge != nil {
		sanitizedReq := HandoffRequest{
			FromID:        req.FromID,
			ToRoleOrID:    req.ToRoleOrID,
			TargetRole:    targetRoleName,
			SessionID:     senderScope.SessionID,
			TeamID:        senderScope.TeamID,
			Summary:       cleanSummary,
			Artifacts:     cleanArtifacts,
			WorkspaceRef:  cleanWS,
			OpenQuestions: cleanQuestions,
			Payload:       cleanPayload,
		}
		rec, rErr := b.cfg.RemoteBridge.ForwardHandoffRemote(ctx, sanitizedReq)
		if rErr != nil {
			if b.cfg.Metrics != nil {
				b.cfg.Metrics.IncHandoff("error")
			}
			return HandoffReceipt{}, rErr
		}
		rec.RedactionsCount += redactions
		rec.Envelope.RedactionsCount += redactions
		rec.Transport = "remote_mcp"

		// Gracefully transition local source subagent to dormant or closed after remote handoff ACK.
		if b.cfg.Lifecycle != nil {
			if srcRec, cErr := b.cfg.Lifecycle.CompleteTurn(ctx, req.FromID, "handed off to "+req.ToRoleOrID); cErr == nil {
				rec.SourceFinalState = srcRec.State
			}
		}
		if b.cfg.Metrics != nil {
			b.cfg.Metrics.IncHandoff("ok")
		}
		return rec, nil
	}

	// 4. Atomic WriteLease transfer when requested.
	var transferredLeases []string
	if cleanWS != nil && cleanWS.TransferWriteLease && b.cfg.WriteLeases != nil {
		paths, tErr := b.cfg.WriteLeases.Transfer(req.FromID, req.ToRoleOrID)
		if tErr != nil {
			return HandoffReceipt{}, tErr
		}
		transferredLeases = paths
	}

	handoffID := fmt.Sprintf("hoff-%d", b.msgSeq.Add(1))
	env := HandoffEnvelope{
		HandoffID:        handoffID,
		FromID:           req.FromID,
		ToID:             req.ToRoleOrID,
		TargetRole:       targetRoleName,
		SessionID:        senderScope.SessionID,
		TeamID:           senderScope.TeamID,
		Summary:          cleanSummary,
		Artifacts:        cleanArtifacts,
		WorkspaceRef:     cleanWS,
		OpenQuestions:    cleanQuestions,
		Payload:          cleanPayload,
		TransferredLease: transferredLeases,
		RedactionsCount:  redactions,
		CreatedAt:        b.clock().UTC(),
	}

	b.mu.Lock()
	b.handoffs[req.ToRoleOrID] = append(b.handoffs[req.ToRoleOrID], env)
	b.mu.Unlock()

	// 5. Wake dormant target if applicable, and gracefully transition source to dormant/closed.
	targetWoke := false
	var sourceFinal LifecycleState
	if b.cfg.Lifecycle != nil {
		if tgtRec, gErr := b.cfg.Lifecycle.Get(req.ToRoleOrID); gErr == nil && tgtRec.State == StateDormant {
			if _, rErr := b.cfg.Lifecycle.Resume(ctx, req.ToRoleOrID, "[handoff from "+req.FromID+"] "+cleanSummary); rErr == nil {
				targetWoke = true
			}
		}
		if srcRec, cErr := b.cfg.Lifecycle.CompleteTurn(ctx, req.FromID, "handed off to "+req.ToRoleOrID); cErr == nil {
			sourceFinal = srcRec.State
		}
	}

	if b.cfg.Metrics != nil {
		b.cfg.Metrics.IncHandoff("ok")
	}
	b.cfg.Audit.Record(ctx, "subagent.handoff.completed", senderScope.SessionID, req.FromID,
		fmt.Sprintf("handoff_id=%s from=%s to=%s redactions=%d leases=%d", handoffID, req.FromID, req.ToRoleOrID, redactions, len(transferredLeases)), false)

	return HandoffReceipt{
		HandoffID:        handoffID,
		FromID:           req.FromID,
		ToID:             req.ToRoleOrID,
		SourceFinalState: sourceFinal,
		TargetWoke:       targetWoke,
		TransferredLease: transferredLeases,
		RedactionsCount:  redactions,
		Transport:        "local",
		Envelope:         env,
	}, nil
}

// ReceivedHandoffs returns all handoff envelopes delivered locally to agentID.
func (b *MailboxBroker) ReceivedHandoffs(agentID string) []HandoffEnvelope {
	b.mu.Lock()
	defer b.mu.Unlock()
	list := b.handoffs[agentID]
	if len(list) == 0 {
		return nil
	}
	return slices.Clone(list)
}

func validateHandoffAgainstSchema(req HandoffRequest, schema json.RawMessage) error {
	doc := make(map[string]any)
	for k, v := range req.Payload {
		doc[k] = v
	}
	if _, exists := doc["summary"]; !exists && strings.TrimSpace(req.Summary) != "" {
		doc["summary"] = req.Summary
	}
	if _, exists := doc["artifacts"]; !exists && len(req.Artifacts) > 0 {
		doc["artifacts"] = req.Artifacts
	}
	if _, exists := doc["open_questions"]; !exists && len(req.OpenQuestions) > 0 {
		doc["open_questions"] = req.OpenQuestions
	}
	if _, exists := doc["workspace_ref"]; !exists && req.WorkspaceRef != nil {
		doc["workspace_ref"] = req.WorkspaceRef
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return tools.ValidateArgsAgainstSchema(raw, schema)
}

func redactArtifactsWithCount(red *redactor.Redactor, in []ArtifactLink) ([]ArtifactLink, int) {
	if len(in) == 0 {
		return nil, 0
	}
	out := make([]ArtifactLink, len(in))
	total := 0
	for i, a := range in {
		cp := a
		var h int
		cp.URI, h = red.RedactString(a.URI)
		total += h
		cp.Title, h = red.RedactString(a.Title)
		total += h
		cp.Description, h = red.RedactString(a.Description)
		total += h
		out[i] = cp
	}
	return out, total
}

func redactAnyValue(red *redactor.Redactor, v any) (any, int) {
	switch x := v.(type) {
	case string:
		return red.RedactString(x)
	case []string:
		out := make([]string, len(x))
		total := 0
		for i, item := range x {
			c, h := red.RedactString(item)
			out[i] = c
			total += h
		}
		return out, total
	case []any:
		out := make([]any, len(x))
		total := 0
		for i, item := range x {
			c, h := redactAnyValue(red, item)
			out[i] = c
			total += h
		}
		return out, total
	case map[string]any:
		return redactAnyMap(red, x)
	default:
		return v, 0
	}
}

func redactAnyMap(red *redactor.Redactor, in map[string]any) (map[string]any, int) {
	if len(in) == 0 {
		return nil, 0
	}
	out := make(map[string]any, len(in))
	total := 0
	for k, v := range in {
		cv, h := redactAnyValue(red, v)
		out[k] = cv
		total += h
	}
	return out, total
}

func redactWorkspaceRef(red *redactor.Redactor, ws *WorkspaceRef) (*WorkspaceRef, int) {
	if ws == nil {
		return nil, 0
	}
	cp := *ws
	cp.WriteLeasePaths = slices.Clone(ws.WriteLeasePaths)
	total := 0
	var h int
	cp.WorkspaceDir, h = red.RedactString(ws.WorkspaceDir)
	total += h
	if ws.Diff != nil {
		dCopy := *ws.Diff
		dCopy.UnifiedPatch, h = red.RedactString(ws.Diff.UnifiedPatch)
		total += h
		dCopy.Added = slices.Clone(ws.Diff.Added)
		dCopy.Modified = slices.Clone(ws.Diff.Modified)
		dCopy.Deleted = slices.Clone(ws.Diff.Deleted)
		dCopy.Renamed = slices.Clone(ws.Diff.Renamed)
		cp.Diff = &dCopy
	}
	return &cp, total
}
