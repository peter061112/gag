package spi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/events"
)

func TestPrincipalOwnershipCloneReadOnlyAndContext(t *testing.T) {
	p := Principal{
		Subject:    "alice",
		TenantID:   "acme",
		Roles:      []Role{RoleUser, RoleDomainApprover},
		Scopes:     []string{"sessions:read", "sessions:write"},
		AuthType:   AuthTypeOIDCJWT,
		AppScope:   "console",
		Visibility: VisibilityRestricted,
	}
	if p.OwnerID() != "acme:alice" {
		t.Fatalf("OwnerID() = %q, want acme:alice", p.OwnerID())
	}
	if p.IsReadOnly() {
		t.Fatalf("expected user/domain_approver not read-only")
	}
	if !p.HasRole(RoleUser) || p.HasRole(RoleGlobalAdmin) {
		t.Fatalf("unexpected HasRole behavior")
	}
	if !p.HasScope("sessions:read") || p.HasScope("admin") {
		t.Fatalf("unexpected HasScope behavior")
	}
	if !p.IsRestricted() {
		t.Fatalf("expected VisibilityRestricted to report IsRestricted == true")
	}

	// Clone immutability.
	cp := p.Clone()
	cp.Roles[0] = RoleGlobalAdmin
	cp.Scopes[0] = "mutated"
	if p.Roles[0] != RoleUser || p.Scopes[0] != "sessions:read" {
		t.Fatalf("Principal.Clone did not deep copy slices")
	}

	// Single-tenant and empty subject OwnerID cases.
	if (Principal{Subject: "bob"}).OwnerID() != "bob" {
		t.Fatalf("single-tenant OwnerID mismatch")
	}
	if (Principal{TenantID: "acme"}).OwnerID() != "" {
		t.Fatalf("empty subject should have empty OwnerID")
	}

	// Read-only enforcement for global_readonly role, shared_token role, and shared_token auth type.
	roCases := []Principal{
		{Subject: "ro1", Roles: []Role{RoleGlobalReadOnly}, AuthType: AuthTypeCookie},
		{Subject: "ro2", Roles: []Role{RoleSharedToken}, AuthType: AuthTypePAT},
		{Subject: "ro3", Roles: []Role{RoleUser}, AuthType: AuthTypeSharedToken},
	}
	for i, tc := range roCases {
		if !tc.IsReadOnly() {
			t.Fatalf("case %d expected IsReadOnly == true", i)
		}
	}

	// Context propagation + defensive clone on read/write.
	if _, ok := PrincipalFromContext(nil); ok {
		t.Fatalf("nil context should not yield Principal")
	}
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Fatalf("empty context should not yield Principal")
	}
	ctx := ContextWithPrincipal(nil, p)
	got, ok := PrincipalFromContext(ctx)
	if !ok || got.OwnerID() != "acme:alice" {
		t.Fatalf("PrincipalFromContext mismatch: %+v %v", got, ok)
	}
	got.Roles[0] = RoleGlobalAdmin
	gotAgain, _ := PrincipalFromContext(ctx)
	if gotAgain.Roles[0] != RoleUser {
		t.Fatalf("mutating returned Principal mutated context value")
	}

	rk := RunKey{OwnerID: "acme:alice", SessionID: "s1"}
	if !rk.Valid() || rk.String() != "acme:alice/s1" {
		t.Fatalf("unexpected RunKey: %+v", rk)
	}
	if (RunKey{OwnerID: "acme:alice"}).Valid() {
		t.Fatalf("RunKey with empty session must be invalid")
	}
}

func TestEffortAndPermissionModeParsing(t *testing.T) {
	expectedLevels := []EffortLevel{
		EffortNone, EffortLow, EffortMedium, EffortHigh, EffortXHigh, EffortMax, EffortUltra,
	}
	for _, lv := range expectedLevels {
		if !lv.Valid() {
			t.Fatalf("expected %q valid", lv)
		}
		got, ultra, err := ParseEffort(string(lv))
		if err != nil || got != lv || ultra {
			t.Fatalf("ParseEffort(%q) = (%q, %v, %v)", lv, got, ultra, err)
		}
		lim := lv.Limits(false)
		if lim.MaxTurns <= 0 || lim.MaxToolCalls <= 0 || lim.ToolConcurrency <= 0 || lim.SubagentPool <= 0 {
			t.Fatalf("invalid limits for %q: %+v", lv, lim)
		}
	}

	// +ultra concurrency expansion on high/xhigh/max preserves base effort.
	for _, tc := range []struct {
		raw      string
		want     EffortLevel
		wantPool int
		wantTool int
		wantTurn int
	}{
		{"high+ultra", EffortHigh, 8, 6, 320},
		{"XHIGH+ULTRA", EffortXHigh, 8, 6, 360},
		{" max+ultra ", EffortMax, 8, 6, 400},
		{"ultra+ultra", EffortUltra, 8, 8, 500},
		{"low+ultra", EffortLow, 2, 3, 100},
	} {
		lv, ultra, err := ParseEffort(tc.raw)
		if err != nil || lv != tc.want || !ultra {
			t.Fatalf("ParseEffort(%q) = (%q, %v, %v), want (%q, true, nil)", tc.raw, lv, ultra, err, tc.want)
		}
		lim := lv.Limits(ultra)
		if lim.SubagentPool != tc.wantPool || lim.ToolConcurrency != tc.wantTool || lim.MaxTurns != tc.wantTurn {
			t.Fatalf("Limits(%q) = %+v", tc.raw, lim)
		}
	}

	if EffortLevel("bogus").Limits(false).MaxTurns != 0 {
		t.Fatalf("unknown effort limits should be zero")
	}
	for _, bad := range []string{"", "   ", "turbo", "+ultra", "high+fast"} {
		if _, _, err := ParseEffort(bad); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ParseEffort(%q) = %v, want ErrInvalidArgument", bad, err)
		}
	}

	// Permission modes + bypassPermissions + ACP aliases.
	modeCases := []struct {
		raw  string
		want PermissionMode
	}{
		{"read-only", PermissionReadOnly},
		{"readonly", PermissionReadOnly},
		{"ask", PermissionReadOnly},
		{"plan", PermissionPlan},
		{"architect", PermissionPlan},
		{"workspace-write", PermissionWorkspaceWrite},
		{"code", PermissionWorkspaceWrite},
		{"auto", PermissionAuto},
		{"danger-full-access", PermissionDangerFullAccess},
		{"bypassPermissions", PermissionDangerFullAccess},
		{"bypass-permissions", PermissionDangerFullAccess},
	}
	for _, tc := range modeCases {
		got, err := ParsePermissionMode(tc.raw)
		if err != nil || got != tc.want || !got.Valid() {
			t.Fatalf("ParsePermissionMode(%q) = (%q, %v), want %q", tc.raw, got, err, tc.want)
		}
	}
	if PermissionMode("root").Valid() {
		t.Fatalf("invalid permission mode reported valid")
	}
	if _, err := ParsePermissionMode("unknown"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for unknown mode, got %v", err)
	}

	// NetworkPolicy validation.
	for _, np := range []NetworkPolicy{NetworkPolicyNone, NetworkPolicyAllowlistProxy, NetworkPolicyHost} {
		if !np.Valid() {
			t.Fatalf("expected %q valid", np)
		}
	}
	if NetworkPolicy("open").Valid() {
		t.Fatalf("unexpected valid NetworkPolicy")
	}
}

func TestSubagentIsolationAndMemDispatcher(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want SubagentIsolation
	}{
		{"lightweight", IsolationLightweight},
		{"goroutine", IsolationLightweight},
		{"isolated", IsolationIsolated},
		{"process", IsolationIsolated},
		{"remote", IsolationRemote},
	} {
		got, err := ParseSubagentIsolation(tc.raw)
		if err != nil || got != tc.want || !got.Valid() {
			t.Fatalf("ParseSubagentIsolation(%q) = (%q, %v), want %q", tc.raw, got, err, tc.want)
		}
	}
	if SubagentIsolation("vm").Valid() {
		t.Fatalf("expected invalid isolation")
	}
	if _, err := ParseSubagentIsolation("vm"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument, got %v", err)
	}

	// Default stub dispatcher.
	var disp SubagentDispatcher = NewMemSubagentDispatcher(nil)
	h, err := disp.Dispatch(context.Background(), SubagentRequest{
		SessionID: "s1",
		Prompt:    "scan repo",
		Isolation: SubagentIsolation("goroutine"),
	})
	if err != nil {
		t.Fatalf("Dispatch failed: %v", err)
	}
	if h.Isolation != IsolationLightweight {
		t.Fatalf("expected goroutine alias normalized to lightweight, got %q", h.Isolation)
	}
	res, err := disp.Wait(context.Background(), h.ID)
	if err != nil || res.Status != SubagentStatusCompleted {
		t.Fatalf("Wait = (%+v, %v)", res, err)
	}
	st, err := disp.Status(context.Background(), h.ID)
	if err != nil || st.Status != SubagentStatusCompleted || st.Result == nil {
		t.Fatalf("Status = (%+v, %v)", st, err)
	}
	list, err := disp.List(context.Background(), "s1")
	if err != nil || len(list) != 1 {
		t.Fatalf("List = (%d, %v)", len(list), err)
	}

	// Duplicate ID rejected with ErrConflict; invalid isolation rejected.
	if _, err := disp.Dispatch(context.Background(), SubagentRequest{ID: h.ID, SessionID: "s1"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate ID, got %v", err)
	}
	if _, err := disp.Dispatch(context.Background(), SubagentRequest{SessionID: "s1", Isolation: "bad"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument, got %v", err)
	}
	if _, err := disp.Status(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := disp.Wait(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := disp.Cancel(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Custom handler: panic recovery, explicit error, and cancellation.
	blockCh := make(chan struct{})
	customDisp := NewMemSubagentDispatcher(func(ctx context.Context, req SubagentRequest) (SubagentResult, error) {
		switch req.Name {
		case "panic":
			panic("boom")
		case "fail":
			return SubagentResult{}, errors.New("handler failure")
		case "block":
			select {
			case <-ctx.Done():
				return SubagentResult{}, ctx.Err()
			case <-blockCh:
				return SubagentResult{Summary: "done"}, nil
			}
		default:
			return SubagentResult{Summary: "ok"}, nil
		}
	})

	hp, _ := customDisp.Dispatch(context.Background(), SubagentRequest{SessionID: "s2", Name: "panic"})
	rp, _ := customDisp.Wait(context.Background(), hp.ID)
	if rp.Status != SubagentStatusFailed || rp.Error == "" {
		t.Fatalf("expected recovered panic failure, got %+v", rp)
	}

	hf, _ := customDisp.Dispatch(context.Background(), SubagentRequest{SessionID: "s2", Name: "fail"})
	rf, _ := customDisp.Wait(context.Background(), hf.ID)
	if rf.Status != SubagentStatusFailed || rf.Error != "handler failure" {
		t.Fatalf("expected handler failure, got %+v", rf)
	}

	hb, _ := customDisp.Dispatch(context.Background(), SubagentRequest{SessionID: "s2", Name: "block", Timeout: 5 * time.Second})
	// Test Wait context cancel before subagent completes.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer shortCancel()
	if _, err := customDisp.Wait(shortCtx, hb.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded waiting for blocked subagent, got %v", err)
	}
	if err := customDisp.Cancel(context.Background(), hb.ID); err != nil {
		t.Fatalf("Cancel failed: %v", err)
	}
	rb, _ := customDisp.Wait(context.Background(), hb.ID)
	if rb.Status != SubagentStatusCancelled {
		t.Fatalf("expected cancelled status, got %+v", rb)
	}

	// Cancelled ctx rejected on Dispatch/Status/List/Cancel.
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if _, err := customDisp.Dispatch(cctx, SubagentRequest{SessionID: "s2"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := customDisp.Status(cctx, hp.ID); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := customDisp.List(cctx, "s2"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if err := customDisp.Cancel(cctx, hp.ID); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestMemStoreOptimisticLockMetadataDecouplingIsolationAndNoZombie(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	var store Store = NewMemStoreWithClock(clock)
	ctx := context.Background()

	// Create session and verify validation & conflict on cross-owner same ID.
	if _, err := store.CreateSession(ctx, SessionRecord{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument, got %v", err)
	}
	sess, err := store.CreateSession(ctx, SessionRecord{
		ID:      "sess-1",
		OwnerID: "tenantA:alice",
		Title:   "Initial Investigation",
	})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if sess.ContentRev != 1 || sess.Visibility != VisibilityDefault {
		t.Fatalf("unexpected initial session: %+v", sess)
	}
	if _, err := store.CreateSession(ctx, SessionRecord{ID: "sess-1", OwnerID: "tenantB:bob"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-owner same ID CreateSession should return ErrConflict, got %v", err)
	}

	// Cross-tenant anti-enumeration ErrNotFound across all read/write methods.
	if _, err := store.GetSession(ctx, "tenantB:bob", "sess-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := store.PatchMetadata(ctx, "tenantB:bob", "sess-1", MetadataPatch{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := store.SoftDeleteSession(ctx, "tenantB:bob", "sess-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := store.AppendMessage(ctx, "tenantB:bob", "sess-1", 1, MessageRecord{ID: "m1"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := store.ListMessages(ctx, "tenantB:bob", "sess-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := store.NextEventSeq(ctx, "tenantB:bob", "sess-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Decoupled metadata updates: all 6 fields must NOT increment ContentRev (FUN-139 G-04).
	pinned := true
	archived := true
	sortOrder := int64(42)
	isPublic := true
	taxonomy := []string{"backend", "storage"}
	intent := "debugging"
	title := "Renamed Session"
	restricted := VisibilityRestricted

	updated, err := store.PatchMetadata(ctx, "tenantA:alice", "sess-1", MetadataPatch{
		Title:      &title,
		Pinned:     &pinned,
		Archived:   &archived,
		SortOrder:  &sortOrder,
		IsPublic:   &isPublic,
		Taxonomy:   &taxonomy,
		Intent:     &intent,
		Visibility: &restricted,
	})
	if err != nil {
		t.Fatalf("PatchMetadata failed: %v", err)
	}
	if updated.ContentRev != 1 {
		t.Fatalf("metadata patch unexpectedly changed ContentRev from 1 to %d", updated.ContentRev)
	}
	if !updated.Pinned || !updated.Archived || updated.SortOrder != 42 || !updated.IsPublic || updated.Intent != "debugging" || len(updated.Taxonomy) != 2 || updated.Visibility != VisibilityRestricted {
		t.Fatalf("metadata patch did not apply cleanly: %+v", updated)
	}

	// VisibilityRestricted is monotonic (cannot downgrade).
	defVis := VisibilityDefault
	if _, err := store.PatchMetadata(ctx, "tenantA:alice", "sess-1", MetadataPatch{Visibility: &defVis}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict downgrading VisibilityRestricted, got %v", err)
	}

	// In-flight streaming commit using original content_rev=1 succeeds even after all 6 metadata patches!
	afterMsg1, err := store.AppendMessage(ctx, "tenantA:alice", "sess-1", 1, MessageRecord{
		ID:      "m1",
		Role:    "user",
		Content: "Explain ErrLeaseLost behavior",
		Payload: json.RawMessage(`{"k":"v"}`),
	})
	if err != nil {
		t.Fatalf("AppendMessage with matching rev=1 failed: %v", err)
	}
	if afterMsg1.ContentRev != 2 || afterMsg1.HeadEntryID != "m1" || !afterMsg1.Pinned {
		t.Fatalf("unexpected state after AppendMessage: %+v", afterMsg1)
	}

	// Stale expectedRev fails with ErrContentRevConflict.
	if _, err := store.AppendMessage(ctx, "tenantA:alice", "sess-1", 1, MessageRecord{ID: "m2", Role: "assistant"}); !errors.Is(err, ErrContentRevConflict) {
		t.Fatalf("expected ErrContentRevConflict, got %v", err)
	}
	// Duplicate message ID fails with ErrConflict.
	if _, err := store.AppendMessage(ctx, "tenantA:alice", "sess-1", 2, MessageRecord{ID: "m1", Role: "assistant"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate message ID, got %v", err)
	}
	// Append second message and test SwitchHead.
	afterMsg2, err := store.AppendMessage(ctx, "tenantA:alice", "sess-1", 2, MessageRecord{ID: "m2", ParentID: "m1", Role: "assistant", Content: "Done", Tainted: true})
	if err != nil || afterMsg2.ContentRev != 3 || !afterMsg2.Tainted {
		t.Fatalf("AppendMessage m2 failed: %+v %v", afterMsg2, err)
	}
	if _, err := store.SwitchHead(ctx, "tenantA:alice", "sess-1", 3, "missing"); !errors.Is(err, ErrDAGNodeNotFound) {
		t.Fatalf("expected ErrDAGNodeNotFound, got %v", err)
	}
	if _, err := store.SwitchHead(ctx, "tenantA:alice", "sess-1", 2, "m1"); !errors.Is(err, ErrContentRevConflict) {
		t.Fatalf("expected ErrContentRevConflict, got %v", err)
	}
	switched, err := store.SwitchHead(ctx, "tenantA:alice", "sess-1", 3, "m1")
	if err != nil || switched.HeadEntryID != "m1" || switched.ContentRev != 4 {
		t.Fatalf("SwitchHead failed: %+v %v", switched, err)
	}

	msgs, err := store.ListMessages(ctx, "tenantA:alice", "sess-1")
	if err != nil || len(msgs) != 2 {
		t.Fatalf("ListMessages = (%d, %v)", len(msgs), err)
	}

	// Monotonic event_seq.
	for want := uint64(1); want <= 5; want++ {
		seq, err := store.NextEventSeq(ctx, "tenantA:alice", "sess-1")
		if err != nil || seq != want {
			t.Fatalf("NextEventSeq = (%d, %v), want %d", seq, err, want)
		}
	}

	// Search & ListSessions filtering.
	found, err := store.Search(ctx, "tenantA:alice", "errleaselost", 10)
	if err != nil || len(found) != 1 || found[0].ID != "sess-1" {
		t.Fatalf("Search failed: %+v %v", found, err)
	}
	if empty, _ := store.Search(ctx, "tenantA:alice", "   ", 10); len(empty) != 0 {
		t.Fatalf("empty query should return empty slice")
	}
	listed, err := store.ListSessions(ctx, "tenantA:alice", SessionListFilter{
		Pinned:   &pinned,
		Archived: &archived,
		IsPublic: &isPublic,
		Taxonomy: "storage",
		Intent:   "debugging",
		Query:    "renamed",
		Limit:    5,
	})
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListSessions filter failed: %+v %v", listed, err)
	}

	// Checkpoints with owner isolation.
	cp := RunCheckpoint{
		RunID:                "run-1",
		SessionID:            "sess-1",
		OwnerID:              "tenantA:alice",
		CheckpointSeq:        2,
		LeafEntryID:          "m2",
		CompletedToolCallIDs: []string{"tc1"},
		ContentRev:           4,
		Snapshot: &events.SnapshotPayload{
			Reason:             events.SnapshotReasonInitial,
			SessionID:          "sess-1",
			Tasks:              []events.TaskItem{{ID: "t1", Title: "x", Status: "done"}},
			Subagents:          []events.SubagentUpdatePayload{{SubagentID: "s1", Isolation: "lightweight", Status: "completed"}},
			Artifacts:          []events.ArtifactUpsertPayload{{ID: "a1", Kind: "patch"}},
			ActiveCapabilities: []string{"code"},
			Usage:              &events.UsageUpdatePayload{Used: 10, Limit: 100},
			State:              json.RawMessage(`{"ok":true}`),
		},
	}
	if err := store.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatalf("SaveCheckpoint failed: %v", err)
	}
	loadedCP, err := store.LoadCheckpoint(ctx, "tenantA:alice", "run-1")
	if err != nil || loadedCP.LeafEntryID != "m2" || len(loadedCP.CompletedToolCallIDs) != 1 {
		t.Fatalf("LoadCheckpoint mismatch: %+v %v", loadedCP, err)
	}
	if _, err := store.LoadCheckpoint(ctx, "tenantB:bob", "run-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner LoadCheckpoint should return ErrNotFound, got %v", err)
	}
	if err := store.SaveCheckpoint(ctx, RunCheckpoint{RunID: "run-1", SessionID: "sess-1", OwnerID: "tenantB:bob"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner overwrite SaveCheckpoint should fail with ErrNotFound, got %v", err)
	}
	cps, err := store.ListSessionCheckpoints(ctx, "tenantA:alice", "sess-1")
	if err != nil || len(cps) != 1 {
		t.Fatalf("ListSessionCheckpoints failed: %+v %v", cps, err)
	}

	// Soft delete -> immediate invisibility AND no-zombie resurrection on AppendMessage/SwitchHead/NextEventSeq.
	if err := store.SoftDeleteSession(ctx, "tenantA:alice", "sess-1"); err != nil {
		t.Fatalf("SoftDeleteSession failed: %v", err)
	}
	if _, err := store.GetSession(ctx, "tenantA:alice", "sess-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("soft-deleted GetSession should return ErrNotFound, got %v", err)
	}
	if _, err := store.AppendMessage(ctx, "tenantA:alice", "sess-1", 4, MessageRecord{ID: "m3", Role: "assistant"}); !errors.Is(err, ErrSessionDeleted) {
		t.Fatalf("soft-deleted AppendMessage must return ErrSessionDeleted (no-zombie), got %v", err)
	}
	if _, err := store.SwitchHead(ctx, "tenantA:alice", "sess-1", 4, "m1"); !errors.Is(err, ErrSessionDeleted) {
		t.Fatalf("soft-deleted SwitchHead must return ErrSessionDeleted, got %v", err)
	}
	if _, err := store.NextEventSeq(ctx, "tenantA:alice", "sess-1"); !errors.Is(err, ErrSessionDeleted) {
		t.Fatalf("soft-deleted NextEventSeq must return ErrSessionDeleted, got %v", err)
	}
}

func TestMemStoreAutoArchivePinnedExemptAndDryRun(t *testing.T) {
	base := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	store := NewMemStoreWithClock(func() time.Time { return base })
	ctx := context.Background()

	// Create 12 active sessions: 2 old pinned + 10 unpinned with varying age.
	for i := 0; i < 2; i++ {
		_, err := store.CreateSession(ctx, SessionRecord{
			ID:           fmt.Sprintf("pinned-%d", i),
			OwnerID:      "u1",
			Title:        "Pinned",
			Pinned:       true,
			LastActiveAt: base.AddDate(0, 0, -60),
		})
		if err != nil {
			t.Fatalf("CreateSession pinned failed: %v", err)
		}
	}
	for i := 0; i < 10; i++ {
		_, err := store.CreateSession(ctx, SessionRecord{
			ID:           fmt.Sprintf("active-%02d", i),
			OwnerID:      "u1",
			Title:        "Active",
			LastActiveAt: base.AddDate(0, 0, -(40 - i*3)),
		})
		if err != nil {
			t.Fatalf("CreateSession active failed: %v", err)
		}
	}

	opts := AutoArchiveOpts{
		MaxActiveCount: 6,
		InactiveDays:   30,
		DryRun:         true,
		Now:            base,
	}
	dryRes, err := store.RunAutoArchive(ctx, "u1", opts)
	if err != nil {
		t.Fatalf("dry-run RunAutoArchive failed: %v", err)
	}
	if !dryRes.DryRun || dryRes.Count != 6 {
		t.Fatalf("expected dry-run to select 6 sessions (12 -> 6 active), got %+v", dryRes)
	}
	// Verify zero writes during dry-run.
	notArchived := false
	stillActive, _ := store.ListSessions(ctx, "u1", SessionListFilter{Archived: &notArchived})
	if len(stillActive) != 12 {
		t.Fatalf("dry-run modified store: active=%d", len(stillActive))
	}

	// Execute real archive.
	opts.DryRun = false
	realRes, err := store.RunAutoArchive(ctx, "u1", opts)
	if err != nil {
		t.Fatalf("RunAutoArchive failed: %v", err)
	}
	if realRes.Count != dryRes.Count {
		t.Fatalf("dry-run count %d != real count %d", dryRes.Count, realRes.Count)
	}
	// Both pinned sessions MUST remain unarchived despite being 60 days inactive.
	for i := 0; i < 2; i++ {
		rec, err := store.GetSession(ctx, "u1", fmt.Sprintf("pinned-%d", i))
		if err != nil || rec.Archived {
			t.Fatalf("pinned session %d was archived: %+v %v", i, rec, err)
		}
	}
	remaining, _ := store.ListSessions(ctx, "u1", SessionListFilter{Archived: &notArchived})
	if len(remaining) != 6 {
		t.Fatalf("expected 6 remaining active sessions (2 pinned + 4 newest unpinned), got %d", len(remaining))
	}
}

func TestMemCoordinatorAtomicLeasesQuotasTTLFenceAndRace(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	coord := NewMemCoordinatorWithClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	ctx := context.Background()

	// Invalid request rejected.
	if _, err := coord.AcquireLease(ctx, LeaseRequest{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument, got %v", err)
	}

	// Acquire lease on (u1, s1).
	tok1, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID:   "u1",
		SessionID: "s1",
		RunID:     "r1",
		NodeID:    "pod-a",
		TTL:       30 * time.Second,
		Limits:    LeaseLimits{MaxUserConcurrent: 2, HourlyRuns: 3, DailyRuns: 4},
	})
	if err != nil {
		t.Fatalf("AcquireLease failed: %v", err)
	}

	// Single-session mutex rejects concurrent lease on same (u1, s1).
	if _, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID: "u1", SessionID: "s1", RunID: "r2", NodeID: "pod-b",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate session lease, got %v", err)
	}

	// Different user with identical session_id="s1" succeeds (RunKey isolation!).
	tokOther, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID: "u2", SessionID: "s1", RunID: "r-other", NodeID: "pod-b",
	})
	if err != nil {
		t.Fatalf("different owner same session_id should succeed, got %v", err)
	}
	_ = coord.ReleaseLease(ctx, tokOther)

	// User concurrent limit (2): second session succeeds, third rejected with ErrQuotaExceeded.
	tok2, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID: "u1", SessionID: "s2", RunID: "r2", NodeID: "pod-a",
		Limits: LeaseLimits{MaxUserConcurrent: 2, HourlyRuns: 3, DailyRuns: 4},
	})
	if err != nil {
		t.Fatalf("second concurrent lease failed: %v", err)
	}
	if _, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID: "u1", SessionID: "s3", RunID: "r3", NodeID: "pod-a",
		Limits: LeaseLimits{MaxUserConcurrent: 2, HourlyRuns: 3, DailyRuns: 4},
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded for MaxUserConcurrent, got %v", err)
	}

	// Renew at TTL/2 keeps lease alive past original expiry.
	advance(15 * time.Second)
	if err := coord.RenewLease(ctx, tok1); err != nil {
		t.Fatalf("RenewLease failed: %v", err)
	}
	advance(20 * time.Second) // now = +35s: tok1 valid until +45s, tok2 expired at +30s
	if err := coord.VerifyLease(ctx, tok1); err != nil {
		t.Fatalf("renewed tok1 should still be valid, got %v", err)
	}
	if err := coord.VerifyLease(ctx, tok2); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expired tok2 should fail with ErrLeaseLost, got %v", err)
	}

	// Tampered fence token rejected with ErrLeaseLost.
	tampered := tok1
	tampered.FenceToken++
	if err := coord.VerifyLease(ctx, tampered); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("tampered fence token must fail VerifyLease, got %v", err)
	}
	if err := coord.RenewLease(ctx, tampered); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("tampered fence token must fail RenewLease, got %v", err)
	}
	if err := coord.ReleaseLease(ctx, tampered); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("tampered fence token must not release active lease, got %v", err)
	}

	// Explicit Stop -> ReleaseLease immediately frees session for fast resend on another pod!
	if err := coord.ReleaseLease(ctx, tok1); err != nil {
		t.Fatalf("ReleaseLease failed: %v", err)
	}
	if coord.ActiveCount("u1") != 0 {
		t.Fatalf("expected 0 active leases for u1, got %d", coord.ActiveCount("u1"))
	}

	// Rolling hourly quota (3): already 2 admissions in last hour, 3rd succeeds, 4th rejected.
	tok3, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID: "u1", SessionID: "s1", RunID: "r3", NodeID: "pod-b",
		Limits: LeaseLimits{MaxUserConcurrent: 2, HourlyRuns: 3, DailyRuns: 4},
	})
	if err != nil {
		t.Fatalf("3rd hourly lease should succeed, got %v", err)
	}
	_ = coord.ReleaseLease(ctx, tok3)

	if _, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID: "u1", SessionID: "s1", RunID: "r4", NodeID: "pod-b",
		Limits: LeaseLimits{MaxUserConcurrent: 2, HourlyRuns: 3, DailyRuns: 4},
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected hourly ErrQuotaExceeded, got %v", err)
	}

	// Advance 61 minutes: hourly window resets, daily quota (4) allows 1 more then rejects 5th.
	advance(61 * time.Minute)
	tok4, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID: "u1", SessionID: "s1", RunID: "r4", NodeID: "pod-b",
		Limits: LeaseLimits{MaxUserConcurrent: 2, HourlyRuns: 3, DailyRuns: 4},
	})
	if err != nil {
		t.Fatalf("4th daily lease after hourly reset failed: %v", err)
	}
	_ = coord.ReleaseLease(ctx, tok4)

	if _, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID: "u1", SessionID: "s1", RunID: "r5", NodeID: "pod-b",
		Limits: LeaseLimits{MaxUserConcurrent: 2, HourlyRuns: 3, DailyRuns: 4},
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected daily ErrQuotaExceeded, got %v", err)
	}

	// Advance 25 hours: daily window resets completely.
	advance(25 * time.Hour)
	tok5, err := coord.AcquireLease(ctx, LeaseRequest{
		OwnerID: "u1", SessionID: "s1", RunID: "r5", NodeID: "pod-b",
		Limits: LeaseLimits{MaxUserConcurrent: 2, HourlyRuns: 3, DailyRuns: 4},
	})
	if err != nil {
		t.Fatalf("lease after 24h reset failed: %v", err)
	}
	_ = coord.ReleaseLease(ctx, tok5)
	// Idempotent release of already released lease returns nil.
	if err := coord.ReleaseLease(ctx, tok5); err != nil {
		t.Fatalf("idempotent release returned error: %v", err)
	}

	// Concurrent race contention: only 1 of 16 goroutines wins single-session lease.
	var wg sync.WaitGroup
	var wins int
	var winMu sync.Mutex
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tok, err := coord.AcquireLease(ctx, LeaseRequest{
				OwnerID:   "race-owner",
				SessionID: "race-session",
				RunID:     fmt.Sprintf("run-%d", id),
				NodeID:    fmt.Sprintf("pod-%d", id),
			})
			if err == nil {
				winMu.Lock()
				wins++
				winMu.Unlock()
				_ = coord.VerifyLease(ctx, tok)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected exactly 1 winner under concurrent AcquireLease, got %d", wins)
	}
}

func TestMemQuotaLedger(t *testing.T) {
	ledger := NewMemQuotaLedger()
	var _ QuotaLedger = ledger

	scope := QuotaScope{TenantID: "t1", OwnerID: "t1:u1", SessionID: "s1", RunID: "r1"}
	ledger.SetLimits(scope, QuotaLimits{
		MaxTokens:          1000,
		MaxCostUSD:         1.0,
		MaxSlots:           2,
		SoftThresholdRatio: 0.80,
	})

	ctx := context.Background()
	res1, err := ledger.CheckAndReserve(ctx, scope, QuotaReserveRequest{
		EstimatedTokens:  500,
		EstimatedCostUSD: 0.50,
		Slots:            1,
	})
	if err != nil || res1.SoftWarning {
		t.Fatalf("unexpected res1: %+v %v", res1, err)
	}
	if err := ledger.Commit(ctx, scope, QuotaCommit{
		ReservationID: res1.ID,
		InputTokens:   600,
		OutputTokens:  250,
		CostUSD:       0.85,
		CostKnown:     true,
		Estimated:     true,
		ReleaseSlots:  1,
	}); err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	snap, err := ledger.Snapshot(ctx, scope)
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}
	if snap.UsedTokens != 850 || !snap.SoftThresholdHit || !snap.CostKnown || !snap.Estimated || snap.ActiveSlots != 0 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Exceeding token limit fails with ErrQuotaExceeded.
	if _, err := ledger.CheckAndReserve(ctx, scope, QuotaReserveRequest{EstimatedTokens: 200}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected token ErrQuotaExceeded, got %v", err)
	}
	// Exceeding cost limit fails with ErrQuotaExceeded.
	if _, err := ledger.CheckAndReserve(ctx, scope, QuotaReserveRequest{EstimatedCostUSD: 0.25}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected cost ErrQuotaExceeded, got %v", err)
	}
	// Exceeding slot limit fails with ErrQuotaExceeded.
	if _, err := ledger.CheckAndReserve(ctx, scope, QuotaReserveRequest{Slots: 3}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected slot ErrQuotaExceeded, got %v", err)
	}

	// Unknown cost commit flips CostKnown to false.
	if err := ledger.Commit(ctx, scope, QuotaCommit{InputTokens: 10, CostKnown: false, ReleaseSlots: 5}); err != nil {
		t.Fatalf("Commit unknown cost failed: %v", err)
	}
	snap2, _ := ledger.Snapshot(ctx, scope)
	if snap2.CostKnown || snap2.ActiveSlots != 0 {
		t.Fatalf("expected CostKnown=false and ActiveSlots clamped to 0, got %+v", snap2)
	}
}

func TestMemImplementationsEdgeAndContextPaths(t *testing.T) {
	cctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Default constructors.
	ms := NewMemStore()
	mc := NewMemCoordinator()
	ml := NewMemQuotaLedger()
	md := NewMemSubagentDispatcher(nil)

	// Cancelled contexts across MemStore methods.
	if _, err := ms.CreateSession(cctx, SessionRecord{ID: "s", OwnerID: "u"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("CreateSession expected canceled, got %v", err)
	}
	if _, err := ms.GetSession(cctx, "u", "s"); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetSession expected canceled, got %v", err)
	}
	if _, err := ms.ListSessions(cctx, "u", SessionListFilter{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListSessions expected canceled, got %v", err)
	}
	if _, err := ms.PatchMetadata(cctx, "u", "s", MetadataPatch{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PatchMetadata expected canceled, got %v", err)
	}
	if err := ms.SoftDeleteSession(cctx, "u", "s"); !errors.Is(err, context.Canceled) {
		t.Fatalf("SoftDeleteSession expected canceled, got %v", err)
	}
	if _, err := ms.AppendMessage(cctx, "u", "s", 1, MessageRecord{ID: "m"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("AppendMessage expected canceled, got %v", err)
	}
	if _, err := ms.ListMessages(cctx, "u", "s"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListMessages expected canceled, got %v", err)
	}
	if _, err := ms.SwitchHead(cctx, "u", "s", 1, "m"); !errors.Is(err, context.Canceled) {
		t.Fatalf("SwitchHead expected canceled, got %v", err)
	}
	if _, err := ms.NextEventSeq(cctx, "u", "s"); !errors.Is(err, context.Canceled) {
		t.Fatalf("NextEventSeq expected canceled, got %v", err)
	}
	if err := ms.SaveCheckpoint(cctx, RunCheckpoint{RunID: "r", SessionID: "s", OwnerID: "u"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SaveCheckpoint expected canceled, got %v", err)
	}
	if _, err := ms.LoadCheckpoint(cctx, "u", "r"); !errors.Is(err, context.Canceled) {
		t.Fatalf("LoadCheckpoint expected canceled, got %v", err)
	}
	if _, err := ms.ListSessionCheckpoints(cctx, "u", "s"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListSessionCheckpoints expected canceled, got %v", err)
	}
	if _, err := ms.Search(cctx, "u", "q", 5); !errors.Is(err, context.Canceled) {
		t.Fatalf("Search expected canceled, got %v", err)
	}
	if _, err := ms.RunAutoArchive(cctx, "u", AutoArchiveOpts{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunAutoArchive expected canceled, got %v", err)
	}

	// MemStore sorting, pagination, Search limit, SaveCheckpoint validation & multiple checkpoints.
	ctx := context.Background()
	t0 := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	_, _ = ms.CreateSession(ctx, SessionRecord{ID: "s-a", OwnerID: "u1", Title: "Alpha match", Pinned: true, SortOrder: 2, CreatedAt: t0, UpdatedAt: t0})
	_, _ = ms.CreateSession(ctx, SessionRecord{ID: "s-b", OwnerID: "u1", Title: "Beta match", Pinned: false, SortOrder: 1, CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second)})
	_, _ = ms.CreateSession(ctx, SessionRecord{ID: "s-c", OwnerID: "u1", Title: "Gamma match", Pinned: false, SortOrder: 1, CreatedAt: t0, UpdatedAt: t0})
	_, _ = ms.CreateSession(ctx, SessionRecord{ID: "s-d", OwnerID: "u1", Title: "Delta match", Pinned: false, SortOrder: 3, CreatedAt: t0, UpdatedAt: t0})
	_, _ = ms.CreateSession(ctx, SessionRecord{ID: "s-other", OwnerID: "u2", Title: "Alpha match"})

	all, _ := ms.ListSessions(ctx, "u1", SessionListFilter{})
	if len(all) != 4 || all[0].ID != "s-a" || all[1].ID != "s-b" {
		t.Fatalf("unexpected ListSessions ordering: %+v", all)
	}
	paged, _ := ms.ListSessions(ctx, "u1", SessionListFilter{Offset: 1, Limit: 2})
	if len(paged) != 2 {
		t.Fatalf("expected 2 paged results, got %d", len(paged))
	}
	emptyPaged, _ := ms.ListSessions(ctx, "u1", SessionListFilter{Offset: 99})
	if len(emptyPaged) != 0 {
		t.Fatalf("expected empty page for large offset")
	}
	notPinned := false
	_, _ = ms.ListSessions(ctx, "u1", SessionListFilter{Pinned: &notPinned, IsPublic: &notPinned, Taxonomy: "none", Intent: "none", Query: "nomatch"})
	if _, err := ms.AppendMessage(ctx, "u1", "s-a", 1, MessageRecord{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty message id should fail with ErrInvalidArgument")
	}
	if err := ms.SaveCheckpoint(ctx, RunCheckpoint{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty checkpoint should fail with ErrInvalidArgument")
	}
	_ = ms.SaveCheckpoint(ctx, RunCheckpoint{RunID: "r2", SessionID: "s-a", OwnerID: "u1", UpdatedAt: t0.Add(time.Minute)})
	_ = ms.SaveCheckpoint(ctx, RunCheckpoint{RunID: "r1", SessionID: "s-a", OwnerID: "u1", UpdatedAt: t0})
	_ = ms.SaveCheckpoint(ctx, RunCheckpoint{RunID: "r0", SessionID: "s-a", OwnerID: "u1", UpdatedAt: t0})
	cps, _ := ms.ListSessionCheckpoints(ctx, "u1", "s-a")
	if len(cps) != 3 || cps[0].RunID != "r0" || cps[2].RunID != "r2" {
		t.Fatalf("unexpected checkpoint ordering: %+v", cps)
	}
	searched, _ := ms.Search(ctx, "u1", "match", 2)
	if len(searched) != 2 {
		t.Fatalf("expected search limit 2, got %d", len(searched))
	}

	// MemCoordinator edge & cancelled paths.
	if _, err := mc.AcquireLease(cctx, LeaseRequest{OwnerID: "u", SessionID: "s", RunID: "r", NodeID: "n"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("AcquireLease expected canceled")
	}
	if err := mc.RenewLease(cctx, LeaseToken{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("RenewLease expected canceled")
	}
	if err := mc.VerifyLease(cctx, LeaseToken{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("VerifyLease expected canceled")
	}
	if err := mc.ReleaseLease(cctx, LeaseToken{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReleaseLease expected canceled")
	}
	if err := mc.RenewLease(ctx, LeaseToken{Key: RunKey{OwnerID: "x", SessionID: "y"}}); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("missing RenewLease expected ErrLeaseLost")
	}
	if err := mc.VerifyLease(ctx, LeaseToken{Key: RunKey{OwnerID: "x", SessionID: "y"}}); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("missing VerifyLease expected ErrLeaseLost")
	}
	tok, err := mc.AcquireLease(ctx, LeaseRequest{OwnerID: "u1", SessionID: "s1", RunID: "r1", NodeID: "n1", TTL: time.Nanosecond})
	if err != nil {
		t.Fatalf("AcquireLease failed: %v", err)
	}
	time.Sleep(time.Millisecond)
	if err := mc.RenewLease(ctx, tok); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expired RenewLease expected ErrLeaseLost, got %v", err)
	}
	tok2, _ := mc.AcquireLease(ctx, LeaseRequest{OwnerID: "u1", SessionID: "s1", RunID: "r2", NodeID: "n1", TTL: time.Nanosecond})
	time.Sleep(time.Millisecond)
	if err := mc.ReleaseLease(ctx, tok2); err != nil {
		t.Fatalf("expired ReleaseLease should return nil, got %v", err)
	}
	tok3, _ := mc.AcquireLease(ctx, LeaseRequest{OwnerID: "u1", SessionID: "s2", RunID: "r3", NodeID: "n1"})
	if mc.ActiveCount("") != 1 {
		t.Fatalf("ActiveCount('') = %d, want 1", mc.ActiveCount(""))
	}
	_ = mc.ReleaseLease(ctx, tok3)

	// MemQuotaLedger edge & cancelled paths.
	scope := QuotaScope{OwnerID: "u1"}
	ml.SetLimits(scope, QuotaLimits{MaxTokens: 100, SoftThresholdRatio: -1})
	if res, err := ml.CheckAndReserve(ctx, scope, QuotaReserveRequest{EstimatedTokens: 85}); err != nil || !res.SoftWarning {
		t.Fatalf("expected SoftWarning on 85%% reservation, got %+v %v", res, err)
	}
	if _, err := ml.CheckAndReserve(cctx, scope, QuotaReserveRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := ml.Commit(cctx, scope, QuotaCommit{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, err := ml.Snapshot(cctx, scope); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}

	// MemSubagentDispatcher nil ctx & multi-subagent List sort.
	h1, err := md.Dispatch(nil, SubagentRequest{ID: "b", SessionID: "s1", Prompt: "p1"})
	if err != nil {
		t.Fatalf("Dispatch(nil) failed: %v", err)
	}
	h2, err := md.Dispatch(ctx, SubagentRequest{ID: "a", SessionID: "s1", Prompt: "p2"})
	if err != nil {
		t.Fatalf("Dispatch 2 failed: %v", err)
	}
	_, _ = md.Wait(nil, h1.ID)
	_, _ = md.Wait(ctx, h2.ID)
	listAll, err := md.List(ctx, "")
	if err != nil || len(listAll) != 2 {
		t.Fatalf("List('') failed: %+v %v", listAll, err)
	}
}
