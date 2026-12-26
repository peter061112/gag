package checkpoint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
)

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "core.logAllRefUpdates", "always")
	mustGit("config", "user.name", "Test Bot")
	mustGit("config", "user.email", "test@example.org")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "staged.txt"), []byte("v0\n"), 0o644); err != nil {
		t.Fatalf("write staged.txt: %v", err)
	}
	mustGit("add", ".")
	mustGit("commit", "-m", "initial commit")
	return dir
}

func sha256File(t *testing.T, p string) string {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// TC-GAG-CKPT-001: Git shadow index checkpointing causes 0% pollution to .git/index, HEAD, and reflog.
func TestGitShadowIndexCheckpointZeroIndexPollution(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestGitRepo(t)
	storeDir := t.TempDir()
	dagPath := filepath.Join(storeDir, "session.jsonl")
	dag, err := OpenJSONLDAG(dagPath)
	if err != nil {
		t.Fatalf("OpenJSONLDAG: %v", err)
	}

	// Stage a change in the user's real .git/index before checkpointing.
	if err := os.WriteFile(filepath.Join(repoDir, "staged.txt"), []byte("user-staged-content\n"), 0o644); err != nil {
		t.Fatalf("write staged.txt: %v", err)
	}
	if _, err := runGit(ctx, repoDir, nil, "add", "staged.txt"); err != nil {
		t.Fatalf("git add staged.txt: %v", err)
	}

	indexBefore := sha256File(t, filepath.Join(repoDir, ".git", "index"))
	headBefore := sha256File(t, filepath.Join(repoDir, ".git", "HEAD"))
	reflogBefore := sha256File(t, filepath.Join(repoDir, ".git", "logs", "HEAD"))

	reg := telemetry.NewRegistry()
	mgr, err := NewManager(ManagerConfig{
		WorkspaceDir: repoDir,
		StoreDir:     storeDir,
		SessionID:    "sess-git-1",
		DAG:          dag,
		Registry:     reg,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if mgr.Backend() != BackendGit {
		t.Fatalf("expected auto-detected git backend, got %s", mgr.Backend())
	}

	// Round 1
	n1, _ := dag.AppendNode("", "user", "round 1", nil)
	cp1, err := mgr.CreateCheckpoint(ctx, "round-1")
	if err != nil {
		t.Fatalf("CreateCheckpoint 1: %v", err)
	}
	if cp1.DAGNodeID != n1 || cp1.TreeHash == "" {
		t.Fatalf("unexpected cp1: %+v", cp1)
	}

	// Edit tracked & untracked file, Round 2
	_ = os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n\nfunc main() { println(1) }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "untracked.go"), []byte("package main\n"), 0o644)
	n2, _ := dag.AppendNode(n1, "user", "round 2", nil)
	cp2, err := mgr.CreateCheckpoint(ctx, "round-2")
	if err != nil {
		t.Fatalf("CreateCheckpoint 2: %v", err)
	}
	if cp2.DAGNodeID != n2 || cp2.TreeHash == cp1.TreeHash {
		t.Fatalf("unexpected cp2: %+v", cp2)
	}

	// Rewind to cp1 and verify git index/HEAD/reflog STILL 100% untouched!
	if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: cp1.ID, Mode: RewindBoth}); err != nil {
		t.Fatalf("Rewind git backend: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "untracked.go")); !os.IsNotExist(err) {
		t.Fatalf("untracked.go created after cp1 should be removed on rewind")
	}

	indexAfter := sha256File(t, filepath.Join(repoDir, ".git", "index"))
	headAfter := sha256File(t, filepath.Join(repoDir, ".git", "HEAD"))
	reflogAfter := sha256File(t, filepath.Join(repoDir, ".git", "logs", "HEAD"))
	if indexBefore != indexAfter {
		t.Fatalf(".git/index mutated! before=%s after=%s", indexBefore, indexAfter)
	}
	if headBefore != headAfter {
		t.Fatalf(".git/HEAD mutated! before=%s after=%s", headBefore, headAfter)
	}
	if reflogBefore != reflogAfter {
		t.Fatalf(".git/logs/HEAD reflog mutated! before=%s after=%s", reflogBefore, reflogAfter)
	}

	// Verify JSONL recorded both checkpoint IDs and survives reopen.
	reopened, err := OpenJSONLDAG(dagPath)
	if err != nil {
		t.Fatalf("reopen JSONLDAG: %v", err)
	}
	var bound []string
	for _, rec := range reopened.Records() {
		if rec.Kind == "checkpoint_bind" {
			bound = append(bound, rec.CheckpointID)
		}
	}
	if len(bound) < 2 || bound[0] != cp1.ID || bound[1] != cp2.ID {
		t.Fatalf("expected JSONL checkpoint bindings [%s, %s], got %v", cp1.ID, cp2.ID, bound)
	}

	// Also verify GC cleans up git shadow ref when unprotected.
	gcRep, err := mgr.GC(ctx, GCOptions{ActiveCheckpointIDs: []string{cp1.ID}, MaxAge: time.Nanosecond, Now: time.Now().Add(time.Minute)})
	if err != nil || gcRep.RemovedGitRefs < 1 {
		t.Fatalf("expected git shadow ref GC, got %+v err=%v", gcRep, err)
	}
}

// TC-GAG-CKPT-002: Non-Git CAS backend respects .gitignore, skips >10 MiB binary, deduplicates blobs, and redacts /diff.
func TestNonGitCASCheckpointDedupeAndDiff(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	storeDir := t.TempDir()

	_ = os.WriteFile(filepath.Join(wsDir, ".gitignore"), []byte("ignored_dir/\n*.log\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(wsDir, "ignored_dir"), 0o755)
	_ = os.WriteFile(filepath.Join(wsDir, "ignored_dir/build.o"), []byte("ignored"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "app.log"), []byte("ignored log"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "stable.go"), []byte("package app\nconst Stable = 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "changing.go"), []byte("package app\nconst Ver = 1\n"), 0o644)

	// Write a 12 MiB binary file (> 10 MiB limit).
	big12 := make([]byte, 12*1024*1024)
	big12[0] = 0
	big12[1] = 1
	if err := os.WriteFile(filepath.Join(wsDir, "large.bin"), big12, 0o644); err != nil {
		t.Fatalf("write 12 MiB file: %v", err)
	}

	// Outside symlink must be skipped safely.
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "ext.txt"), []byte("nope"), 0o600)
	_ = os.Symlink(filepath.Join(outside, "ext.txt"), filepath.Join(wsDir, "escape.link"))

	mgr, err := NewManager(ManagerConfig{WorkspaceDir: wsDir, StoreDir: storeDir})
	if err != nil {
		t.Fatalf("NewManager CAS: %v", err)
	}
	if mgr.Backend() != BackendCAS {
		t.Fatalf("expected CAS backend, got %s", mgr.Backend())
	}

	cp1, err := mgr.CreateCheckpoint(ctx, "cas-1")
	if err != nil {
		t.Fatalf("CreateCheckpoint 1: %v", err)
	}
	if _, ok := cp1.Files["ignored_dir/build.o"]; ok {
		t.Fatalf("ignored_dir/build.o must not be in CAS snapshot")
	}
	if _, ok := cp1.Files["app.log"]; ok {
		t.Fatalf("app.log must not be in CAS snapshot")
	}
	if _, ok := cp1.Files["large.bin"]; ok {
		t.Fatalf("12 MiB large.bin must be skipped")
	}
	foundSkipLarge := false
	for _, sk := range cp1.SkippedFiles {
		if sk.Path == "large.bin" && sk.Reason == "exceeds_10mib_limit" {
			foundSkipLarge = true
		}
	}
	if !foundSkipLarge {
		t.Fatalf("expected large.bin in SkippedFiles, got %+v", cp1.SkippedFiles)
	}
	blobsAfter1 := mgr.CASBlobCount()

	// Modify only changing.go (inject a dynamically synthesized Bearer token to verify /diff redaction).
	synthBearer := "Bearer " + "tok_Diff9Secret8Value7XYZ"
	_ = os.WriteFile(filepath.Join(wsDir, "changing.go"), []byte("package app\nconst Ver = 2\n// "+synthBearer+"\n"), 0o644)

	cp2, err := mgr.CreateCheckpoint(ctx, "cas-2")
	if err != nil {
		t.Fatalf("CreateCheckpoint 2: %v", err)
	}
	blobsAfter2 := mgr.CASBlobCount()
	// Only changing.go changed -> exactly 1 new blob added (stable.go and .gitignore deduplicated!).
	if blobsAfter2 != blobsAfter1+1 {
		t.Fatalf("CAS dedupe mismatch: blobsAfter1=%d blobsAfter2=%d", blobsAfter1, blobsAfter2)
	}

	// /diff between cp1 and cp2 AND between cp1 and live workspace.
	diff12, err := mgr.Diff(ctx, cp1.ID, cp2.ID)
	if err != nil {
		t.Fatalf("Diff cp1->cp2: %v", err)
	}
	if len(diff12.ChangedFiles) != 1 || diff12.ChangedFiles[0] != "changing.go" {
		t.Fatalf("unexpected changed files: %+v", diff12.ChangedFiles)
	}
	if !strings.Contains(diff12.UnifiedDiff, "-const Ver = 1") || !strings.Contains(diff12.UnifiedDiff, "+const Ver = 2") {
		t.Fatalf("unexpected unified diff:\n%s", diff12.UnifiedDiff)
	}
	if strings.Contains(diff12.UnifiedDiff, "tok_Diff9Secret8Value7XYZ") || !strings.Contains(diff12.UnifiedDiff, "[REDACTED:") {
		t.Fatalf("expected /diff to redact Bearer token:\n%s", diff12.UnifiedDiff)
	}
	diffLive, err := mgr.Diff(ctx, cp1.ID, "")
	if err != nil || diffLive.ToID != "workspace" || diffLive.UnifiedDiff != diff12.UnifiedDiff {
		t.Fatalf("Diff against live workspace mismatch: %+v err=%v", diffLive, err)
	}
}

// TC-GAG-CKPT-003: 3-granularity rewind (code-only, conversation-only, both) + /undo N and /redo N roundtrip.
func TestThreeScopeRewindUndoAndRedoRoundtrip(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	storeDir := t.TempDir()
	dag, err := OpenJSONLDAG(filepath.Join(storeDir, "dag.jsonl"))
	if err != nil {
		t.Fatalf("OpenJSONLDAG: %v", err)
	}

	_ = os.WriteFile(filepath.Join(wsDir, ".gitignore"), []byte("user_artifact.out\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "a.txt"), []byte("v0\n"), 0o644)

	mgr, err := NewManager(ManagerConfig{WorkspaceDir: wsDir, StoreDir: storeDir, DAG: dag})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	n0, _ := dag.AppendNode("", "user", "init", nil)
	cp0, err := mgr.CreateCheckpoint(ctx, "r0")
	if err != nil {
		t.Fatalf("cp0: %v", err)
	}

	// Round 1
	_ = os.WriteFile(filepath.Join(wsDir, "a.txt"), []byte("v1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "b.txt"), []byte("b1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "user_artifact.out"), []byte("keep-ignored\n"), 0o644)
	n1, _ := dag.AppendNode(n0, "assistant", "edit 1", nil)
	cp1, err := mgr.CreateCheckpoint(ctx, "r1")
	if err != nil {
		t.Fatalf("cp1: %v", err)
	}

	// Round 2
	_ = os.WriteFile(filepath.Join(wsDir, "a.txt"), []byte("v2\n"), 0o644)
	n2, _ := dag.AppendNode(n1, "assistant", "edit 2", nil)
	cp2, err := mgr.CreateCheckpoint(ctx, "r2")
	if err != nil {
		t.Fatalf("cp2: %v", err)
	}

	// Round 3
	_ = os.WriteFile(filepath.Join(wsDir, "a.txt"), []byte("v3\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "c.txt"), []byte("c3\n"), 0o644)
	n3, _ := dag.AppendNode(n2, "assistant", "edit 3", nil)
	cp3, err := mgr.CreateCheckpoint(ctx, "r3")
	if err != nil {
		t.Fatalf("cp3: %v", err)
	}
	_ = cp2

	// 1. /rewind --scope=code to cp1: disk restored to r1, ignored artifact preserved, DAG appends Zone 4 notice without switching leaf back to n1.
	resCode, err := mgr.Rewind(ctx, RewindOptions{TargetID: cp1.ID, Mode: "code"})
	if err != nil {
		t.Fatalf("Rewind code-only: %v", err)
	}
	if resCode.Mode != RewindCodeOnly || resCode.Zone4NoticeNodeID == "" || dag.CurrentLeaf() == n1 {
		t.Fatalf("code-only rewind should append Zone 4 notice and keep leaf progress: %+v leaf=%s", resCode, dag.CurrentLeaf())
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "a.txt")); string(raw) != "v1\n" {
		t.Fatalf("a.txt not restored to v1: %q", string(raw))
	}
	if _, err := os.Stat(filepath.Join(wsDir, "c.txt")); !os.IsNotExist(err) {
		t.Fatalf("c.txt created after cp1 should be removed")
	}
	if raw, err := os.ReadFile(filepath.Join(wsDir, "user_artifact.out")); err != nil || string(raw) != "keep-ignored\n" {
		t.Fatalf("gitignored artifact must never be deleted on rewind: %q err=%v", string(raw), err)
	}

	// 2. /rewind --scope=chat to cp0: DAG leaf switches to n0, disk stays untouched at v1!
	resChat, err := mgr.Rewind(ctx, RewindOptions{TargetID: cp0.ID, Mode: "chat"})
	if err != nil {
		t.Fatalf("Rewind chat-only: %v", err)
	}
	if resChat.Mode != RewindConversationOnly || dag.CurrentLeaf() != n0 {
		t.Fatalf("chat-only rewind failed: %+v leaf=%s", resChat, dag.CurrentLeaf())
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "a.txt")); string(raw) != "v1\n" {
		t.Fatalf("chat-only rewind must not modify disk: %q", string(raw))
	}

	// 3. /rewind --scope=both back to cp3: disk AND DAG restored to r3.
	resBoth, err := mgr.Rewind(ctx, RewindOptions{TargetID: cp3.ID, Mode: RewindBoth})
	if err != nil {
		t.Fatalf("Rewind both: %v", err)
	}
	if resBoth.PreRewindCheckpointID == "" || dag.CurrentLeaf() != n3 {
		t.Fatalf("both rewind unexpected: %+v leaf=%s", resBoth, dag.CurrentLeaf())
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "a.txt")); string(raw) != "v3\n" {
		t.Fatalf("a.txt not restored to v3: %q", string(raw))
	}

	// 4. /undo 2 (cp3 -> cp1) and /redo 2 (cp1 -> cp3) roundtrip!
	if _, err := mgr.Undo(ctx, 2, RewindOptions{}); err != nil {
		t.Fatalf("Undo 2: %v", err)
	}
	if dag.CurrentLeaf() != n1 {
		t.Fatalf("Undo 2 DAG leaf expected %s, got %s", n1, dag.CurrentLeaf())
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "a.txt")); string(raw) != "v1\n" {
		t.Fatalf("Undo 2 disk expected v1, got %q", string(raw))
	}
	if _, err := mgr.Undo(ctx, 5, RewindOptions{}); !errors.Is(err, ErrNothingToUndo) {
		t.Fatalf("expected ErrNothingToUndo, got %v", err)
	}

	if _, err := mgr.Redo(ctx, 2, RewindOptions{}); err != nil {
		t.Fatalf("Redo 2: %v", err)
	}
	if dag.CurrentLeaf() != n3 {
		t.Fatalf("Redo 2 DAG leaf expected %s, got %s", n3, dag.CurrentLeaf())
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "a.txt")); string(raw) != "v3\n" {
		t.Fatalf("Redo 2 disk expected v3, got %q", string(raw))
	}
	if _, err := mgr.Redo(ctx, 1, RewindOptions{}); !errors.Is(err, ErrNothingToRedo) {
		t.Fatalf("expected ErrNothingToRedo, got %v", err)
	}
}

// TC-GAG-CKPT-004: External manual edit drift fails closed; Force auto-creates recoverable backup checkpoint.
func TestExternalEditDriftFailClosedAndForceBackup(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	storeDir := t.TempDir()
	reg := telemetry.NewRegistry()

	_ = os.WriteFile(filepath.Join(wsDir, "service.go"), []byte("package svc\nconst V = 1\n"), 0o644)
	mgr, err := NewManager(ManagerConfig{WorkspaceDir: wsDir, StoreDir: storeDir, Registry: reg})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	cp1, err := mgr.CreateCheckpoint(ctx, "before-agent")
	if err != nil {
		t.Fatalf("cp1: %v", err)
	}
	// Agent modifies service.go and records its own state.
	_ = os.WriteFile(filepath.Join(wsDir, "service.go"), []byte("package svc\nconst V = 2\n"), 0o644)
	if err := mgr.RecordAgentState(ctx); err != nil {
		t.Fatalf("RecordAgentState: %v", err)
	}

	// Simulate user manually editing service.go in an external IDE!
	manualCode := "package svc\nconst V = 999 // user hand-written logic\n"
	_ = os.WriteFile(filepath.Join(wsDir, "service.go"), []byte(manualCode), 0o644)

	// Rewind without Force MUST fail closed with ErrExternalEditDrift and 0 bytes overwritten.
	_, err = mgr.Rewind(ctx, RewindOptions{TargetID: cp1.ID, Mode: RewindBoth})
	if !errors.Is(err, ErrExternalEditDrift) {
		t.Fatalf("expected ErrExternalEditDrift, got %v", err)
	}
	var driftErr *ExternalEditDriftError
	if !errors.As(err, &driftErr) || len(driftErr.Conflicts) != 1 || driftErr.Conflicts[0].Path != "service.go" {
		t.Fatalf("expected conflict details for service.go, got %v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "service.go")); string(raw) != manualCode {
		t.Fatalf("fail-closed rewind corrupted manual edits: %q", string(raw))
	}

	// Rewind with Force + BackupConflicts auto-saves backup checkpoint before overwriting.
	res, err := mgr.Rewind(ctx, RewindOptions{
		TargetID:        cp1.ID,
		Mode:            RewindBoth,
		Force:           true,
		BackupConflicts: true,
	})
	if err != nil {
		t.Fatalf("Force rewind failed: %v", err)
	}
	if res.BackupCheckpointID == "" || res.ConflictBackupDir == "" {
		t.Fatalf("expected BackupCheckpointID and ConflictBackupDir: %+v", res)
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "service.go")); string(raw) != "package svc\nconst V = 1\n" {
		t.Fatalf("expected V=1 after force rewind, got %q", string(raw))
	}
	// Verify conflict backup copy exists.
	if raw, err := os.ReadFile(filepath.Join(res.ConflictBackupDir, "service.go")); err != nil || string(raw) != manualCode {
		t.Fatalf("conflict backup copy missing/mismatched: %q err=%v", string(raw), err)
	}
	// Recover manual edits completely by rewinding to BackupCheckpointID!
	if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: res.BackupCheckpointID, Mode: RewindCodeOnly}); err != nil {
		t.Fatalf("recover from backup checkpoint: %v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "service.go")); string(raw) != manualCode {
		t.Fatalf("manual edits not recovered from backup checkpoint: %q", string(raw))
	}
}

// TC-GAG-CKPT-005: Read-only & VirtualFS return CHECKPOINT_FS_READONLY on code/both while chat works;
// dirty worktree clean fails closed without --force.
func TestReadOnlyVirtualFSAndDirtyWorktreeSafetyNegatives(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name      string
		readOnly  bool
		virtualFS bool
	}{
		{"read_only_mode", true, false},
		{"virtual_fs_mode", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storeDir := t.TempDir()
			wsDir := t.TempDir()
			if tc.virtualFS {
				wsDir = ""
			}
			dag, _ := OpenJSONLDAG(filepath.Join(storeDir, "dag.jsonl"))
			n1, _ := dag.AppendNode("", "user", "msg1", nil)
			mgr, err := NewManager(ManagerConfig{
				WorkspaceDir: wsDir,
				StoreDir:     storeDir,
				ReadOnly:     tc.readOnly,
				VirtualFS:    tc.virtualFS,
				DAG:          dag,
			})
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			cp1, err := mgr.CreateCheckpoint(ctx, "snap1")
			if err != nil {
				t.Fatalf("cp1: %v", err)
			}
			_, _ = dag.AppendNode(n1, "assistant", "msg2", nil)

			if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: cp1.ID, Mode: RewindCodeOnly}); !errors.Is(err, ErrReadOnlyFS) {
				t.Fatalf("expected ErrReadOnlyFS for code-only, got %v", err)
			}
			if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: cp1.ID, Mode: RewindBoth}); !errors.Is(err, ErrReadOnlyFS) {
				t.Fatalf("expected ErrReadOnlyFS for both, got %v", err)
			}
			// Conversation-only rewind MUST succeed cleanly!
			if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: cp1.ID, Mode: RewindConversationOnly}); err != nil {
				t.Fatalf("chat-only rewind should succeed in %s: %v", tc.name, err)
			}
			if dag.CurrentLeaf() != n1 {
				t.Fatalf("expected DAG leaf %s, got %s", n1, dag.CurrentLeaf())
			}
		})
	}

	// Dirty worktree protection.
	repoDir := initTestGitRepo(t)
	wtRoot := t.TempDir()
	wm, err := NewWorktreeManager(repoDir, wtRoot)
	if err != nil {
		t.Fatalf("NewWorktreeManager: %v", err)
	}
	info, err := wm.Create(ctx, WorktreeCreateOptions{Name: "dirty-wt", SessionID: "s1"})
	if err != nil {
		t.Fatalf("Create worktree: %v", err)
	}
	_ = os.WriteFile(filepath.Join(info.Path, "dirty.txt"), []byte("unsaved work\n"), 0o644)

	if _, err := wm.Clean(ctx, WorktreeCleanOptions{Name: "dirty-wt", Force: false}); !errors.Is(err, ErrWorktreeDirty) {
		t.Fatalf("expected ErrWorktreeDirty without Force, got %v", err)
	}
	// Worktree directory must still exist.
	if _, err := os.Stat(info.Path); err != nil {
		t.Fatalf("dirty worktree should remain intact: %v", err)
	}
	// Clean with Force succeeds.
	clRes, err := wm.Clean(ctx, WorktreeCleanOptions{Name: "dirty-wt", Force: true})
	if err != nil || len(clRes.Removed) != 1 {
		t.Fatalf("force clean failed: %+v err=%v", clRes, err)
	}
}

// TC-GAG-CKPT-006: Worktree lifecycle (clean auto-remove, dirty preserve/export patch/keep branch),
// exact 10 MiB vs 10 MiB+1 B CAS boundary, and quota/active-set GC.
func TestWorktreeLifecycleLargeBinaryBoundaryAndQuotaGC(t *testing.T) {
	ctx := context.Background()

	// 1. Worktree lifecycle.
	repoDir := initTestGitRepo(t)
	wtRoot := t.TempDir()
	wm, err := NewWorktreeManager(repoDir, wtRoot)
	if err != nil {
		t.Fatalf("NewWorktreeManager: %v", err)
	}

	featA, err := wm.Create(ctx, WorktreeCreateOptions{Name: "feat-a", BaseRef: "HEAD", SessionID: "sess-a"})
	if err != nil {
		t.Fatalf("Create feat-a: %v", err)
	}
	cleanB, err := wm.Create(ctx, WorktreeCreateOptions{Name: "clean-b", SessionID: "sess-b"})
	if err != nil {
		t.Fatalf("Create clean-b: %v", err)
	}
	branchOnly, err := wm.Create(ctx, WorktreeCreateOptions{Name: "keep-br", SessionID: "sess-c"})
	if err != nil {
		t.Fatalf("Create keep-br: %v", err)
	}

	// Write modification into feat-a and commit into keep-br.
	_ = os.WriteFile(filepath.Join(featA.Path, "feature.txt"), []byte("hello feat-a\n"), 0o644)
	_ = os.WriteFile(filepath.Join(branchOnly.Path, "br.txt"), []byte("branch commit\n"), 0o644)
	_, _ = runGit(ctx, branchOnly.Path, nil, "add", "br.txt")
	_, _ = runGit(ctx, branchOnly.Path, nil, "commit", "-m", "feat commit")

	list, err := wm.List(ctx)
	if err != nil || len(list) != 3 {
		t.Fatalf("List worktrees unexpected: %+v err=%v", list, err)
	}

	// clean-b has 0 changes -> auto-cleaned on FinishSession!
	finClean, err := wm.FinishSession(ctx, "clean-b", WorktreeFinishOptions{Action: WorktreeActionAuto})
	if err != nil || !finClean.AutoCleaned {
		t.Fatalf("expected clean-b auto-cleaned: %+v err=%v", finClean, err)
	}
	if _, err := os.Stat(cleanB.Path); !os.IsNotExist(err) {
		t.Fatalf("clean-b directory should be removed")
	}

	// feat-a has dirty work -> ActionAuto MUST preserve it!
	finAuto, err := wm.FinishSession(ctx, "feat-a", WorktreeFinishOptions{Action: WorktreeActionAuto})
	if err != nil || !finAuto.Preserved || !finAuto.Dirty {
		t.Fatalf("expected feat-a preserved on ActionAuto: %+v err=%v", finAuto, err)
	}
	// Export patch and clean feat-a.
	patchDest := filepath.Join(t.TempDir(), "feat-a.patch")
	finPatch, err := wm.FinishSession(ctx, "feat-a", WorktreeFinishOptions{
		Action:    WorktreeActionExportPatchAndClean,
		PatchPath: patchDest,
	})
	if err != nil || finPatch.PatchPath != patchDest {
		t.Fatalf("export patch & clean failed: %+v err=%v", finPatch, err)
	}
	patchData, err := os.ReadFile(patchDest)
	if err != nil || !strings.Contains(string(patchData), "hello feat-a") {
		t.Fatalf("exported patch missing expected content: %q err=%v", string(patchData), err)
	}

	// keep-br: remove directory while retaining git branch gag/keep-br.
	finBranch, err := wm.FinishSession(ctx, "keep-br", WorktreeFinishOptions{Action: WorktreeActionKeepBranchRemoveDir})
	if err != nil || !finBranch.BranchKept {
		t.Fatalf("keep-branch remove dir failed: %+v err=%v", finBranch, err)
	}
	if _, err := runGit(ctx, repoDir, nil, "rev-parse", "--verify", "refs/heads/gag/keep-br"); err != nil {
		t.Fatalf("expected branch gag/keep-br to remain after KeepBranchRemoveDir: %v", err)
	}

	// 2. Exact 10 MiB vs 10 MiB + 1 B boundary test + Quota GC.
	wsDir := t.TempDir()
	storeDir := t.TempDir()
	exact10 := bytes.Repeat([]byte{'A'}, MaxCASFileBytes)
	over10 := bytes.Repeat([]byte{'B'}, MaxCASFileBytes+1)
	_ = os.WriteFile(filepath.Join(wsDir, "exact10m.dat"), exact10, 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "over10m.dat"), over10, 0o644)

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	mgr, err := NewManager(ManagerConfig{
		WorkspaceDir: wsDir,
		StoreDir:     storeDir,
		Clock:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	cpOld, err := mgr.CreateCheckpoint(ctx, "boundary")
	if err != nil {
		t.Fatalf("CreateCheckpoint boundary: %v", err)
	}
	if _, ok := cpOld.Files["exact10m.dat"]; !ok {
		t.Fatalf("exact 10 MiB file must be included in snapshot")
	}
	if _, ok := cpOld.Files["over10m.dat"]; ok {
		t.Fatalf("10 MiB + 1 B file must be skipped")
	}
	if len(cpOld.SkippedFiles) != 1 || cpOld.SkippedFiles[0].Path != "over10m.dat" {
		t.Fatalf("unexpected skipped files: %+v", cpOld.SkippedFiles)
	}

	// Replace with small active checkpoint later in time, then GC old checkpoint & orphan 10 MiB blob.
	_ = os.Remove(filepath.Join(wsDir, "exact10m.dat"))
	_ = os.Remove(filepath.Join(wsDir, "over10m.dat"))
	_ = os.WriteFile(filepath.Join(wsDir, "small.txt"), []byte("keep active\n"), 0o644)
	now = now.Add(48 * time.Hour)
	cpActive, err := mgr.CreateCheckpoint(ctx, "active")
	if err != nil {
		t.Fatalf("cpActive: %v", err)
	}
	gcRep, err := mgr.GC(ctx, GCOptions{
		ActiveCheckpointIDs: []string{cpActive.ID},
		MaxAge:              24 * time.Hour,
		MaxTotalBytes:       1024 * 1024,
		Now:                 now,
	})
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if len(gcRep.RemovedCheckpoints) != 1 || gcRep.RemovedCheckpoints[0] != cpOld.ID {
		t.Fatalf("expected old checkpoint removed: %+v", gcRep)
	}
	if gcRep.RemovedCASBlobs != 1 || gcRep.ReclaimedBytes != MaxCASFileBytes {
		t.Fatalf("expected 10 MiB orphan blob reclaimed: %+v", gcRep)
	}
	if _, ok := mgr.GetCheckpoint(cpActive.ID); !ok {
		t.Fatalf("active checkpoint must be preserved by GC")
	}
}

// TC-GAG-CKPT-007: Multi-branch DAG fork + edits + undo/redo + rewind maintains strict JSONL append-only immutability.
func TestCheckpointDAGMultiBranchParityRegression(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	storeDir := t.TempDir()
	dagPath := filepath.Join(storeDir, "multi.jsonl")
	dag, err := OpenJSONLDAG(dagPath)
	if err != nil {
		t.Fatalf("OpenJSONLDAG: %v", err)
	}

	_ = os.WriteFile(filepath.Join(wsDir, "code.go"), []byte("package p\nconst Branch = \"root\"\n"), 0o644)
	mgr, err := NewManager(ManagerConfig{WorkspaceDir: wsDir, StoreDir: storeDir, DAG: dag})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	rootNode, _ := dag.AppendNode("", "user", "root", nil)
	cpRoot, _ := mgr.CreateCheckpoint(ctx, "root")
	prefixBefore, _ := os.ReadFile(dagPath)

	// Branch A edit
	_ = os.WriteFile(filepath.Join(wsDir, "code.go"), []byte("package p\nconst Branch = \"A\"\n"), 0o644)
	nodeA, _ := dag.AppendNode(rootNode, "assistant", "branch A", nil)
	cpA, _ := mgr.CreateCheckpoint(ctx, "branch-A")

	// Fork back to root and make Branch B edit
	if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: cpRoot.ID, Mode: RewindBoth}); err != nil {
		t.Fatalf("rewind to root: %v", err)
	}
	_ = os.WriteFile(filepath.Join(wsDir, "code.go"), []byte("package p\nconst Branch = \"B\"\n"), 0o644)
	nodeB, _ := dag.AppendNode(rootNode, "assistant", "branch B", nil)
	cpB, _ := mgr.CreateCheckpoint(ctx, "branch-B")

	// Switch back to Branch A via joint rewind and verify content + DAG leaf parity.
	if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: cpA.ID, Mode: RewindBoth}); err != nil {
		t.Fatalf("rewind to branch A: %v", err)
	}
	if dag.CurrentLeaf() != nodeA {
		t.Fatalf("expected leaf %s, got %s", nodeA, dag.CurrentLeaf())
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "code.go")); !strings.Contains(string(raw), `"A"`) {
		t.Fatalf("expected branch A code, got %q", string(raw))
	}

	// Switch to Branch B again.
	if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: cpB.ID, Mode: RewindBoth}); err != nil {
		t.Fatalf("rewind to branch B: %v", err)
	}
	if dag.CurrentLeaf() != nodeB {
		t.Fatalf("expected leaf %s, got %s", nodeB, dag.CurrentLeaf())
	}

	// Verify append-only JSONL invariant: original prefix bytes are 100% unmodified!
	fullAfter, _ := os.ReadFile(dagPath)
	if !bytes.HasPrefix(fullAfter, prefixBefore) {
		t.Fatalf("JSONL DAG history was mutated! expected original prefix to remain byte-identical")
	}
	if len(mgr.ListCheckpoints()) < 3 {
		t.Fatalf("expected >= 3 checkpoints listed")
	}
}
