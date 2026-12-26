package checkpoint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
)

func TestCheckpointEdgeCasesAndCoverage(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	// 1. Error strings & mode normalization.
	de := &ExternalEditDriftError{Conflicts: []DriftConflict{{Path: "a.go", Reason: "modified"}}}
	if !strings.Contains(de.Error(), "a.go (modified)") || !errors.Is(de, ErrExternalEditDrift) {
		t.Fatalf("ExternalEditDriftError formatting: %s", de.Error())
	}
	if _, err := NormalizeRewindMode("invalid-mode"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for bad mode")
	}
	if cloneCheckpoint(nil) != nil || shortSHA("abc") != "abc" {
		t.Fatalf("helper edge cases failed")
	}

	// 2. RegisterMetrics(nil) & duplicate registration.
	if m, err := RegisterMetrics(nil); m != nil || err != nil {
		t.Fatalf("RegisterMetrics(nil) unexpected")
	}
	dupReg := telemetry.NewRegistry()
	_, _ = RegisterMetrics(dupReg)
	if _, err := NewManager(ManagerConfig{WorkspaceDir: t.TempDir(), StoreDir: t.TempDir(), Registry: dupReg}); err == nil {
		t.Fatalf("expected duplicate metric error")
	}

	// 3. NewManager validation errors.
	if _, err := NewManager(ManagerConfig{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty StoreDir should fail")
	}
	if _, err := NewManager(ManagerConfig{StoreDir: t.TempDir()}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty WorkspaceDir non-virtual should fail")
	}
	if _, err := NewManager(ManagerConfig{WorkspaceDir: t.TempDir(), StoreDir: t.TempDir(), Backend: "bogus"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("unknown backend should fail")
	}

	// 4. Nested .gitignore/.gagignore, stat cache hit + missing blob rewrite, reload metadata, drift deleted/created.
	wsDir := t.TempDir()
	storeDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(wsDir, "sub/dir"), 0o755)
	_ = os.WriteFile(filepath.Join(wsDir, ".gitignore"), []byte("# comment\n*.tmp\n!keep.tmp\ncache/\n**/gen/**\nf?o.txt\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "sub/.gagignore"), []byte("local.skip\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "sub/local.skip"), []byte("skip"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "keep.tmp"), []byte("keep"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "drop.tmp"), []byte("drop"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "cache/nested.txt"), []byte("skip"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "foo.txt"), []byte("skip"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "a/gen/b.txt"), []byte("skip"), 0o644) // dir may not exist -> create first
	_ = os.MkdirAll(filepath.Join(wsDir, "a/gen"), 0o755)
	_ = os.WriteFile(filepath.Join(wsDir, "a/gen/b.txt"), []byte("skip"), 0o644)

	oldFile := filepath.Join(wsDir, "sub/dir/old.txt")
	_ = os.WriteFile(oldFile, []byte("old stable content\n"), 0o644)
	past := time.Now().Add(-10 * time.Second)
	_ = os.Chtimes(oldFile, past, past)

	dag, err := OpenJSONLDAG(filepath.Join(storeDir, "dag.jsonl"))
	if err != nil {
		t.Fatalf("OpenJSONLDAG: %v", err)
	}
	if err := dag.SwitchLeaf(""); err != nil {
		t.Fatalf("SwitchLeaf empty should be no-op")
	}
	if err := dag.SwitchLeaf("missing-node"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SwitchLeaf missing node should fail")
	}

	mgr, err := NewManager(ManagerConfig{WorkspaceDir: wsDir, StoreDir: storeDir, DAG: dag})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	cp1, err := mgr.CreateCheckpoint(ctx, "c1")
	if err != nil {
		t.Fatalf("cp1: %v", err)
	}
	if _, ok := cp1.Files["keep.tmp"]; !ok {
		t.Fatalf("negated keep.tmp must be included")
	}
	if _, ok := cp1.Files["sub/local.skip"]; ok {
		t.Fatalf("nested .gagignore file must be excluded")
	}

	// Second checkpoint triggers statCacheSafe hit (file mtime is 10s old!).
	// Remove the CAS blob for old.txt to also exercise casBlobExists==false self-heal!
	oldSHA := cp1.Files["sub/dir/old.txt"].SHA256
	_ = os.Remove(mgr.casBlobPath(oldSHA))
	if mgr.casBlobExists("x") {
		t.Fatalf("short sha must not exist")
	}
	cp2, err := mgr.CreateCheckpoint(ctx, "c2")
	if err != nil {
		t.Fatalf("cp2 stat cache self-heal: %v", err)
	}
	if !mgr.casBlobExists(oldSHA) {
		t.Fatalf("expected CAS blob restored via stat-cache fallback")
	}

	// Reopen manager on existing storeDir to exercise loadExistingMetadata!
	mgr2, err := NewManager(ManagerConfig{WorkspaceDir: wsDir, StoreDir: storeDir, DAG: dag})
	if err != nil {
		t.Fatalf("reopen NewManager: %v", err)
	}
	if _, ok := mgr2.GetCheckpoint(cp1.ID); !ok {
		t.Fatalf("reopened manager missing cp1")
	}
	if _, ok := mgr2.GetCheckpoint("nonexistent"); ok {
		t.Fatalf("unexpected hit for nonexistent checkpoint")
	}

	// Drift detection for externally DELETED file and externally CREATED file.
	_ = os.Remove(oldFile)
	_ = os.WriteFile(filepath.Join(wsDir, "externally_added.txt"), []byte("new\n"), 0o644)
	_, err = mgr.Rewind(ctx, RewindOptions{TargetID: cp1.ID, Mode: RewindBoth})
	var driftErr *ExternalEditDriftError
	if !errors.As(err, &driftErr) || len(driftErr.Conflicts) != 2 {
		t.Fatalf("expected 2 drift conflicts (deleted + created), got %v", err)
	}

	// Rewind error paths: canceled ctx, missing checkpoint, invalid mode.
	if _, err := mgr.Rewind(canceledCtx, RewindOptions{TargetID: cp1.ID}); err == nil {
		t.Fatalf("canceled ctx rewind")
	}
	if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: "nope"}); !errors.Is(err, ErrCheckpointNotFound) {
		t.Fatalf("missing target rewind: %v", err)
	}
	if _, err := mgr.Rewind(ctx, RewindOptions{TargetID: cp1.ID, Mode: "bad"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("bad mode rewind: %v", err)
	}
	if _, err := mgr.CreateCheckpoint(canceledCtx, "x"); err == nil {
		t.Fatalf("canceled ctx CreateCheckpoint")
	}
	if err := mgr.RecordAgentState(canceledCtx); err == nil {
		t.Fatalf("canceled ctx RecordAgentState")
	}
	if _, err := mgr.Undo(canceledCtx, 1, RewindOptions{}); err == nil {
		t.Fatalf("canceled ctx Undo")
	}
	if _, err := mgr.Redo(canceledCtx, 1, RewindOptions{}); err == nil {
		t.Fatalf("canceled ctx Redo")
	}

	// 5. Diff edge cases: binary diff, large file diff (> 256 KiB), added/deleted files, LCS large fallback, missing IDs.
	if _, err := mgr.Diff(ctx, "missing", ""); !errors.Is(err, ErrCheckpointNotFound) {
		t.Fatalf("Diff missing fromID")
	}
	if _, err := mgr.Diff(ctx, cp1.ID, "missing"); !errors.Is(err, ErrCheckpointNotFound) {
		t.Fatalf("Diff missing toID")
	}
	if binDiff := buildUnifiedFileDiff("a.bin", []byte{0, 1}, []byte{0, 2}, true, true); !strings.Contains(binDiff, "Binary files differ") {
		t.Fatalf("binary diff unexpected: %q", binDiff)
	}
	bigA := bytes.Repeat([]byte("a"), maxDiffTextBytes+10)
	bigB := bytes.Repeat([]byte("b"), maxDiffTextBytes+10)
	if bigDiff := buildUnifiedFileDiff("big.txt", bigA, bigB, true, true); !strings.Contains(bigDiff, "truncated") {
		t.Fatalf("large file diff unexpected: %q", bigDiff)
	}
	if addDiff := buildUnifiedFileDiff("new.txt", nil, []byte("hello\n"), false, true); !strings.Contains(addDiff, "--- /dev/null") {
		t.Fatalf("add file diff unexpected: %q", addDiff)
	}
	if delDiff := buildUnifiedFileDiff("del.txt", []byte("bye\n"), nil, true, false); !strings.Contains(delDiff, "+++ /dev/null") {
		t.Fatalf("del file diff unexpected: %q", delDiff)
	}
	// Large line count diff triggering non-DP fallback (len(midA)*len(midB) > 250000).
	linesA := make([]string, 600)
	linesB := make([]string, 600)
	for i := 0; i < 600; i++ {
		linesA[i] = fmt.Sprintf("old-%d", i)
		linesB[i] = fmt.Sprintf("new-%d", i)
	}
	if ops := diffLineOps(linesA, linesB); len(ops) != 1200 {
		t.Fatalf("large line fallback expected 1200 ops, got %d", len(ops))
	}

	// Quota-only GC (without MaxAge, default Now).
	if _, err := mgr.GC(ctx, GCOptions{ActiveCheckpointIDs: []string{cp2.ID}, MaxTotalBytes: 1}); err != nil {
		t.Fatalf("GC quota-only: %v", err)
	}

	// 6. WorktreeManager edge cases: invalid args, non-git dir, auto-generated name, ExportPatch, Keep, unknown action, Clean MergedOnly/All.
	if _, err := NewWorktreeManager("", t.TempDir()); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty repoDir")
	}
	if _, err := NewWorktreeManager(t.TempDir(), t.TempDir()); !errors.Is(err, ErrNotGitRepo) {
		t.Fatalf("expected ErrNotGitRepo for non-git dir: %v", err)
	}
	repoDir := initTestGitRepo(t)
	wtRoot := t.TempDir()
	wm, err := NewWorktreeManager(repoDir, wtRoot)
	if err != nil {
		t.Fatalf("NewWorktreeManager: %v", err)
	}
	if _, err := wm.Create(ctx, WorktreeCreateOptions{Name: "../evil"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invalid worktree name should fail")
	}
	if _, err := wm.Create(ctx, WorktreeCreateOptions{Name: "badref", BaseRef: "refs/heads/nonexistent"}); err == nil {
		t.Fatalf("invalid base ref should fail")
	}
	autoWT, err := wm.Create(ctx, WorktreeCreateOptions{SessionID: "auto"})
	if err != nil || !strings.HasPrefix(autoWT.Name, "wt-") {
		t.Fatalf("auto-named worktree failed: %+v err=%v", autoWT, err)
	}
	_ = os.WriteFile(filepath.Join(autoWT.Path, "x.txt"), []byte("diff content\n"), 0o644)
	patchOut, err := wm.ExportPatch(ctx, autoWT.Name, "")
	if err != nil || patchOut == "" {
		t.Fatalf("ExportPatch default dest failed: %q err=%v", patchOut, err)
	}
	if _, err := wm.FinishSession(ctx, "nonexistent", WorktreeFinishOptions{}); !errors.Is(err, ErrWorktreeNotFound) {
		t.Fatalf("FinishSession missing should return ErrWorktreeNotFound: %v", err)
	}
	if _, err := wm.FinishSession(ctx, autoWT.Name, WorktreeFinishOptions{Action: "bad"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("FinishSession bad action should fail")
	}
	if finKeep, err := wm.FinishSession(ctx, autoWT.Name, WorktreeFinishOptions{Action: WorktreeActionKeep}); err != nil || !finKeep.Preserved {
		t.Fatalf("FinishSession keep failed: %+v err=%v", finKeep, err)
	}

	cleanWT, err := wm.Create(ctx, WorktreeCreateOptions{Name: "merged-clean"})
	if err != nil {
		t.Fatalf("create merged-clean: %v", err)
	}
	_ = cleanWT
	// Clean with MergedOnly removes merged-clean and skips dirty autoWT.
	cRes, err := wm.Clean(ctx, WorktreeCleanOptions{MergedOnly: true})
	if err != nil || len(cRes.Removed) != 1 || len(cRes.Skipped) != 1 {
		t.Fatalf("Clean MergedOnly unexpected: %+v err=%v", cRes, err)
	}
	// Clean All without force skips dirty autoWT, then force removes it.
	cSkip, err := wm.Clean(ctx, WorktreeCleanOptions{All: true, Force: false})
	if err != nil || len(cSkip.Skipped) != 1 {
		t.Fatalf("Clean All no-force unexpected: %+v err=%v", cSkip, err)
	}
	if _, err := wm.Clean(ctx, WorktreeCleanOptions{All: true, Force: true}); err != nil {
		t.Fatalf("Clean All force failed: %v", err)
	}

	// 7. Extra coverage: lcsDiff interleaved add/del/keep, Git TreeHash fallback read,
	// copyConflicts deleted skip, corrupt JSONL DAG, loadExistingMetadata skip subdir/non-json, Worktree canceled ctx & removed dir.
	if ops := lcsDiff([]string{"a", "b", "c", "d"}, []string{"a", "x", "c", "y"}); len(ops) == 0 {
		t.Fatalf("lcsDiff interleaved failed")
	}
	if ops := diffLineOps([]string{"same"}, []string{"same"}); ops != nil {
		t.Fatalf("identical diffLineOps should be nil")
	}
	if buildUnifiedFileDiff("eq.txt", []byte("same"), []byte("same"), true, true) != "" {
		t.Fatalf("identical buildUnifiedFileDiff should be empty")
	}

	// Corrupt JSONL DAG line error path.
	badDAGPath := filepath.Join(t.TempDir(), "bad.jsonl")
	_ = os.WriteFile(badDAGPath, []byte("\n{corrupt json\n"), 0o600)
	if _, err := OpenJSONLDAG(badDAGPath); err == nil {
		t.Fatalf("expected error opening corrupt JSONL DAG")
	}

	// loadExistingMetadata ignores subdirs & non-json files.
	_ = os.MkdirAll(filepath.Join(storeDir, "checkpoints", "subdir"), 0o700)
	_ = os.WriteFile(filepath.Join(storeDir, "checkpoints", "notes.txt"), []byte("ignore"), 0o600)
	if _, err := NewManager(ManagerConfig{WorkspaceDir: wsDir, StoreDir: storeDir}); err != nil {
		t.Fatalf("reload with extra files failed: %v", err)
	}

	// copyConflicts skips deleted reason cleanly.
	if err := mgr.copyConflicts(filepath.Join(storeDir, "conflicts-del"), []DriftConflict{{Path: "gone.txt", Reason: "deleted"}}); err != nil {
		t.Fatalf("copyConflicts deleted skip failed: %v", err)
	}

	// Git backend TreeHash:path fallback when GitBlobOID is empty.
	gitMgr, err := NewManager(ManagerConfig{WorkspaceDir: repoDir, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("gitMgr: %v", err)
	}
	gcp, err := gitMgr.CreateCheckpoint(ctx, "git-fallback")
	if err != nil {
		t.Fatalf("gitMgr CreateCheckpoint: %v", err)
	}
	feNoOID := gcp.Files["main.go"]
	feNoOID.GitBlobOID = ""
	if raw, err := gitMgr.readCheckpointFile(ctx, gcp, feNoOID); err != nil || !strings.Contains(string(raw), "package main") {
		t.Fatalf("TreeHash fallback read failed: %q err=%v", string(raw), err)
	}

	// Worktree canceled ctx & manually deleted directory inspection.
	if _, err := wm.Create(canceledCtx, WorktreeCreateOptions{Name: "c"}); err == nil {
		t.Fatalf("Worktree Create canceled ctx")
	}
	if _, err := wm.List(canceledCtx); err == nil {
		t.Fatalf("Worktree List canceled ctx")
	}
	if _, err := wm.ExportPatch(canceledCtx, "x", ""); err == nil {
		t.Fatalf("Worktree ExportPatch canceled ctx")
	}
	if _, err := wm.FinishSession(canceledCtx, "x", WorktreeFinishOptions{}); err == nil {
		t.Fatalf("Worktree FinishSession canceled ctx")
	}
	if _, err := wm.Clean(canceledCtx, WorktreeCleanOptions{}); err == nil {
		t.Fatalf("Worktree Clean canceled ctx")
	}
	vanishWT, err := wm.Create(ctx, WorktreeCreateOptions{Name: "vanish"})
	if err != nil {
		t.Fatalf("create vanish: %v", err)
	}
	_ = os.RemoveAll(vanishWT.Path)
	if stList, err := wm.List(ctx); err != nil || len(stList) != 1 || stList[0].DiskBytes != 0 {
		t.Fatalf("List vanished worktree unexpected: %+v err=%v", stList, err)
	}
	if _, err := wm.Clean(ctx, WorktreeCleanOptions{Name: "vanish", Force: true}); err != nil {
		t.Fatalf("Clean vanished worktree: %v", err)
	}
	if _, err := wm.ExportPatch(ctx, "nonexistent", ""); !errors.Is(err, ErrWorktreeNotFound) {
		t.Fatalf("ExportPatch missing should return ErrWorktreeNotFound")
	}

	// 8. Final precision branches: rollbackRestoreJournal, Undo/Redo default steps=0 + history truncation,
	// RecordAgentState on virtualFS, symlink-to-dir skip, anchored dir-only ignore, same-ts ListCheckpoints tiebreak,
	// Worktree loadAllMeta skip subdir/non-json + corrupt meta + default ActionAuto.
	rbDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(rbDir, "added.txt"), []byte("x"), 0o644)
	rollbackRestoreJournal(rbDir, []rollbackEntry{
		{rel: "restored.txt", existed: true, origBytes: []byte("orig"), origMode: 0o644},
		{rel: "added.txt", existed: false},
	})
	if raw, err := os.ReadFile(filepath.Join(rbDir, "restored.txt")); err != nil || string(raw) != "orig" {
		t.Fatalf("rollbackRestoreJournal restore failed: %q err=%v", string(raw), err)
	}
	if _, err := os.Stat(filepath.Join(rbDir, "added.txt")); !os.IsNotExist(err) {
		t.Fatalf("rollbackRestoreJournal remove failed")
	}
	if isWithinDir(rbDir, "/etc/passwd") {
		t.Fatalf("isWithinDir should reject outside path")
	}

	// VirtualFS RecordAgentState no-op + fixed-clock ListCheckpoints tiebreaker + Undo(0)/Redo(0) + branching history trim.
	fixedT := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	vMgr, _ := NewManager(ManagerConfig{StoreDir: t.TempDir(), VirtualFS: true, Clock: func() time.Time { return fixedT }})
	if err := vMgr.RecordAgentState(ctx); err != nil {
		t.Fatalf("VirtualFS RecordAgentState: %v", err)
	}
	_, _ = vMgr.CreateCheckpoint(ctx, "t1")
	_, _ = vMgr.CreateCheckpoint(ctx, "t2")
	if len(vMgr.ListCheckpoints()) != 2 {
		t.Fatalf("expected 2 checkpoints with same ts")
	}

	histWS := t.TempDir()
	_ = os.MkdirAll(filepath.Join(histWS, "realdir/nested"), 0o755)
	_ = os.Symlink(filepath.Join(histWS, "realdir"), filepath.Join(histWS, "dirlink"))
	_ = os.WriteFile(filepath.Join(histWS, ".gitignore"), []byte("realdir/nested/\n"), 0o644)
	_ = os.WriteFile(filepath.Join(histWS, "realdir/nested/skip.txt"), []byte("skip"), 0o644)
	_ = os.WriteFile(filepath.Join(histWS, "f.txt"), []byte("1"), 0o644)
	hMgr, _ := NewManager(ManagerConfig{WorkspaceDir: histWS, StoreDir: t.TempDir()})
	_, _ = hMgr.CreateCheckpoint(ctx, "h1")
	_ = os.WriteFile(filepath.Join(histWS, "f.txt"), []byte("2"), 0o644)
	_, _ = hMgr.CreateCheckpoint(ctx, "h2")
	if _, err := hMgr.Undo(ctx, 0, RewindOptions{}); err != nil {
		t.Fatalf("Undo(0) default steps=1 failed: %v", err)
	}
	if _, err := hMgr.Redo(ctx, 0, RewindOptions{}); err != nil {
		t.Fatalf("Redo(0) default steps=1 failed: %v", err)
	}
	// Undo once, then CreateCheckpoint to exercise forward-history truncation!
	_, _ = hMgr.Undo(ctx, 1, RewindOptions{})
	_ = os.WriteFile(filepath.Join(histWS, "f.txt"), []byte("3"), 0o644)
	_, _ = hMgr.CreateCheckpoint(ctx, "h3-branch")
	if _, err := hMgr.Redo(ctx, 1, RewindOptions{}); !errors.Is(err, ErrNothingToRedo) {
		t.Fatalf("expected cleared redo stack after new checkpoint")
	}

	// Worktree meta edge cases: subdir, non-json, corrupt json, default ActionAuto.
	_ = os.MkdirAll(filepath.Join(wm.metaDir, "ignored-dir"), 0o700)
	_ = os.WriteFile(filepath.Join(wm.metaDir, "readme.txt"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(wm.metaDir, "corrupt.json"), []byte("{bad"), 0o600)
	if _, err := wm.loadMeta("corrupt"); err == nil {
		t.Fatalf("expected corrupt meta error")
	}
	if _, err := wm.List(ctx); err != nil {
		t.Fatalf("List should skip corrupt/non-json/subdir: %v", err)
	}
	_ = os.Remove(filepath.Join(wm.metaDir, "corrupt.json"))
	defWT, _ := wm.Create(ctx, WorktreeCreateOptions{Name: "def-act"})
	_ = os.WriteFile(filepath.Join(defWT.Path, "d.txt"), []byte("dirty"), 0o644)
	if res, err := wm.FinishSession(ctx, "def-act", WorktreeFinishOptions{}); err != nil || !res.Preserved {
		t.Fatalf("FinishSession default ActionAuto failed: %+v err=%v", res, err)
	}
	_, _ = wm.Clean(ctx, WorktreeCleanOptions{Name: "def-act", Force: true})

	// 9. Additional clean edge checks: Diff/GC canceled ctx, empty lastKnownState drift,
	// copyConflicts missing source, Worktree duplicate create & nonexistent clean, ignore nil.
	if _, err := hMgr.Diff(canceledCtx, "a", "b"); err == nil {
		t.Fatalf("Diff canceled ctx")
	}
	if _, err := hMgr.GC(canceledCtx, GCOptions{}); err == nil {
		t.Fatalf("GC canceled ctx")
	}
	if err := hMgr.copyConflicts(t.TempDir(), []DriftConflict{{Path: "does_not_exist.go", Reason: "modified"}}); err != nil {
		t.Fatalf("copyConflicts missing file should continue cleanly: %v", err)
	}
	freshMgr, _ := NewManager(ManagerConfig{WorkspaceDir: t.TempDir(), StoreDir: t.TempDir()})
	if conflicts, err := freshMgr.detectExternalDrift(ctx); err != nil || len(conflicts) != 0 {
		t.Fatalf("empty lastKnownState drift should be nil: %+v err=%v", conflicts, err)
	}
	var nilFilter *ignoreFilter
	if nilFilter.match("a.txt", false) {
		t.Fatalf("nil ignoreFilter should not match")
	}
	if _, err := wm.Create(ctx, WorktreeCreateOptions{Name: "dup-wt"}); err != nil {
		t.Fatalf("create dup-wt: %v", err)
	}
	if _, err := wm.Create(ctx, WorktreeCreateOptions{Name: "dup-wt"}); err == nil {
		t.Fatalf("duplicate worktree create should fail")
	}
	if _, err := wm.Clean(ctx, WorktreeCleanOptions{Name: "does-not-exist"}); !errors.Is(err, ErrWorktreeNotFound) {
		t.Fatalf("Clean nonexistent should return ErrWorktreeNotFound")
	}
	_, _ = wm.Clean(ctx, WorktreeCleanOptions{Name: "dup-wt", Force: true})
}
