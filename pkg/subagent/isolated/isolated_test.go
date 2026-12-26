package isolated

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// --- Shared Test Mocks & Helpers ---

type mockDTFSClient struct {
	mu              sync.Mutex
	contract        DTFSContract
	contractErr     error
	contractFn      func(ctx context.Context, mp string) (DTFSContract, error)
	syncFSCalls     int
	snapshotCalls   int
	cloneCalls      int
	removeTreeCalls []string
	snapDeleteCalls []string
	snapshotErrFn   func(attempt int, req SnapshotRequest) error
	cloneErrFn      func(attempt int, req CloneRequest) error
	bosUploadSnap   int64
	bosUploadClone  int64
	snapReady       bool
	snapEpoch       uint64
	sourceDir       string
	activeSnapshots map[string]string // snapID -> sourcePath
	seq             atomic.Uint64
}

func newMockDTFSClient(mountPoint, sourceDir string) *mockDTFSClient {
	return &mockDTFSClient{
		contract: DTFSContract{
			MountPoint:        mountPoint,
			Driver:            "dtfs-fuse-v2",
			CoherenceMode:     "SingleWriter<->SharedCoherent",
			Exclusive:         false,
			CoherenceEndpoint: "http://127.0.0.1:19400",
			ClaimDegraded:     false,
			ClaimEpoch:        7,
			MaxSnapshots:      64,
			ActiveSnapshots:   0,
			SupportsSnapshot:  true,
			SupportsClone:     true,
		},
		snapReady:       true,
		sourceDir:       sourceDir,
		activeSnapshots: make(map[string]string),
	}
}

func (c *mockDTFSClient) Contract(ctx context.Context, mountPoint string) (DTFSContract, error) {
	c.mu.Lock()
	fn := c.contractFn
	err := c.contractErr
	ct := c.contract
	ct.ActiveSnapshots = len(c.activeSnapshots)
	if ct.MountPoint == "" {
		ct.MountPoint = mountPoint
	}
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, mountPoint)
	}
	return ct, err
}

func (c *mockDTFSClient) SyncFS(_ context.Context, _ string) error {
	c.mu.Lock()
	c.syncFSCalls++
	c.mu.Unlock()
	return nil
}

func (c *mockDTFSClient) Snapshot(_ context.Context, req SnapshotRequest) (SnapshotResult, error) {
	c.mu.Lock()
	c.snapshotCalls++
	attempt := c.snapshotCalls
	errFn := c.snapshotErrFn
	ready := c.snapReady
	bos := c.bosUploadSnap
	epoch := c.snapEpoch
	if epoch == 0 {
		epoch = c.contract.ClaimEpoch
	}
	c.mu.Unlock()

	if !req.WaitReady {
		return SnapshotResult{}, errors.New("wait_ready must be true")
	}
	if errFn != nil {
		if err := errFn(attempt, req); err != nil {
			return SnapshotResult{}, err
		}
	}
	snapID := fmt.Sprintf("snap-%d", c.seq.Add(1))
	c.mu.Lock()
	c.activeSnapshots[snapID] = req.SourcePath
	c.mu.Unlock()
	return SnapshotResult{
		SnapshotID:     snapID,
		Ready:          ready,
		BOSUploadBytes: bos,
		ClaimEpoch:     epoch,
	}, nil
}

func (c *mockDTFSClient) Clone(_ context.Context, req CloneRequest) (CloneResult, error) {
	c.mu.Lock()
	c.cloneCalls++
	attempt := c.cloneCalls
	errFn := c.cloneErrFn
	src := c.activeSnapshots[req.SnapshotID]
	if src == "" {
		src = c.sourceDir
	}
	bos := c.bosUploadClone
	epoch := c.contract.ClaimEpoch
	c.mu.Unlock()

	if errFn != nil {
		if err := errFn(attempt, req); err != nil {
			// Simulate partial leftover dir created before quota/space error to test atomic cleanup!
			_ = os.MkdirAll(req.DestPath, 0o700)
			_ = os.WriteFile(filepath.Join(req.DestPath, ".partial"), []byte("x"), 0o600)
			return CloneResult{}, err
		}
	}
	if _, _, err := boundedSparseCopy(src, req.DestPath, DefaultMaxCopyBytes, DefaultMaxCopyFiles); err != nil {
		return CloneResult{}, err
	}
	return CloneResult{
		ClonePath:      req.DestPath,
		BOSUploadBytes: bos,
		ClaimEpoch:     epoch,
	}, nil
}

func (c *mockDTFSClient) RemoveTree(_ context.Context, _ string, targetPath string) error {
	c.mu.Lock()
	c.removeTreeCalls = append(c.removeTreeCalls, targetPath)
	c.mu.Unlock()
	return os.RemoveAll(targetPath)
}

func (c *mockDTFSClient) SnapshotDelete(_ context.Context, _ string, snapshotID string) error {
	c.mu.Lock()
	c.snapDeleteCalls = append(c.snapDeleteCalls, snapshotID)
	delete(c.activeSnapshots, snapshotID)
	c.mu.Unlock()
	return nil
}

func fakeMountInfo(dtfsMount string) func() ([]byte, error) {
	escaped := strings.ReplaceAll(dtfsMount, " ", `\040`)
	content := fmt.Sprintf(
		"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"+
			"48 22 0:42 / %s rw,nosuid,nodev shared:2 - fuse.dtfs dtfs-fuse-v2 rw,allow_other\n",
		escaped,
	)
	return func() ([]byte, error) {
		return []byte(content), nil
	}
}

func healthyLinuxProbes(cgRoot string) LinuxProbeHooks {
	return LinuxProbeHooks{
		GOOS:       "linux",
		CgroupRoot: cgRoot,
		CheckUserNS: func() error {
			return nil
		},
		CheckPivotRoot: func() error {
			return nil
		},
		CheckSeccompTSYNC: func() error {
			return nil
		},
		CheckCgroupV2: func(_ string) ([]string, bool, error) {
			return []string{"cpu", "memory", "pids", "io"}, true, nil
		},
	}
}

func setupGitFixture(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-q")
	writeFileHelper(t, filepath.Join(dir, ".gagignore"), "# comment\n*.tmp\nignored_dir/\n!keep.tmp\n", 0o644)
	writeFileHelper(t, filepath.Join(dir, "main.go"), "package demo\n\nfunc Hello() string {\n\treturn \"v1\"\n}\n", 0o644)
	writeFileHelper(t, filepath.Join(dir, "rename_me.txt"), "unique rename payload line 1\nline 2\n", 0o644)
	writeFileHelper(t, filepath.Join(dir, "remove_me.txt"), "obsolete content\n", 0o644)
	writeFileHelper(t, filepath.Join(dir, "script.sh"), "#!/usr/bin/env bash\necho ok\n", 0o644)
	writeFileHelper(t, filepath.Join(dir, "blob.bin"), string([]byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0x03}), 0o644)
	if err := os.Symlink("main.go", filepath.Join(dir, "entry.link")); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-q", "-m", "initial")

	// Add an untracked non-ignored file and an ignored file so all 5 backends must handle untracked + .gagignore identically.
	writeFileHelper(t, filepath.Join(dir, "untracked_base.txt"), "untracked baseline content\n", 0o644)
	writeFileHelper(t, filepath.Join(dir, "skip.tmp"), "ignored temp file\n", 0o644)
	writeFileHelper(t, filepath.Join(dir, "keep.tmp"), "negated ignore keep\n", 0o644)
	writeFileHelper(t, filepath.Join(dir, "ignored_dir", "hidden.txt"), "inside ignored dir\n", 0o644)

	cmd := exec.Command("git", "-C", dir, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func writeFileHelper(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

func applyStandardCloneMutations(t *testing.T, cloneDir string) {
	t.Helper()
	// 1. Add new text file
	writeFileHelper(t, filepath.Join(cloneDir, "added.txt"), "brand new file\nline two\n", 0o644)
	// 2. Modify tracked text file
	writeFileHelper(t, filepath.Join(cloneDir, "main.go"), "package demo\n\nfunc Hello() string {\n\treturn \"v2\"\n}\n", 0o644)
	// 3. Modify untracked baseline file
	writeFileHelper(t, filepath.Join(cloneDir, "untracked_base.txt"), "untracked updated content\n", 0o644)
	// 4. Rename file
	if err := os.Rename(filepath.Join(cloneDir, "rename_me.txt"), filepath.Join(cloneDir, "renamed_done.txt")); err != nil {
		t.Fatal(err)
	}
	// 5. Delete file
	if err := os.Remove(filepath.Join(cloneDir, "remove_me.txt")); err != nil {
		t.Fatal(err)
	}
	// 6. Permission bit change 0644 -> 0755
	if err := os.Chmod(filepath.Join(cloneDir, "script.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 7. Binary file modification
	writeFileHelper(t, filepath.Join(cloneDir, "blob.bin"), string([]byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x09, 0x08, 0x07}), 0o644)
	// 8. Symlink target change
	if err := os.Remove(filepath.Join(cloneDir, "entry.link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("added.txt", filepath.Join(cloneDir, "entry.link")); err != nil {
		t.Fatal(err)
	}
	// 9. Ignored file mutation (must NOT appear in WorkspaceDiff!)
	writeFileHelper(t, filepath.Join(cloneDir, "noise.tmp"), "must be ignored\n", 0o644)
	writeFileHelper(t, filepath.Join(cloneDir, "ignored_dir", "extra.txt"), "also ignored\n", 0o644)
}

type mockEventObserver struct {
	mu      sync.Mutex
	updates []events.SubagentUpdatePayload
	notices []events.NoticePayload
}

func (o *mockEventObserver) OnSubagentUpdate(ev events.SubagentUpdatePayload) {
	o.mu.Lock()
	o.updates = append(o.updates, ev)
	o.mu.Unlock()
}

func (o *mockEventObserver) OnNotice(ev events.NoticePayload) {
	o.mu.Lock()
	o.notices = append(o.notices, ev)
	o.mu.Unlock()
}

type fakeProcReader struct {
	mu     sync.RWMutex
	procs  map[int]ProcIdentity
	groups map[int][]ProcIdentity
}

func (f *fakeProcReader) ReadProcStat(pid int) (ProcIdentity, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	id, ok := f.procs[pid]
	if !ok {
		return ProcIdentity{}, os.ErrNotExist
	}
	return id, nil
}

func (f *fakeProcReader) ListProcessGroup(pgid int) ([]ProcIdentity, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if members, ok := f.groups[pgid]; ok {
		return append([]ProcIdentity(nil), members...), nil
	}
	var out []ProcIdentity
	for _, id := range f.procs {
		if id.PGID == pgid && id.State != 'Z' {
			out = append(out, id)
		}
	}
	return out, nil
}

// --- TC-GAG-DTFS-001: Warm DTFS Spawn, Alias "process", 0B BOS & <20ms Atomic Rename Teardown ---

func TestDTFSWarmSpawnAndFastTeardown(t *testing.T) {
	mountRoot := t.TempDir()
	wsDir := filepath.Join(mountRoot, "repos", "sample")
	setupGitFixture(t, wsDir)

	reg := telemetry.NewRegistry()
	std, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	metrics, err := NewMetrics(reg, std)
	if err != nil {
		t.Fatal(err)
	}
	auditSink := audit.NewMemSink()
	auditLog := NewAuditLogger(auditSink, nil)

	mockClient := newMockDTFSClient(mountRoot, wsDir)
	dtfsMgr := NewDTFSManager(DTFSManagerConfig{
		Client:          mockClient,
		MountInfoReader: fakeMountInfo(mountRoot),
		Metrics:         metrics,
		Audit:           auditLog,
	})
	cowMgr := NewCoWManager(CoWManagerConfig{
		DTFS:      dtfsMgr,
		TmpfsRoot: filepath.Join(t.TempDir(), "tmpfs"),
		Metrics:   metrics,
		Audit:     auditLog,
	})
	cgRoot := filepath.Join(t.TempDir(), "cgroup")
	isolator := NewOSIsolator(OSIsolatorConfig{
		GOOS:        "linux",
		LinuxProbes: healthyLinuxProbes(cgRoot),
		Metrics:     metrics,
		Audit:       auditLog,
	})
	backend := NewIsolatedBackend(IsolatedBackendConfig{
		CoW:      cowMgr,
		Isolator: isolator,
		LeaseDir: filepath.Join(t.TempDir(), "leases"),
		Metrics:  metrics,
		Audit:    auditLog,
	})

	// Verify both canonical "isolated" and compatibility alias "process" via IsolatedDispatcher.
	obs := &mockEventObserver{}
	dispatcher := NewIsolatedDispatcher(backend, func(ctx context.Context, h spi.SandboxHandle, req spi.SubagentRequest) (string, int, error) {
		if h.Backend != string(BackendDTFS) {
			return "", 0, fmt.Errorf("expected dtfs backend, got %q", h.Backend)
		}
		if !strings.HasPrefix(h.WorkspacePath, filepath.Join(mountRoot, DefaultDTFSSandboxDirName)+string(filepath.Separator)) {
			return "", 0, fmt.Errorf("clone path %q not under external .gag-sandboxes", h.WorkspacePath)
		}
		if err := os.WriteFile(filepath.Join(h.WorkspacePath, "worker.txt"), []byte("ok\n"), 0o644); err != nil {
			return "", 0, err
		}
		return "done:" + req.Name, 1, nil
	}, MergeStrategyPatchOnly, obs)

	ctx := context.Background()
	for i, isoVal := range []spi.SubagentIsolation{spi.IsolationIsolated, spi.SubagentIsolation("process")} {
		h, err := dispatcher.Dispatch(ctx, spi.SubagentRequest{
			ID:               fmt.Sprintf("warm-%d", i),
			SessionID:        "sess-warm",
			Name:             fmt.Sprintf("w-%d", i),
			Prompt:           "test dtfs warm spawn",
			Isolation:        isoVal,
			IsolationBackend: "dtfs",
			WorkspaceDir:     wsDir,
		})
		if err != nil {
			t.Fatalf("dispatch %q failed: %v", isoVal, err)
		}
		if h.Isolation != spi.IsolationIsolated {
			t.Fatalf("expected normalized isolation=isolated, got %q", h.Isolation)
		}
		res, err := dispatcher.Wait(ctx, h.ID)
		if err != nil {
			t.Fatalf("wait %s: %v", h.ID, err)
		}
		if res.Status != spi.SubagentStatusCompleted || res.IsolationBackend != "dtfs" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if res.Diff == nil || len(res.Diff.Added) != 1 || res.Diff.Added[0] != "worker.txt" {
			t.Fatalf("unexpected diff: %+v", res.Diff)
		}
	}

	// Explicitly measure foreground fast teardown latency (< 20ms) and verify async cleanup.
	lease, err := dtfsMgr.CreateClone(ctx, "sess-teardown", "lease-fast-1", wsDir)
	if err != nil {
		t.Fatalf("CreateClone: %v", err)
	}
	if lease.BOSUploadBytes != 0 {
		t.Fatalf("expected 0 B BOS upload, got %d", lease.BOSUploadBytes)
	}
	fgDur, err := dtfsMgr.FastTeardown(ctx, lease)
	if err != nil {
		t.Fatalf("FastTeardown: %v", err)
	}
	if fgDur >= 20*time.Millisecond {
		t.Fatalf("foreground atomic rename teardown took %v, want < 20ms", fgDur)
	}
	if err := dtfsMgr.WaitAsyncCleanups(ctx); err != nil {
		t.Fatalf("WaitAsyncCleanups: %v", err)
	}
	if dtfsMgr.ActiveSnapshotCount("sess-teardown") != 0 {
		t.Fatalf("expected 0 active snapshots after async cleanup")
	}

	mockClient.mu.Lock()
	if mockClient.syncFSCalls < 3 || mockClient.snapshotCalls < 3 || mockClient.cloneCalls < 3 {
		t.Fatalf("unexpected rpc counts: syncfs=%d snap=%d clone=%d", mockClient.syncFSCalls, mockClient.snapshotCalls, mockClient.cloneCalls)
	}
	if len(mockClient.removeTreeCalls) < 3 || len(mockClient.snapDeleteCalls) < 3 {
		t.Fatalf("expected async remove_tree and snapshot_delete calls, got remove=%d snapDel=%d", len(mockClient.removeTreeCalls), len(mockClient.snapDeleteCalls))
	}
	mockClient.mu.Unlock()

	// Exercise real ExecDTFSClient against an httptest RPC server + syncfs.
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch body.Method {
		case "snapshot":
			_ = json.NewEncoder(w).Encode(SnapshotResult{SnapshotID: "http-snap-1", Ready: true, BOSUploadBytes: 0, ClaimEpoch: 7})
		case "clone":
			_ = json.NewEncoder(w).Encode(CloneResult{ClonePath: "/tmp/c", BOSUploadBytes: 0, ClaimEpoch: 7})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer rpcSrv.Close()

	execClient := &ExecDTFSClient{RPCEndpoint: rpcSrv.URL, HTTPClient: rpcSrv.Client()}
	if err := execClient.SyncFS(ctx, wsDir); err != nil {
		t.Fatalf("ExecDTFSClient.SyncFS failed: %v", err)
	}
	if sr, err := execClient.Snapshot(ctx, SnapshotRequest{MountPoint: mountRoot, SourcePath: wsDir}); err != nil || sr.SnapshotID != "http-snap-1" {
		t.Fatalf("ExecDTFSClient.Snapshot: res=%+v err=%v", sr, err)
	}
	if cr, err := execClient.Clone(ctx, CloneRequest{MountPoint: mountRoot, SnapshotID: "http-snap-1", DestPath: "/tmp/c"}); err != nil || cr.BOSUploadBytes != 0 {
		t.Fatalf("ExecDTFSClient.Clone: res=%+v err=%v", cr, err)
	}
	if err := execClient.RemoveTree(ctx, mountRoot, "/tmp/t"); err != nil {
		t.Fatalf("ExecDTFSClient.RemoveTree: %v", err)
	}
	if err := execClient.SnapshotDelete(ctx, mountRoot, "http-snap-1"); err != nil {
		t.Fatalf("ExecDTFSClient.SnapshotDelete: %v", err)
	}
	// Verify ExecDTFSClient handles HTTP 503 properly.
	busySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	defer busySrv.Close()
	busyClient := &ExecDTFSClient{RPCEndpoint: busySrv.URL, HTTPClient: busySrv.Client()}
	if _, err := busyClient.Snapshot(ctx, SnapshotRequest{MountPoint: mountRoot}); !IsDTFSBusy(err) {
		t.Fatalf("expected IsDTFSBusy for HTTP 503, got %v", err)
	}
}

// --- TC-GAG-DTFS-002: 5-Level CoW Fallback Matrix + Darwin APFS Mapping + Explicit Fail-Closed ---

func TestIsolationBackendFallbackMatrix(t *testing.T) {
	ctx := context.Background()
	gitWS := filepath.Join(t.TempDir(), "git-repo")
	setupGitFixture(t, gitWS)
	plainWS := filepath.Join(t.TempDir(), "plain-dir")
	writeFileHelper(t, filepath.Join(plainWS, "hello.txt"), "hello\n", 0o644)

	reg := telemetry.NewRegistry()
	metrics, _ := NewMetrics(reg, nil)

	// 1. Level 2: Reflink selected when DTFS unavailable.
	cowReflink := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs"),
		Metrics:     metrics,
		Hooks: CoWBackendHooks{
			GOOS:         "linux",
			ProbeReflink: func(_ context.Context, _ string) error { return nil },
			CloneReflink: func(_ context.Context, src, dst string) error {
				_, _, err := boundedSparseCopy(src, dst, DefaultMaxCopyBytes, DefaultMaxCopyFiles)
				return err
			},
		},
	})
	ws, err := cowReflink.Prepare(ctx, "s1", "l-reflink", gitWS, BackendAuto)
	if err != nil || ws.Backend != BackendReflink {
		t.Fatalf("expected reflink, got ws=%+v err=%v", ws, err)
	}
	if len(ws.Fallbacks) != 1 || ws.Fallbacks[0].From != BackendDTFS || ws.Fallbacks[0].To != BackendReflink {
		t.Fatalf("unexpected fallbacks: %+v", ws.Fallbacks)
	}
	_, _ = cowReflink.Teardown(ctx, ws)

	// 2. Level 2 (macOS): APFS selected automatically, AND explicit "reflink" maps to "apfs".
	cowDarwin := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-mac"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs-mac"),
		Metrics:     metrics,
		Hooks: CoWBackendHooks{
			GOOS:      "darwin",
			ProbeAPFS: func(_ context.Context, _ string) error { return nil },
		},
	})
	wsAPFS, err := cowDarwin.Prepare(ctx, "s1", "l-apfs", gitWS, BackendReflink)
	if err != nil || wsAPFS.Backend != BackendAPFS {
		t.Fatalf("expected darwin reflink->apfs mapping, got ws=%+v err=%v", wsAPFS, err)
	}
	_, _ = cowDarwin.Teardown(ctx, wsAPFS)

	// 3. Level 3: OverlayFS selected when DTFS & Reflink fail.
	unmounted := false
	cowOverlay := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-ovl"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs-ovl"),
		Metrics:     metrics,
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return nil },
			MountOverlayFS: func(_ context.Context, lower, _, _, merged string) error {
				_, _, err := boundedSparseCopy(lower, merged, DefaultMaxCopyBytes, DefaultMaxCopyFiles)
				return err
			},
			UnmountOverlayFS: func(_ context.Context, _ string) error {
				unmounted = true
				return nil
			},
		},
	})
	wsOvl, err := cowOverlay.Prepare(ctx, "s1", "l-ovl", gitWS, BackendAuto)
	if err != nil || wsOvl.Backend != BackendOverlayFS {
		t.Fatalf("expected overlayfs, got ws=%+v err=%v", wsOvl, err)
	}
	_, _ = cowOverlay.Teardown(ctx, wsOvl)
	if !unmounted {
		t.Fatalf("expected UnmountOverlayFS to be called during teardown")
	}

	// 4. Level 4: Git worktree selected when DTFS, Reflink, OverlayFS unavailable.
	cowWT := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-wt"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs-wt"),
		Metrics:     metrics,
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
		},
	})
	wsWT, err := cowWT.Prepare(ctx, "s1", "l-wt", gitWS, BackendAuto)
	if err != nil || wsWT.Backend != BackendWorktree {
		t.Fatalf("expected worktree, got ws=%+v err=%v", wsWT, err)
	}
	_, _ = cowWT.Teardown(ctx, wsWT)

	// 5. Level 5: Bounded sparse-copy fallback on non-git workspace with explicit degraded_backend=copy warning.
	wsCopy, err := cowWT.Prepare(ctx, "s1", "l-copy", plainWS, BackendAuto)
	if err != nil || wsCopy.Backend != BackendCopy {
		t.Fatalf("expected copy fallback, got ws=%+v err=%v", wsCopy, err)
	}
	if !wsCopy.Degraded || wsCopy.Warning != "degraded_backend=copy" {
		t.Fatalf("expected degraded_backend=copy warning, got degraded=%t warning=%q", wsCopy.Degraded, wsCopy.Warning)
	}
	_, _ = cowWT.Teardown(ctx, wsCopy)

	// 6. Bounded sparse-copy limit enforcement (fail-closed + 0 partial dir leftovers).
	sbxSmall := filepath.Join(t.TempDir(), "sbx-small")
	cowSmall := NewCoWManager(CoWManagerConfig{
		SandboxRoot:  sbxSmall,
		TmpfsRoot:    filepath.Join(t.TempDir(), "tmpfs-small"),
		MaxCopyBytes: 2,
		Metrics:      metrics,
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
		},
	})
	if _, err := cowSmall.Prepare(ctx, "s1", "l-overcap", plainWS, BackendAuto); !errors.Is(err, ErrSparseCopyLimitExceeded) {
		t.Fatalf("expected ErrSparseCopyLimitExceeded, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(sbxSmall, "l-overcap")); !os.IsNotExist(statErr) {
		t.Fatalf("partial copy dir must be cleaned up on limit error")
	}

	// 7. Explicit unavailable backend MUST fail closed with ERR_ISOLATION_BACKEND_UNAVAILABLE.
	for _, explicit := range []Backend{BackendDTFS, BackendReflink, BackendAPFS, BackendOverlayFS} {
		_, err := cowWT.Prepare(ctx, "s1", "l-explicit-"+string(explicit), plainWS, explicit)
		if !errors.Is(err, ErrIsolationBackendUnavailable) || ErrorCode(err) != CodeIsolationBackendUnavailable {
			t.Fatalf("explicit %s expected ERR_ISOLATION_BACKEND_UNAVAILABLE, got %v", explicit, err)
		}
	}
	if _, err := ParseBackend("bogus-backend"); !errors.Is(err, ErrIsolationBackendUnavailable) {
		t.Fatalf("expected ERR_ISOLATION_BACKEND_UNAVAILABLE for unknown backend, got %v", err)
	}
}

// --- TC-GAG-DTFS-003: EBUSY/503 Retry, Exclusive Auto Fallback, EDQUOT/ENOSPC Rollback, 9th Snapshot Cap ---

func TestDTFSErrorRetryQuotaAndSnapshotCap(t *testing.T) {
	ctx := context.Background()
	mountRoot := t.TempDir()
	wsDir := filepath.Join(mountRoot, "workspace")
	writeFileHelper(t, filepath.Join(wsDir, "a.txt"), "hello\n", 0o644)

	reg := telemetry.NewRegistry()
	metrics, _ := NewMetrics(reg, nil)
	noSleep := func(_ context.Context, _ time.Duration) error { return nil }

	// 1. Transient EBUSY + HTTP 503 retries and succeeds on 3rd attempt.
	client := newMockDTFSClient(mountRoot, wsDir)
	client.snapshotErrFn = func(attempt int, _ SnapshotRequest) error {
		if attempt == 1 {
			return syscall.EBUSY
		}
		if attempt == 2 {
			return &DTFSHTTPStatusError{StatusCode: http.StatusServiceUnavailable, Message: "overloaded"}
		}
		return nil
	}
	dtfsMgr := NewDTFSManager(DTFSManagerConfig{
		Client:          client,
		MountInfoReader: fakeMountInfo(mountRoot),
		MaxBusyRetries:  3,
		SleepFunc:       noSleep,
		Metrics:         metrics,
	})

	lease1, err := dtfsMgr.CreateClone(ctx, "sess-cap", "l-0", wsDir)
	if err != nil {
		t.Fatalf("expected retry recovery on 3rd attempt, got %v", err)
	}
	if client.snapshotCalls != 3 {
		t.Fatalf("expected 3 snapshot attempts, got %d", client.snapshotCalls)
	}

	// 2. Per-session hard cap <= 8 snapshots: 7 more succeed (total 8), 9th fails with ErrSnapshotLimitReached.
	client.snapshotErrFn = nil
	leases := []DTFSCloneLease{lease1}
	for i := 1; i < 8; i++ {
		l, err := dtfsMgr.CreateClone(ctx, "sess-cap", fmt.Sprintf("l-%d", i), wsDir)
		if err != nil {
			t.Fatalf("clone %d failed unexpectedly: %v", i, err)
		}
		leases = append(leases, l)
	}
	snapBefore9th := client.snapshotCalls
	if _, err := dtfsMgr.CreateClone(ctx, "sess-cap", "l-8-ninth", wsDir); !errors.Is(err, ErrSnapshotLimitReached) || !errors.Is(err, spi.ErrQuotaExceeded) {
		t.Fatalf("9th snapshot must fail with ErrSnapshotLimitReached, got %v", err)
	}
	if client.snapshotCalls != snapBefore9th {
		t.Fatalf("9th snapshot must be rejected BEFORE RPC (calls before=%d after=%d)", snapBefore9th, client.snapshotCalls)
	}

	// Tear down all 8 cleanly.
	for _, l := range leases {
		if _, err := dtfsMgr.FastTeardown(ctx, l); err != nil {
			t.Fatalf("FastTeardown %s: %v", l.LeaseID, err)
		}
	}
	if err := dtfsMgr.WaitAsyncCleanups(ctx); err != nil {
		t.Fatalf("WaitAsyncCleanups: %v", err)
	}

	// 3. EDQUOT / ENOSPC triggers atomic fail-closed rollback with 0 leftover dirs in .gag-sandboxes and .gag-trash.
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"EDQUOT_on_clone", syscall.EDQUOT},
		{"ENOSPC_on_snapshot", syscall.ENOSPC},
	} {
		client.snapshotErrFn = nil
		client.cloneErrFn = nil
		if tc.name == "EDQUOT_on_clone" {
			client.cloneErrFn = func(_ int, _ CloneRequest) error { return tc.err }
		} else {
			client.snapshotErrFn = func(_ int, _ SnapshotRequest) error { return tc.err }
		}
		_, err := dtfsMgr.CreateClone(ctx, "sess-quota", "l-"+tc.name, wsDir)
		if !errors.Is(err, ErrDTFSQuotaOrSpace) || !errors.Is(err, spi.ErrQuotaExceeded) {
			t.Fatalf("%s: expected ErrDTFSQuotaOrSpace, got %v", tc.name, err)
		}
		// Zero residual dirs in .gag-sandboxes and .gag-trash!
		for _, hidden := range []string{DefaultDTFSSandboxDirName, DefaultDTFSTrashDirName} {
			entries, _ := os.ReadDir(filepath.Join(mountRoot, hidden))
			if len(entries) != 0 {
				t.Fatalf("%s: expected 0 leftover entries in %s, got %d", tc.name, hidden, len(entries))
			}
		}
		if dtfsMgr.ActiveSnapshotCount("sess-quota") != 0 {
			t.Fatalf("%s: snapshot slot leaked on failure", tc.name)
		}
	}

	// 4. EBUSY caused by exclusive mount triggers auto fallback to next CoW backend.
	client.snapshotErrFn = func(_ int, _ SnapshotRequest) error { return syscall.EBUSY }
	client.cloneErrFn = nil
	calls := 0
	client.contractFn = func(_ context.Context, mp string) (DTFSContract, error) {
		calls++
		ct := client.contract
		ct.MountPoint = mp
		if calls >= 2 {
			ct.Exclusive = true
		}
		return ct, nil
	}
	cowMgr := NewCoWManager(CoWManagerConfig{
		DTFS:        dtfsMgr,
		SandboxRoot: filepath.Join(t.TempDir(), "sbx"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs"),
		Metrics:     metrics,
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
		},
	})
	ws, err := cowMgr.Prepare(ctx, "sess-excl", "l-excl", wsDir, BackendAuto)
	if err != nil || ws.Backend != BackendCopy {
		t.Fatalf("expected auto fallback after exclusive EBUSY, got ws=%+v err=%v", ws, err)
	}
	if len(ws.Fallbacks) == 0 || ws.Fallbacks[0].Reason != "dtfs_exclusive_mount" {
		t.Fatalf("expected dtfs_exclusive_mount fallback reason, got %+v", ws.Fallbacks)
	}
	_, _ = cowMgr.Teardown(ctx, ws)
}

// --- TC-GAG-DTFS-004: Structured WorkspaceDiff, Discard, PatchOnly, Atomic MergeBack + Rollback + Conflict ---

func TestWorkspaceDiffAndAtomicMergeBack(t *testing.T) {
	ctx := context.Background()
	parentDir := filepath.Join(t.TempDir(), "parent")
	setupGitFixture(t, parentDir)

	cowMgr := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs"),
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
		},
	})

	// 1. Discard strategy: parent untouched, clone destroyed.
	wsDiscard, err := cowMgr.Prepare(ctx, "s1", "l-discard", parentDir, BackendCopy)
	if err != nil {
		t.Fatal(err)
	}
	applyStandardCloneMutations(t, wsDiscard.ClonePath)
	discRes, err := ApplyMergeStrategy(ctx, wsDiscard, cowMgr, MergeOptions{Strategy: MergeStrategyDiscard})
	if err != nil {
		t.Fatalf("discard failed: %v", err)
	}
	if discRes.Applied || discRes.ClonePreserved {
		t.Fatalf("discard must not apply or keep clone: %+v", discRes)
	}
	if _, err := os.Stat(wsDiscard.ClonePath); !os.IsNotExist(err) {
		t.Fatalf("discard must destroy clone path")
	}

	// 2. PatchOnly strategy: full WorkspaceDiff extracted, parent untouched, clone preserved.
	wsPatch, err := cowMgr.Prepare(ctx, "s1", "l-patch", parentDir, BackendCopy)
	if err != nil {
		t.Fatal(err)
	}
	defer cowMgr.Teardown(ctx, wsPatch)
	applyStandardCloneMutations(t, wsPatch.ClonePath)
	patchRes, err := ApplyMergeStrategy(ctx, wsPatch, cowMgr, MergeOptions{Strategy: MergeStrategyPatchOnly})
	if err != nil {
		t.Fatalf("patch_only failed: %v", err)
	}
	d := patchRes.Diff
	if d.BaseTreeHash == "" || d.HeadTreeHash == "" || d.BaseTreeHash == d.HeadTreeHash {
		t.Fatalf("invalid tree hashes: base=%s head=%s", d.BaseTreeHash, d.HeadTreeHash)
	}
	if len(d.Added) != 1 || d.Added[0] != "added.txt" {
		t.Fatalf("unexpected Added: %v", d.Added)
	}
	if len(d.Deleted) != 1 || d.Deleted[0] != "remove_me.txt" {
		t.Fatalf("unexpected Deleted: %v", d.Deleted)
	}
	if len(d.Renamed) != 1 || d.Renamed[0] != "rename_me.txt -> renamed_done.txt" {
		t.Fatalf("unexpected Renamed: %v", d.Renamed)
	}
	if !strings.Contains(d.UnifiedPatch, "return \"v2\"") || !strings.Contains(d.UnifiedPatch, "Binary files differ") {
		t.Fatalf("unified patch missing expected text/binary diffs:\n%s", d.UnifiedPatch)
	}
	// Verify ignored files did not leak into diff.
	for _, f := range d.Files {
		if strings.HasSuffix(f.Path, "noise.tmp") || strings.Contains(f.Path, "ignored_dir") {
			t.Fatalf("ignored path leaked into diff: %s", f.Path)
		}
	}

	// 3. Atomic MergeBack rollback on mid-commit I/O error restores exact pre-commit parent tree hash!
	beforeSnap, err := CaptureTreeSnapshot(parentDir)
	if err != nil {
		t.Fatal(err)
	}
	callIdx := 0
	_, err = ApplyMergeStrategy(ctx, wsPatch, cowMgr, MergeOptions{
		Strategy: MergeStrategyMergeBack,
		CommitHook: func(relPath string) error {
			callIdx++
			if callIdx == 3 {
				return errors.New("simulated mid-commit disk I/O error")
			}
			return nil
		},
	})
	if err == nil {
		t.Fatalf("expected error on injected CommitHook failure")
	}
	afterRollbackSnap, err := CaptureTreeSnapshot(parentDir)
	if err != nil {
		t.Fatal(err)
	}
	if afterRollbackSnap.TreeHash != beforeSnap.TreeHash {
		t.Fatalf("rollback failed to restore exact parent state: before=%s after=%s", beforeSnap.TreeHash, afterRollbackSnap.TreeHash)
	}

	// 4. Clean Atomic MergeBack succeeds and parent tree hash equals HeadTreeHash!
	mergeRes, err := ApplyMergeStrategy(ctx, wsPatch, cowMgr, MergeOptions{Strategy: MergeStrategyMergeBack})
	if err != nil {
		t.Fatalf("clean merge_back failed: %v", err)
	}
	if !mergeRes.Applied || mergeRes.ParentTreeHash != d.HeadTreeHash {
		t.Fatalf("parent tree hash mismatch after merge_back: got=%s want=%s", mergeRes.ParentTreeHash, d.HeadTreeHash)
	}
	fi, err := os.Stat(filepath.Join(parentDir, "script.sh"))
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("expected script.sh mode 0755 after merge_back, got %v err=%v", fi.Mode().Perm(), err)
	}
	linkTarget, err := os.Readlink(filepath.Join(parentDir, "entry.link"))
	if err != nil || linkTarget != "added.txt" {
		t.Fatalf("expected entry.link -> added.txt, got %q err=%v", linkTarget, err)
	}

	// 5. Concurrent parent drift -> fail-closed MergeConflictError, clone preserved, parent NOT overwritten!
	wsConflict, err := cowMgr.Prepare(ctx, "s1", "l-conflict", parentDir, BackendCopy)
	if err != nil {
		t.Fatal(err)
	}
	defer cowMgr.Teardown(ctx, wsConflict)
	writeFileHelper(t, filepath.Join(wsConflict.ClonePath, "main.go"), "package demo // from subagent\n", 0o644)
	writeFileHelper(t, filepath.Join(parentDir, "main.go"), "package demo // concurrent parent edit\n", 0o644)

	_, err = ApplyMergeStrategy(ctx, wsConflict, cowMgr, MergeOptions{Strategy: MergeStrategyMergeBack})
	var mce *MergeConflictError
	if !errors.As(err, &mce) || !errors.Is(err, spi.ErrConflict) || ErrorCode(err) != CodeMergeConflict {
		t.Fatalf("expected MergeConflictError, got %v", err)
	}
	if mce.ClonePath != wsConflict.ClonePath || len(mce.Conflicts) != 1 || mce.Conflicts[0] != "main.go" {
		t.Fatalf("unexpected MergeConflictError details: %+v", mce)
	}
	if _, statErr := os.Stat(wsConflict.ClonePath); statErr != nil {
		t.Fatalf("clone dir must be preserved on MergeConflictError: %v", statErr)
	}
	parentData, _ := os.ReadFile(filepath.Join(parentDir, "main.go"))
	if !strings.Contains(string(parentData), "concurrent parent edit") {
		t.Fatalf("parent file was overwritten during conflict: %q", string(parentData))
	}
}

// --- TC-GAG-DTFS-005: Linux OS Sandbox Hardening, Cgroup v2 Limits & Zero-Secret Worker Env ---

func TestLinuxOSSandboxHardeningAndZeroSecrets(t *testing.T) {
	ctx := context.Background()
	wsDir := filepath.Join(t.TempDir(), "ws")
	writeFileHelper(t, filepath.Join(wsDir, "README.md"), "ok\n", 0o644)

	// 1. Verify zero-credential environment scrubbing & volatile path diversion.
	red := redactor.New()
	syntheticSecretVal := "sk" + "-" + strings.Repeat("a", 24)
	hostEnv := []string{
		"PATH=/usr/bin:/bin",
		"LANG=C.UTF-8",
		"OPENAI_API_KEY=" + syntheticSecretVal,
		"ANTHROPIC_API_KEY=dummy-key-val",
		"AWS_SECRET_ACCESS_KEY=dummy-aws-val",
		"DTFS_STORAGE_KEY=dummy-dtfs-val",
		"BOS_ACCESS_KEY=dummy-bos-val",
		"KUBECONFIG=/home/user/.kube/config",
		"TRACEPARENT=00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"TRACESTATE=vendor=val",
		"HOME=/home/user",
	}
	tmpfsRoot := filepath.Join(t.TempDir(), "tmpfs-worker")
	workerEnv, err := BuildWorkerEnv(hostEnv, map[string]string{"CUSTOM_SAFE": "hello"}, tmpfsRoot, red)
	if err != nil {
		t.Fatalf("BuildWorkerEnv: %v", err)
	}
	if err := ValidateWorkerEnv(workerEnv, red); err != nil {
		t.Fatalf("ValidateWorkerEnv: %v", err)
	}
	envJoined := strings.Join(workerEnv, "\n")
	for _, forbidden := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_", "DTFS_", "BOS_", "KUBECONFIG", "TRACEPARENT", "TRACESTATE", syntheticSecretVal} {
		if strings.Contains(envJoined, forbidden) {
			t.Fatalf("forbidden string %q leaked into worker env:\n%s", forbidden, envJoined)
		}
	}
	if !strings.Contains(envJoined, "TMPDIR="+filepath.Join(tmpfsRoot, "tmp")) ||
		!strings.Contains(envJoined, "GOCACHE="+filepath.Join(tmpfsRoot, "gocache")) ||
		!strings.Contains(envJoined, "HOME="+filepath.Join(tmpfsRoot, "home", "agent")) {
		t.Fatalf("expected volatile paths diverted to tmpfs, got:\n%s", envJoined)
	}

	// Reject forbidden override keys (TRACEPARENT or secret value).
	if _, err := BuildWorkerEnv(hostEnv, map[string]string{"TRACEPARENT": "00-1111"}, tmpfsRoot, red); !errors.Is(err, ErrSecretInEnv) {
		t.Fatalf("expected ErrSecretInEnv for TRACEPARENT override, got %v", err)
	}
	if _, err := BuildWorkerEnv(hostEnv, map[string]string{"SAFE_NAME": syntheticSecretVal}, tmpfsRoot, red); !errors.Is(err, ErrSecretInEnv) {
		t.Fatalf("expected ErrSecretInEnv for secret-like value, got %v", err)
	}

	// 2. Verify Linux Namespace Spec hides generic OSS credential paths + mounts bounded tmpfs.
	nsSpec := BuildLinuxNamespaceSpec("/workspace", spi.NetworkPolicyNone, 0, "")
	wantFlags := CloneNewUser | CloneNewPID | CloneNewNS | CloneNewIPC | CloneNewUTS | CloneNewNet
	if nsSpec.CloneFlags != wantFlags || !nsSpec.EnableLoopbackOnly || !nsSpec.PivotRootReadOnly || !nsSpec.NoNewPrivs || !nsSpec.SeccompTSYNC {
		t.Fatalf("unexpected LinuxNamespaceSpec: %+v", nsSpec)
	}
	for _, hidden := range []string{"$HOME", "$HOME/.ssh", "$HOME/.aws", "$HOME/.kube", "$HOME/.secrets-fixture"} {
		found := false
		for _, p := range nsSpec.HiddenHostPaths {
			if p == hidden {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing required hidden OSS path %q", hidden)
		}
	}

	// 3. Verify CgroupManager writes cpu.max, memory.max, memory.swap.max=0, pids.max, io.max & kills via cgroup.kill.
	cgRoot := filepath.Join(t.TempDir(), "cgroup-v2")
	reg := telemetry.NewRegistry()
	metrics, _ := NewMetrics(reg, nil)
	cgMgr := NewCgroupManager(cgRoot, metrics)
	limits := CgroupLimits{
		CPUMax:         "100000 100000",
		MemoryMaxBytes: 512 * 1024 * 1024,
		MemorySwapMax:  0,
		PIDsMax:        64,
		IOMax:          []IOMaxRule{{MajorMinor: "8:0", RBPS: 104857600, WBPS: 52428800, RIOPS: 2000, WIOPS: 1000}},
	}
	cgPath, err := cgMgr.Create("lease-cg-1", limits)
	if err != nil {
		t.Fatalf("CgroupManager.Create: %v", err)
	}
	for name, want := range map[string]string{
		"cpu.max":         "100000 100000",
		"memory.max":      "536870912",
		"memory.swap.max": "0",
		"pids.max":        "64",
		"io.max":          "8:0 rbps=104857600 wbps=52428800 riops=2000 wiops=1000",
	} {
		raw, rerr := os.ReadFile(filepath.Join(cgPath, name))
		if rerr != nil || strings.TrimSpace(string(raw)) != want {
			t.Fatalf("cgroup %s: got %q (err=%v), want %q", name, strings.TrimSpace(string(raw)), rerr, want)
		}
	}
	// Simulate cgroup.kill file presence & memory/io events.
	writeFileHelper(t, filepath.Join(cgPath, "cgroup.kill"), "0\n", 0o644)
	writeFileHelper(t, filepath.Join(cgPath, "memory.events"), "low 0\noom_kill 2\n", 0o644)
	writeFileHelper(t, filepath.Join(cgPath, "pids.events"), "max 3\n", 0o644)
	writeFileHelper(t, filepath.Join(cgPath, "io.stat"), "8:0 rbytes=4096 wbytes=8192 rios=4 wios=8\n", 0o644)
	ev := cgMgr.ReadEvents(cgPath)
	if ev.OOMKills != 2 || ev.PIDsMaxHits != 3 || ev.IOReadBytes != 4096 || ev.IOWriteBytes != 8192 || ev.IOReadOps != 4 || ev.IOWriteOps != 8 {
		t.Fatalf("unexpected cgroup events: %+v", ev)
	}
	usedKill, err := cgMgr.Kill(cgPath)
	if err != nil || !usedKill {
		t.Fatalf("expected cgroup.kill=1, got used=%t err=%v", usedKill, err)
	}
	killContent, _ := os.ReadFile(filepath.Join(cgPath, "cgroup.kill"))
	if strings.TrimSpace(string(killContent)) != "1" {
		t.Fatalf("expected cgroup.kill content '1', got %q", string(killContent))
	}
	_, _ = cgMgr.Destroy(cgPath)
	if _, statErr := os.Stat(cgPath); !os.IsNotExist(statErr) {
		t.Fatalf("cgroup dir must be removed after Destroy")
	}

	// Verify real subprocess execution via IsolatedBackend sees ZERO host secrets and ZERO TRACEPARENT.
	cowMgr := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs"),
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
		},
	})
	isolator := NewOSIsolator(OSIsolatorConfig{
		GOOS:        "linux",
		LinuxProbes: healthyLinuxProbes(filepath.Join(t.TempDir(), "cg-live")),
		Metrics:     metrics,
	})
	backend := NewIsolatedBackend(IsolatedBackendConfig{
		CoW:      cowMgr,
		Isolator: isolator,
		LeaseDir: filepath.Join(t.TempDir(), "leases"),
		HostEnv:  func() []string { return hostEnv },
		Metrics:  metrics,
	})
	h, err := backend.Provision(ctx, spi.SandboxSpec{
		LeaseID:          "env-exec-1",
		SessionID:        "sess-env",
		WorkspaceDir:     wsDir,
		IsolationBackend: "copy",
		NetworkPolicy:    spi.NetworkPolicyNone,
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	execRes, err := backend.Exec(ctx, h, spi.ExecRequest{
		Command: []string{"/usr/bin/env"},
	})
	if err != nil || execRes.ExitCode != 0 {
		t.Fatalf("Exec /usr/bin/env failed: res=%+v err=%v", execRes, err)
	}
	outLines := strings.Split(strings.TrimSpace(string(execRes.Stdout)), "\n")
	if err := ValidateWorkerEnv(outLines, red); err != nil {
		t.Fatalf("real child env failed ValidateWorkerEnv: %v\nenv:\n%s", err, string(execRes.Stdout))
	}
	if err := backend.Teardown(ctx, h); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
}

// --- TC-GAG-DTFS-006: Crash-Recovery Lease Reaper After Parent SIGKILL (Zero pkill) ---

func TestCrashRecoveryLeaseReaperAfterSIGKILL(t *testing.T) {
	ctx := context.Background()
	leaseDir := filepath.Join(t.TempDir(), "leases")
	store := NewLeaseStore(leaseDir)
	cgRoot := filepath.Join(t.TempDir(), "cgroup-reap")
	mountRoot := t.TempDir()
	wsDir := filepath.Join(mountRoot, "repo")
	writeFileHelper(t, filepath.Join(wsDir, "a.txt"), "data\n", 0o644)

	reg := telemetry.NewRegistry()
	metrics, _ := NewMetrics(reg, nil)
	auditSink := audit.NewMemSink()
	auditLog := NewAuditLogger(auditSink, nil)

	cgMgr := NewCgroupManager(cgRoot, metrics)
	dtfsClient := newMockDTFSClient(mountRoot, wsDir)

	// Case A: Dead parent (SIGKILL) with active cgroup + DTFS clone + DTFS snapshot.
	orphanCG, err := cgMgr.Create("orphan-dtfs", DefaultCgroupLimits())
	if err != nil {
		t.Fatal(err)
	}
	writeFileHelper(t, filepath.Join(orphanCG, "cgroup.kill"), "0\n", 0o644)
	orphanClone := filepath.Join(mountRoot, DefaultDTFSSandboxDirName, "orphan-dtfs")
	orphanTrash := filepath.Join(mountRoot, DefaultDTFSTrashDirName, "orphan-dtfs")
	orphanTmp := filepath.Join(t.TempDir(), "orphan-tmp")
	writeFileHelper(t, filepath.Join(orphanClone, "file.txt"), "orphan\n", 0o644)
	writeFileHelper(t, filepath.Join(orphanTmp, "cache.dat"), "cache\n", 0o644)

	leasePath, err := store.Write(SandboxLease{
		SandboxID:       "sbx-orphan-dtfs",
		LeaseID:         "orphan-dtfs",
		SessionID:       "sess-crash",
		Backend:         BackendDTFS,
		MountPoint:      mountRoot,
		ClonePath:       orphanClone,
		TrashPath:       orphanTrash,
		SnapshotID:      "snap-orphan-99",
		CgroupPath:      orphanCG,
		TmpfsPath:       orphanTmp,
		ParentPID:       999991, // dead parent
		ParentStartTime: 4200,
		PID:             999992,
		PGID:            999992,
		StartTime:       4210,
		CreatedAt:       time.Now().UTC().Add(-time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Verify strict 0600 permissions on lease file!
	fi, err := os.Stat(leasePath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 lease file mode, got %o err=%v", fi.Mode().Perm(), err)
	}

	// Case B: Active live parent -> MUST NOT be reaped!
	activeClone := filepath.Join(t.TempDir(), "active-clone")
	writeFileHelper(t, filepath.Join(activeClone, "alive.txt"), "keep\n", 0o644)
	if _, err := store.Write(SandboxLease{
		SandboxID:       "sbx-active",
		LeaseID:         "active-1",
		Backend:         BackendCopy,
		ClonePath:       activeClone,
		ParentPID:       55555,
		ParentStartTime: 8888,
		PID:             55556,
		PGID:            55556,
		StartTime:       8890,
		CreatedAt:       time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Case C: Dead parent + recycled child PID (starttime mismatch) -> MUST NOT signal unrelated process!
	signaledPGIDs := make(map[int]int)
	fakeProc := &fakeProcReader{
		procs: map[int]ProcIdentity{
			55555: {PID: 55555, PGID: 55555, StartTimeTicks: 8888, State: 'S'}, // live active parent
			77777: {PID: 77777, PGID: 77777, StartTimeTicks: 99999, State: 'S'}, // recycled PID (expected 3000!)
			66666: {PID: 66666, PGID: 66666, StartTimeTicks: 5050, State: 'S'},  // matching orphan PGID
		},
	}
	if _, err := store.Write(SandboxLease{
		SandboxID:       "sbx-recycled",
		LeaseID:         "orphan-recycled",
		Backend:         BackendCopy,
		ClonePath:       filepath.Join(t.TempDir(), "recycled-clone"),
		ParentPID:       77700,
		ParentStartTime: 2999,
		PID:             77777,
		PGID:            77777,
		StartTime:       3000, // mismatch vs live 99999!
		CreatedAt:       time.Now().UTC().Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Case D: Dead parent + matching orphan PGID (no cgroup) -> verified PGID kill!
	if _, err := store.Write(SandboxLease{
		SandboxID:       "sbx-pgid-orphan",
		LeaseID:         "orphan-pgid",
		Backend:         BackendCopy,
		ClonePath:       filepath.Join(t.TempDir(), "pgid-clone"),
		ParentPID:       66600,
		ParentStartTime: 5000,
		PID:             66666,
		PGID:            66666,
		StartTime:       5050,
		CreatedAt:       time.Now().UTC().Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	cleaner := &ProcessCleaner{
		Reader: fakeProc,
		SignalPGID: func(pgid int, sig syscall.Signal) error {
			signaledPGIDs[pgid]++
			fakeProc.mu.Lock()
			delete(fakeProc.procs, pgid)
			fakeProc.mu.Unlock()
			return nil
		},
		GracePeriod: 10 * time.Millisecond,
	}

	reaper := NewLeaseReaper(LeaseReaperConfig{
		LeaseDir:      leaseDir,
		ProcReader:    fakeProc,
		Cleaner:       cleaner,
		CgroupManager: cgMgr,
		DTFSClient:    dtfsClient,
		Metrics:       metrics,
		Audit:         auditLog,
	})

	// DryRun first: reports 3 orphans without modifying state.
	dryReport, err := reaper.ReapOrphans(ctx, spi.ReapPolicy{DryRun: true})
	if err != nil || len(dryReport.ReapedIDs) != 3 {
		t.Fatalf("DryRun expected 3 orphan IDs, got %+v err=%v", dryReport, err)
	}

	// Execute real reap.
	report, err := reaper.ReapOrphans(ctx, spi.ReapPolicy{})
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if len(report.ReapedIDs) != 3 || len(report.Errors) != 0 {
		t.Fatalf("unexpected ReapReport: %+v", report)
	}
	if _, statErr := os.Stat(orphanCG); !os.IsNotExist(statErr) {
		t.Fatalf("orphan cgroup must be removed")
	}
	if _, statErr := os.Stat(orphanClone); !os.IsNotExist(statErr) {
		t.Fatalf("orphan DTFS clone must be removed")
	}
	if _, statErr := os.Stat(orphanTmp); !os.IsNotExist(statErr) {
		t.Fatalf("orphan tmpfs dir must be removed")
	}
	if len(dtfsClient.snapDeleteCalls) != 1 || dtfsClient.snapDeleteCalls[0] != "snap-orphan-99" {
		t.Fatalf("expected DTFS snapshot_delete for snap-orphan-99, got %v", dtfsClient.snapDeleteCalls)
	}
	// Recycled PID 77777 must NEVER be signaled; genuine orphan PGID 66666 MUST be signaled!
	if signaledPGIDs[77777] != 0 {
		t.Fatalf("PID reuse guard violated: signaled recycled PID 77777")
	}
	if signaledPGIDs[66666] == 0 {
		t.Fatalf("expected verified orphan PGID 66666 to be signaled")
	}
	// Active parent lease & clone must remain untouched!
	if _, err := store.Read("active-1"); err != nil {
		t.Fatalf("active parent lease was wrongly deleted: %v", err)
	}
	if _, err := os.Stat(activeClone); err != nil {
		t.Fatalf("active clone was wrongly deleted: %v", err)
	}
	if metrics.ReaperCleanedTotal.Value("dtfs", "parent_dead") != 1 {
		t.Fatalf("expected reaper metric for dtfs=1, got %v", metrics.ReaperCleanedTotal.Value("dtfs", "parent_dead"))
	}
}

// --- TC-GAG-DTFS-007: 16 Concurrent Isolated Subagents (-race clean) + Race-Free Waitid(WNOWAIT) Reaper ---

func TestConcurrent16SandboxesSLOAndReaper(t *testing.T) {
	ctx := context.Background()
	wsDir := filepath.Join(t.TempDir(), "ws-16")
	writeFileHelper(t, filepath.Join(wsDir, "base.txt"), "hello\n", 0o644)

	reg := telemetry.NewRegistry()
	std, _ := telemetry.NewStandardMetrics(reg)
	metrics, _ := NewMetrics(reg, std)

	leaseDir := filepath.Join(t.TempDir(), "leases-16")
	cowMgr := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-16"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs-16"),
		Metrics:     metrics,
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
		},
	})
	isolator := NewOSIsolator(OSIsolatorConfig{
		GOOS:        "linux",
		LinuxProbes: healthyLinuxProbes(filepath.Join(t.TempDir(), "cg-16")),
		Metrics:     metrics,
	})
	backend := NewIsolatedBackend(IsolatedBackendConfig{
		CoW:      cowMgr,
		Isolator: isolator,
		LeaseDir: leaseDir,
		Metrics:  metrics,
	})

	const total = 16
	startedCh := make(chan string, total)
	dispatcher := NewIsolatedDispatcher(backend, func(runCtx context.Context, h spi.SandboxHandle, req spi.SubagentRequest) (string, int, error) {
		startedCh <- req.ID
		if strings.HasPrefix(req.ID, "cancel-") {
			// Run a real short-lived subprocess and wait for cancellation to exercise race-free reaping.
			_, err := backend.Exec(runCtx, h, spi.ExecRequest{
				Command: []string{"/bin/sh", "-c", "sleep 2"},
			})
			return "", 1, err
		}
		// Write isolated file + execute real fast command.
		target := filepath.Join(h.WorkspacePath, req.ID+".out")
		if err := os.WriteFile(target, []byte("ok-"+req.ID+"\n"), 0o644); err != nil {
			return "", 0, err
		}
		res, err := backend.Exec(runCtx, h, spi.ExecRequest{
			Command: []string{"/bin/sh", "-c", "printf done"},
		})
		if err != nil || res.ExitCode != 0 {
			return "", 0, fmt.Errorf("exec failed: %v exit=%d", err, res.ExitCode)
		}
		return "ok", 1, nil
	}, MergeStrategyPatchOnly, nil)

	ids := make([]string, 0, total)
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("run-%02d", i)
		if i >= 12 {
			id = fmt.Sprintf("cancel-%02d", i)
		}
		ids = append(ids, id)
		if _, err := dispatcher.Dispatch(ctx, spi.SubagentRequest{
			ID:               id,
			SessionID:        "sess-16",
			Prompt:           "concurrent test",
			Isolation:        spi.IsolationIsolated,
			IsolationBackend: "copy",
			WorkspaceDir:     wsDir,
		}); err != nil {
			t.Fatalf("Dispatch %s: %v", id, err)
		}
	}

	// Wait until all 4 cancellable workers have started, then cancel them mid-flight.
	cancelStarted := 0
	timeout := time.After(3 * time.Second)
	for cancelStarted < 4 {
		select {
		case id := <-startedCh:
			if strings.HasPrefix(id, "cancel-") {
				cancelStarted++
				if err := dispatcher.Cancel(ctx, id); err != nil {
					t.Fatalf("Cancel %s: %v", id, err)
				}
			}
		case <-timeout:
			t.Fatalf("timed out waiting for cancellable workers to start")
		}
	}

	completed, cancelled := 0, 0
	for _, id := range ids {
		res, err := dispatcher.Wait(ctx, id)
		if err != nil {
			t.Fatalf("Wait %s: %v", id, err)
		}
		switch res.Status {
		case spi.SubagentStatusCompleted:
			completed++
		case spi.SubagentStatusCancelled:
			cancelled++
		default:
			t.Fatalf("unexpected status for %s: %+v", id, res)
		}
	}
	if completed != 12 || cancelled != 4 {
		t.Fatalf("expected 12 completed + 4 cancelled, got completed=%d cancelled=%d", completed, cancelled)
	}

	handles, err := dispatcher.List(ctx, "sess-16")
	if err != nil || len(handles) != total {
		t.Fatalf("List expected %d handles, got %d err=%v", total, len(handles), err)
	}
	if std.SubagentsActive.Value() != 0 {
		t.Fatalf("expected gag_subagents_active=0 after all 16 finish, got %v", std.SubagentsActive.Value())
	}
	remainingLeases, _ := NewLeaseStore(leaseDir).List()
	if len(remainingLeases) != 0 {
		t.Fatalf("expected 0 leftover leases, got %d", len(remainingLeases))
	}

	// Directly exercise real Linux waitid(WNOWAIT) + /proc/<pid>/stat reaping on a real child process!
	if runtime.GOOS == "linux" {
		cmd := exec.Command("/bin/sh", "-c", "sleep 2")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		id, err := OSProcReader{}.ReadProcStat(cmd.Process.Pid)
		if err != nil {
			t.Fatalf("ReadProcStat real child: %v", err)
		}
		cleaner := NewProcessCleaner(OSProcReader{})
		cleaner.GracePeriod = 20 * time.Millisecond
		if err := cleaner.TerminateAndReapChild(id); err != nil {
			t.Fatalf("TerminateAndReapChild: %v", err)
		}
		// Child must already be reaped (no zombie!).
		if _, serr := (OSProcReader{}).ReadProcStat(cmd.Process.Pid); serr == nil {
			t.Fatalf("expected child PID %d to be fully reaped with 0 zombies", cmd.Process.Pid)
		}
	}
}

// --- TC-GAG-DTFS-008: /proc/self/mountinfo Parsing, External Layout, Zero Repo Pollution & Claim Degraded ---

func TestDTFSMountinfoContractExternalTrashAndClaimDegraded(t *testing.T) {
	ctx := context.Background()

	// 1. ParseMountInfo with octal-escaped mount path, nested mounts, and longest prefix matching.
	rawMI := strings.Join([]string{
		"20 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
		`35 20 0:50 / /mnt/dtfs\040vol rw,nosuid shared:2 - fuse.dtfs dtfs-fuse-v2 rw`,
		"41 35 0:51 / /mnt/dtfs2 rw shared:3 - ext4 /dev/sdb1 rw",
		"42 35 0:52 / /mnt/dtfs/sub rw shared:4 - dtfs-kernel dtfs rw",
	}, "\n")
	entries, err := ParseMountInfo(strings.NewReader(rawMI))
	if err != nil || len(entries) != 4 {
		t.Fatalf("ParseMountInfo failed: len=%d err=%v", len(entries), err)
	}
	if entries[1].MountPoint != "/mnt/dtfs vol" || !IsDTFSFSType(entries[1].FSType) {
		t.Fatalf("octal unescape / DTFS detection failed: %+v", entries[1])
	}
	if m, ok := FindMountForPath(entries, "/mnt/dtfs2/repo"); !ok || m.MountPoint != "/mnt/dtfs2" || IsDTFSFSType(m.FSType) {
		t.Fatalf("prefix boundary failed for /mnt/dtfs2/repo: %+v", m)
	}
	if m, ok := FindMountForPath(entries, "/mnt/dtfs/sub/repo"); !ok || m.MountPoint != "/mnt/dtfs/sub" || !IsDTFSFSType(m.FSType) {
		t.Fatalf("longest prefix failed for /mnt/dtfs/sub/repo: %+v", m)
	}
	if _, err := ParseMountInfo(strings.NewReader("bad line")); err == nil {
		t.Fatalf("expected error on malformed mountinfo line")
	}

	// 2. External layout strictly outside git repo & zero git status pollution.
	mountRoot := t.TempDir()
	wsDir := filepath.Join(mountRoot, "project")
	setupGitFixture(t, wsDir)

	reg := telemetry.NewRegistry()
	metrics, _ := NewMetrics(reg, nil)
	client := newMockDTFSClient(mountRoot, wsDir)
	dtfsMgr := NewDTFSManager(DTFSManagerConfig{
		Client:          client,
		MountInfoReader: fakeMountInfo(mountRoot),
		Metrics:         metrics,
	})

	// Layout inside workspace or with traversal must be rejected!
	if _, _, err := dtfsMgr.ComputeExternalLayout(mountRoot, mountRoot, "lease-bad"); !errors.Is(err, ErrInvalidLayout) {
		t.Fatalf("expected ErrInvalidLayout when workspace == mountRoot, got %v", err)
	}
	if _, _, err := dtfsMgr.ComputeExternalLayout(mountRoot, wsDir, "../escape"); !errors.Is(err, ErrInvalidLayout) {
		t.Fatalf("expected ErrInvalidLayout on path traversal lease id, got %v", err)
	}

	lease, err := dtfsMgr.CreateClone(ctx, "sess-ext", "lease-clean", wsDir)
	if err != nil {
		t.Fatalf("CreateClone: %v", err)
	}
	// Verify clone is outside git repo and git status has ZERO untracked .gag-sandboxes/.gag-trash entries!
	if isWithinDir(lease.ClonePath, wsDir) || isWithinDir(lease.TrashPath, wsDir) {
		t.Fatalf("DTFS clone/trash must reside strictly outside git workspace")
	}
	gitStatusOut, _ := exec.Command("git", "-C", wsDir, "status", "--porcelain").Output()
	if strings.Contains(string(gitStatusOut), ".gag-sandboxes") || strings.Contains(string(gitStatusOut), ".gag-trash") {
		t.Fatalf("git status polluted by DTFS directories:\n%s", string(gitStatusOut))
	}
	_, _ = dtfsMgr.FastTeardown(ctx, lease)
	_ = dtfsMgr.WaitAsyncCleanups(ctx)

	// 3. Inject claim_epoch drift -> auto falls back, explicit dtfs fails closed!
	dtfsMgr.ReportClaimEvent(mountRoot, false, 8) // drifted from baseline 7 -> 8!
	if _, degraded := dtfsMgr.IsMountDegraded(mountRoot); !degraded {
		t.Fatalf("expected mount to be marked degraded after claim_epoch drift")
	}
	if metrics.DTFSClaimDegradedTotal.Value() != 1 {
		t.Fatalf("expected gag_isolated_dtfs_claim_degraded_total=1, got %v", metrics.DTFSClaimDegradedTotal.Value())
	}

	cowMgr := NewCoWManager(CoWManagerConfig{
		DTFS:        dtfsMgr,
		SandboxRoot: filepath.Join(t.TempDir(), "sbx"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs"),
		Metrics:     metrics,
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
		},
	})
	// Explicit dtfs fails closed with ErrDTFSClaimDegraded.
	if _, err := cowMgr.Prepare(ctx, "sess-ext", "lease-drift-explicit", wsDir, BackendDTFS); !errors.Is(err, ErrDTFSClaimDegraded) {
		t.Fatalf("explicit dtfs must fail closed on claim_epoch drift, got %v", err)
	}
	// Auto mode degrades safely to worktree.
	wsFallback, err := cowMgr.Prepare(ctx, "sess-ext", "lease-drift-auto", wsDir, BackendAuto)
	if err != nil || wsFallback.Backend != BackendWorktree {
		t.Fatalf("auto mode should fall back to worktree after claim drift, got ws=%+v err=%v", wsFallback, err)
	}
	if len(wsFallback.Fallbacks) == 0 || wsFallback.Fallbacks[0].Reason != "dtfs_claim_degraded" {
		t.Fatalf("expected dtfs_claim_degraded fallback reason, got %+v", wsFallback.Fallbacks)
	}
	_, _ = cowMgr.Teardown(ctx, wsFallback)

	// Also test contract returning claim_degraded=true directly after reset.
	dtfsMgr.ResetMountHealth(mountRoot)
	client.mu.Lock()
	client.contract.ClaimDegraded = true
	client.mu.Unlock()
	if _, err := dtfsMgr.VerifyContract(ctx, mountRoot); !errors.Is(err, ErrDTFSClaimDegraded) {
		t.Fatalf("expected ErrDTFSClaimDegraded from Contract, got %v", err)
	}
}

// --- TC-GAG-DTFS-009: Seccomp-BPF (TSYNC) Loopback Allowed, AF_PACKET/SOCK_RAW & Dangerous Syscalls Blocked ---

func TestSandboxLoopbackTestsAllowedDangerousSyscallsAndEgressBlocked(t *testing.T) {
	policy := DefaultSeccompPolicy()
	if !policy.NoNewPrivs || policy.Flags != SeccompFilterFlagTSYNC {
		t.Fatalf("seccomp policy must enforce PR_SET_NO_NEW_PRIVS + SECCOMP_FILTER_FLAG_TSYNC")
	}

	wantDeny := SeccompRetErrno | uint32(syscall.EPERM)

	for _, goarch := range []string{"amd64", "arm64"} {
		prog, err := policy.CompileBPF(goarch)
		if err != nil {
			t.Fatalf("CompileBPF(%s): %v", goarch, err)
		}
		if runtime.GOOS == "linux" {
			verifyUnixSockFilters(t, prog)
		}
		archID, err := AuditArchForGOARCH(goarch)
		if err != nil {
			t.Fatal(err)
		}
		socketNR, _ := SyscallNumber(goarch, "socket")

		// 1. Wrong architecture must be killed.
		res, err := EvalBPF(prog, SeccompData{Arch: 0xdeadbeef, NR: 0})
		if err != nil || res != SeccompRetKillProcess {
			t.Fatalf("[%s] wrong arch expected KILL_PROCESS, got 0x%x err=%v", goarch, res, err)
		}

		// 2. Allowed loopback / UDS sockets (including SOCK_NONBLOCK/SOCK_CLOEXEC flags).
		const sockNonBlock = 0x800
		const sockCloexec = 0x80000
		allowedSockets := []struct {
			name   string
			domain uint64
			typ    uint64
		}{
			{"AF_UNIX STREAM", uint64(afUnix), uint64(sockStrm | sockCloexec)},
			{"AF_INET STREAM", uint64(afInet), uint64(sockStrm | sockNonBlock | sockCloexec)},
			{"AF_INET DGRAM", uint64(afInet), uint64(sockDgram)},
			{"AF_INET6 STREAM", uint64(afInet6), uint64(sockStrm | sockNonBlock)},
			{"AF_INET6 DGRAM", uint64(afInet6), uint64(sockDgram | sockCloexec)},
		}
		for _, tc := range allowedSockets {
			got, err := EvalBPF(prog, SeccompData{Arch: archID, NR: socketNR, Args: [6]uint64{tc.domain, tc.typ}})
			if err != nil || got != SeccompRetAllow {
				t.Fatalf("[%s] socket(%s) must be ALLOWED for go test/httptest loopback, got 0x%x err=%v", goarch, tc.name, got, err)
			}
		}

		// 3. Blocked AF_PACKET, SOCK_RAW (any domain), and exotic domains.
		blockedSockets := []struct {
			name   string
			domain uint64
			typ    uint64
		}{
			{"AF_PACKET RAW", uint64(afPacket), uint64(sockRaw)},
			{"AF_PACKET DGRAM", uint64(afPacket), uint64(sockDgram)},
			{"AF_INET RAW", uint64(afInet), uint64(sockRaw)},
			{"AF_INET6 RAW+CLOEXEC", uint64(afInet6), uint64(sockRaw | sockCloexec)},
			{"AF_UNIX RAW", uint64(afUnix), uint64(sockRaw)},
			{"AF_NETLINK", 16, uint64(sockDgram)},
		}
		for _, tc := range blockedSockets {
			got, err := EvalBPF(prog, SeccompData{Arch: archID, NR: socketNR, Args: [6]uint64{tc.domain, tc.typ}})
			if err != nil || got != wantDeny {
				t.Fatalf("[%s] socket(%s) must be BLOCKED with EPERM, got 0x%x err=%v", goarch, tc.name, got, err)
			}
		}

		// 4. All high-risk syscalls blocked with EPERM.
		for _, name := range []string{
			"io_uring_setup", "io_uring_enter", "io_uring_register",
			"ptrace", "mount", "umount2",
			"keyctl", "add_key", "request_key",
			"userfaultfd", "bpf", "kexec_load", "kexec_file_load",
			"process_vm_readv", "process_vm_writev", "unshare", "setns",
		} {
			nr, ok := SyscallNumber(goarch, name)
			if !ok {
				t.Fatalf("[%s] missing syscall number for %s", goarch, name)
			}
			got, err := EvalBPF(prog, SeccompData{Arch: archID, NR: nr})
			if err != nil || got != wantDeny {
				t.Fatalf("[%s] syscall %s (nr=%d) expected EPERM (0x%x), got 0x%x err=%v", goarch, name, nr, wantDeny, got, err)
			}
		}

		// 5. Normal read/write syscalls remain allowed.
		if got, err := EvalBPF(prog, SeccompData{Arch: archID, NR: 1}); err != nil || got != SeccompRetAllow {
			t.Fatalf("[%s] normal syscall expected ALLOW, got 0x%x err=%v", goarch, got, err)
		}
	}

	// Verify loopback httptest.NewServer works cleanly.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("loopback-ok"))
	}))
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("loopback httptest request failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Verify invalid io.max rule validation.
	if _, err := (IOMaxRule{MajorMinor: "bad"}).Format(); err == nil {
		t.Fatalf("expected error on invalid io.max device")
	}
	if _, err := (IOMaxRule{MajorMinor: "8:0"}).Format(); err == nil {
		t.Fatalf("expected error on empty io.max limits")
	}
}

// --- TC-GAG-DTFS-010: Restricted Pod Probe + Delegate, 5-Backend Isomorphic WorkspaceDiff, Seatbelt, UDS Broker W3C _trace & Metrics ---

type mockDelegateBackend struct {
	mu           sync.Mutex
	provisioned  int
	executed     int
	tornDown     int
	diffOutCalls int
}

func (d *mockDelegateBackend) Probe(_ context.Context) (spi.ProbeResult, error) {
	return spi.ProbeResult{Backend: "delegated-remote", Available: true}, nil
}

func (d *mockDelegateBackend) Provision(_ context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	d.mu.Lock()
	d.provisioned++
	d.mu.Unlock()
	return spi.SandboxHandle{LeaseID: spec.LeaseID, Backend: "delegated-remote", WorkspacePath: "/remote/ws"}, nil
}

func (d *mockDelegateBackend) Exec(_ context.Context, _ spi.SandboxHandle, _ spi.ExecRequest) (spi.ExecResult, error) {
	d.mu.Lock()
	d.executed++
	d.mu.Unlock()
	return spi.ExecResult{ExitCode: 0, Stdout: []byte("delegated-ok")}, nil
}

func (d *mockDelegateBackend) SyncIn(_ context.Context, _ spi.SandboxHandle, _ spi.WorkspaceSource) error {
	return nil
}

func (d *mockDelegateBackend) DiffOut(_ context.Context, _ spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	d.mu.Lock()
	d.diffOutCalls++
	d.mu.Unlock()
	return &spi.WorkspaceDiff{BaseTreeHash: "a", HeadTreeHash: "b"}, nil
}

func (d *mockDelegateBackend) Teardown(_ context.Context, _ spi.SandboxHandle) error {
	d.mu.Lock()
	d.tornDown++
	d.mu.Unlock()
	return nil
}

func (d *mockDelegateBackend) ReapOrphans(_ context.Context, _ spi.ReapPolicy) (spi.ReapReport, error) {
	return spi.ReapReport{Backend: "delegated-remote"}, nil
}

func TestUnprivilegedPodProbeDelegateUDSW3CTraceAndMetrics(t *testing.T) {
	ctx := context.Background()
	reg := telemetry.NewRegistry()
	std, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	metrics, err := NewMetrics(reg, std)
	if err != nil {
		t.Fatal(err)
	}
	auditSink := audit.NewMemSink()
	auditLog := NewAuditLogger(auditSink, nil)

	// 1. Restricted Pod capability probe -> Fail-Closed ERR_SANDBOX_PREREQ_UNAVAILABLE without delegate.
	restrictedProbes := LinuxProbeHooks{
		GOOS:              "linux",
		CgroupRoot:        "/nonexistent-cgroup",
		CheckUserNS:       func() error { return errors.New("unprivileged_userns_clone=0") },
		CheckPivotRoot:    func() error { return errors.New("missing CAP_SYS_ADMIN") },
		CheckSeccompTSYNC: func() error { return errors.New("seccomp disabled") },
		CheckCgroupV2:     func(_ string) ([]string, bool, error) { return nil, false, errors.New("read-only cgroup") },
	}
	isoFailClosed := NewOSIsolator(OSIsolatorConfig{
		GOOS:        "linux",
		LinuxProbes: restrictedProbes,
		Metrics:     metrics,
		Audit:       auditLog,
	})
	probeRes := isoFailClosed.Probe(ctx)
	if probeRes.Available {
		t.Fatalf("restricted Pod probe must report Available=false")
	}
	backendFailClosed := NewIsolatedBackend(IsolatedBackendConfig{
		Isolator: isoFailClosed,
		LeaseDir: filepath.Join(t.TempDir(), "leases-fc"),
		Metrics:  metrics,
		Audit:    auditLog,
	})
	_, err = backendFailClosed.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "pod-fail-1",
		SessionID:     "sess-pod",
		WorkspaceDir:  t.TempDir(),
		NetworkPolicy: spi.NetworkPolicyNone,
	})
	if !errors.Is(err, ErrSandboxPrereqUnavailable) || ErrorCode(err) != CodeSandboxPrereqUnavailable || !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected fail-closed ERR_SANDBOX_PREREQ_UNAVAILABLE, got %v", err)
	}

	// 2. Restricted Pod WITH DelegateBackend routes cleanly to external SandboxBackend.
	delegate := &mockDelegateBackend{}
	isoDelegated := NewOSIsolator(OSIsolatorConfig{
		GOOS:            "linux",
		LinuxProbes:     restrictedProbes,
		DelegateBackend: delegate,
		Metrics:         metrics,
		Audit:           auditLog,
	})
	if p := isoDelegated.Probe(ctx); !p.Available || !p.Capabilities["delegated"] {
		t.Fatalf("expected delegated probe Available=true, got %+v", p)
	}
	backendDel := NewIsolatedBackend(IsolatedBackendConfig{
		Isolator: isoDelegated,
		LeaseDir: filepath.Join(t.TempDir(), "leases-del"),
		Metrics:  metrics,
		Audit:    auditLog,
	})
	dh, err := backendDel.Provision(ctx, spi.SandboxSpec{LeaseID: "pod-del-1", SessionID: "sess-pod", WorkspaceDir: t.TempDir()})
	if err != nil || dh.Backend != "delegated-remote" {
		t.Fatalf("expected delegated provision, got h=%+v err=%v", dh, err)
	}
	if _, err := backendDel.Exec(ctx, dh, spi.ExecRequest{Command: []string{"echo"}}); err != nil {
		t.Fatalf("delegated Exec: %v", err)
	}
	if _, err := backendDel.DiffOut(ctx, dh); err != nil {
		t.Fatalf("delegated DiffOut: %v", err)
	}
	if err := backendDel.Teardown(ctx, dh); err != nil {
		t.Fatalf("delegated Teardown: %v", err)
	}
	if delegate.provisioned != 1 || delegate.executed != 1 || delegate.diffOutCalls != 1 || delegate.tornDown != 1 {
		t.Fatalf("unexpected delegate counts: %+v", delegate)
	}

	// 3. ALL 5 CoW backends (dtfs, reflink, apfs, overlayfs, worktree, copy) produce 100% isomorphic WorkspaceDiff!
	mountRoot := t.TempDir()
	fixtureDir := filepath.Join(mountRoot, "iso-fixture")
	setupGitFixture(t, fixtureDir)

	dtfsClient := newMockDTFSClient(mountRoot, fixtureDir)
	dtfsMgr := NewDTFSManager(DTFSManagerConfig{
		Client:          dtfsClient,
		MountInfoReader: fakeMountInfo(mountRoot),
		Metrics:         metrics,
	})
	copyFn := func(_ context.Context, src, dst string) error {
		_, _, cerr := boundedSparseCopy(src, dst, DefaultMaxCopyBytes, DefaultMaxCopyFiles)
		return cerr
	}

	cowLinuxAll := NewCoWManager(CoWManagerConfig{
		DTFS:        dtfsMgr,
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-all"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs-all"),
		Metrics:     metrics,
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return nil },
			CloneReflink:   copyFn,
			ProbeAPFS:      func(_ context.Context, _ string) error { return nil },
			CloneAPFS:      copyFn,
			ProbeOverlayFS: func(_ context.Context, _ string) error { return nil },
			MountOverlayFS: func(c context.Context, lower, _, _, merged string) error { return copyFn(c, lower, merged) },
		},
	})

	var baselineJSON []byte
	var baselineDiff *spi.WorkspaceDiff
	for _, b := range []Backend{BackendDTFS, BackendReflink, BackendAPFS, BackendOverlayFS, BackendWorktree, BackendCopy} {
		ws, err := cowLinuxAll.Prepare(ctx, "sess-iso", "lease-"+string(b), fixtureDir, b)
		if err != nil {
			t.Fatalf("Prepare(%s): %v", b, err)
		}
		applyStandardCloneMutations(t, ws.ClonePath)
		diff, err := ComputeWorkspaceDiff(ws.BaseSnapshot, ws.ClonePath, ws.BaseCommitSHA)
		if err != nil {
			t.Fatalf("ComputeWorkspaceDiff(%s): %v", b, err)
		}
		_, _ = cowLinuxAll.Teardown(ctx, ws)

		raw, err := json.Marshal(diff)
		if err != nil {
			t.Fatal(err)
		}
		if baselineJSON == nil {
			baselineJSON = raw
			baselineDiff = diff
		} else if !bytes.Equal(baselineJSON, raw) || !reflect.DeepEqual(baselineDiff, diff) {
			t.Fatalf("WorkspaceDiff mismatch on backend %s!\nwant: %s\ngot:  %s", b, string(baselineJSON), string(raw))
		}
	}
	_ = dtfsMgr.WaitAsyncCleanups(ctx)

	// 4. macOS Seatbelt .sb profile generation + Setpgid command + verified (pid, pgid, starttime) teardown.
	sbCfg := SeatbeltConfig{
		CloneDir:            "/tmp/clones/lease-mac",
		TmpDir:              "/tmp/tmpfs/lease-mac",
		HomeDir:             "/Users/devuser",
		AllowLoopback:       true,
		AllowProxySocket:    "/tmp/proxy.sock",
		DenyExternalNetwork: true,
	}
	sbPath := filepath.Join(t.TempDir(), "sandbox.sb")
	profile, err := WriteSeatbeltProfile(sbPath, sbCfg)
	if err != nil {
		t.Fatalf("WriteSeatbeltProfile: %v", err)
	}
	for _, wantClause := range []string{
		"(deny default)",
		`(allow file-read* file-write* (subpath "/tmp/clones/lease-mac") (subpath "/tmp/tmpfs/lease-mac"))`,
		`(deny file-read* file-write* (subpath "/Users/devuser/.ssh"))`,
		`(deny file-read* file-write* (subpath "/Users/devuser/.aws"))`,
		`(deny file-read* file-write* (subpath "/Users/devuser/.secrets-fixture"))`,
		"(deny network-outbound)",
		`(allow network-bind network-inbound network-outbound (local ip "localhost:*"))`,
		`(allow network-outbound (literal "/tmp/proxy.sock"))`,
	} {
		if !strings.Contains(profile, wantClause) {
			t.Fatalf("seatbelt profile missing clause %q:\n%s", wantClause, profile)
		}
	}
	// Reject SBPL injection attempt in path.
	if _, err := GenerateSeatbeltProfile(SeatbeltConfig{CloneDir: `/tmp/bad") (allow default`, TmpDir: "/tmp/t"}); err == nil {
		t.Fatalf("expected SBPL injection path to be rejected")
	}
	sbCmd, err := BuildSeatbeltCommand(sbPath, []string{"/bin/echo", "hi"}, []string{"PATH=/usr/bin"}, "/tmp/clones/lease-mac")
	if err != nil || sbCmd.SysProcAttr == nil || !sbCmd.SysProcAttr.Setpgid {
		t.Fatalf("BuildSeatbeltCommand must set Setpgid=true: cmd=%+v err=%v", sbCmd, err)
	}
	macSignaled := false
	macCleaner := &ProcessCleaner{
		Reader: &fakeProcReader{procs: map[int]ProcIdentity{
			4444: {PID: 4444, PGID: 4444, StartTimeTicks: 700, State: 'S'},
		}},
		SignalPGID: func(pgid int, _ syscall.Signal) error {
			if pgid == 4444 {
				macSignaled = true
			}
			return nil
		},
		GracePeriod: 5 * time.Millisecond,
	}
	killed, err := TeardownSeatbeltProcessGroup(macCleaner, ProcIdentity{PID: 4444, PGID: 4444, StartTimeTicks: 700}, 5*time.Millisecond)
	if err != nil || !killed || !macSignaled {
		t.Fatalf("TeardownSeatbeltProcessGroup failed: killed=%t signaled=%t err=%v", killed, macSignaled, err)
	}

	// 5. Zero-Credential UDS AF_UNIX socketpair AND 0600 UDSBroker with W3C _trace & read-only Principal + 8 MiB cap.
	principal := spi.Principal{
		Subject:    "alice",
		TenantID:   "acme",
		Roles:      []spi.Role{spi.RoleUser},
		AuthType:   spi.AuthTypeOIDCJWT,
		Visibility: spi.VisibilityDefault,
	}
	wantTrace := telemetry.TraceContext{
		TraceID:    "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:     "00f067aa0ba902b7",
		Flags:      0x01,
		TraceState: "gag=v1",
	}
	tracedCtx := telemetry.ContextWithTrace(spi.ContextWithPrincipal(ctx, principal), wantTrace)

	// 5a. AF_UNIX socketpair bidirectional RPC.
	parentPeer, workerPeer, err := NewSocketPairPeers(&principal)
	if err != nil {
		t.Fatalf("NewSocketPairPeers: %v", err)
	}
	defer parentPeer.Close()
	defer workerPeer.Close()

	workerPeer.Handle("worker.run", func(hctx context.Context, _ json.RawMessage) (any, error) {
		gotTC, okT := telemetry.TraceFromContext(hctx)
		gotP, okP := spi.PrincipalFromContext(hctx)
		if !okT || gotTC.TraceID != wantTrace.TraceID || gotTC.TraceState != wantTrace.TraceState {
			return nil, fmt.Errorf("missing/wrong W3C _trace in worker: %+v ok=%t", gotTC, okT)
		}
		if !okP || gotP.Subject != "alice" || gotP.TenantID != "acme" {
			return nil, fmt.Errorf("missing/wrong Principal in worker: %+v ok=%t", gotP, okP)
		}
		// Worker calls back parent broker for LLM signing (credentials stay ONLY on parent!).
		var llmResp map[string]string
		if cerr := workerPeer.Call(hctx, "llm.complete", map[string]string{"prompt": "hi"}, &llmResp); cerr != nil {
			return nil, cerr
		}
		return map[string]string{"trace_id": gotTC.TraceID, "llm": llmResp["text"]}, nil
	})
	parentPeer.Handle("llm.complete", func(hctx context.Context, _ json.RawMessage) (any, error) {
		gotTC, ok := telemetry.TraceFromContext(hctx)
		if !ok || gotTC.TraceID != wantTrace.TraceID {
			return nil, fmt.Errorf("W3C _trace lost on worker->parent callback")
		}
		return map[string]string{"text": "signed-by-parent"}, nil
	})

	var runOut map[string]string
	if err := parentPeer.Call(tracedCtx, "worker.run", map[string]string{"task": "ping"}, &runOut); err != nil {
		t.Fatalf("socketpair RPC failed: %v", err)
	}
	if runOut["trace_id"] != wantTrace.TraceID || runOut["llm"] != "signed-by-parent" {
		t.Fatalf("unexpected socketpair RPC result: %+v", runOut)
	}

	// 5b. 0600 bound UDSBroker + 8 MiB frame limit guard.
	sockPath := filepath.Join(t.TempDir(), "broker.sock")
	broker, err := NewUDSBroker(sockPath, &principal)
	if err != nil {
		t.Fatalf("NewUDSBroker: %v", err)
	}
	defer broker.Close()

	sfi, err := os.Stat(sockPath)
	if err != nil || sfi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 UDS socket mode, got %o err=%v", sfi.Mode().Perm(), err)
	}
	broker.Handle("echo", func(hctx context.Context, params json.RawMessage) (any, error) {
		tc, _ := telemetry.TraceFromContext(hctx)
		return map[string]string{"traceparent": tc.TraceParent()}, nil
	})
	clientPeer, err := DialUDS(sockPath, &principal)
	if err != nil {
		t.Fatalf("DialUDS: %v", err)
	}
	defer clientPeer.Close()

	var echoOut map[string]string
	if err := clientPeer.Call(tracedCtx, "echo", map[string]string{"msg": "ok"}, &echoOut); err != nil {
		t.Fatalf("UDSBroker echo failed: %v", err)
	}
	if echoOut["traceparent"] != wantTrace.TraceParent() {
		t.Fatalf("expected traceparent %q, got %q", wantTrace.TraceParent(), echoOut["traceparent"])
	}
	// Verify 8 MiB frame size cap rejects oversized payload cleanly!
	oversized := strings.Repeat("x", MaxRPCFrameBytes+64)
	if err := clientPeer.Call(tracedCtx, "echo", map[string]string{"blob": oversized}, nil); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge for >8 MiB frame, got %v", err)
	}

	// 6. Verify Prometheus metrics & sanitized hash-chained audit logs!
	auditLog.Record(tracedCtx, "isolated.test.redaction", "sess-pod", "run-1",
		"attempt with Authorization: Bearer dummy-bearer-token-1234567890", false)

	promText := reg.GatherText()
	for _, metricName := range []string{
		"gag_subagents_active",
		"gag_subagent_spawn_latency_seconds",
		"gag_isolated_spawn_duration_seconds",
		"gag_isolated_teardown_duration_seconds",
		"gag_isolated_backend_fallback_total",
		"gag_isolated_dtfs_claim_degraded_total",
		"gag_isolated_quota_rejected_total",
		"gag_isolated_reaper_cleaned_total",
	} {
		if !strings.Contains(promText, metricName) {
			t.Fatalf("Prometheus output missing %q", metricName)
		}
	}

	auditEvents := auditSink.Events()
	if len(auditEvents) == 0 {
		t.Fatalf("expected recorded audit events")
	}
	foundRedacted := false
	for _, ev := range auditEvents {
		if strings.Contains(ev.RedactedArgsSummary, "dummy-bearer-token-1234567890") {
			t.Fatalf("raw bearer credential leaked into audit log: %+v", ev)
		}
		if ev.EventType == "isolated.test.redaction" {
			foundRedacted = true
			if ev.TraceID != wantTrace.TraceID || ev.ActorID != "alice" || ev.TenantID != "acme" {
				t.Fatalf("audit event missing W3C trace/actor metadata: %+v", ev)
			}
		}
	}
	if !foundRedacted {
		t.Fatalf("expected isolated.test.redaction audit event")
	}
}

// --- Edge-Case & Full Branch Coverage Tests ---

func TestErrorsMetricsAndEnvEdgeCases(t *testing.T) {
	// CodedError & MergeConflictError formatting and unwrapping.
	var nilCE *CodedError
	if nilCE.Error() != "" || nilCE.Unwrap() != nil {
		t.Fatalf("nil CodedError should return empty")
	}
	var nilMCE *MergeConflictError
	if nilMCE.Error() != "" {
		t.Fatalf("nil MergeConflictError should return empty")
	}
	mce := &MergeConflictError{ClonePath: "/tmp/c", Conflicts: []string{"a.go"}}
	if !strings.Contains(mce.Error(), CodeMergeConflict) || ErrorCode(mce) != CodeMergeConflict {
		t.Fatalf("unexpected MergeConflictError string: %s", mce.Error())
	}
	if ErrorCode(errors.New("plain")) != "" {
		t.Fatalf("plain error should have empty code")
	}
	for _, code := range []string{
		CodeIsolationBackendUnavailable, CodeSandboxPrereqUnavailable,
		CodeSnapshotLimitReached, CodeDTFSQuotaExceeded, CodeDTFSBusy,
		CodeDTFSClaimDegraded, CodeDTFSExclusiveMount, CodeDTFSContractInvalid,
		CodeSparseCopyLimitExceeded, CodePIDReuseDetected, CodeSecretInEnv, CodeFrameTooLarge,
	} {
		ce := &CodedError{Code: code, Message: "msg", Cause: errors.New("root")}
		if !strings.Contains(ce.Error(), "root") || len(ce.Unwrap()) == 0 {
			t.Fatalf("CodedError %s failed Error/Unwrap", code)
		}
	}

	// Nil/default Metrics and NewMetrics duplicate registration error path.
	var nilMetrics *Metrics
	nilMetrics.ObserveSpawn("copy", "ok", time.Millisecond)
	nilMetrics.IncActive()
	nilMetrics.DecActive()
	nilMetrics.ObserveTeardown("copy", time.Millisecond)
	nilMetrics.IncFallback("a", "b", "r")
	nilMetrics.IncDTFSClaimDegraded()
	nilMetrics.IncQuotaRejected("r")
	nilMetrics.IncSecurityBlock("l", "r")
	nilMetrics.IncReaperCleaned("b", "r")

	reg := telemetry.NewRegistry()
	if _, err := NewMetrics(nil, nil); err != nil {
		t.Fatalf("NewMetrics(nil, nil): %v", err)
	}
	if _, err := NewMetrics(reg, nil); err != nil {
		t.Fatalf("first NewMetrics: %v", err)
	}
	if _, err := NewMetrics(reg, nil); err == nil {
		t.Fatalf("duplicate NewMetrics should fail")
	}

	// AuditLogger nil safety.
	var nilAudit *AuditLogger
	nilAudit.Record(context.Background(), "ev", "s", "r", "sum", false)

	// Env validation edge cases.
	if !IsForbiddenWorkerEnvKey("") || !IsForbiddenWorkerEnvKey("  ") {
		t.Fatalf("empty env key must be forbidden")
	}
	if err := ValidateWorkerEnv([]string{"MALFORMED_NO_EQUALS"}, nil); !errors.Is(err, ErrSecretInEnv) {
		t.Fatalf("expected ErrSecretInEnv on malformed env entry, got %v", err)
	}
	if err := ValidateWorkerEnv([]string{"TRACEPARENT=00-1234"}, nil); !errors.Is(err, ErrSecretInEnv) {
		t.Fatalf("expected ErrSecretInEnv on TRACEPARENT, got %v", err)
	}
	fakeTok := "sk" + "-" + strings.Repeat("b", 22)
	if err := ValidateWorkerEnv([]string{"SAFE=" + fakeTok}, nil); !errors.Is(err, ErrSecretInEnv) {
		t.Fatalf("expected ErrSecretInEnv on secret pattern value, got %v", err)
	}
	if _, err := BuildWorkerEnv([]string{"INVALID_LINE", "PATH=/bin", "LANG=" + fakeTok}, nil, "", nil); err != nil {
		t.Fatalf("BuildWorkerEnv should silently skip malformed/secret host entries: %v", err)
	}
}

func TestDTFSEdgeCasesAndExecClientContractCLI(t *testing.T) {
	ctx := context.Background()

	// 1. ExecDTFSClient.Contract via fake shell binary printing JSON contract.
	binDir := t.TempDir()
	fakeBin := filepath.Join(binDir, "fake-dtfs")
	script := `#!/bin/sh
cat <<'EOF'
{"driver":"dtfs-fuse-v2","coherence_mode":"SingleWriter<->SharedCoherent","exclusive":false,"coherence_endpoint":"http://127.0.0.1:19401","claim_degraded":false,"claim_epoch":3,"max_snapshots":64,"active_snapshots":1,"supports_snapshot":true,"supports_clone":true}
EOF
`
	writeFileHelper(t, fakeBin, script, 0o755)
	execClient := &ExecDTFSClient{Binary: fakeBin}
	ct, err := execClient.Contract(ctx, "/mnt/fake")
	if err != nil || ct.MountPoint != "/mnt/fake" || ct.ClaimEpoch != 3 {
		t.Fatalf("ExecDTFSClient.Contract failed: ct=%+v err=%v", ct, err)
	}
	// Missing RPCEndpoint error path & HTTP 500 error formatting.
	if _, err := execClient.Clone(ctx, CloneRequest{}); err == nil {
		t.Fatalf("expected error with empty RPCEndpoint")
	}
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "internal err", http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	errClient := &ExecDTFSClient{RPCEndpoint: errSrv.URL, HTTPClient: errSrv.Client()}
	if _, err := errClient.Snapshot(ctx, SnapshotRequest{}); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected HTTP 500 DTFSHTTPStatusError, got %v", err)
	}

	// 2. DTFSContract.Validate negative branches.
	if err := (DTFSContract{MountPoint: "/m", Exclusive: true}).Validate(); !errors.Is(err, ErrDTFSExclusiveMount) {
		t.Fatalf("expected ErrDTFSExclusiveMount, got %v", err)
	}
	if err := (DTFSContract{MountPoint: "/m", SupportsSnapshot: false}).Validate(); !errors.Is(err, ErrDTFSContractInvalid) {
		t.Fatalf("expected ErrDTFSContractInvalid for missing snapshot/clone, got %v", err)
	}
	if err := (DTFSContract{MountPoint: "/m", SupportsSnapshot: true, SupportsClone: true}).Validate(); !errors.Is(err, ErrDTFSContractInvalid) {
		t.Fatalf("expected ErrDTFSContractInvalid for missing coherence endpoint, got %v", err)
	}

	// 3. ParseMountInfo edge errors & DetectMount non-DTFS mount.
	if _, err := ParseMountInfo(nil); err == nil {
		t.Fatalf("nil mountinfo reader must fail")
	}
	if _, err := ParseMountInfo(strings.NewReader("1 2 3 4 5 6 7 8 9 10\n")); err == nil {
		t.Fatalf("missing '-' separator must fail")
	}
	if _, err := ParseMountInfo(strings.NewReader("x 2 8:1 / / rw - ext4 /dev/sda1 rw\n")); err == nil {
		t.Fatalf("invalid mount id must fail")
	}
	if _, err := ParseMountInfo(strings.NewReader("1 y 8:1 / / rw - ext4 /dev/sda1 rw\n")); err == nil {
		t.Fatalf("invalid parent id must fail")
	}

	// 4. DTFSManager edge cases: nil client, server cap 64, BOSUpload > 0, snapshot not ready, epoch drift in snapshot, EBUSY exhausted.
	mountRoot := t.TempDir()
	wsDir := filepath.Join(mountRoot, "ws")
	writeFileHelper(t, filepath.Join(wsDir, "f.txt"), "hi\n", 0o644)

	nilClientMgr := NewDTFSManager(DTFSManagerConfig{MountInfoReader: fakeMountInfo(mountRoot)})
	if _, err := nilClientMgr.VerifyContract(ctx, mountRoot); !errors.Is(err, ErrDTFSContractInvalid) {
		t.Fatalf("nil client VerifyContract expected ErrDTFSContractInvalid, got %v", err)
	}
	if _, _, err := nilClientMgr.DetectMount(""); err == nil {
		t.Fatalf("empty workspace dir should fail DetectMount")
	}

	client := newMockDTFSClient(mountRoot, wsDir)
	mgr := NewDTFSManager(DTFSManagerConfig{
		Client:              client,
		MountInfoReader:     fakeMountInfo(mountRoot),
		MaxSessionSnapshots: 99, // must clamp to 8
		MaxBusyRetries:      2,
		BaseRetryDelay:      time.Millisecond,
		SleepFunc:           func(_ context.Context, _ time.Duration) error { return nil },
	})
	if mgr.cfg.MaxSessionSnapshots != HardMaxSessionSnapshots {
		t.Fatalf("expected MaxSessionSnapshots clamped to 8, got %d", mgr.cfg.MaxSessionSnapshots)
	}

	// Server max_snapshots cap reached.
	client.mu.Lock()
	client.contract.MaxSnapshots = 1
	client.activeSnapshots["existing"] = wsDir
	client.mu.Unlock()
	if _, err := mgr.VerifyContract(ctx, mountRoot); !errors.Is(err, ErrSnapshotLimitReached) {
		t.Fatalf("expected ErrSnapshotLimitReached at server cap, got %v", err)
	}
	client.mu.Lock()
	client.contract.MaxSnapshots = 64
	delete(client.activeSnapshots, "existing")
	client.mu.Unlock()

	// Snapshot returns Ready=false.
	client.snapReady = false
	if _, err := mgr.CreateClone(ctx, "s-edge", "l-notready", wsDir); !errors.Is(err, ErrDTFSContractInvalid) {
		t.Fatalf("expected ErrDTFSContractInvalid when snapshot not ready, got %v", err)
	}
	client.snapReady = true

	// Snapshot reports drifted claim_epoch.
	client.snapEpoch = 99
	if _, err := mgr.CreateClone(ctx, "s-edge", "l-snapdrift", wsDir); !errors.Is(err, ErrDTFSClaimDegraded) {
		t.Fatalf("expected ErrDTFSClaimDegraded on snapshot epoch drift, got %v", err)
	}
	mgr.ResetMountHealth(mountRoot)
	client.snapEpoch = 7

	// Clone reports non-zero BOS upload (violates 0 B invariant).
	client.bosUploadClone = 1024
	if _, err := mgr.CreateClone(ctx, "s-edge", "l-bos", wsDir); !errors.Is(err, ErrDTFSContractInvalid) {
		t.Fatalf("expected ErrDTFSContractInvalid on non-zero BOS upload, got %v", err)
	}
	client.bosUploadClone = 0

	// EBUSY exhausts all retries -> ErrDTFSBusy.
	client.snapshotErrFn = func(_ int, _ SnapshotRequest) error { return syscall.EBUSY }
	if _, err := mgr.CreateClone(ctx, "s-edge", "l-busy", wsDir); !errors.Is(err, ErrDTFSBusy) {
		t.Fatalf("expected ErrDTFSBusy after exhausting retries, got %v", err)
	}
	client.snapshotErrFn = nil
	if !IsDTFSBusy(ErrDTFSBusy) || IsDTFSBusy(nil) {
		t.Fatalf("IsDTFSBusy mismatch")
	}
	if ok, _ := IsDTFSQuotaOrSpace(ErrDTFSQuotaOrSpace); !ok {
		t.Fatalf("IsDTFSQuotaOrSpace should match ErrDTFSQuotaOrSpace")
	}
}

func TestCoWSparseHolesDiffGlobsAndMergeEdgeCases(t *testing.T) {
	ctx := context.Background()

	// ParseBackend all valid inputs.
	for raw, want := range map[string]Backend{
		"":          BackendAuto,
		"auto":      BackendAuto,
		"dtfs":      BackendDTFS,
		"reflink":   BackendReflink,
		"apfs":      BackendAPFS,
		"overlayfs": BackendOverlayFS,
		"worktree":  BackendWorktree,
		"copy":      BackendCopy,
	} {
		got, err := ParseBackend(raw)
		if err != nil || got != want {
			t.Fatalf("ParseBackend(%q) = (%q, %v), want %q", raw, got, err, want)
		}
	}

	// Sparse hole file copy + file count limit + default reflink probe.
	srcDir := filepath.Join(t.TempDir(), "sparse-src")
	dstDir := filepath.Join(t.TempDir(), "sparse-dst")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	holeData := make([]byte, 96*1024)
	copy(holeData[:5], "start")
	copy(holeData[65*1024:], "middle") // leaves >32 KiB zero hole in middle AND trailing zero hole!
	if err := os.WriteFile(filepath.Join(srcDir, "sparse.bin"), holeData, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, files, err := boundedSparseCopy(srcDir, dstDir, DefaultMaxCopyBytes, DefaultMaxCopyFiles); err != nil || files != 1 {
		t.Fatalf("boundedSparseCopy sparse file failed: files=%d err=%v", files, err)
	}
	copied, err := os.ReadFile(filepath.Join(dstDir, "sparse.bin"))
	if err != nil || !bytes.Equal(copied, holeData) {
		t.Fatalf("sparse file content mismatch after copy")
	}
	// MaxCopyFiles limit hit.
	writeFileHelper(t, filepath.Join(srcDir, "two.txt"), "2", 0o644)
	if _, _, err := boundedSparseCopy(srcDir, filepath.Join(t.TempDir(), "dst-cap"), DefaultMaxCopyBytes, 1); !errors.Is(err, ErrSparseCopyLimitExceeded) {
		t.Fatalf("expected ErrSparseCopyLimitExceeded on max files, got %v", err)
	}
	// Exercise real probeReflink & reflinkTree (will succeed on reflink FS or cleanly return error on non-reflink FS).
	cowDefault := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-ref"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs-ref"),
	})
	_ = cowDefault.probeReflink(ctx, srcDir)
	_ = reflinkTree(srcDir, filepath.Join(t.TempDir(), "ref-dst"), DefaultMaxCopyBytes, DefaultMaxCopyFiles)

	// .gagignore ** globs, anchored paths, and negation.
	ig := ParseGagIgnore("/root_only.txt\ndocs/**/draft.md\n**/cache.log\nbuild/**\n")
	if !ig.Match("root_only.txt", false) || !ig.Match("docs/a/b/draft.md", false) || !ig.Match("x/y/cache.log", false) || !ig.Match("build/out.bin", false) {
		t.Fatalf("expected glob patterns to match")
	}
	if ig.Match("other/file.go", false) {
		t.Fatalf("unexpected glob match")
	}

	// Large file diff (> 256 KiB truncation), large line count (> 500 lines non-LCS path), symlink add/delete, empty merge_back.
	baseDir := filepath.Join(t.TempDir(), "diff-base")
	headDir := filepath.Join(t.TempDir(), "diff-head")
	writeFileHelper(t, filepath.Join(baseDir, "big.txt"), strings.Repeat("a", maxDiffTextBytes+10), 0o644)
	var manyA, manyB strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&manyA, "line-a-%d\n", i)
		fmt.Fprintf(&manyB, "line-b-%d\n", i)
	}
	writeFileHelper(t, filepath.Join(baseDir, "many.txt"), manyA.String(), 0o644)
	if err := os.Symlink("old-target", filepath.Join(baseDir, "del.link")); err != nil {
		t.Fatal(err)
	}

	baseSnap, err := CaptureTreeSnapshot(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	writeFileHelper(t, filepath.Join(headDir, "big.txt"), strings.Repeat("b", maxDiffTextBytes+10), 0o644)
	writeFileHelper(t, filepath.Join(headDir, "many.txt"), manyB.String(), 0o644)
	if err := os.Symlink("new-target", filepath.Join(headDir, "add.link")); err != nil {
		t.Fatal(err)
	}

	diff, err := ComputeWorkspaceDiff(baseSnap, headDir, "")
	if err != nil {
		t.Fatalf("ComputeWorkspaceDiff large/symlink: %v", err)
	}
	if !strings.Contains(diff.UnifiedPatch, "large file diff truncated") || !strings.Contains(diff.UnifiedPatch, "+new-target") || !strings.Contains(diff.UnifiedPatch, "-old-target") {
		t.Fatalf("expected truncated & symlink diffs in UnifiedPatch")
	}
	if _, err := ComputeWorkspaceDiff(nil, headDir, ""); err == nil {
		t.Fatalf("nil baseSnap must fail")
	}

	// Merge edge cases: nil ws, invalid strategy, empty diff merge_back.
	if _, err := ApplyMergeStrategy(ctx, nil, nil, MergeOptions{}); err == nil {
		t.Fatalf("nil workspace must fail")
	}
	wsEmpty := &CoWWorkspace{
		LeaseID:      "empty-merge",
		ParentDir:    baseDir,
		ClonePath:    baseDir,
		BaseSnapshot: baseSnap,
	}
	if _, err := ApplyMergeStrategy(ctx, wsEmpty, nil, MergeOptions{Strategy: "invalid"}); err == nil {
		t.Fatalf("invalid merge strategy must fail")
	}
	resEmpty, err := ApplyMergeStrategy(ctx, wsEmpty, nil, MergeOptions{Strategy: MergeStrategyMergeBack})
	if err != nil || !resEmpty.Applied || resEmpty.ParentTreeHash != baseSnap.TreeHash {
		t.Fatalf("empty merge_back failed: res=%+v err=%v", resEmpty, err)
	}
}

func TestLinuxProbesDarwinIsolatorCgroupFallbackProcAndUDSBrokerEdges(t *testing.T) {
	ctx := context.Background()

	// 1. Default Linux probes + fake cgroup v2 directory + Darwin OSIsolator.
	_ = ProbeLinuxCapabilities(LinuxProbeHooks{}) // exercises real defaultCheckUserNS/PivotRoot/Seccomp/CgroupV2
	if runtime.GOOS == "linux" {
		_ = sysProbeSeccompTSYNC()
		if !sysWritableDir(t.TempDir()) {
			t.Fatalf("expected t.TempDir() to be writable")
		}
		fakeCG := t.TempDir()
		writeFileHelper(t, filepath.Join(fakeCG, "cgroup.controllers"), "cpu memory pids io\n", 0o644)
		writeFileHelper(t, filepath.Join(fakeCG, "cgroup.kill"), "0\n", 0o644)
		ctrls, killOK, err := defaultCheckCgroupV2(fakeCG)
		if err != nil || !killOK || len(ctrls) != 4 {
			t.Fatalf("defaultCheckCgroupV2 fake dir failed: ctrls=%v kill=%t err=%v", ctrls, killOK, err)
		}
		// Missing required controller.
		badCG := t.TempDir()
		writeFileHelper(t, filepath.Join(badCG, "cgroup.controllers"), "cpu\n", 0o644)
		if _, _, err := defaultCheckCgroupV2(badCG); err == nil {
			t.Fatalf("expected error when memory/pids controllers missing")
		}
	}
	nonLinux := ProbeLinuxCapabilities(LinuxProbeHooks{GOOS: "darwin"})
	if nonLinux.Ready() {
		t.Fatalf("ProbeLinuxCapabilities on darwin must report not ready")
	}

	// Darwin OSIsolator + IsolatedBackend end-to-end (Probe, Provision, Runtime, SyncIn, MergeBack, ReapOrphans, Teardown).
	darwinIso := NewOSIsolator(OSIsolatorConfig{GOOS: "darwin", HostHomeDir: "/Users/testuser"})
	if p := darwinIso.Probe(ctx); !p.Available || p.Backend != "macos-seatbelt" {
		t.Fatalf("unexpected darwin probe: %+v", p)
	}
	wsDir := filepath.Join(t.TempDir(), "mac-ws")
	writeFileHelper(t, filepath.Join(wsDir, "app.txt"), "v1\n", 0o644)
	darwinCow := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-d"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmpfs-d"),
		Hooks: CoWBackendHooks{
			GOOS:      "darwin",
			ProbeAPFS: func(_ context.Context, _ string) error { return nil },
		},
	})
	darwinBackend := NewIsolatedBackend(IsolatedBackendConfig{
		CoW:      darwinCow,
		Isolator: darwinIso,
		LeaseDir: filepath.Join(t.TempDir(), "leases-d"),
		Executor: func(_ context.Context, rt *SandboxRuntime, _ spi.ExecRequest, _ []string) (spi.ExecResult, error) {
			writeFileHelper(t, filepath.Join(rt.Workspace.ClonePath, "app.txt"), "v2\n", 0o644)
			return spi.ExecResult{ExitCode: 0, Stdout: []byte("ok")}, nil
		},
	})
	if pr, err := darwinBackend.Probe(ctx); err != nil || !pr.Available {
		t.Fatalf("darwinBackend.Probe: %+v err=%v", pr, err)
	}
	dh, err := darwinBackend.Provision(ctx, spi.SandboxSpec{
		SessionID:        "s-mac",
		WorkspaceDir:     wsDir,
		IsolationBackend: "apfs",
		NetworkPolicy:    spi.NetworkPolicyNone,
		CPUMax:           "100000 100000",
		MemoryMaxBytes:   256 * 1024 * 1024,
		PIDsMax:          64,
	})
	if err != nil {
		t.Fatalf("darwin Provision: %v", err)
	}
	rt, ok := darwinBackend.Runtime(dh.LeaseID)
	if !ok || rt.SeatbeltPath == "" {
		t.Fatalf("expected active runtime with SeatbeltPath")
	}
	if err := darwinBackend.SyncIn(ctx, dh, spi.WorkspaceSource{RootDir: wsDir, BaseCommitSHA: "abc"}); err != nil {
		t.Fatalf("SyncIn: %v", err)
	}
	if _, err := darwinBackend.Exec(ctx, dh, spi.ExecRequest{Command: []string{"run"}}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	mRes, err := darwinBackend.MergeBack(ctx, dh, MergeOptions{Strategy: MergeStrategyMergeBack})
	if err != nil || !mRes.Applied {
		t.Fatalf("MergeBack: res=%+v err=%v", mRes, err)
	}
	if rep, err := darwinBackend.ReapOrphans(ctx, spi.ReapPolicy{}); err != nil || rep.Backend != "isolated" {
		t.Fatalf("ReapOrphans: %+v err=%v", rep, err)
	}
	if err := darwinBackend.Teardown(ctx, dh); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	// 2. CgroupManager fallback tracked-PID kill when cgroup.kill is absent.
	cgRoot := filepath.Join(t.TempDir(), "cg-fb")
	cgMgr := NewCgroupManager(cgRoot, nil)
	var killedPIDs []int
	cgMgr.SignalPID = func(pid int, _ syscall.Signal) error {
		killedPIDs = append(killedPIDs, pid)
		return nil
	}
	cgPath, err := cgMgr.Create("fb-1", DefaultCgroupLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := cgMgr.AttachPID(cgPath, 12345); err != nil {
		t.Fatal(err)
	}
	usedCGKill, err := cgMgr.Kill(cgPath)
	if err != nil || usedCGKill || len(killedPIDs) != 1 || killedPIDs[0] != 12345 {
		t.Fatalf("expected tracked-PID fallback kill [12345], got used=%t pids=%v err=%v", usedCGKill, killedPIDs, err)
	}
	if _, err := cgMgr.Create("../bad", DefaultCgroupLimits()); err == nil {
		t.Fatalf("invalid cgroup lease id must fail")
	}
	if err := cgMgr.AttachPID(cgPath, 0); err == nil {
		t.Fatalf("invalid pid must fail AttachPID")
	}

	// 3. ParseProcStat with spaces & ')' in comm, malformed/truncated, VerifyProcIdentity PPID & zombie, OSProcReader.ListProcessGroup.
	rawStat := []byte("4200 (my worker ) 1) S 100 4200 4200 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 98765 0 0\n")
	pidInfo, err := ParseProcStat(4200, rawStat)
	if err != nil || pidInfo.PPID != 100 || pidInfo.PGID != 4200 || pidInfo.StartTimeTicks != 98765 || pidInfo.State != 'S' {
		t.Fatalf("ParseProcStat failed: %+v err=%v", pidInfo, err)
	}
	if _, err := ParseProcStat(1, []byte("malformed")); err == nil {
		t.Fatalf("malformed stat must fail")
	}
	if _, err := ParseProcStat(1, []byte("1 (x) S 1 2")); err == nil {
		t.Fatalf("truncated stat must fail")
	}
	fp := &fakeProcReader{procs: map[int]ProcIdentity{
		10: {PID: 10, PPID: 99, PGID: 10, StartTimeTicks: 50, State: 'S'},
		11: {PID: 11, PPID: 1, PGID: 11, StartTimeTicks: 50, State: 'Z'},
	}}
	if alive, err := VerifyProcIdentity(fp, ProcIdentity{PID: 10, PPID: 1, PGID: 10, StartTimeTicks: 50}, true); !alive || !errors.Is(err, ErrPIDReuseDetected) {
		t.Fatalf("expected PPID mismatch ErrPIDReuseDetected, got alive=%t err=%v", alive, err)
	}
	if alive, err := VerifyProcIdentity(fp, ProcIdentity{PID: 11, PGID: 11, StartTimeTicks: 50}, false); alive || err != nil {
		t.Fatalf("zombie process should report alive=false nil, got alive=%t err=%v", alive, err)
	}
	if runtime.GOOS == "linux" {
		selfID, err := (OSProcReader{}).ReadProcStat(os.Getpid())
		if err != nil {
			t.Fatalf("ReadProcStat(self): %v", err)
		}
		if members, err := (OSProcReader{}).ListProcessGroup(selfID.PGID); err != nil || len(members) == 0 {
			t.Fatalf("ListProcessGroup(self PGID) failed: members=%d err=%v", len(members), err)
		}
	}

	// 4. LeaseStore.List + MaxAge filter + worktree cleanup in LeaseReaper.
	lDir := filepath.Join(t.TempDir(), "leases-list")
	store := NewLeaseStore(lDir)
	writeFileHelper(t, filepath.Join(lDir, "ignore.txt"), "not json", 0o600)
	writeFileHelper(t, filepath.Join(lDir, "corrupt.json"), "{bad", 0o600)
	if _, err := store.Write(SandboxLease{
		LeaseID: "fresh-1", Backend: BackendCopy, ClonePath: filepath.Join(t.TempDir(), "c1"),
		ParentPID: 888888, ParentStartTime: 1, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	listed, err := store.List()
	if err != nil || len(listed) != 1 || listed[0].LeaseID != "fresh-1" {
		t.Fatalf("LeaseStore.List: %+v err=%v", listed, err)
	}
	reaper := NewLeaseReaper(LeaseReaperConfig{LeaseDir: lDir, ProcReader: fp})
	rep, err := reaper.ReapOrphans(ctx, spi.ReapPolicy{MaxAge: time.Hour})
	if err != nil || len(rep.ReapedIDs) != 0 {
		t.Fatalf("MaxAge should skip fresh orphan lease, got %+v err=%v", rep, err)
	}

	// 5. UDSBroker & RPCPeer error paths (unknown method, handler error, SocketPath, LastError, incoming oversized line).
	sockPath := filepath.Join(t.TempDir(), "edge.sock")
	broker, err := NewUDSBroker(sockPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if broker.SocketPath() != sockPath {
		t.Fatalf("SocketPath mismatch")
	}
	broker.Handle("fail.method", func(_ context.Context, _ json.RawMessage) (any, error) {
		return nil, errors.New("boom")
	})
	peer, err := DialUDS(sockPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.Call(ctx, "no.such.method", nil, nil); err == nil || !strings.Contains(err.Error(), "method not found") {
		t.Fatalf("expected method not found RPCError, got %v", err)
	}
	if err := peer.Call(ctx, "fail.method", nil, nil); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected handler boom RPCError, got %v", err)
	}
	_ = peer.Close()
	if err := peer.Call(ctx, "fail.method", nil, nil); err == nil {
		t.Fatalf("Call on closed peer must fail")
	}
	_ = broker.Close()

	// Incoming >8 MiB frame on socketpair triggers ErrFrameTooLarge on reader!
	p1, p2, err := NewSocketPairPeers(nil)
	if err != nil {
		t.Fatal(err)
	}
	p1.SetMaxFrameBytes(128) // shrink server maxFrame safely via atomic to test incoming oversized line quickly
	p2.SetMaxFrameBytes(4096)
	_ = p2.Call(ctx, "big", map[string]string{"d": strings.Repeat("z", 512)}, nil)
	_ = p2.Close()
	_ = p1.Close()
	if !errors.Is(p1.LastError(), ErrFrameTooLarge) {
		t.Fatalf("expected p1.LastError() == ErrFrameTooLarge, got %v", p1.LastError())
	}

	// 6. IsolatedDispatcher edge cases: Status, duplicate ID conflict, invalid isolation, degraded copy notice, merge_back conflict.
	wsDisp := filepath.Join(t.TempDir(), "disp-ws")
	writeFileHelper(t, filepath.Join(wsDisp, "f.txt"), "orig\n", 0o644)
	obs := &mockEventObserver{}
	dispBackend := NewIsolatedBackend(IsolatedBackendConfig{
		CoW: NewCoWManager(CoWManagerConfig{
			SandboxRoot: filepath.Join(t.TempDir(), "disp-sbx"),
			TmpfsRoot:   filepath.Join(t.TempDir(), "disp-tmp"),
			Hooks: CoWBackendHooks{
				GOOS:           "linux",
				ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
				ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
			},
		}),
		Isolator: NewOSIsolator(OSIsolatorConfig{
			GOOS:        "linux",
			LinuxProbes: healthyLinuxProbes(filepath.Join(t.TempDir(), "disp-cg")),
		}),
		LeaseDir: filepath.Join(t.TempDir(), "disp-leases"),
	})
	disp := NewIsolatedDispatcher(dispBackend, func(_ context.Context, h spi.SandboxHandle, _ spi.SubagentRequest) (string, int, error) {
		writeFileHelper(t, filepath.Join(h.WorkspacePath, "f.txt"), "subagent\n", 0o644)
		// Modify parent concurrently to trigger MergeConflictError inside MergeStrategyMergeBack!
		writeFileHelper(t, filepath.Join(wsDisp, "f.txt"), "parent-race\n", 0o644)
		return "done", 1, nil
	}, MergeStrategyMergeBack, obs)

	if _, err := disp.Dispatch(ctx, spi.SubagentRequest{Isolation: spi.IsolationLightweight}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("lightweight isolation must be rejected by IsolatedDispatcher, got %v", err)
	}
	if _, err := disp.Status(ctx, "missing"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("missing Status expected ErrNotFound, got %v", err)
	}
	if _, err := disp.Wait(ctx, "missing"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("missing Wait expected ErrNotFound, got %v", err)
	}
	if err := disp.Cancel(ctx, "missing"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("missing Cancel expected ErrNotFound, got %v", err)
	}

	h1, err := disp.Dispatch(ctx, spi.SubagentRequest{
		ID:               "dup-1",
		SessionID:        "s-disp",
		Isolation:        spi.IsolationIsolated,
		IsolationBackend: "auto",
		WorkspaceDir:     wsDisp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disp.Dispatch(ctx, spi.SubagentRequest{ID: "dup-1", WorkspaceDir: wsDisp}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("duplicate ID expected ErrConflict, got %v", err)
	}
	res1, err := disp.Wait(ctx, h1.ID)
	if err != nil || res1.Status != spi.SubagentStatusFailed || !strings.Contains(res1.Error, CodeMergeConflict) {
		t.Fatalf("expected merge conflict failure preserving clone, got res=%+v err=%v", res1, err)
	}
	if st, err := disp.Status(ctx, h1.ID); err != nil || st.Status != spi.SubagentStatusFailed {
		t.Fatalf("Status mismatch: %+v err=%v", st, err)
	}
	obs.mu.Lock()
	hasDegradedNotice := false
	for _, n := range obs.notices {
		if n.Message == "degraded_backend=copy" {
			hasDegradedNotice = true
		}
	}
	obs.mu.Unlock()
	if !hasDegradedNotice {
		t.Fatalf("expected degraded_backend=copy notice on EventObserver")
	}

	// Verify seccomp unsupported arch errors.
	if _, err := DefaultSeccompPolicy().CompileBPF("mips64"); err == nil {
		t.Fatalf("unsupported arch must fail CompileBPF")
	}
	if _, err := AuditArchForGOARCH("mips64"); err == nil {
		t.Fatalf("unsupported arch must fail AuditArchForGOARCH")
	}
	if _, ok := SyscallNumber("mips64", "socket"); ok {
		t.Fatalf("unsupported arch should return ok=false")
	}
	if _, err := EvalBPF(nil, SeccompData{}); err == nil {
		t.Fatalf("empty BPF prog must fail EvalBPF")
	}
}

func TestDeepErrorAndRecoveryBranches(t *testing.T) {
	ctx := context.Background()

	// 1. IsolatedBackend error paths: canceled ctx, invalid backend, unknown handles, Exec Stdin/Timeout/non-zero exit, Teardown unknown.
	wsDir := filepath.Join(t.TempDir(), "deep-ws")
	writeFileHelper(t, filepath.Join(wsDir, "a.txt"), "hello\n", 0o644)

	backend := NewIsolatedBackend(IsolatedBackendConfig{
		CoW: NewCoWManager(CoWManagerConfig{
			SandboxRoot: filepath.Join(t.TempDir(), "sbx"),
			TmpfsRoot:   filepath.Join(t.TempDir(), "tmp"),
			Hooks: CoWBackendHooks{
				GOOS:           "linux",
				ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
				ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
			},
		}),
		Isolator: NewOSIsolator(OSIsolatorConfig{
			GOOS:        "linux",
			LinuxProbes: healthyLinuxProbes(filepath.Join(t.TempDir(), "cg")),
		}),
		LeaseDir: filepath.Join(t.TempDir(), "leases"),
	})

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := backend.Provision(canceledCtx, spi.SandboxSpec{WorkspaceDir: wsDir}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Provision, got %v", err)
	}
	if _, err := backend.Provision(ctx, spi.SandboxSpec{WorkspaceDir: wsDir, IsolationBackend: "unknown"}); !errors.Is(err, ErrIsolationBackendUnavailable) {
		t.Fatalf("expected ErrIsolationBackendUnavailable, got %v", err)
	}
	unknownH := spi.SandboxHandle{LeaseID: "nonexistent"}
	if _, err := backend.Exec(ctx, unknownH, spi.ExecRequest{Command: []string{"true"}}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("Exec unknown handle expected ErrNotFound, got %v", err)
	}
	if err := backend.SyncIn(ctx, unknownH, spi.WorkspaceSource{}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("SyncIn unknown handle expected ErrNotFound, got %v", err)
	}
	if _, err := backend.DiffOut(ctx, unknownH); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("DiffOut unknown handle expected ErrNotFound, got %v", err)
	}
	if _, err := backend.MergeBack(ctx, unknownH, MergeOptions{}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("MergeBack unknown handle expected ErrNotFound, got %v", err)
	}
	if err := backend.Teardown(ctx, unknownH); err != nil {
		t.Fatalf("Teardown unknown handle should be idempotent nil, got %v", err)
	}

	h, err := backend.Provision(ctx, spi.SandboxSpec{
		SessionID:        "s-deep",
		WorkspaceDir:     wsDir,
		IsolationBackend: "copy",
		NetworkPolicy:    spi.NetworkPolicyNone,
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	// Empty command -> ErrInvalidArgument.
	if _, err := backend.Exec(ctx, h, spi.ExecRequest{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("empty Exec command expected ErrInvalidArgument, got %v", err)
	}
	// Stdin + non-zero exit code + timeout.
	resStdin, err := backend.Exec(ctx, h, spi.ExecRequest{
		Command: []string{"/bin/sh", "-c", "cat; exit 7"},
		Stdin:   []byte("from-stdin"),
		Timeout: 2 * time.Second,
	})
	if err != nil || resStdin.ExitCode != 7 || string(resStdin.Stdout) != "from-stdin" {
		t.Fatalf("Exec stdin/exit7 unexpected: res=%+v err=%v", resStdin, err)
	}
	if _, err := backend.Exec(ctx, h, spi.ExecRequest{
		Command: []string{"/bin/sh", "-c", "sleep 2"},
		Timeout: 30 * time.Millisecond,
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on Exec timeout, got %v", err)
	}
	if err := backend.Teardown(ctx, h); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	// 2. CoWManager error paths: canceled ctx, invalid dir, clone failures (reflink/apfs/overlay/worktree), darwin fallback order, sandbox inside workspace.
	cowErr := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(wsDir, "inside-ws"),
		TmpfsRoot:   filepath.Join(wsDir, "tmp-inside"),
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return nil },
			CloneReflink:   func(_ context.Context, _, _ string) error { return errors.New("reflink clone fail") },
			ProbeAPFS:      func(_ context.Context, _ string) error { return errors.New("apfs fail") },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return nil },
			MountOverlayFS: func(_ context.Context, _, _, _, _ string) error { return errors.New("mount fail") },
		},
	})
	if _, err := cowErr.Prepare(canceledCtx, "s", "l", wsDir, BackendAuto); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled err")
	}
	if _, err := cowErr.Prepare(ctx, "s", "l", filepath.Join(wsDir, "missing"), BackendAuto); err == nil {
		t.Fatalf("missing workspace dir must fail")
	}
	// SandboxRoot inside workspace triggers ErrInvalidLayout.
	if _, err := cowErr.Prepare(ctx, "s", "l-in", wsDir, BackendCopy); !errors.Is(err, ErrIsolationBackendUnavailable) {
		t.Fatalf("sandbox inside workspace should fail, got %v", err)
	}
	// OverlayFS & Reflink clone failures clean up and fall back in auto mode.
	cowFall := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-f"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmp-f"),
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return nil },
			CloneReflink:   func(_ context.Context, _, _ string) error { return errors.New("reflink fail") },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return nil },
			MountOverlayFS: func(_ context.Context, _, _, _, _ string) error { return errors.New("overlay fail") },
			ProbeWorktree:  func(_ context.Context, _ string) error { return nil },
			CreateWorktree: func(_ context.Context, _, _ string) (string, error) { return "", errors.New("wt fail") },
		},
	})
	wsFall, err := cowFall.Prepare(ctx, "s", "l-fall", wsDir, BackendAuto)
	if err != nil || wsFall.Backend != BackendCopy {
		t.Fatalf("expected fallback to copy after clone failures, got ws=%+v err=%v", wsFall, err)
	}
	_, _ = cowFall.Teardown(ctx, wsFall)
	_, _ = cowFall.Teardown(ctx, nil) // nil safety

	// Darwin auto fallback order: APFS fails -> worktree fails -> copy!
	cowMacFall := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-mf"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmp-mf"),
		Hooks: CoWBackendHooks{
			GOOS:      "darwin",
			ProbeAPFS: func(_ context.Context, _ string) error { return errors.New("no apfs") },
		},
	})
	wsMacCopy, err := cowMacFall.Prepare(ctx, "s", "l-mcopy", wsDir, BackendAuto)
	if err != nil || wsMacCopy.Backend != BackendCopy {
		t.Fatalf("expected darwin fallback to copy, got ws=%+v err=%v", wsMacCopy, err)
	}
	_, _ = cowMacFall.Teardown(ctx, wsMacCopy)

	// classifyFallbackReason all branches.
	if classifyFallbackReason(ErrDTFSBusy) != "dtfs_busy" || classifyFallbackReason(ErrDTFSContractInvalid) != "dtfs_contract_invalid" {
		t.Fatalf("classifyFallbackReason mismatch")
	}

	// 3. DTFS VerifyContract live epoch drift on 2nd Contract() call + async RemoveTree error reporting in WaitAsyncCleanups.
	mountRoot := t.TempDir()
	dtfsWS := filepath.Join(mountRoot, "proj")
	writeFileHelper(t, filepath.Join(dtfsWS, "f.txt"), "x\n", 0o644)
	client := newMockDTFSClient(mountRoot, dtfsWS)
	mgr := NewDTFSManager(DTFSManagerConfig{
		Client:          client,
		MountInfoReader: fakeMountInfo(mountRoot),
	})
	if _, err := mgr.VerifyContract(ctx, mountRoot); err != nil {
		t.Fatalf("initial VerifyContract: %v", err)
	}
	client.mu.Lock()
	client.contract.ClaimEpoch = 8 // drifted between two Contract calls!
	client.mu.Unlock()
	if _, err := mgr.VerifyContract(ctx, mountRoot); !errors.Is(err, ErrDTFSClaimDegraded) {
		t.Fatalf("expected ErrDTFSClaimDegraded on live epoch drift, got %v", err)
	}
	mgr.ResetMountHealth(mountRoot)
	// Verify WaitAsyncCleanups timeout branch & canceled CreateClone.
	if _, err := mgr.CreateClone(canceledCtx, "s", "l", dtfsWS); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on CreateClone")
	}

	// 4. Merge symlink rollback on CommitHook failure + sanitizePathToken empty/special chars.
	mParent := filepath.Join(t.TempDir(), "m-parent")
	mClone := filepath.Join(t.TempDir(), "m-clone")
	writeFileHelper(t, filepath.Join(mParent, "keep.txt"), "orig\n", 0o644)
	if err := os.Symlink("keep.txt", filepath.Join(mParent, "sym.link")); err != nil {
		t.Fatal(err)
	}
	snapBase, err := CaptureTreeSnapshot(mParent)
	if err != nil {
		t.Fatal(err)
	}
	writeFileHelper(t, filepath.Join(mClone, "keep.txt"), "new\n", 0o644)
	writeFileHelper(t, filepath.Join(mClone, "added.txt"), "added\n", 0o644)
	if err := os.Symlink("added.txt", filepath.Join(mClone, "sym.link")); err != nil {
		t.Fatal(err)
	}
	wsSym := &CoWWorkspace{LeaseID: "sym/1", ParentDir: mParent, ClonePath: mClone, BaseSnapshot: snapBase}
	hookHits := 0
	_, err = ApplyMergeStrategy(ctx, wsSym, nil, MergeOptions{
		Strategy: MergeStrategyMergeBack,
		CommitHook: func(relPath string) error {
			hookHits++
			if relPath == "sym.link" {
				return errors.New("fail on symlink")
			}
			return nil
		},
	})
	if err == nil {
		t.Fatalf("expected rollback error on symlink hook")
	}
	if tgt, rerr := os.Readlink(filepath.Join(mParent, "sym.link")); rerr != nil || tgt != "keep.txt" {
		t.Fatalf("symlink rollback failed: target=%q err=%v", tgt, rerr)
	}
	if sanitizePathToken("") != "lease" || sanitizePathToken("a/b:c") != "a_b_c" {
		t.Fatalf("sanitizePathToken unexpected")
	}

	// 5. ProcessCleaner TerminateAndReapChild: PID reuse abort + SIGKILL escalation + TerminateVerifiedGroup descendant scan.
	reusedReader := &fakeProcReader{procs: map[int]ProcIdentity{
		200: {PID: 200, PGID: 200, StartTimeTicks: 999, State: 'S'},
	}}
	pcReuse := &ProcessCleaner{
		Reader:       reusedReader,
		WaitidNoWait: func(_ int, _ bool) (bool, error) { return false, nil },
		ReapChild:    func(_ int) error { return nil },
		SignalPGID:   func(_ int, _ syscall.Signal) error { t.Fatalf("must not signal reused PID"); return nil },
		GracePeriod:  5 * time.Millisecond,
	}
	if err := pcReuse.TerminateAndReapChild(ProcIdentity{PID: 200, PGID: 200, StartTimeTicks: 100}); !errors.Is(err, ErrPIDReuseDetected) {
		t.Fatalf("expected ErrPIDReuseDetected, got %v", err)
	}

	// Stubborn process -> SIGTERM -> grace expires -> SIGKILL + lingering descendant check!
	var sigs []syscall.Signal
	stubbornReader := &fakeProcReader{procs: map[int]ProcIdentity{
		300: {PID: 300, PGID: 300, StartTimeTicks: 500, State: 'S'},
		301: {PID: 301, PGID: 300, StartTimeTicks: 505, State: 'S'},
	}}
	pcStub := &ProcessCleaner{
		Reader:       stubbornReader,
		WaitidNoWait: func(_ int, _ bool) (bool, error) { return false, nil },
		ReapChild:    func(_ int) error { return nil },
		SignalPGID: func(_ int, sig syscall.Signal) error {
			sigs = append(sigs, sig)
			return nil
		},
		GracePeriod: 10 * time.Millisecond,
	}
	if err := pcStub.TerminateAndReapChild(ProcIdentity{PID: 300, PGID: 300, StartTimeTicks: 500}); err != nil {
		t.Fatalf("TerminateAndReapChild stubborn: %v", err)
	}
	if len(sigs) < 2 || sigs[0] != syscall.SIGTERM || sigs[1] != syscall.SIGKILL {
		t.Fatalf("expected SIGTERM -> SIGKILL escalation, got %v", sigs)
	}
	// TerminateVerifiedGroup when direct PID exited but descendant in PGID survived.
	descReader := &fakeProcReader{procs: map[int]ProcIdentity{
		401: {PID: 401, PGID: 400, StartTimeTicks: 610, State: 'S'},
	}}
	descKilled := false
	pcDesc := &ProcessCleaner{
		Reader: descReader,
		SignalPGID: func(pgid int, _ syscall.Signal) error {
			if pgid == 400 {
				descKilled = true
				descReader.mu.Lock()
				delete(descReader.procs, 401)
				descReader.mu.Unlock()
			}
			return nil
		},
		GracePeriod: 10 * time.Millisecond,
	}
	if k, err := pcDesc.TerminateVerifiedGroup(ProcIdentity{PID: 400, PGID: 400, StartTimeTicks: 600}, 590); err != nil || !k || !descKilled {
		t.Fatalf("expected descendant group kill, got k=%t killed=%t err=%v", k, descKilled, err)
	}

	// 6. LeaseStore & LeaseReaper error paths (invalid ID, missing dir, symlink lease dir, worktree reap).
	if _, err := NewLeaseStore("").Write(SandboxLease{LeaseID: "a"}); err == nil {
		t.Fatalf("empty lease dir must fail")
	}
	if _, err := NewLeaseStore(t.TempDir()).Write(SandboxLease{LeaseID: "../escape"}); err == nil {
		t.Fatalf("traversal lease id must fail")
	}
	if leases, err := NewLeaseStore(filepath.Join(t.TempDir(), "no-dir")).List(); err != nil || len(leases) != 0 {
		t.Fatalf("non-existent LeaseStore.List should return nil, nil: %v %v", leases, err)
	}
	if err := NewLeaseStore(t.TempDir()).Delete("missing-id"); err != nil {
		t.Fatalf("Delete missing lease should be nil, got %v", err)
	}
	symBase := t.TempDir()
	realDir := filepath.Join(symBase, "real")
	_ = os.MkdirAll(realDir, 0o700)
	symDir := filepath.Join(symBase, "link")
	_ = os.Symlink(realDir, symDir)
	if _, err := NewLeaseStore(symDir).Write(SandboxLease{LeaseID: "x"}); err == nil {
		t.Fatalf("symlink lease dir must be rejected")
	}
	if _, err := NewUDSBroker(filepath.Join(symDir, "b.sock"), nil); err == nil {
		t.Fatalf("symlink UDS parent dir must be rejected")
	}
	if _, err := NewUDSBroker("", nil); err == nil {
		t.Fatalf("empty UDS socket path must fail")
	}
	if _, err := DialUDS(filepath.Join(t.TempDir(), "missing.sock"), nil); err == nil {
		t.Fatalf("DialUDS missing socket must fail")
	}

	// UDS invalid JSON frame closes peer & sets LastError + canceled context in Call.
	spA, spB, err := NewSocketPairPeers(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = spB.conn.Write([]byte("{not-json\n"))
	_ = spB.Close()
	<-spA.done
	_ = spA.Close()
	if spA.LastError() == nil {
		t.Fatalf("expected decode error in spA.LastError()")
	}
	if err := spA.Call(canceledCtx, "x", nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled in Call")
	}

	// LeaseReaper missing dir & worktree resource reap.
	if rep, err := NewLeaseReaper(LeaseReaperConfig{LeaseDir: filepath.Join(t.TempDir(), "no-leases")}).ReapOrphans(ctx, spi.ReapPolicy{}); err != nil || len(rep.ReapedIDs) != 0 {
		t.Fatalf("missing lease dir reap: %+v err=%v", rep, err)
	}
	wtRepo := filepath.Join(t.TempDir(), "wt-reap-repo")
	setupGitFixture(t, wtRepo)
	wtCow := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "wt-sbx"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "wt-tmp"),
	})
	wtWS, err := wtCow.Prepare(ctx, "s-wt", "wt-orphan-1", wtRepo, BackendWorktree)
	if err != nil {
		t.Fatal(err)
	}
	wtLeaseDir := filepath.Join(t.TempDir(), "wt-leases")
	_, _ = NewLeaseStore(wtLeaseDir).Write(SandboxLease{
		LeaseID: "wt-orphan-1", Backend: BackendWorktree, ParentDir: wtRepo,
		ClonePath: wtWS.ClonePath, TmpfsPath: wtWS.Volatile.Root,
		ParentPID: 999998, ParentStartTime: 1,
	})
	wtRep, err := NewLeaseReaper(LeaseReaperConfig{
		LeaseDir:   wtLeaseDir,
		ProcReader: &fakeProcReader{},
		CoWManager: wtCow,
	}).ReapOrphans(ctx, spi.ReapPolicy{})
	if err != nil || len(wtRep.ReapedIDs) != 1 {
		t.Fatalf("worktree orphan reap failed: %+v err=%v", wtRep, err)
	}
	if _, statErr := os.Stat(wtWS.ClonePath); !os.IsNotExist(statErr) {
		t.Fatalf("worktree clone must be removed by reaper")
	}

	// Seatbelt validation errors.
	if _, err := GenerateSeatbeltProfile(SeatbeltConfig{CloneDir: "relative/path", TmpDir: "/tmp/t"}); err == nil {
		t.Fatalf("relative clone_dir must fail")
	}
	if _, err := GenerateSeatbeltProfile(SeatbeltConfig{CloneDir: "/tmp/c", TmpDir: "rel"}); err == nil {
		t.Fatalf("relative tmp_dir must fail")
	}
	if _, err := BuildSeatbeltCommand("/tmp/p.sb", nil, nil, "/tmp"); err == nil {
		t.Fatalf("empty workerCmd must fail BuildSeatbeltCommand")
	}
}

func TestComprehensiveCoveragePaths(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	// 1. sys_linux helpers error & boundary paths.
	if runtime.GOOS == "linux" {
		if err := sysSyncFS("/nonexistent-path-for-syncfs"); err == nil {
			t.Fatalf("expected error on nonexistent syncfs path")
		}
		if _, err := sysWaitidNoWait(0, true); err == nil {
			t.Fatalf("expected error on pid=0 waitid")
		}
		if exited, err := sysWaitidNoWait(99999999, true); err != nil || !exited {
			t.Fatalf("expected ECHILD -> exited=true nil, got exited=%t err=%v", exited, err)
		}
		if err := sysReapChild(0); err != nil {
			t.Fatalf("sysReapChild(0) should be nil: %v", err)
		}
		if err := sysReapChild(99999999); err != nil {
			t.Fatalf("sysReapChild(ECHILD) should be nil: %v", err)
		}
		if err := sysSignalProcessGroup(0, 0); err != nil {
			t.Fatalf("sysSignalProcessGroup(0) should be nil: %v", err)
		}
		if err := sysSignalProcessGroup(99999999, 0); !errors.Is(err, syscall.ESRCH) {
			t.Fatalf("expected ESRCH, got %v", err)
		}
		if err := sysReflinkFile("/nonexistent-src-file", filepath.Join(t.TempDir(), "dst"), 0o600); err == nil {
			t.Fatalf("expected error on nonexistent reflink src")
		}
	}

	// 2. CgroupManager empty/nonexistent paths & negative swap clamp.
	cgMgr := NewCgroupManager("", nil)
	if used, err := cgMgr.Kill(""); err != nil || used {
		t.Fatalf("Kill empty path: used=%t err=%v", used, err)
	}
	if used, err := cgMgr.Kill(filepath.Join(t.TempDir(), "missing-cg")); err != nil || used {
		t.Fatalf("Kill missing path: used=%t err=%v", used, err)
	}
	if used, err := cgMgr.Destroy(""); err != nil || used {
		t.Fatalf("Destroy empty path: used=%t err=%v", used, err)
	}
	cgLocal := NewCgroupManager(filepath.Join(t.TempDir(), "cg-extra"), nil)
	cgDir, err := cgLocal.Create("neg-swap", CgroupLimits{CPUMax: "50000 100000", MemoryMaxBytes: 1024, MemorySwapMax: -5, PIDsMax: 8})
	if err != nil {
		t.Fatal(err)
	}
	// Neither cgroup.kill nor cgroup.procs exists -> Kill writes cgroup.kill lazily.
	if used, err := cgLocal.Kill(cgDir); err != nil || !used {
		t.Fatalf("lazy cgroup.kill write failed: used=%t err=%v", used, err)
	}

	// 3. DTFSManager async RPC errors, default TrashPath, WaitAsyncCleanups timeout, default SleepFunc, EBUSY+ClaimDegraded.
	mountRoot := t.TempDir()
	dtfsWS := filepath.Join(mountRoot, "app")
	writeFileHelper(t, filepath.Join(dtfsWS, "f.txt"), "1\n", 0o644)

	errClient := &failingCleanupDTFSClient{mockDTFSClient: newMockDTFSClient(mountRoot, dtfsWS)}
	mgrErr := NewDTFSManager(DTFSManagerConfig{
		Client:          errClient,
		MountInfoReader: fakeMountInfo(mountRoot),
		BaseRetryDelay:  time.Millisecond,
		MaxBusyRetries:  1,
	})
	leaseErr, err := mgrErr.CreateClone(ctx, "s-clean-err", "l-clean-err", dtfsWS)
	if err != nil {
		t.Fatalf("CreateClone: %v", err)
	}
	leaseErr.TrashPath = "" // exercise default TrashPath derivation in FastTeardown
	if _, err := mgrErr.FastTeardown(ctx, leaseErr); err != nil {
		t.Fatalf("FastTeardown: %v", err)
	}
	if err := mgrErr.WaitAsyncCleanups(ctx); err == nil {
		t.Fatalf("expected joined async cleanup errors from WaitAsyncCleanups")
	}
	// EBUSY where Contract reports ClaimDegraded=true + real default SleepFunc cancellation.
	degrClient := newMockDTFSClient(mountRoot, dtfsWS)
	degrClient.snapshotErrFn = func(_ int, _ SnapshotRequest) error { return syscall.EBUSY }
	cCalls := 0
	degrClient.contractFn = func(_ context.Context, mp string) (DTFSContract, error) {
		cCalls++
		ct := degrClient.contract
		ct.MountPoint = mp
		if cCalls >= 2 {
			ct.ClaimDegraded = true
		}
		return ct, nil
	}
	mgrDegr := NewDTFSManager(DTFSManagerConfig{
		Client:          degrClient,
		MountInfoReader: fakeMountInfo(mountRoot),
		BaseRetryDelay:  time.Millisecond,
	})
	if _, err := mgrDegr.CreateClone(ctx, "s-degr", "l-degr", dtfsWS); !errors.Is(err, ErrDTFSClaimDegraded) {
		t.Fatalf("expected ErrDTFSClaimDegraded during EBUSY contract probe, got %v", err)
	}
	// DetectMount on non-DTFS path & MountInfoReader error.
	mgrBadMI := NewDTFSManager(DTFSManagerConfig{
		MountInfoReader: func() ([]byte, error) { return nil, errors.New("read failed") },
	})
	if _, _, err := mgrBadMI.DetectMount(dtfsWS); err == nil {
		t.Fatalf("expected DetectMount error when reader fails")
	}
	mgrExt4 := NewDTFSManager(DTFSManagerConfig{
		MountInfoReader: func() ([]byte, error) {
			return []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), nil
		},
	})
	if _, err := mgrExt4.CreateClone(ctx, "s", "l", dtfsWS); !errors.Is(err, ErrIsolationBackendUnavailable) {
		t.Fatalf("non-DTFS mount should return ErrIsolationBackendUnavailable, got %v", err)
	}

	// 4. CoWManager defaults, empty git repo (no HEAD), overlay nil mount hook, darwin reflink/overlay rejection.
	emptyGit := filepath.Join(t.TempDir(), "empty-git")
	_ = os.MkdirAll(emptyGit, 0o755)
	_ = exec.Command("git", "-C", emptyGit, "init", "-q").Run()
	cowDef := NewCoWManager(CoWManagerConfig{
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return nil }, // MountOverlayFS intentionally nil!
		},
	})
	wsDef, err := cowDef.Prepare(ctx, "s-def", "l-def-"+fmt.Sprint(time.Now().UnixNano()), emptyGit, "")
	if err != nil || wsDef.Backend != BackendCopy {
		t.Fatalf("expected fallback to copy on empty git + nil overlay mount, got ws=%+v err=%v", wsDef, err)
	}
	_, _ = cowDef.Teardown(ctx, wsDef)

	cowMacOnly := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-m"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmp-m"),
		Hooks:       CoWBackendHooks{GOOS: "darwin"},
	})
	if _, err := cowMacOnly.tryBackend(ctx, BackendReflink, "s", "l", emptyGit, &TreeSnapshot{}, VolatilePaths{}); !errors.Is(err, ErrIsolationBackendUnavailable) {
		t.Fatalf("reflink on darwin tryBackend must fail")
	}
	if _, err := cowMacOnly.tryBackend(ctx, BackendOverlayFS, "s", "l", emptyGit, &TreeSnapshot{}, VolatilePaths{}); !errors.Is(err, ErrIsolationBackendUnavailable) {
		t.Fatalf("overlayfs on darwin tryBackend must fail")
	}
	if _, err := cowMacOnly.tryBackend(ctx, Backend("weird"), "s", "l", emptyGit, &TreeSnapshot{}, VolatilePaths{}); !errors.Is(err, ErrIsolationBackendUnavailable) {
		t.Fatalf("unknown backend tryBackend must fail")
	}

	// 5. Merge edge cases: nil ctx, canceled ctx, default strategy (patch_only), conflict on renamed OldPath.
	mDir := filepath.Join(t.TempDir(), "m-edge")
	writeFileHelper(t, filepath.Join(mDir, "old.txt"), "unique-rename-body-12345\n", 0o644)
	mCow := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "m-sbx"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "m-tmp"),
	})
	mWS, err := mCow.Prepare(ctx, "s-m", "l-m", mDir, BackendCopy)
	if err != nil {
		t.Fatal(err)
	}
	defer mCow.Teardown(ctx, mWS)
	_ = os.Rename(filepath.Join(mWS.ClonePath, "old.txt"), filepath.Join(mWS.ClonePath, "new.txt"))
	if _, err := ApplyMergeStrategy(canceledCtx, mWS, mCow, MergeOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled err in ApplyMergeStrategy")
	}
	if res, err := ApplyMergeStrategy(nil, mWS, mCow, MergeOptions{}); err != nil || res.Strategy != MergeStrategyPatchOnly {
		t.Fatalf("default ApplyMergeStrategy should be patch_only: res=%+v err=%v", res, err)
	}
	// Modify old.txt in parent -> conflict detected on rename OldPath!
	writeFileHelper(t, filepath.Join(mDir, "old.txt"), "drifted-parent\n", 0o644)
	if _, err := ApplyMergeStrategy(ctx, mWS, mCow, MergeOptions{Strategy: MergeStrategyMergeBack}); ErrorCode(err) != CodeMergeConflict {
		t.Fatalf("expected MergeConflictError on drifted rename OldPath, got %v", err)
	}

	// 6. UDSBroker & RPCPeer edge cases: nil RPCError, SetMaxFrameBytes(0), defaultPrinc fallback, Handle after connect, double Close, ctx timeout in Call, unmarshalable params/result, CRLF & EOF lines.
	var nilRPCErr *RPCError
	if nilRPCErr.Error() != "" {
		t.Fatalf("nil RPCError should return empty")
	}
	princ := spi.Principal{Subject: "bob", TenantID: "t1", AuthType: spi.AuthTypeService}
	sock2 := filepath.Join(t.TempDir(), "b2.sock")
	b2, err := NewUDSBroker(sock2, &princ)
	if err != nil {
		t.Fatal(err)
	}
	pClient, err := DialUDS(sock2, &princ)
	if err != nil {
		t.Fatal(err)
	}
	pClient.SetMaxFrameBytes(0) // resets to MaxRPCFrameBytes
	// Wait briefly until broker accepts, then register Handle AFTER peer connected!
	time.Sleep(15 * time.Millisecond)
	b2.Handle("late.handler", func(hctx context.Context, _ json.RawMessage) (any, error) {
		p, ok := spi.PrincipalFromContext(hctx)
		if !ok || p.Subject != "bob" {
			return nil, errors.New("missing default principal")
		}
		return map[string]string{"who": p.Subject}, nil
	})
	b2.Handle("slow.handler", func(hctx context.Context, _ json.RawMessage) (any, error) {
		select {
		case <-time.After(500 * time.Millisecond):
			return "late", nil
		case <-hctx.Done():
			return nil, hctx.Err()
		}
	})
	b2.Handle("bad.result", func(_ context.Context, _ json.RawMessage) (any, error) {
		return make(chan int), nil // triggers json.Marshal error in dispatchRequest!
	})

	var lateRes map[string]string
	if err := pClient.Call(nil, "late.handler", nil, &lateRes); err != nil || lateRes["who"] != "bob" {
		t.Fatalf("late.handler failed: res=%+v err=%v", lateRes, err)
	}
	// Wrong result destination type triggers unmarshal error.
	var wrongDst int
	if err := pClient.Call(ctx, "late.handler", nil, &wrongDst); err == nil {
		t.Fatalf("expected unmarshal error into int")
	}
	// Unmarshalable params.
	if err := pClient.Call(ctx, "late.handler", make(chan int), nil); err == nil {
		t.Fatalf("expected marshal error on chan params")
	}
	// Handler returning unmarshalable value -> JSON-RPC -32603 error.
	if err := pClient.Call(ctx, "bad.result", nil, nil); err == nil {
		t.Fatalf("expected -32603 error from bad.result")
	}
	// Context timeout while waiting for slow.handler.
	shortCtx, shortCancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer shortCancel()
	if err := pClient.Call(shortCtx, "slow.handler", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on slow.handler, got %v", err)
	}
	_ = pClient.Close()
	_ = b2.Close()
	_ = b2.Close() // double close idempotent!

	// readLineBounded CRLF & EOF without newline & empty line.
	pRaw1, pRaw2, err := NewSocketPairPeers(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pRaw2.conn.Write([]byte("\r\n{\"jsonrpc\":\"2.0\",\"method\":\"noop\"}\r\n{\"jsonrpc\":\"2.0\",\"method\":\"eof_only\"}"))
	_ = pRaw2.Close()
	time.Sleep(15 * time.Millisecond)
	_ = pRaw1.Close()

	// 7. LeaseReaper error aggregation (zombie parent, unknown backend, failing DTFS cleanup, canceled ctx).
	lDir2 := filepath.Join(t.TempDir(), "leases-err")
	ls2 := NewLeaseStore(lDir2)
	_, _ = ls2.Write(SandboxLease{
		LeaseID: "z-1", Backend: BackendDTFS, MountPoint: mountRoot,
		ClonePath: filepath.Join(mountRoot, "z-clone"), SnapshotID: "snap-z",
		ParentPID: 7000, ParentStartTime: 10,
	})
	_, _ = ls2.Write(SandboxLease{
		LeaseID: "z-2", Backend: "", ClonePath: filepath.Join(t.TempDir(), "c-z2"),
		ParentPID: 0,
	})
	if _, err := ls2.Read("../bad"); err == nil {
		t.Fatalf("Read invalid id must fail")
	}
	if err := ls2.Delete("../bad"); err == nil {
		t.Fatalf("Delete invalid id must fail")
	}
	all2, err := ls2.List()
	if err != nil || len(all2) != 2 {
		t.Fatalf("List expected 2 sorted leases, got %d err=%v", len(all2), err)
	}
	zProc := &fakeProcReader{procs: map[int]ProcIdentity{
		7000: {PID: 7000, PGID: 7000, StartTimeTicks: 10, State: 'Z'}, // zombie parent -> considered dead!
	}}
	reap2 := NewLeaseReaper(LeaseReaperConfig{
		LeaseDir:   lDir2,
		ProcReader: zProc,
		DTFSClient: errClient,
	})
	if _, err := reap2.ReapOrphans(canceledCtx, spi.ReapPolicy{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on ReapOrphans")
	}
	rep2, err := reap2.ReapOrphans(nil, spi.ReapPolicy{})
	if err != nil || len(rep2.ReapedIDs) != 2 || len(rep2.Errors) == 0 {
		t.Fatalf("expected 2 reaped with aggregated DTFS cleanup error, got %+v err=%v", rep2, err)
	}

	// 8. IsolatedBackend default constructor & IsolatedDispatcher clean merge_back + default nil runner + canceled ctx checks.
	_ = NewIsolatedBackend(IsolatedBackendConfig{})
	wsClean := filepath.Join(t.TempDir(), "disp-clean")
	writeFileHelper(t, filepath.Join(wsClean, "hello.txt"), "v1\n", 0o644)
	bClean := NewIsolatedBackend(IsolatedBackendConfig{
		CoW: NewCoWManager(CoWManagerConfig{
			SandboxRoot: filepath.Join(t.TempDir(), "bc-sbx"),
			TmpfsRoot:   filepath.Join(t.TempDir(), "bc-tmp"),
			Hooks: CoWBackendHooks{
				GOOS:           "linux",
				ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
				ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
			},
		}),
		Isolator: NewOSIsolator(OSIsolatorConfig{
			GOOS:        "linux",
			LinuxProbes: healthyLinuxProbes(filepath.Join(t.TempDir(), "bc-cg")),
		}),
		LeaseDir: filepath.Join(t.TempDir(), "bc-leases"),
	})
	dClean := NewIsolatedDispatcher(bClean, nil, "", nil) // nil runner + default strategy!
	if _, err := dClean.Dispatch(canceledCtx, spi.SubagentRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled err on Dispatch")
	}
	if _, err := dClean.Status(canceledCtx, "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled err on Status")
	}
	if _, err := dClean.List(canceledCtx, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled err on List")
	}
	if err := dClean.Cancel(canceledCtx, "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled err on Cancel")
	}
	hc, err := dClean.Dispatch(nil, spi.SubagentRequest{
		SessionID:        "s-nil-runner",
		WorkspaceDir:     wsClean,
		IsolationBackend: "copy",
		Timeout:          2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Dispatch nil runner: %v", err)
	}
	rc, err := dClean.Wait(nil, hc.ID)
	if err != nil || rc.Status != spi.SubagentStatusCompleted || rc.Summary != "completed" {
		t.Fatalf("Wait nil runner: %+v err=%v", rc, err)
	}
	// Clean MergeStrategyMergeBack inside IsolatedDispatcher!
	dMerge := NewIsolatedDispatcher(bClean, func(_ context.Context, h spi.SandboxHandle, _ spi.SubagentRequest) (string, int, error) {
		writeFileHelper(t, filepath.Join(h.WorkspacePath, "hello.txt"), "v2-merged\n", 0o644)
		return "merged", 1, nil
	}, MergeStrategyMergeBack, nil)
	hm, err := dMerge.Dispatch(ctx, spi.SubagentRequest{
		SessionID:        "s-merge-ok",
		WorkspaceDir:     wsClean,
		IsolationBackend: "copy",
	})
	if err != nil {
		t.Fatal(err)
	}
	rm, err := dMerge.Wait(ctx, hm.ID)
	if err != nil || rm.Status != spi.SubagentStatusCompleted {
		t.Fatalf("dispatcher merge_back failed: %+v err=%v", rm, err)
	}
	mergedContent, _ := os.ReadFile(filepath.Join(wsClean, "hello.txt"))
	if string(mergedContent) != "v2-merged\n" {
		t.Fatalf("expected merged file content, got %q", string(mergedContent))
	}
	// Provision failure inside dispatcher (explicit unavailable backend -> Failed status).
	hf, err := dClean.Dispatch(ctx, spi.SubagentRequest{
		SessionID:        "s-prov-fail",
		WorkspaceDir:     wsClean,
		IsolationBackend: "dtfs",
	})
	if err != nil {
		t.Fatal(err)
	}
	rf, err := dClean.Wait(ctx, hf.ID)
	if err != nil || rf.Status != spi.SubagentStatusFailed {
		t.Fatalf("expected failed status on unavailable backend, got %+v err=%v", rf, err)
	}
	// Delegated SyncIn & Provision error.
	failDel := &failingDelegateBackend{}
	bFailDel := NewIsolatedBackend(IsolatedBackendConfig{
		Isolator: NewOSIsolator(OSIsolatorConfig{
			GOOS: "linux",
			LinuxProbes: LinuxProbeHooks{
				GOOS:              "linux",
				CheckUserNS:       func() error { return errors.New("no") },
				CheckPivotRoot:    func() error { return errors.New("no") },
				CheckSeccompTSYNC: func() error { return errors.New("no") },
				CheckCgroupV2:     func(_ string) ([]string, bool, error) { return nil, false, errors.New("no") },
			},
			DelegateBackend: failDel,
		}),
	})
	if _, err := bFailDel.Provision(ctx, spi.SandboxSpec{LeaseID: "fd1"}); err == nil {
		t.Fatalf("expected delegate provision failure")
	}
	// Delegated SyncIn success path.
	okDel := &mockDelegateBackend{}
	bOkDel := NewIsolatedBackend(IsolatedBackendConfig{
		Isolator: NewOSIsolator(OSIsolatorConfig{
			GOOS: "linux",
			LinuxProbes: LinuxProbeHooks{
				GOOS:              "linux",
				CheckUserNS:       func() error { return errors.New("no") },
				CheckPivotRoot:    func() error { return errors.New("no") },
				CheckSeccompTSYNC: func() error { return errors.New("no") },
				CheckCgroupV2:     func(_ string) ([]string, bool, error) { return nil, false, errors.New("no") },
			},
			DelegateBackend: okDel,
		}),
	})
	hd, err := bOkDel.Provision(ctx, spi.SandboxSpec{LeaseID: "okd1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := bOkDel.SyncIn(ctx, hd, spi.WorkspaceSource{RootDir: wsClean}); err != nil {
		t.Fatalf("delegated SyncIn: %v", err)
	}
	_ = bOkDel.Teardown(ctx, hd)
}

type failingCleanupDTFSClient struct {
	*mockDTFSClient
}

func (f *failingCleanupDTFSClient) RemoveTree(_ context.Context, _, _ string) error {
	return errors.New("remove_tree rpc failed")
}

func (f *failingCleanupDTFSClient) SnapshotDelete(_ context.Context, _, _ string) error {
	return errors.New("snapshot_delete rpc failed")
}

type failingDelegateBackend struct {
	mockDelegateBackend
}

func (f *failingDelegateBackend) Provision(_ context.Context, _ spi.SandboxSpec) (spi.SandboxHandle, error) {
	return spi.SandboxHandle{}, errors.New("remote cluster full")
}

func TestCoverageCompletion(t *testing.T) {
	ctx := context.Background()

	// 1. LCS interleaved insertions, deletions, and trailing ops in diff.go.
	bDir := filepath.Join(t.TempDir(), "lcs-base")
	hDir := filepath.Join(t.TempDir(), "lcs-head")
	writeFileHelper(t, filepath.Join(bDir, "doc.txt"), "L1\nL2\nL3\nL4\nL5\nL6\n", 0o644)
	writeFileHelper(t, filepath.Join(hDir, "doc.txt"), "L1\nINS1\nL2\nL4\nINS2\nL5\nL6\nTAIL\n", 0o644)
	bSnap, err := CaptureTreeSnapshot(bDir)
	if err != nil {
		t.Fatal(err)
	}
	diff, err := ComputeWorkspaceDiff(bSnap, hDir, "")
	if err != nil || len(diff.Files) != 1 || diff.Files[0].Insertions < 3 || diff.Files[0].Deletions < 1 {
		t.Fatalf("unexpected LCS diff: %+v err=%v", diff, err)
	}

	// 2. DTFS default timer SleepFunc (both normal sleep completion and canceled sleep).
	mountRoot := t.TempDir()
	wsDir := filepath.Join(mountRoot, "ws")
	writeFileHelper(t, filepath.Join(wsDir, "a.txt"), "hi\n", 0o644)
	dtfsClient := newMockDTFSClient(mountRoot, wsDir)
	attempts := 0
	dtfsClient.snapshotErrFn = func(attempt int, _ SnapshotRequest) error {
		attempts = attempt
		if attempt == 1 {
			return syscall.EBUSY
		}
		return nil
	}
	mgrRealSleep := NewDTFSManager(DTFSManagerConfig{
		Client:          dtfsClient,
		MountInfoReader: fakeMountInfo(mountRoot),
		BaseRetryDelay:  time.Millisecond,
		MaxBusyRetries:  2,
	})
	lease, err := mgrRealSleep.CreateClone(ctx, "s-sleep", "l-sleep", wsDir)
	if err != nil || attempts != 2 {
		t.Fatalf("default SleepFunc retry failed: attempts=%d err=%v", attempts, err)
	}
	_, _ = mgrRealSleep.FastTeardown(ctx, lease)
	_ = mgrRealSleep.WaitAsyncCleanups(ctx)

	// WaitAsyncCleanups context cancellation path.
	blockClient := &blockingCleanupDTFSClient{
		mockDTFSClient: newMockDTFSClient(mountRoot, wsDir),
		releaseCh:      make(chan struct{}),
	}
	mgrBlock := NewDTFSManager(DTFSManagerConfig{
		Client:          blockClient,
		MountInfoReader: fakeMountInfo(mountRoot),
	})
	lBlk, err := mgrBlock.CreateClone(ctx, "s-blk", "l-blk", wsDir)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mgrBlock.FastTeardown(ctx, lBlk)
	shortCtx, shortCancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer shortCancel()
	if err := mgrBlock.WaitAsyncCleanups(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded in WaitAsyncCleanups, got %v", err)
	}
	close(blockClient.releaseCh)
	_ = mgrBlock.WaitAsyncCleanups(ctx)

	// 3. CoWManager APFS clone failure rollback + all-backends-failed path + DTFS nil-manager teardown fallback.
	badRootFile := filepath.Join(t.TempDir(), "not-a-dir")
	writeFileHelper(t, badRootFile, "file", 0o600)
	cowAllFail := NewCoWManager(CoWManagerConfig{
		SandboxRoot: badRootFile,
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmp-af"),
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
		},
	})
	if _, err := cowAllFail.Prepare(ctx, "s-af", "l-af", wsDir, BackendAuto); !errors.Is(err, ErrIsolationBackendUnavailable) {
		t.Fatalf("expected all-backends-failed ErrIsolationBackendUnavailable, got %v", err)
	}
	cowAPFSFail := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(t.TempDir(), "sbx-af"),
		TmpfsRoot:   filepath.Join(t.TempDir(), "tmp-af2"),
		Hooks: CoWBackendHooks{
			GOOS:      "darwin",
			ProbeAPFS: func(_ context.Context, _ string) error { return nil },
			CloneAPFS: func(_ context.Context, _, _ string) error { return errors.New("clonefile failed") },
		},
	})
	if _, err := cowAPFSFail.Prepare(ctx, "s-af2", "l-af2", wsDir, BackendAPFS); !errors.Is(err, ErrIsolationBackendUnavailable) {
		t.Fatalf("expected APFS clone failure, got %v", err)
	}
	// Teardown DTFS workspace when CoWManager.cfg.DTFS is nil.
	tmpClone := filepath.Join(t.TempDir(), "orphan-dtfs-clone")
	writeFileHelper(t, filepath.Join(tmpClone, "x"), "1", 0o644)
	if _, err := cowAPFSFail.Teardown(ctx, &CoWWorkspace{Backend: BackendDTFS, ClonePath: tmpClone}); err != nil {
		t.Fatalf("Teardown DTFS nil-manager fallback: %v", err)
	}

	// 4. IsolatedBackend.Provision cleanup rollback when CgroupManager.Create fails or LeaseStore.Write fails.
	bBadCG := NewIsolatedBackend(IsolatedBackendConfig{
		CoW: NewCoWManager(CoWManagerConfig{
			SandboxRoot: filepath.Join(t.TempDir(), "sbx-bcg"),
			TmpfsRoot:   filepath.Join(t.TempDir(), "tmp-bcg"),
		}),
		Isolator: NewOSIsolator(OSIsolatorConfig{
			GOOS:          "linux",
			LinuxProbes:   healthyLinuxProbes(badRootFile),
			CgroupManager: NewCgroupManager(badRootFile, nil),
		}),
		LeaseDir: filepath.Join(t.TempDir(), "leases-bcg"),
	})
	if _, err := bBadCG.Provision(ctx, spi.SandboxSpec{LeaseID: "cg-fail", WorkspaceDir: wsDir, IsolationBackend: "copy"}); err == nil {
		t.Fatalf("expected Provision error when cgroup root is a regular file")
	}

	bBadLease := NewIsolatedBackend(IsolatedBackendConfig{
		CoW: NewCoWManager(CoWManagerConfig{
			SandboxRoot: filepath.Join(t.TempDir(), "sbx-bl"),
			TmpfsRoot:   filepath.Join(t.TempDir(), "tmp-bl"),
		}),
		Isolator: NewOSIsolator(OSIsolatorConfig{
			GOOS:        "linux",
			LinuxProbes: healthyLinuxProbes(filepath.Join(t.TempDir(), "cg-bl")),
		}),
		LeaseDir: badRootFile, // lease dir is a regular file -> Write fails -> rolls back cgroup + CoW!
	})
	if _, err := bBadLease.Provision(ctx, spi.SandboxSpec{LeaseID: "lease-fail", WorkspaceDir: wsDir, IsolationBackend: "copy"}); err == nil {
		t.Fatalf("expected Provision error when lease dir is a regular file")
	}

	// 5. parseCapEffSysAdmin all branches in isolator.go.
	if err := parseCapEffSysAdmin([]byte("Name:\ttest\nCapEff:\t0000000000200000\n")); err != nil {
		t.Fatalf("CAP_SYS_ADMIN bit 21 should pass: %v", err)
	}
	if err := parseCapEffSysAdmin([]byte("Name:\ttest\nCapEff:\t0000000000000000\n")); err == nil {
		t.Fatalf("CapEff=0 should fail")
	}
	if err := parseCapEffSysAdmin([]byte("Name:\ttest\n")); err == nil {
		t.Fatalf("missing CapEff line should fail")
	}

	// 6. OSProcReader custom ProcRoot scanning + VerifyProcIdentity nil reader.
	fakeProcRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(fakeProcRoot, "not-a-pid"), 0o755)
	_ = os.WriteFile(filepath.Join(fakeProcRoot, "uptime"), []byte("100 100\n"), 0o644)
	writeFileHelper(t, filepath.Join(fakeProcRoot, "501", "stat"), "501 (w) S 1 501 501 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1234 0 0\n", 0o644)
	writeFileHelper(t, filepath.Join(fakeProcRoot, "502", "stat"), "502 (z) Z 1 501 501 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1235 0 0\n", 0o644)
	customReader := OSProcReader{ProcRoot: fakeProcRoot}
	members, err := customReader.ListProcessGroup(501)
	if err != nil || len(members) != 1 || members[0].PID != 501 {
		t.Fatalf("custom ProcRoot ListProcessGroup: %+v err=%v", members, err)
	}
	if _, err := customReader.ReadProcStat(0); err == nil {
		t.Fatalf("ReadProcStat(0) must fail")
	}
	if m, err := customReader.ListProcessGroup(0); err != nil || m != nil {
		t.Fatalf("ListProcessGroup(0) should return nil, nil")
	}
	if _, err := VerifyProcIdentity(nil, ProcIdentity{PID: 99999999, StartTimeTicks: 1}, false); err != nil {
		t.Fatalf("VerifyProcIdentity(nil, dead pid) should return false, nil: %v", err)
	}

	// 7. writeJSONAtomicSync error branches & firstNonNil.
	if err := writeJSONAtomicSync(filepath.Join(t.TempDir(), "x.json"), make(chan int), 0o600); err == nil {
		t.Fatalf("expected marshal error in writeJSONAtomicSync")
	}
	if err := writeJSONAtomicSync(filepath.Join(badRootFile, "x.json"), map[string]int{"a": 1}, 0o600); err == nil {
		t.Fatalf("expected open error in writeJSONAtomicSync")
	}
	if firstNonNil(nil, errors.New("e1"), errors.New("e2")).Error() != "e1" {
		t.Fatalf("firstNonNil mismatch")
	}
}

type blockingCleanupDTFSClient struct {
	*mockDTFSClient
	releaseCh chan struct{}
}

func (b *blockingCleanupDTFSClient) RemoveTree(_ context.Context, _, targetPath string) error {
	<-b.releaseCh
	return os.RemoveAll(targetPath)
}
