package tunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/internal/cluster"
)

// Red-Team Regression Tests for C-2 and C-8.

func TestSecurityC2TunnelAndCASAuthFailClosed(t *testing.T) {
	coord, err := cluster.NewCoordinator(cluster.CoordinatorConfig{AdminToken: "adm-c2"})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	jtA, _ := coord.Auth().IssueJoinToken(time.Minute, "w-tenant-a")
	regA, err := coord.RegisterWorker(context.Background(), cluster.RegisterWorkerRequest{
		WorkerID:      "w-tenant-a",
		JoinToken:     jtA.Token,
		Labels:        map[string]string{"tenant_id": "tenant-a"},
		SlotsCapacity: 1,
	}, nil, false)
	if err != nil {
		t.Fatalf("register w-tenant-a: %v", err)
	}
	jtB, _ := coord.Auth().IssueJoinToken(time.Minute, "w-tenant-b")
	regB, err := coord.RegisterWorker(context.Background(), cluster.RegisterWorkerRequest{
		WorkerID:      "w-tenant-b",
		JoinToken:     jtB.Token,
		Labels:        map[string]string{"tenant": "tenant-b"},
		SlotsCapacity: 1,
	}, nil, false)
	if err != nil {
		t.Fatalf("register w-tenant-b: %v", err)
	}
	jtNoLabel, _ := coord.Auth().IssueJoinToken(time.Minute, "w-nolabel")
	regNoLabel, err := coord.RegisterWorker(context.Background(), cluster.RegisterWorkerRequest{
		WorkerID:      "w-nolabel",
		JoinToken:     jtNoLabel.Token,
		SlotsCapacity: 1,
	}, nil, false)
	if err != nil {
		t.Fatalf("register w-nolabel: %v", err)
	}

	casStore, err := NewCASStore(CASConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewCASStore: %v", err)
	}

	// Even if AllowInsecureDevAuth is mistakenly set alongside Coordinator, Coordinator MUST ALWAYS fail closed!
	tsrv := NewTunnelServer(TunnelServerConfig{
		Coordinator:          coord,
		CAS:                  casStore,
		AllowInsecureDevAuth: true,
	})
	h := tsrv.Handler()

	blobData := []byte("secret-tenant-a-blob")
	sum := sha256.Sum256(blobData)
	digest := hex.EncodeToString(sum[:])

	// 1. Unauthenticated tunnel join with spoofed X-Worker-ID / X-Tenant-ID -> MUST return 401!
	for _, path := range []string{"/v1/cluster/tunnel", "/v1/cluster/tunnel/h2"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Worker-ID", "w-tenant-a")
		req.Header.Set("X-Tenant-ID", "tenant-a")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("C-2 VIOLATION: %s accepted spoofed headers without Bearer token: status=%d", path, rec.Code)
		}
	}

	// 2. Unauthenticated /v1/cluster/blobs/ HEAD, GET, PUT -> ALL MUST return 401!
	for _, method := range []string{http.MethodHead, http.MethodGet, http.MethodPut} {
		var body *bytes.Reader
		if method == http.MethodPut {
			body = bytes.NewReader(blobData)
		} else {
			body = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, "/v1/cluster/blobs/"+digest, body)
		req.Header.Set("X-Worker-ID", "w-tenant-a")
		req.Header.Set("X-Tenant-ID", "tenant-a")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("C-2 VIOLATION: unauthenticated %s /v1/cluster/blobs/ expected 401, got %d", method, rec.Code)
		}
	}

	// 3. Standalone TunnelServer (coord == nil) without AllowInsecureDevAuth MUST also fail closed with 401!
	tsrvStandalone := NewTunnelServer(TunnelServerConfig{CAS: casStore})
	hStandalone := tsrvStandalone.Handler()
	for _, target := range []struct{ method, path string }{
		{http.MethodGet, "/v1/cluster/tunnel"},
		{http.MethodGet, "/v1/cluster/tunnel/h2"},
		{http.MethodHead, "/v1/cluster/blobs/" + digest},
		{http.MethodGet, "/v1/cluster/blobs/" + digest},
		{http.MethodPut, "/v1/cluster/blobs/" + digest},
	} {
		req := httptest.NewRequest(target.method, target.path, bytes.NewReader(blobData))
		req.Header.Set("X-Worker-ID", "spoof-worker")
		req.Header.Set("X-Tenant-ID", "tenant-a")
		rec := httptest.NewRecorder()
		hStandalone.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("C-2 VIOLATION: standalone %s %s without AllowInsecureDevAuth expected 401, got %d", target.method, target.path, rec.Code)
		}
	}

	// 4. Verified worker-A uploads blob -> tenant derived strictly from verified credential ("tenant-a"), ignoring X-Tenant-ID!
	putA := httptest.NewRequest(http.MethodPut, "/v1/cluster/blobs/"+digest, bytes.NewReader(blobData))
	putA.Header.Set("Authorization", "Bearer "+regA.Credential.Token)
	putA.Header.Set("X-Tenant-ID", "spoofed-other-tenant")
	recPutA := httptest.NewRecorder()
	h.ServeHTTP(recPutA, putA)
	if recPutA.Code != http.StatusOK {
		t.Fatalf("authenticated worker-A PUT expected 200, got %d body=%s", recPutA.Code, recPutA.Body.String())
	}
	if !casStore.HeadBlob("tenant-a", digest) {
		t.Fatalf("blob should be stored under verified tenant-a, not spoofed header")
	}
	if casStore.HeadBlob("spoofed-other-tenant", digest) {
		t.Fatalf("C-2 VIOLATION: X-Tenant-ID header controlled blob tenant ownership")
	}

	// 5. Verified worker-B (tenant-b) attempting to read tenant-a's blob by spoofing X-Tenant-ID: tenant-a -> 404 anti-enum!
	getB := httptest.NewRequest(http.MethodGet, "/v1/cluster/blobs/"+digest, nil)
	getB.Header.Set("Authorization", "Bearer "+regB.Credential.Token)
	getB.Header.Set("X-Tenant-ID", "tenant-a")
	recGetB := httptest.NewRecorder()
	h.ServeHTTP(recGetB, getB)
	if recGetB.Code != http.StatusNotFound {
		t.Fatalf("C-2 VIOLATION: worker-B read tenant-a blob via spoofed X-Tenant-ID: status=%d", recGetB.Code)
	}

	// 6. Verified worker without tenant label falls back to its own verified workerID (not X-Tenant-ID or shared default!).
	putNL := httptest.NewRequest(http.MethodPut, "/v1/cluster/blobs/"+digest, bytes.NewReader(blobData))
	putNL.Header.Set("Authorization", "Bearer "+regNoLabel.Credential.Token)
	putNL.Header.Set("X-Tenant-ID", "tenant-a")
	recPutNL := httptest.NewRecorder()
	h.ServeHTTP(recPutNL, putNL)
	if recPutNL.Code != http.StatusOK || !casStore.HeadBlob("w-nolabel", digest) {
		t.Fatalf("unlabeled worker blob expected under verified workerID w-nolabel, status=%d", recPutNL.Code)
	}

	// 7. Revoked worker credential on /v1/cluster/blobs/ -> 403!
	_ = coord.RevokeWorker(context.Background(), "w-tenant-a")
	revReq := httptest.NewRequest(http.MethodGet, "/v1/cluster/blobs/"+digest, nil)
	revReq.Header.Set("Authorization", "Bearer "+regA.Credential.Token)
	recRev := httptest.NewRecorder()
	h.ServeHTTP(recRev, revReq)
	if recRev.Code != http.StatusForbidden {
		t.Fatalf("revoked worker CAS GET expected 403, got %d", recRev.Code)
	}

	// 8. Custom Authenticator returning error, blank workerID, or blank tenantID + dev-auth missing X-Worker-ID.
	tsrvBadCustom := NewTunnelServer(TunnelServerConfig{
		CAS: casStore,
		Authenticator: func(r *http.Request) (string, string, error) {
			switch r.Header.Get("X-Mode") {
			case "blank-wid":
				return "", "", nil
			case "blank-tid":
				return "custom-w", "", nil
			default:
				return "", "", errors.New("custom auth failed")
			}
		},
	})
	for _, mode := range []string{"err", "blank-wid"} {
		req := httptest.NewRequest(http.MethodHead, "/v1/cluster/blobs/"+digest, nil)
		req.Header.Set("X-Mode", mode)
		rec := httptest.NewRecorder()
		tsrvBadCustom.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("custom authenticator mode %s expected 401, got %d", mode, rec.Code)
		}
	}
	reqBlankTID := httptest.NewRequest(http.MethodHead, "/v1/cluster/blobs/"+digest, nil)
	reqBlankTID.Header.Set("X-Mode", "blank-tid")
	recBlankTID := httptest.NewRecorder()
	tsrvBadCustom.Handler().ServeHTTP(recBlankTID, reqBlankTID)
	if recBlankTID.Code != http.StatusNotFound {
		t.Fatalf("custom authenticator blank tenant expected default tenant 404 miss, got %d", recBlankTID.Code)
	}
	tsrvDevNoWID := NewTunnelServer(TunnelServerConfig{CAS: casStore, AllowInsecureDevAuth: true})
	recDevNoWID := httptest.NewRecorder()
	tsrvDevNoWID.Handler().ServeHTTP(recDevNoWID, httptest.NewRequest(http.MethodHead, "/v1/cluster/blobs/"+digest, nil))
	if recDevNoWID.Code != http.StatusUnauthorized {
		t.Fatalf("dev auth missing X-Worker-ID expected 401, got %d", recDevNoWID.Code)
	}
}

func TestSecurityC8SymlinkChainGitPatchEscapeAndSHAFlagInjection(t *testing.T) {
	casStore, err := NewCASStore(CASConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewCASStore: %v", err)
	}
	syncer := NewWorkspaceSyncer(casStore, nil)

	pwnPayload := []byte("PWNED-OUTSIDE-WORKSPACE\n")
	pwnSum := sha256.Sum256(pwnPayload)
	pwnDigest := hex.EncodeToString(pwnSum[:])
	if _, _, err := casStore.PutBlob("t-c8", pwnDigest, pwnPayload, false); err != nil {
		t.Fatalf("PutBlob: %v", err)
	}

	// (a) 3-entry lexical symlink chain:
	//     1. dir1/link -> ..          (lexically stays inside root!)
	//     2. dir1/link/escape -> ../.. (lexically stays inside root, but traverses dir1/link -> targetDir/escape -> ../..!)
	//     3. escape/pwn               (writes outside targetDir!)
	outerDir := t.TempDir()
	nestedParent := filepath.Join(outerDir, "level1")
	targetA := filepath.Join(nestedParent, "workspace")
	if err := os.MkdirAll(targetA, 0o755); err != nil {
		t.Fatal(err)
	}
	chainManifest := WorkspaceSyncResult{
		Mode: SyncModeCAS,
		Manifest: &WorkspaceManifest{
			Entries: []ManifestEntry{
				{Path: "dir1/link", IsSymlink: true, SymlinkTarget: ".."},
				{Path: "dir1/link/escape", IsSymlink: true, SymlinkTarget: "../.."},
				{Path: "escape/pwn", Mode: 0o644, Size: int64(len(pwnPayload)), SHA256: pwnDigest},
			},
		},
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "t-c8", targetA, chainManifest); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("C-8 VIOLATION: 3-entry symlink chain was NOT blocked with ErrPathEscape, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(outerDir, "pwn")); !os.IsNotExist(err) {
		t.Fatalf("C-8 VIOLATION: symlink chain wrote file outside workspace!")
	}

	// (b) Git patch creating a symlink + UntrackedManifest attempting to write through that symlink!
	outerB := t.TempDir()
	targetB := filepath.Join(outerB, "repo")
	if err := os.MkdirAll(targetB, 0o755); err != nil {
		t.Fatal(err)
	}
	baseSHA := initTestGitRepo(t, targetB)

	// Case b1: git patch creates an internal symlink `sub -> .` and untracked manifest writes `sub/pwn.txt` through it.
	patchInternalSym := strings.Join([]string{
		"diff --git a/sub b/sub",
		"new file mode 120000",
		"index 0000000..945c9b4",
		"--- /dev/null",
		"+++ b/sub",
		"@@ -0,0 +1 @@",
		"+.",
		`\ No newline at end of file`,
		"",
	}, "\n")
	resPatchAndUntracked := WorkspaceSyncResult{
		Mode:          SyncModeGit,
		HeadCommitSHA: baseSHA,
		DirtyDiff:     patchInternalSym,
		UntrackedManifest: &WorkspaceManifest{
			Entries: []ManifestEntry{
				{Path: "sub/pwn.txt", Mode: 0o644, Size: int64(len(pwnPayload)), SHA256: pwnDigest},
			},
		},
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "t-c8", targetB, resPatchAndUntracked); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("C-8 VIOLATION: git patch symlink + untracked manifest write through ancestor symlink NOT blocked, got %v", err)
	}

	// Case b2: git patch creates an escaping symlink `outlink -> ..` directly -> post-patch EvalSymlinks check rejects it!
	targetB2 := filepath.Join(outerB, "repo2")
	if err := os.MkdirAll(targetB2, 0o755); err != nil {
		t.Fatal(err)
	}
	baseSHA2 := initTestGitRepo(t, targetB2)
	patchEscapeSym := strings.Join([]string{
		"diff --git a/outlink b/outlink",
		"new file mode 120000",
		"index 0000000..021d1a3",
		"--- /dev/null",
		"+++ b/outlink",
		"@@ -0,0 +1 @@",
		"+..",
		`\ No newline at end of file`,
		"",
	}, "\n")
	if err := syncer.MaterializeWorkspace(context.Background(), "t-c8", targetB2, WorkspaceSyncResult{
		Mode:          SyncModeGit,
		HeadCommitSHA: baseSHA2,
		DirtyDiff:     patchEscapeSym,
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("C-8 VIOLATION: git patch escaping symlink NOT blocked, got %v", err)
	}

	// Case b3: existing symlink at exact destination path blocked when regular file tries to overwrite it!
	targetB3 := filepath.Join(outerB, "repo3")
	if err := os.MkdirAll(targetB3, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outerB, "victim.txt"), filepath.Join(targetB3, "file.txt")); err != nil {
		t.Fatal(err)
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "t-c8", targetB3, WorkspaceSyncResult{
		Mode: SyncModeCAS,
		Manifest: &WorkspaceManifest{
			Entries: []ManifestEntry{
				{Path: "file.txt", Mode: 0o644, Size: int64(len(pwnPayload)), SHA256: pwnDigest},
			},
		},
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("C-8 VIOLATION: writing regular file over existing symlink NOT blocked, got %v", err)
	}

	// Case b4: dangling multi-hop symlink pointing outside root is also caught by post-materialization check!
	targetB4 := filepath.Join(outerB, "repo4")
	if err := os.MkdirAll(targetB4, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../nonexistent-outside", filepath.Join(targetB4, "dangling-out")); err != nil {
		t.Fatal(err)
	}
	if err := verifyDirectorySymlinksContained(targetB4); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for dangling escaping symlink, got %v", err)
	}

	// Valid internal symlink (both existing target and dangling internal target) still passes!
	targetValid := filepath.Join(outerB, "repo-valid")
	if err := os.MkdirAll(targetValid, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "t-c8", targetValid, WorkspaceSyncResult{
		Mode: SyncModeCAS,
		Manifest: &WorkspaceManifest{
			Entries: []ManifestEntry{
				{Path: "real.txt", Mode: 0o644, Size: int64(len(pwnPayload)), SHA256: pwnDigest},
				{Path: "sub/link.txt", IsSymlink: true, SymlinkTarget: "../real.txt"},
				{Path: "sub/dangling-safe", IsSymlink: true, SymlinkTarget: "../future.txt"},
			},
		},
	}); err != nil {
		t.Fatalf("valid internal symlinks should succeed, got %v", err)
	}

	// (c) Malicious HeadCommitSHA flag injection ("--orphan", "-f", short/non-hex, command-like strings) MUST be rejected!
	targetC := filepath.Join(outerB, "repo-sha")
	if err := os.MkdirAll(targetC, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = initTestGitRepo(t, targetC)
	badSHAs := []string{
		"--orphan",
		"-f",
		"--detach",
		"-b",
		"HEAD~1",
		"short1234",
		strings.Repeat("g", 40), // non-hex
		strings.Repeat("a", 65), // too long
		"--track=" + strings.Repeat("a", 40),
	}
	for _, badSHA := range badSHAs {
		err := syncer.MaterializeWorkspace(context.Background(), "t-c8", targetC, WorkspaceSyncResult{
			Mode:          SyncModeGit,
			HeadCommitSHA: badSHA,
		})
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("C-8 VIOLATION: malicious HeadCommitSHA %q expected ErrInvalidArgument, got %v", badSHA, err)
		}
	}
	// Empty HeadCommitSHA with non-empty GitBundle MUST also be rejected!
	if err := syncer.MaterializeWorkspace(context.Background(), "t-c8", targetC, WorkspaceSyncResult{
		Mode:      SyncModeGit,
		GitBundle: []byte("fake-bundle"),
	}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument when GitBundle set with empty HeadCommitSHA, got %v", err)
	}

	// (d) Additional symlink/ancestor/root security edge cases for materializeManifest & verifySymlinkContained!
	edgeDir := t.TempDir()
	// Non-dir ancestor (regular file blocking directory traversal)
	if err := os.WriteFile(filepath.Join(edgeDir, "notadir"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syncer.materializeManifest("t-c8", edgeDir, &WorkspaceManifest{
		Entries: []ManifestEntry{{Path: "notadir/child.txt", SHA256: pwnDigest}},
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape when ancestor is regular file, got %v", err)
	}
	// Directory at symlink destination rejected
	if err := os.MkdirAll(filepath.Join(edgeDir, "existingdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syncer.materializeManifest("t-c8", edgeDir, &WorkspaceManifest{
		Entries: []ManifestEntry{{Path: "existingdir", IsSymlink: true, SymlinkTarget: "notadir"}},
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape replacing directory with symlink, got %v", err)
	}
	// Replacing existing symlink with a new valid symlink succeeds; nil manifest is no-op
	if err := os.Symlink("notadir", filepath.Join(edgeDir, "replacesym")); err != nil {
		t.Fatal(err)
	}
	if err := syncer.materializeManifest("t-c8", edgeDir, &WorkspaceManifest{
		Entries: []ManifestEntry{{Path: "replacesym", IsSymlink: true, SymlinkTarget: "notadir"}},
	}); err != nil {
		t.Fatalf("replacing existing symlink with valid symlink failed: %v", err)
	}
	if err := syncer.materializeManifest("t-c8", edgeDir, nil); err != nil {
		t.Fatalf("nil manifest expected nil, got %v", err)
	}
	// Direct bad path / bad symlink target / missing blob in materializeManifest
	if err := syncer.materializeManifest("t-c8", edgeDir, &WorkspaceManifest{
		Entries: []ManifestEntry{{Path: "../bad"}},
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for bad path, got %v", err)
	}
	if err := syncer.materializeManifest("t-c8", edgeDir, &WorkspaceManifest{
		Entries: []ManifestEntry{{Path: "badlink", IsSymlink: true, SymlinkTarget: "/etc/passwd"}},
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for abs symlink target, got %v", err)
	}
	if err := syncer.materializeManifest("t-c8", edgeDir, &WorkspaceManifest{
		Entries: []ManifestEntry{{Path: "missing.txt", SHA256: strings.Repeat("b", 64)}},
	}); err == nil {
		t.Fatalf("expected error for missing CAS blob")
	}

	// Symlink loop, absolute dangling symlink, multi-hop dangling symlink escape, and .git target symlink.
	loopDir := t.TempDir()
	_ = os.Symlink("b", filepath.Join(loopDir, "a"))
	_ = os.Symlink("a", filepath.Join(loopDir, "b"))
	if err := verifyDirectorySymlinksContained(loopDir); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for symlink loop, got %v", err)
	}

	absSymDir := t.TempDir()
	_ = os.Symlink("/definitely/nonexistent/outside", filepath.Join(absSymDir, "abslink"))
	if err := verifyDirectorySymlinksContained(absSymDir); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for absolute dangling symlink, got %v", err)
	}

	multiHopDir := t.TempDir()
	_ = os.Symlink("hop2", filepath.Join(multiHopDir, "hop1"))
	_ = os.Symlink("../outside-missing", filepath.Join(multiHopDir, "hop2"))
	if err := verifyDirectorySymlinksContained(multiHopDir); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for multi-hop dangling symlink, got %v", err)
	}

	gitSymDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(gitSymDir, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(gitSymDir, ".git", "config"), []byte("[core]\n"), 0o644)
	_ = os.Symlink(".git/config", filepath.Join(gitSymDir, "gitlink"))
	if err := verifyDirectorySymlinksContained(gitSymDir); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for symlink targeting .git, got %v", err)
	}

	if err := verifyDirectorySymlinksContained(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatalf("expected error for nonexistent targetDir")
	}
}
