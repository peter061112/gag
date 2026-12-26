package local_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/memory/local"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Synthetic secret builders assembled from short fragments so static leak scanners never false-positive.
func synthAPIKey() string {
	return "sk-proj-" + "LocalMemTest" + "Key01234567" + "89AbCdEf"
}

func synthAWSKey() string {
	return "AKIA" + "LMEMTEST" + "12345678"
}

func synthBearerToken() string {
	return "Bearer " + "OpaqueMemTok" + "9xK2mP7qR4" + "vW8nZ3cL5j"
}

func synthPEMPrivateKey() string {
	begin := "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
	end := "-----END " + "RSA PRIVATE" + " KEY-----"
	return begin + "\nMIIEowIBAAK" + "CAQEAlmem012\n" + end
}

func synthHighEntropyAssign() string {
	return "api_key=" + "Ab9xK2mP7q" + "R4vW8nZ3cL" + "5jT1yH6fD0"
}

func initTempGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init", "-q")
	runGit(t, dir, "config", "user.email", "dev@example.com")
	runGit(t, dir, "config", "user.name", "Dev Test")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# sample repo\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGit(t, dir, "add", "README.md")
	runGit(t, dir, "commit", "-q", "-m", "initial commit")
	return dir
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
	}
	return string(out)
}

type mockDistiller struct {
	delay      time.Duration
	candidates []local.DistillCandidate
	err        error
	calls      atomic.Int64
}

func (m *mockDistiller) Distill(ctx context.Context, _ local.DistillInput) ([]local.DistillCandidate, error) {
	m.calls.Add(1)
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if m.err != nil {
		return nil, m.err
	}
	return m.candidates, nil
}

type mockPromoter struct {
	mu      sync.Mutex
	calls   int
	entries []local.Entry
	kbs     []string
	err     error
}

func (m *mockPromoter) Promote(_ context.Context, kb string, entry local.Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.err != nil {
		return m.err
	}
	m.kbs = append(m.kbs, kb)
	m.entries = append(m.entries, entry)
	return nil
}

func (m *mockPromoter) CallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

type mockRemoteSearcher struct {
	hits []local.RemoteHit
	err  error
}

func (m *mockRemoteSearcher) SearchRemote(_ context.Context, _ string, _ int) ([]local.RemoteHit, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.hits, nil
}

// TC-GAG-LMEM-001: Dual-scope storage layout, 0700/0600 permissions, zero git status pollution, and CRUD/CLI tools.
func TestLocalMemoryDualScopeStoragePermissionsAndCLI(t *testing.T) {
	ctx := context.Background()
	configHome := filepath.Join(t.TempDir(), "gag-config")
	repoDir := initTempGitRepo(t)

	reg := telemetry.NewRegistry()
	metrics, err := local.RegisterMetrics(reg)
	if err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}

	cfg := local.DefaultConfig(configHome, repoDir)
	cfg.Metrics = metrics
	eng, err := local.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	// Verify expected project hash matches sha256(canonical_repo_root)[:16].
	wantHash, err := local.ProjectHash(repoDir)
	if err != nil || len(wantHash) != 16 || eng.ProjectHash() != wantHash {
		t.Fatalf("ProjectHash() = %q (len=%d, err=%v), want 16-hex %q", eng.ProjectHash(), len(eng.ProjectHash()), err, wantHash)
	}

	// Write all 4 categories across user and project scopes.
	writes := []local.WriteRequest{
		{
			Scope:    local.ScopeUser,
			Category: local.CategoryUser,
			Name:     "profile",
			Title:    "Developer Profile",
			Content:  "Prefers concise Go code with table-driven tests.",
		},
		{
			Scope:    local.ScopeUser,
			Category: local.CategoryFeedback,
			Name:     "feedback_style.md",
			Title:    "Review Style Feedback",
			Content:  "Always include exact error wrapping and deterministic sorting.",
		},
		{
			Scope:    local.ScopeProject,
			Category: local.CategoryProject,
			Name:     "architecture",
			Title:    "Project Architecture",
			Content:  "Modular zero-dependency Go packages with strict isolation.",
		},
		{
			Scope:    local.ScopeProject,
			Category: local.CategoryReference,
			Name:     "docs",
			Title:    "External Reference Links",
			Content:  "Design board and architecture notes live in docs/design.md.",
		},
	}

	for _, w := range writes {
		res, err := eng.ToolMemoryWrite(ctx, w)
		if err != nil {
			t.Fatalf("ToolMemoryWrite(%s/%s): %v", w.Scope, w.Name, err)
		}
		if !strings.Contains(res.Zone4Delta, `op="write"`) {
			t.Fatalf("unexpected Zone4Delta: %q", res.Zone4Delta)
		}
	}

	// Verify exact directory layout outside git repo.
	userDir, err := eng.ScopeDir(local.ScopeUser)
	if err != nil {
		t.Fatalf("ScopeDir(user): %v", err)
	}
	projDir, err := eng.ScopeDir(local.ScopeProject)
	if err != nil {
		t.Fatalf("ScopeDir(project): %v", err)
	}
	if userDir != filepath.Join(configHome, "memory") {
		t.Fatalf("userDir = %q, want %q", userDir, filepath.Join(configHome, "memory"))
	}
	wantProjDir := filepath.Join(configHome, "projects", wantHash, "memory")
	if projDir != wantProjDir {
		t.Fatalf("projDir = %q, want %q", projDir, wantProjDir)
	}

	// Verify ZERO git status pollution inside repoDir!
	gitStatus := strings.TrimSpace(runGit(t, repoDir, "status", "--porcelain"))
	if gitStatus != "" {
		t.Fatalf("git status polluted: %q", gitStatus)
	}

	// Verify 0700 directory permissions and 0600 file permissions across both scopes.
	for _, dir := range []string{userDir, projDir} {
		di, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("dir %s mode = %04o, want 0700", dir, di.Mode().Perm())
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir %s: %v", dir, err)
		}
		for _, de := range entries {
			fi, err := os.Stat(filepath.Join(dir, de.Name()))
			if err != nil {
				t.Fatalf("stat file %s: %v", de.Name(), err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("file %s mode = %04o, want 0600", de.Name(), fi.Mode().Perm())
			}
		}
	}

	// Verify ToolMemoryList, ToolMemorySearch, ToolMemoryRead, Show, and /memory formatting.
	listed, err := eng.ToolMemoryList(ctx, local.ListRequest{Scope: local.ScopeAll})
	if err != nil || len(listed) != 4 {
		t.Fatalf("ToolMemoryList = %d entries (err=%v), want 4", len(listed), err)
	}
	projFiltered, err := eng.ToolMemoryList(ctx, local.ListRequest{Scope: local.ScopeProject, Category: local.CategoryReference})
	if err != nil || len(projFiltered) != 1 || projFiltered[0].Name != "reference_docs.md" {
		t.Fatalf("filtered list = %+v (err=%v)", projFiltered, err)
	}

	hits, err := eng.ToolMemorySearch(ctx, local.SearchRequest{Query: "deterministic sorting"})
	if err != nil || len(hits) == 0 || hits[0].Name != "feedback_style.md" || hits[0].SourceTag != local.SourceTagLocal {
		t.Fatalf("ToolMemorySearch = %+v (err=%v)", hits, err)
	}

	readRes, err := eng.ToolMemoryRead(ctx, local.ReadRequest{Scope: local.ScopeProject, Name: "project_architecture.md"})
	if err != nil || !strings.Contains(readRes.Entry.Content, "strict isolation") || !strings.Contains(readRes.Zone4Block, local.SourceTagLocal) {
		t.Fatalf("ToolMemoryRead = %+v (err=%v)", readRes, err)
	}
	showRes, err := eng.Show(ctx, local.ScopeUser, "user_profile.md")
	if err != nil || showRes.Entry.Title != "Developer Profile" {
		t.Fatalf("Show = %+v (err=%v)", showRes, err)
	}

	snap, err := eng.FreezeSessionSnapshot(ctx)
	if err != nil {
		t.Fatalf("FreezeSessionSnapshot: %v", err)
	}
	slashOut, err := eng.FormatSlashMemory(ctx, snap, "all")
	if err != nil || !strings.Contains(slashOut, "entries=4") {
		t.Fatalf("FormatSlashMemory = %q (err=%v)", slashOut, err)
	}
	// Test /memory mute and unmute.
	if msg, err := eng.FormatSlashMemory(ctx, snap, "mute"); err != nil || !strings.Contains(msg, "muted") {
		t.Fatalf("mute = %q, %v", msg, err)
	}
	if _, err := eng.Write(ctx, local.WriteRequest{Scope: local.ScopeUser, Category: local.CategoryUser, Name: "muted_test", Content: "x"}); !errors.Is(err, local.ErrMemoryDisabled) {
		t.Fatalf("expected ErrMemoryDisabled when muted, got %v", err)
	}
	if _, err := eng.FormatSlashMemory(ctx, snap, "unmute"); err != nil {
		t.Fatalf("unmute: %v", err)
	}

	// Verify ToolMemoryDelete removes topic and updates MEMORY.md.
	delRes, err := eng.ToolMemoryDelete(ctx, local.DeleteRequest{Scope: local.ScopeProject, Name: "reference_docs.md"})
	if err != nil || !strings.Contains(delRes.Zone4Delta, `op="delete"`) {
		t.Fatalf("ToolMemoryDelete = %+v (err=%v)", delRes, err)
	}
	if _, err := eng.Read(ctx, local.ReadRequest{Scope: local.ScopeProject, Name: "reference_docs.md"}); !errors.Is(err, local.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	// Verify Clear requires confirmation, then empties scope.
	if err := eng.Clear(ctx, local.ScopeProject, false); !errors.Is(err, local.ErrConfirmationRequired) {
		t.Fatalf("Clear without confirmation = %v, want ErrConfirmationRequired", err)
	}
	if err := eng.Clear(ctx, local.ScopeProject, true); err != nil {
		t.Fatalf("Clear confirmed: %v", err)
	}
	afterClear, err := eng.List(ctx, local.ListRequest{Scope: local.ScopeProject})
	if err != nil || len(afterClear) != 0 {
		t.Fatalf("project entries after clear = %d (err=%v), want 0", len(afterClear), err)
	}

	// Verify repo_gitignored mode refuses writes until .gitignore covers .gag/memory/.
	repoLocalCfg := local.DefaultConfig(configHome, repoDir)
	repoLocalCfg.ProjectStorage = local.ProjectStorageRepoGitignored
	repoLocalEng, err := local.NewEngine(repoLocalCfg)
	if err != nil {
		t.Fatalf("NewEngine repo_gitignored: %v", err)
	}
	defer repoLocalEng.Close()

	if _, err := repoLocalEng.Write(ctx, local.WriteRequest{
		Scope:    local.ScopeProject,
		Category: local.CategoryProject,
		Name:     "local_note",
		Content:  "should require gitignore",
	}); !errors.Is(err, local.ErrGitignoreRequired) {
		t.Fatalf("expected ErrGitignoreRequired, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte(".gag/memory/\n"), 0o644); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	if _, err := repoLocalEng.Write(ctx, local.WriteRequest{
		Scope:    local.ScopeProject,
		Category: local.CategoryProject,
		Name:     "local_note",
		Content:  "allowed once gitignored",
	}); err != nil {
		t.Fatalf("write in repo_gitignored mode failed: %v", err)
	}

	// Verify Prometheus metrics recorded cleanly.
	promText := reg.GatherText()
	if !strings.Contains(promText, "gag_local_memory_ops_total") || !strings.Contains(promText, "gag_local_memory_index_bytes") {
		t.Fatalf("expected local memory metrics in Prometheus output, got:\n%s", promText)
	}
}

// TC-GAG-LMEM-002: KV-cache frozen Zone-2 index, alphabetical determinism, L0 budget, and Zone-4 lazy load.
func TestLocalMemoryKVFrozenIndexAndZone4LazyLoad(t *testing.T) {
	ctx := context.Background()
	configHome := filepath.Join(t.TempDir(), "gag-config")
	repoDir := initTempGitRepo(t)

	eng, err := local.NewEngine(local.DefaultConfig(configHome, repoDir))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	longBodyMarker := "DEEP_LAZY_ONLY_BODY_CONTENT_SHOULD_NOT_ENTER_ZONE2"
	// Write topics in non-alphabetical order to prove deterministic sorting.
	for _, w := range []local.WriteRequest{
		{Scope: local.ScopeUser, Category: local.CategoryUser, Name: "zeta", Title: "Zeta Pref", Summary: "Zeta summary", Content: longBodyMarker + " zeta"},
		{Scope: local.ScopeUser, Category: local.CategoryUser, Name: "alpha", Title: "Alpha Pref", Summary: "Alpha summary", Content: longBodyMarker + " alpha"},
		{Scope: local.ScopeProject, Category: local.CategoryProject, Name: "omega", Title: "Omega Plan", Summary: "Omega summary", Content: strings.Repeat("detailed topic line\n", 150) + longBodyMarker},
		{Scope: local.ScopeProject, Category: local.CategoryFeedback, Name: "beta", Title: "Beta Feedback", Summary: "Beta summary", Content: longBodyMarker + " beta"},
	} {
		if _, err := eng.Write(ctx, w); err != nil {
			t.Fatalf("Write(%s): %v", w.Name, err)
		}
	}

	// Freeze Zone-2 snapshot at session start.
	snap, err := eng.FreezeSessionSnapshot(ctx)
	if err != nil {
		t.Fatalf("FreezeSessionSnapshot: %v", err)
	}
	zone2Before := snap.Zone2()
	hashBefore := snap.PrefixHash()

	// Assert deterministic alphabetical order: alpha before zeta, feedback_beta before project_omega, user before project.
	idxAlpha := strings.Index(zone2Before, "user_alpha.md")
	idxZeta := strings.Index(zone2Before, "user_zeta.md")
	idxBeta := strings.Index(zone2Before, "feedback_beta.md")
	idxOmega := strings.Index(zone2Before, "project_omega.md")
	if !(idxAlpha >= 0 && idxAlpha < idxZeta && idxZeta < idxBeta && idxBeta < idxOmega) {
		t.Fatalf("non-deterministic Zone-2 order:\n%s", zone2Before)
	}
	// Assert full topic bodies did NOT leak into Zone 2.
	if strings.Contains(zone2Before, longBodyMarker) {
		t.Fatalf("topic body leaked into Zone-2 index!")
	}
	// Assert L0 "1+1" combined budget (< 4200 tokens including ~1500 neutral core baseline).
	const neutralCoreBaselineTokens = 1500
	if neutralCoreBaselineTokens+snap.EstimatedTokens >= 4200 {
		t.Fatalf("L0 budget exceeded: baseline(%d)+memory(%d) >= 4200", neutralCoreBaselineTokens, snap.EstimatedTokens)
	}

	// Mid-session write MUST update disk + emit Zone-4 delta WITHOUT mutating frozen Zone-2 snapshot!
	wRes, err := eng.Write(ctx, local.WriteRequest{
		Scope:    local.ScopeProject,
		Category: local.CategoryFeedback,
		Name:     "testing",
		Title:    "Testing Habit",
		Content:  "Always run -race before submitting.",
	})
	if err != nil {
		t.Fatalf("mid-session Write: %v", err)
	}
	wantDelta := `<local_memory_updated op="write" scope="project" file="feedback_testing.md"/>`
	if wRes.Zone4Delta != wantDelta {
		t.Fatalf("Zone4Delta = %q, want %q", wRes.Zone4Delta, wantDelta)
	}

	// Recompute SHA-256 of frozen Zone 2 -> 100% unchanged!
	sumAfter := sha256.Sum256([]byte(snap.Zone2()))
	if hex.EncodeToString(sumAfter[:]) != hashBefore || snap.Zone2() != zone2Before {
		t.Fatalf("KV prefix drift detected after mid-session write!")
	}

	// Lazy-load full topic body strictly into Zone 4 via memory_read.
	rRes, err := eng.ToolMemoryRead(ctx, local.ReadRequest{Name: "project_omega.md"})
	if err != nil {
		t.Fatalf("ToolMemoryRead: %v", err)
	}
	if !strings.Contains(rRes.Zone4Block, longBodyMarker) || !strings.Contains(rRes.Zone4Block, local.SourceTagLocal) {
		t.Fatalf("Zone-4 lazy load missing content or source tag: %q", rRes.Zone4Block)
	}

	// Next session freeze picks up the new entry cleanly.
	nextSnap, err := eng.FreezeSessionSnapshot(ctx)
	if err != nil {
		t.Fatalf("next FreezeSessionSnapshot: %v", err)
	}
	if !strings.Contains(nextSnap.Zone2(), "feedback_testing.md") || nextSnap.PrefixHash() == hashBefore {
		t.Fatalf("expected new session snapshot to include feedback_testing.md")
	}
}

// TC-GAG-LMEM-003: Non-blocking async distillation (delay & timeout degradation) + AGMem coexistence & explicit promote.
func TestLocalMemoryAsyncExtractAndAgmemCoexistenceBoundary(t *testing.T) {
	ctx := context.Background()
	configHome := filepath.Join(t.TempDir(), "gag-config")
	repoDir := initTempGitRepo(t)
	promoter := &mockPromoter{}
	reg := telemetry.NewRegistry()
	metrics, err := local.RegisterMetrics(reg)
	if err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}

	// Case A: 80ms distiller completes asynchronously without blocking main turn.
	distiller := &mockDistiller{
		delay: 80 * time.Millisecond,
		candidates: []local.DistillCandidate{
			{
				Scope:    local.ScopeProject,
				Category: local.CategoryFeedback,
				Name:     "distilled_rule",
				Title:    "Distilled Rule",
				Content:  "Prefer pure Go stdlib solutions with bounded readers.",
			},
		},
	}
	cfg := local.DefaultConfig(configHome, repoDir)
	cfg.AutoExtract = true
	cfg.ExtractTimeout = 2 * time.Second
	cfg.Distiller = distiller
	cfg.Promoter = promoter
	cfg.Metrics = metrics

	eng, err := local.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	t0 := time.Now()
	ch := eng.TriggerAsyncDistill(ctx, local.DistillInput{
		SessionID: "sess-1",
		TurnID:    "turn-1",
		Messages:  []local.DistillMessage{{Role: "user", Content: "Prefer stdlib bounded readers"}},
	})
	dispatchLatency := time.Since(t0)
	if dispatchLatency > 30*time.Millisecond {
		t.Fatalf("TriggerAsyncDistill blocked main turn for %v (want near-zero)", dispatchLatency)
	}

	outcome := <-ch
	if outcome.Skipped || outcome.Err != nil || !slices.Contains(outcome.Written, "feedback_distilled_rule.md") {
		t.Fatalf("async distill outcome = %+v", outcome)
	}
	if promoter.CallCount() != 0 {
		t.Fatalf("AGMem promoter was called %d times during async distill; MUST be 0", promoter.CallCount())
	}

	// Case B: Distiller exceeds ExtractTimeout -> degrades cleanly without failing main turn.
	slowDistiller := &mockDistiller{delay: 500 * time.Millisecond}
	slowCfg := local.DefaultConfig(configHome, repoDir)
	slowCfg.AutoExtract = true
	slowCfg.ExtractTimeout = 60 * time.Millisecond
	slowCfg.Distiller = slowDistiller
	slowCfg.Metrics = metrics
	slowEng, err := local.NewEngine(slowCfg)
	if err != nil {
		t.Fatalf("NewEngine slow: %v", err)
	}
	defer slowEng.Close()

	slowCh := slowEng.TriggerAsyncDistill(ctx, local.DistillInput{SessionID: "sess-2", TurnID: "turn-2"})
	slowOut := <-slowCh
	if !errors.Is(slowOut.Err, context.DeadlineExceeded) {
		t.Fatalf("expected timeout degradation error, got %+v", slowOut)
	}

	// Combined search with L3 AGMem clearly distinguishes [local-memory] vs [agmem].
	remote := &mockRemoteSearcher{
		hits: []local.RemoteHit{
			{Name: "team_standards.md", Title: "Team Standards", Snippet: "Use bounded readers in services", Score: 4.5},
		},
	}
	combined, err := eng.CombinedSearch(ctx, local.SearchRequest{Query: "bounded readers", Limit: 10}, remote)
	if err != nil {
		t.Fatalf("CombinedSearch: %v", err)
	}
	var sawLocal, sawAGMem bool
	for _, h := range combined {
		if h.SourceTag == local.SourceTagLocal {
			sawLocal = true
		}
		if h.SourceTag == local.SourceTagAGMem {
			sawAGMem = true
		}
	}
	if !sawLocal || !sawAGMem {
		t.Fatalf("CombinedSearch missing provenance tags: %+v", combined)
	}

	// Explicit promote requires Confirmed=true, then sends exactly 1 clean entry to AGMem.
	if err := eng.Promote(ctx, local.PromoteRequest{
		Scope:         local.ScopeProject,
		Name:          "feedback_distilled_rule.md",
		KnowledgeBase: "team-kb",
		Confirmed:     false,
	}); !errors.Is(err, local.ErrConfirmationRequired) {
		t.Fatalf("unconfirmed Promote = %v, want ErrConfirmationRequired", err)
	}
	if promoter.CallCount() != 0 {
		t.Fatalf("unconfirmed promote triggered remote call")
	}

	if err := eng.Promote(ctx, local.PromoteRequest{
		Scope:         local.ScopeProject,
		Name:          "feedback_distilled_rule.md",
		KnowledgeBase: "team-kb",
		Confirmed:     true,
	}); err != nil {
		t.Fatalf("confirmed Promote: %v", err)
	}
	if promoter.CallCount() != 1 {
		t.Fatalf("promoter CallCount = %d, want 1", promoter.CallCount())
	}

	// Out-of-band tampered file containing a secret MUST be blocked on promote (double secret check).
	projDir, _ := eng.ScopeDir(local.ScopeProject)
	tamperedPath := filepath.Join(projDir, "project_tampered.md")
	if err := os.WriteFile(tamperedPath, []byte("secret: "+synthAPIKey()+"\n"), 0o600); err != nil {
		t.Fatalf("write tampered file: %v", err)
	}
	if err := eng.Promote(ctx, local.PromoteRequest{
		Scope:         local.ScopeProject,
		Name:          "project_tampered.md",
		KnowledgeBase: "team-kb",
		Confirmed:     true,
	}); !errors.Is(err, local.ErrSecretInMemoryRejected) {
		t.Fatalf("Promote with secret = %v, want ErrSecretInMemoryRejected", err)
	}
	if promoter.CallCount() != 1 {
		t.Fatalf("secret-tainted promote must not reach remote KB; calls=%d", promoter.CallCount())
	}
}

// TC-GAG-LMEM-004: Hard secret rejection (API Key, Bearer, PEM, AK/SK, high-entropy), path traversal/symlink block, and zero silent upload.
func TestLocalMemorySecretRejectionTraversalAndNoSilentUpload(t *testing.T) {
	ctx := context.Background()
	configHome := filepath.Join(t.TempDir(), "gag-config")
	repoDir := initTempGitRepo(t)
	promoter := &mockPromoter{}
	reg := telemetry.NewRegistry()
	metrics, err := local.RegisterMetrics(reg)
	if err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}

	secretDistiller := &mockDistiller{
		candidates: []local.DistillCandidate{
			{
				Scope:    local.ScopeProject,
				Category: local.CategoryProject,
				Name:     "leaked_from_llm",
				Title:    "Leaked Token",
				Content:  "Use header: Authorization: " + synthBearerToken(),
			},
		},
	}

	cfg := local.DefaultConfig(configHome, repoDir)
	cfg.AutoExtract = true
	cfg.Distiller = secretDistiller
	cfg.Promoter = promoter
	cfg.Metrics = metrics
	eng, err := local.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	// 1. All credential payloads MUST be hard-rejected with ErrSecretInMemoryRejected (DeniedSecretContent).
	secretPayloads := []struct {
		label   string
		content string
	}{
		{"openai_api_key", "key=" + synthAPIKey()},
		{"bearer_token", "Authorization: " + synthBearerToken()},
		{"pem_private_key", synthPEMPrivateKey()},
		{"aws_access_key", "aws_ak=" + synthAWSKey()},
		{"high_entropy", synthHighEntropyAssign()},
	}
	for _, tc := range secretPayloads {
		_, err := eng.Write(ctx, local.WriteRequest{
			Scope:    local.ScopeProject,
			Category: local.CategoryProject,
			Name:     "secret_" + tc.label,
			Title:    "Test " + tc.label,
			Content:  tc.content,
		})
		if !errors.Is(err, local.ErrSecretInMemoryRejected) || !strings.Contains(err.Error(), local.ErrCodeDeniedSecretContent) {
			t.Fatalf("%s: expected ErrSecretInMemoryRejected (DeniedSecretContent), got %v", tc.label, err)
		}
	}

	// Async distiller attempting to write a secret must also be rejected!
	dOut := <-eng.TriggerAsyncDistill(ctx, local.DistillInput{SessionID: "s", TurnID: "t"})
	if dOut.RejectedCount != 1 || len(dOut.Written) != 0 {
		t.Fatalf("expected distiller secret candidate rejected, got %+v", dOut)
	}

	// Verify ZERO secret files ever hit disk!
	projDir, _ := eng.ScopeDir(local.ScopeProject)
	if _, err := os.Stat(projDir); !errors.Is(err, os.ErrNotExist) {
		entries, _ := os.ReadDir(projDir)
		t.Fatalf("expected zero disk writes for rejected secrets, found %d entries", len(entries))
	}

	// 2. Illegal filenames / traversal / reserved names / symlink escapes -> SECURITY_BLOCKED.
	badNames := []string{
		"../escape.md",
		"/etc/passwd",
		"sub/nested.md",
		".hidden.md",
		"MEMORY.md",
		"Invalid_Upper.md",
		"bad space.md",
		"",
	}
	for _, bn := range badNames {
		_, err := eng.Write(ctx, local.WriteRequest{
			Scope:    local.ScopeProject,
			Category: local.CategoryProject,
			Name:     bn,
			Content:  "safe content",
		})
		if !errors.Is(err, local.ErrSecurityBlocked) || !strings.Contains(err.Error(), local.ErrCodeSecurityBlocked) {
			t.Fatalf("bad name %q: expected ErrSecurityBlocked, got %v", bn, err)
		}
	}

	// Symlink escape test inside project scope dir.
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir projDir: %v", err)
	}
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outsideFile, []byte("outside"), 0o600)
	if err := os.Symlink(outsideFile, filepath.Join(projDir, "project_symlink.md")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := eng.Read(ctx, local.ReadRequest{Scope: local.ScopeProject, Name: "project_symlink.md"}); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("reading symlink topic = %v, want ErrSecurityBlocked", err)
	}
	if _, err := eng.Write(ctx, local.WriteRequest{Scope: local.ScopeProject, Category: local.CategoryProject, Name: "project_symlink.md", Content: "overwrite"}); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("writing symlink topic = %v, want ErrSecurityBlocked", err)
	}

	// 3. Execute 10 local memory operations with AGMem Promoter attached -> ZERO silent uploads!
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("note_%d", i)
		if _, err := eng.Write(ctx, local.WriteRequest{
			Scope:    local.ScopeProject,
			Category: local.CategoryProject,
			Name:     name,
			Title:    "Note " + strconv.Itoa(i),
			Content:  "Benign project decision number " + strconv.Itoa(i),
		}); err != nil {
			t.Fatalf("benign write %d: %v", i, err)
		}
		if _, err := eng.Read(ctx, local.ReadRequest{Scope: local.ScopeProject, Name: "project_" + name + ".md"}); err != nil {
			t.Fatalf("benign read %d: %v", i, err)
		}
	}
	if promoter.CallCount() != 0 {
		t.Fatalf("silent AGMem uploads detected: %d calls (MUST be 0)", promoter.CallCount())
	}
	if metrics.SecretBlocksTotal.Value() < 6 {
		t.Fatalf("SecretBlocksTotal = %v, want >= 6", metrics.SecretBlocksTotal.Value())
	}
}

// TC-GAG-LMEM-005: --no-memory (Disabled) and --ephemeral isolation guarantees.
func TestLocalMemoryDisableAndEphemeralIsolation(t *testing.T) {
	ctx := context.Background()
	configHome := filepath.Join(t.TempDir(), "gag-config")
	repoDir := initTempGitRepo(t)

	// Seed one legitimate entry with normal engine first.
	seedEng, err := local.NewEngine(local.DefaultConfig(configHome, repoDir))
	if err != nil {
		t.Fatalf("seed NewEngine: %v", err)
	}
	if _, err := seedEng.Write(ctx, local.WriteRequest{
		Scope:    local.ScopeUser,
		Category: local.CategoryUser,
		Name:     "seeded",
		Title:    "Seeded Personal Pref",
		Content:  "Personal secret-free preference.",
	}); err != nil {
		t.Fatalf("seed Write: %v", err)
	}
	seedEng.Close()

	// 1. --no-memory mode: 0 Zone-2 tokens, 0 disk I/O, 0 distiller calls.
	distNoMem := &mockDistiller{}
	noMemCfg := local.DefaultConfig(configHome, repoDir)
	noMemCfg.Disabled = true
	noMemCfg.AutoExtract = true
	noMemCfg.Distiller = distNoMem
	noMemEng, err := local.NewEngine(noMemCfg)
	if err != nil {
		t.Fatalf("noMem NewEngine: %v", err)
	}
	defer noMemEng.Close()

	snap, err := noMemEng.FreezeSessionSnapshot(ctx)
	if err != nil || snap.Zone2() != "" || snap.EstimatedTokens != 0 {
		t.Fatalf("--no-memory snapshot not empty: %+v, err=%v", snap, err)
	}
	if _, err := noMemEng.Write(ctx, local.WriteRequest{Scope: local.ScopeProject, Category: local.CategoryProject, Name: "x", Content: "y"}); !errors.Is(err, local.ErrMemoryDisabled) {
		t.Fatalf("--no-memory Write = %v, want ErrMemoryDisabled", err)
	}
	if _, err := noMemEng.Read(ctx, local.ReadRequest{Scope: local.ScopeUser, Name: "user_seeded.md"}); !errors.Is(err, local.ErrMemoryDisabled) {
		t.Fatalf("--no-memory Read = %v, want ErrMemoryDisabled", err)
	}
	if _, err := noMemEng.Prune(ctx, local.PruneOptions{}); !errors.Is(err, local.ErrMemoryDisabled) {
		t.Fatalf("--no-memory Prune = %v, want ErrMemoryDisabled", err)
	}
	if list, err := noMemEng.List(ctx, local.ListRequest{}); err != nil || len(list) != 0 {
		t.Fatalf("--no-memory List = %v, %v", list, err)
	}
	if out := <-noMemEng.TriggerAsyncDistill(ctx, local.DistillInput{}); !out.Skipped || distNoMem.calls.Load() != 0 {
		t.Fatalf("--no-memory should skip distill without calling distiller")
	}

	// 2. --ephemeral mode (default no read): 0 personal memory loaded, 0 writes, 0 distiller calls.
	distEph := &mockDistiller{}
	ephCfg := local.DefaultConfig(configHome, repoDir)
	ephCfg.Ephemeral = true
	ephCfg.AutoExtract = true
	ephCfg.Distiller = distEph
	ephEng, err := local.NewEngine(ephCfg)
	if err != nil {
		t.Fatalf("ephemeral NewEngine: %v", err)
	}
	defer ephEng.Close()

	ephSnap, err := ephEng.FreezeSessionSnapshot(ctx)
	if err != nil || ephSnap.Zone2() != "" || ephSnap.EstimatedTokens != 0 {
		t.Fatalf("--ephemeral default snapshot should be empty, got %+v", ephSnap)
	}
	if _, err := ephEng.Write(ctx, local.WriteRequest{Scope: local.ScopeProject, Category: local.CategoryProject, Name: "ep", Content: "no"}); !errors.Is(err, local.ErrEphemeralReadOnly) {
		t.Fatalf("--ephemeral Write = %v, want ErrEphemeralReadOnly", err)
	}
	if _, err := ephEng.Delete(ctx, local.DeleteRequest{Scope: local.ScopeUser, Name: "user_seeded.md"}); !errors.Is(err, local.ErrEphemeralReadOnly) {
		t.Fatalf("--ephemeral Delete = %v, want ErrEphemeralReadOnly", err)
	}
	if out := <-ephEng.TriggerAsyncDistill(ctx, local.DistillInput{}); !out.Skipped || distEph.calls.Load() != 0 {
		t.Fatalf("--ephemeral should skip distill")
	}
	// Verify project dir was never created on disk in ephemeral mode.
	projDir, _ := ephEng.ScopeDir(local.ScopeProject)
	if _, err := os.Stat(projDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("--ephemeral must not create project memory dir on disk")
	}

	// 3. --ephemeral with explicit read-only opt-in: reads allowed, writes still blocked.
	ephReadCfg := ephCfg
	ephReadCfg.EphemeralAllowRead = true
	ephReadEng, err := local.NewEngine(ephReadCfg)
	if err != nil {
		t.Fatalf("ephRead NewEngine: %v", err)
	}
	defer ephReadEng.Close()

	if res, err := ephReadEng.Read(ctx, local.ReadRequest{Scope: local.ScopeUser, Name: "user_seeded.md"}); err != nil || !strings.Contains(res.Entry.Content, "Personal secret-free") {
		t.Fatalf("ephemeral read-only opt-in Read = %+v, %v", res, err)
	}
	if _, err := ephReadEng.Write(ctx, local.WriteRequest{Scope: local.ScopeUser, Category: local.CategoryUser, Name: "no", Content: "no"}); !errors.Is(err, local.ErrEphemeralReadOnly) {
		t.Fatalf("ephemeral read-only opt-in Write = %v, want ErrEphemeralReadOnly", err)
	}
}

// TC-GAG-LMEM-006: Exact 200-line / 4096-byte boundary enforcement, 201-line / 4097-byte safe truncation, and prune lossless compaction.
func TestLocalMemoryIndex200Line4KiBCapAndPrune(t *testing.T) {
	ctx := context.Background()
	configHome := filepath.Join(t.TempDir(), "gag-config")
	repoDir := initTempGitRepo(t)

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cfg := local.DefaultConfig(configHome, repoDir)
	cfg.Clock = func() time.Time {
		now = now.Add(time.Second)
		return now
	}
	eng, err := local.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	projDir, _ := eng.ScopeDir(local.ScopeProject)
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	indexPath := filepath.Join(projDir, local.IndexFileName)

	// 1. Exactly 200 lines (< 4096 bytes) -> intact, NOT truncated.
	var b200 strings.Builder
	for i := 1; i <= 200; i++ {
		b200.WriteString(fmt.Sprintf("- p%03d.md | x\n", i))
	}
	if err := os.WriteFile(indexPath, []byte(b200.String()), 0o600); err != nil {
		t.Fatalf("write 200-line index: %v", err)
	}
	snap200, err := eng.FreezeSessionSnapshot(ctx)
	if err != nil {
		t.Fatalf("freeze 200 lines: %v", err)
	}
	if snap200.Project.Truncated || snap200.Project.LineCount != 200 {
		t.Fatalf("exact 200 lines should not truncate: %+v", snap200.Project)
	}

	// 2. 201 lines -> deterministically truncated to <= 200 lines with prune hint.
	b201 := b200.String() + "- p201.md | overflow\n"
	if err := os.WriteFile(indexPath, []byte(b201), 0o600); err != nil {
		t.Fatalf("write 201-line index: %v", err)
	}
	snap201, err := eng.FreezeSessionSnapshot(ctx)
	if err != nil {
		t.Fatalf("freeze 201 lines: %v", err)
	}
	if !snap201.Project.Truncated || snap201.Project.LineCount > 200 || snap201.Project.ByteCount > 4096 || snap201.Project.PruneHint == "" {
		t.Fatalf("201-line cap enforcement failed: %+v", snap201.Project)
	}

	// 3. Exactly 4096 bytes -> intact, NOT truncated.
	line64 := strings.Repeat("a", 63) + "\n" // 64 bytes per line, 64 lines = 4096 bytes!
	exact4096 := strings.Repeat(line64, 64)
	if len(exact4096) != 4096 {
		t.Fatalf("setup error: len=%d", len(exact4096))
	}
	if err := os.WriteFile(indexPath, []byte(exact4096), 0o600); err != nil {
		t.Fatalf("write 4096-byte index: %v", err)
	}
	snap4096, err := eng.FreezeSessionSnapshot(ctx)
	if err != nil {
		t.Fatalf("freeze 4096 bytes: %v", err)
	}
	if snap4096.Project.Truncated || snap4096.Project.ByteCount != 4096 {
		t.Fatalf("exact 4096 bytes should not truncate: %+v", snap4096.Project)
	}

	// 4. 4097 bytes -> deterministically truncated to <= 4096 bytes with prune hint.
	if err := os.WriteFile(indexPath, []byte(exact4096+"x"), 0o600); err != nil {
		t.Fatalf("write 4097-byte index: %v", err)
	}
	snap4097, err := eng.FreezeSessionSnapshot(ctx)
	if err != nil {
		t.Fatalf("freeze 4097 bytes: %v", err)
	}
	if !snap4097.Project.Truncated || snap4097.Project.ByteCount > 4096 || snap4097.Project.LineCount > 200 || len(snap4097.PruneHints) == 0 {
		t.Fatalf("4097-byte cap enforcement failed: %+v", snap4097.Project)
	}

	// 5. Write 75 real topic files (overflowing 4 KiB index budget) and verify Prune --dry-run and real Prune.
	for i := 0; i < 75; i++ {
		if _, err := eng.Write(ctx, local.WriteRequest{
			Scope:    local.ScopeProject,
			Category: local.CategoryProject,
			Name:     fmt.Sprintf("topic_%03d", i),
			Title:    fmt.Sprintf("Topic Entry Number %03d", i),
			Summary:  fmt.Sprintf("Detailed durable summary for project topic %03d covering subsystem invariants", i),
			Content:  fmt.Sprintf("Full lossless content for topic %03d.", i),
		}); err != nil {
			t.Fatalf("write topic %d: %v", i, err)
		}
	}
	// Hand-corrupt MEMORY.md with extra stale lines so it exceeds 4096 bytes.
	stale := strings.Repeat("- stale_missing.md | project | Stale: dead entry\n", 120)
	if err := os.WriteFile(indexPath, []byte(stale), 0o600); err != nil {
		t.Fatalf("write stale MEMORY.md: %v", err)
	}

	// Dry-run must report compaction without modifying disk.
	dryRes, err := eng.Prune(ctx, local.PruneOptions{Scope: local.ScopeProject, DryRun: true})
	if err != nil || len(dryRes.Reports) != 1 || !dryRes.Reports[0].Compacted || dryRes.Reports[0].AfterBytes > 4096 || dryRes.Reports[0].AfterLines > 200 {
		t.Fatalf("Prune dry-run unexpected: %+v, err=%v", dryRes, err)
	}
	stillStale, _ := os.ReadFile(indexPath)
	if string(stillStale) != stale {
		t.Fatalf("Prune dry-run mutated MEMORY.md on disk!")
	}

	// Real prune brings MEMORY.md back <= 200 lines & <= 4096 bytes while keeping all 75 topic files lossless.
	pruneRes, err := eng.Prune(ctx, local.PruneOptions{Scope: local.ScopeProject, DryRun: false})
	if err != nil || len(pruneRes.Reports) != 1 || pruneRes.Reports[0].AfterBytes > 4096 || pruneRes.Reports[0].AfterLines > 200 {
		t.Fatalf("Prune real unexpected: %+v, err=%v", pruneRes, err)
	}
	prunedBytes, err := os.ReadFile(indexPath)
	if err != nil || len(prunedBytes) > 4096 || strings.Contains(string(prunedBytes), "stale_missing.md") {
		t.Fatalf("pruned MEMORY.md invalid (len=%d, err=%v)", len(prunedBytes), err)
	}
	// Verify all 75 topic files on disk remain completely intact!
	for i := 0; i < 75; i++ {
		rRes, err := eng.Read(ctx, local.ReadRequest{Scope: local.ScopeProject, Name: fmt.Sprintf("project_topic_%03d.md", i)})
		if err != nil || !strings.Contains(rRes.Entry.Content, fmt.Sprintf("Full lossless content for topic %03d.", i)) {
			t.Fatalf("topic %03d lost or corrupted after prune: %v", i, err)
		}
	}
}

// Subprocess worker invoked by TC-GAG-LMEM-007 to test real cross-process POSIX flock exclusion.
func TestLocalMemorySubprocessWorker(t *testing.T) {
	if os.Getenv("GAG_LMEM_SUBPROC") != "1" {
		return
	}
	configHome := os.Getenv("GAG_LMEM_CONFIG_HOME")
	repoDir := os.Getenv("GAG_LMEM_REPO_DIR")
	workerID := os.Getenv("GAG_LMEM_WORKER_ID")

	eng, err := local.NewEngine(local.DefaultConfig(configHome, repoDir))
	if err != nil {
		t.Fatalf("subproc NewEngine: %v", err)
	}
	defer eng.Close()

	ctx := context.Background()
	for i := 0; i < 6; i++ {
		name := fmt.Sprintf("proc_%s_item_%d", workerID, i)
		if _, err := eng.Write(ctx, local.WriteRequest{
			Scope:    local.ScopeProject,
			Category: local.CategoryProject,
			Name:     name,
			Title:    "Subproc " + name,
			Content:  "Written atomically by subprocess " + workerID,
		}); err != nil {
			t.Fatalf("subproc write %s: %v", name, err)
		}
		if i%2 == 1 {
			if _, err := eng.Delete(ctx, local.DeleteRequest{
				Scope: local.ScopeProject,
				Name:  "project_" + name + ".md",
			}); err != nil {
				t.Fatalf("subproc delete %s: %v", name, err)
			}
		}
		if _, err := eng.Search(ctx, local.SearchRequest{Query: "atomically", Scope: local.ScopeProject}); err != nil {
			t.Fatalf("subproc search: %v", err)
		}
	}
}

// TC-GAG-LMEM-007: 16 concurrent goroutines + 4 concurrent OS subprocesses exercising flock + atomic rename under -race.
func TestLocalMemoryConcurrentFlockAtomicWriteRegression(t *testing.T) {
	ctx := context.Background()
	configHome := filepath.Join(t.TempDir(), "gag-config")
	repoDir := initTempGitRepo(t)

	eng, err := local.NewEngine(local.DefaultConfig(configHome, repoDir))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	var wg sync.WaitGroup
	errCh := make(chan error, 64)

	// Launch 16 concurrent goroutines performing interleaved write/delete/search.
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				name := fmt.Sprintf("g%02d_item_%d", id, i)
				if _, err := eng.Write(ctx, local.WriteRequest{
					Scope:    local.ScopeProject,
					Category: local.CategoryProject,
					Name:     name,
					Title:    "Goroutine " + name,
					Content:  fmt.Sprintf("Atomic write from goroutine %d iteration %d", id, i),
				}); err != nil {
					errCh <- fmt.Errorf("goroutine %d write: %w", id, err)
					return
				}
				if i%2 == 1 {
					if _, err := eng.Delete(ctx, local.DeleteRequest{
						Scope: local.ScopeProject,
						Name:  "project_" + name + ".md",
					}); err != nil {
						errCh <- fmt.Errorf("goroutine %d delete: %w", id, err)
						return
					}
				}
				if _, err := eng.Search(ctx, local.SearchRequest{Query: "Atomic", Scope: local.ScopeProject}); err != nil {
					errCh <- fmt.Errorf("goroutine %d search: %w", id, err)
					return
				}
			}
		}(g)
	}

	// Launch 4 concurrent OS subprocesses targeting the exact same project scope via flock.
	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func(pid int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestLocalMemorySubprocessWorker$")
			cmd.Env = append(os.Environ(),
				"GAG_LMEM_SUBPROC=1",
				"GAG_LMEM_CONFIG_HOME="+configHome,
				"GAG_LMEM_REPO_DIR="+repoDir,
				fmt.Sprintf("GAG_LMEM_WORKER_ID=%d", pid),
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				errCh <- fmt.Errorf("subprocess %d failed: %v\n%s", pid, err, string(out))
			}
		}(p)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify zero leftover .tmp-* files and 100% consistency between MEMORY.md and disk topic files.
	projDir, _ := eng.ScopeDir(local.ScopeProject)
	dirEntries, err := os.ReadDir(projDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var diskTopics []string
	for _, de := range dirEntries {
		name := de.Name()
		if strings.HasPrefix(name, ".tmp-") {
			t.Fatalf("leftover temp file found: %s", name)
		}
		if name == local.IndexFileName || name == local.LockFileName {
			continue
		}
		diskTopics = append(diskTopics, name)
	}
	slices.Sort(diskTopics)

	// 16 goroutines * 3 surviving items (i=0,2,4) + 4 subprocesses * 3 surviving items (i=0,2,4) = 60 files.
	if len(diskTopics) != 60 {
		t.Fatalf("surviving topic files = %d, want 60", len(diskTopics))
	}

	idxBytes, err := os.ReadFile(filepath.Join(projDir, local.IndexFileName))
	if err != nil {
		t.Fatalf("read MEMORY.md: %v", err)
	}
	if len(idxBytes) == 0 || len(idxBytes) > local.HardIndexMaxBytes {
		t.Fatalf("MEMORY.md invalid byte size: %d", len(idxBytes))
	}
	// Verify listed index lines are strictly alphabetically sorted and every listed file exists on disk.
	var prev string
	diskSet := make(map[string]bool, len(diskTopics))
	for _, dt := range diskTopics {
		diskSet[dt] = true
	}
	for _, line := range strings.Split(strings.TrimSpace(string(idxBytes)), "\n") {
		if !strings.HasPrefix(line, "- ") {
			continue
		}
		fields := strings.Fields(line[2:])
		if len(fields) == 0 {
			continue
		}
		fname := fields[0]
		if !diskSet[fname] {
			t.Fatalf("MEMORY.md references non-existent topic %q", fname)
		}
		if prev != "" && fname < prev {
			t.Fatalf("MEMORY.md not alphabetically sorted: %q came after %q", fname, prev)
		}
		prev = fname
	}
}

// Additional edge-case and error-path tests covering config resolution, categories,
// truncation boundaries, malformed inputs, and error handling.
func TestLocalMemoryEdgeCasesAndCoverage(t *testing.T) {
	ctx := context.Background()

	// 1. FrozenSnapshot nil receiver safety.
	var nilSnap *local.FrozenSnapshot
	if nilSnap.Zone2() != "" || nilSnap.PrefixHash() != "" {
		t.Fatalf("nil FrozenSnapshot should return empty strings")
	}

	// 2. RegisterMetrics with nil registry and duplicate registration error.
	if _, err := local.RegisterMetrics(nil); err != nil {
		t.Fatalf("RegisterMetrics(nil): %v", err)
	}
	dupReg := telemetry.NewRegistry()
	if _, err := local.RegisterMetrics(dupReg); err != nil {
		t.Fatalf("RegisterMetrics first: %v", err)
	}
	if _, err := local.RegisterMetrics(dupReg); err == nil {
		t.Fatalf("expected duplicate metric error")
	}

	// 3. ConfigHome resolution via XDG_CONFIG_HOME and fallback to HOME.
	xdgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	engXDG, err := local.NewEngine(local.Config{})
	if err != nil {
		t.Fatalf("NewEngine XDG: %v", err)
	}
	defer engXDG.Close()
	if ud, err := engXDG.ScopeDir(local.ScopeUser); err != nil || ud != filepath.Join(xdgDir, "gag", "memory") {
		t.Fatalf("XDG userDir = %q, err=%v", ud, err)
	}
	// User-only engine (no RepoRoot): ScopeProject errors cleanly, List/Search/Prune/Freeze only touch user scope.
	if _, err := engXDG.ScopeDir(local.ScopeProject); err == nil {
		t.Fatalf("expected ScopeDir(project) error when RepoRoot empty")
	}
	if _, err := engXDG.ScopeDir(local.Scope("invalid")); err == nil {
		t.Fatalf("expected invalid scope error")
	}
	if _, err := engXDG.FreezeSessionSnapshot(ctx); err != nil {
		t.Fatalf("user-only FreezeSessionSnapshot: %v", err)
	}
	if _, err := engXDG.List(ctx, local.ListRequest{Scope: local.ScopeAll}); err != nil {
		t.Fatalf("user-only List: %v", err)
	}
	if _, err := engXDG.Search(ctx, local.SearchRequest{Query: "anything", Scope: local.ScopeProject}); err != nil {
		t.Fatalf("user-only project Search: %v", err)
	}

	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", t.TempDir())
	engHome, err := local.NewEngine(local.Config{})
	if err != nil {
		t.Fatalf("NewEngine HOME fallback: %v", err)
	}
	defer engHome.Close()

	// Invalid ProjectStorage mode rejected.
	if _, err := local.NewEngine(local.Config{ConfigHome: t.TempDir(), ProjectStorage: "bogus"}); err == nil {
		t.Fatalf("expected error for invalid ProjectStorage")
	}

	// 4. CanonicalRepoRoot & ProjectHash: empty, non-git dir, nested subdir inside git repo.
	if canon, err := local.CanonicalRepoRoot(""); err != nil || canon != "" {
		t.Fatalf("CanonicalRepoRoot('') = %q, %v", canon, err)
	}
	if _, err := local.ProjectHash(""); err == nil {
		t.Fatalf("expected ProjectHash('') error")
	}
	plainDir := t.TempDir()
	if h, err := local.ProjectHash(plainDir); err != nil || len(h) != 16 {
		t.Fatalf("ProjectHash(plainDir) = %q, %v", h, err)
	}
	repoDir := initTempGitRepo(t)
	subDir := filepath.Join(repoDir, "a", "b")
	_ = os.MkdirAll(subDir, 0o755)
	hRoot, _ := local.ProjectHash(repoDir)
	hSub, _ := local.ProjectHash(subDir)
	if hRoot != hSub {
		t.Fatalf("subdir hash %q != repo root hash %q", hSub, hRoot)
	}

	// 5. Category & filename normalization edge cases.
	if local.ValidCategory("bogus") {
		t.Fatalf("ValidCategory(bogus) should be false")
	}
	if local.CategoryFromFilename("unknown_note.md") != local.CategoryProject {
		t.Fatalf("default CategoryFromFilename should be project")
	}
	if _, err := local.NormalizeAndValidateTopicName("note", local.Category("bogus")); err == nil {
		t.Fatalf("expected error for invalid category")
	}
	if _, err := local.NormalizeAndValidateTopicName("project_note.md", local.CategoryUser); err == nil {
		t.Fatalf("expected error for conflicting prefix/category")
	}

	// 6. Canceled context, plain hand-edited markdown without frontmatter, MaxReadBytes truncation, defensive read redaction, multibyte UTF-8 summaries.
	configHome := filepath.Join(t.TempDir(), "cfg")
	cfg := local.DefaultConfig(configHome, repoDir)
	cfg.MaxReadBytes = 128
	cfg.IndexMaxLines = 3
	cfg.IndexMaxBytes = 180
	eng, err := local.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := eng.FreezeSessionSnapshot(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Freeze")
	}
	if _, err := eng.Write(canceledCtx, local.WriteRequest{Scope: local.ScopeUser, Name: "a", Content: "b"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Write")
	}
	if _, err := eng.Read(canceledCtx, local.ReadRequest{Name: "user_a.md"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Read")
	}
	if _, err := eng.Delete(canceledCtx, local.DeleteRequest{Scope: local.ScopeUser, Name: "user_a.md"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Delete")
	}
	if _, err := eng.List(canceledCtx, local.ListRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on List")
	}
	if _, err := eng.Search(canceledCtx, local.SearchRequest{Query: "x"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Search")
	}
	if _, err := eng.Prune(canceledCtx, local.PruneOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Prune")
	}
	if err := eng.Clear(canceledCtx, local.ScopeUser, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Clear")
	}
	if err := eng.Promote(canceledCtx, local.PromoteRequest{Confirmed: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Promote")
	}

	// Write entries with empty Title/Summary and multibyte UTF-8 text to test summary shrinking & truncation.
	for i := 0; i < 5; i++ {
		_, err := eng.Write(ctx, local.WriteRequest{
			Scope:   local.ScopeProject,
			Name:    fmt.Sprintf("project_utf8_%d", i),
			Content: fmt.Sprintf("# 中文标题%d\n\n这是一段用于验证多字节字符截断和索引压缩的持久化记忆内容 %s\n", i, strings.Repeat("记录", 40)),
		})
		if err != nil {
			t.Fatalf("write utf8 %d: %v", i, err)
		}
	}

	// Write a hand-edited plain markdown file (no frontmatter) containing a secret out-of-band to verify defensive Read redaction & MaxReadBytes truncation.
	projDir, _ := eng.ScopeDir(local.ScopeProject)
	plainPath := filepath.Join(projDir, "project_hand.md")
	_ = os.WriteFile(plainPath, []byte("# Hand Heading\n\nleak="+synthAPIKey()+"\n"+strings.Repeat("padding ", 40)), 0o600)

	rRes, err := eng.Read(ctx, local.ReadRequest{Scope: local.ScopeProject, Name: "project_hand.md"})
	if err != nil {
		t.Fatalf("Read hand-edited: %v", err)
	}
	if !rRes.Truncated || rRes.RedactedHit == 0 || strings.Contains(rRes.Entry.Content, synthAPIKey()) {
		t.Fatalf("defensive read truncation/redaction failed: trunc=%v hits=%d content=%q", rRes.Truncated, rRes.RedactedHit, rRes.Entry.Content)
	}

	// Empty search query returns nil; category filter & Limit work cleanly.
	if hits, err := eng.Search(ctx, local.SearchRequest{Query: "   "}); err != nil || len(hits) != 0 {
		t.Fatalf("empty query Search = %v, %v", hits, err)
	}
	if hits, err := eng.Search(ctx, local.SearchRequest{Query: "中文标题", Category: local.CategoryProject, Limit: 2}); err != nil || len(hits) != 2 {
		t.Fatalf("limited Search = %d, %v", len(hits), err)
	}
	// CombinedSearch error propagation from remote searcher.
	if _, err := eng.CombinedSearch(ctx, local.SearchRequest{Query: "中文标题", Limit: 2}, &mockRemoteSearcher{err: errors.New("remote down")}); err == nil {
		t.Fatalf("expected CombinedSearch remote error")
	}

	// Delete missing file / invalid scope / bad name.
	if _, err := eng.Delete(ctx, local.DeleteRequest{Scope: local.ScopeProject, Name: "project_missing.md"}); !errors.Is(err, local.ErrNotFound) {
		t.Fatalf("Delete missing = %v, want ErrNotFound", err)
	}
	if _, err := eng.Delete(ctx, local.DeleteRequest{Scope: local.Scope("bad"), Name: "project_a.md"}); err == nil {
		t.Fatalf("Delete bad scope should fail")
	}
	if _, err := eng.Delete(ctx, local.DeleteRequest{Scope: local.ScopeProject, Name: "../bad.md"}); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("Delete bad name = %v, want ErrSecurityBlocked", err)
	}

	// Promote edge cases: nil promoter, missing KB, missing file, remote error.
	if err := eng.Promote(ctx, local.PromoteRequest{Scope: local.ScopeProject, Name: "project_utf8_0.md", KnowledgeBase: "kb", Confirmed: true}); err == nil {
		t.Fatalf("Promote with nil promoter should fail")
	}
	failPromoter := &mockPromoter{err: errors.New("remote error")}
	cfgP := local.DefaultConfig(configHome, repoDir)
	cfgP.Promoter = failPromoter
	cfgP.AutoExtract = true
	cfgP.Distiller = &mockDistiller{err: errors.New("model unavailable")}
	engP, err := local.NewEngine(cfgP)
	if err != nil {
		t.Fatalf("NewEngine promote: %v", err)
	}
	if err := engP.Promote(ctx, local.PromoteRequest{Scope: local.ScopeProject, Name: "project_utf8_0.md", KnowledgeBase: "", Confirmed: true}); err == nil {
		t.Fatalf("Promote empty KB should fail")
	}
	if err := engP.Promote(ctx, local.PromoteRequest{Scope: local.ScopeProject, Name: "project_absent.md", KnowledgeBase: "kb", Confirmed: true}); !errors.Is(err, local.ErrNotFound) {
		t.Fatalf("Promote absent = %v, want ErrNotFound", err)
	}
	if err := engP.Promote(ctx, local.PromoteRequest{Scope: local.ScopeProject, Name: "project_utf8_0.md", KnowledgeBase: "kb", Confirmed: true}); err == nil {
		t.Fatalf("expected Promote remote error")
	}

	// Distiller returning error degrades gracefully, and calling after Close skips cleanly.
	dErrOut := <-engP.TriggerAsyncDistill(ctx, local.DistillInput{SessionID: "s", TurnID: "t"})
	if dErrOut.Err == nil {
		t.Fatalf("expected distiller error in outcome")
	}
	engP.Close()
	if closedOut := <-engP.TriggerAsyncDistill(ctx, local.DistillInput{}); !closedOut.Skipped {
		t.Fatalf("expected TriggerAsyncDistill after Close to skip")
	}

	// Symlinked scope directory rejected cleanly.
	symHome := t.TempDir()
	realTarget := t.TempDir()
	_ = os.Symlink(realTarget, filepath.Join(symHome, "memory"))
	symEng, err := local.NewEngine(local.Config{ConfigHome: symHome})
	if err != nil {
		t.Fatalf("symEng: %v", err)
	}
	defer symEng.Close()
	if _, err := symEng.Write(ctx, local.WriteRequest{Scope: local.ScopeUser, Category: local.CategoryUser, Name: "x", Content: "y"}); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("symlink scope dir write = %v, want ErrSecurityBlocked", err)
	}
	if _, err := symEng.FreezeSessionSnapshot(ctx); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("symlink scope dir freeze = %v, want ErrSecurityBlocked", err)
	}

	// Clear on user scope before directory exists is a safe no-op, and bad scope fails.
	cleanEng, _ := local.NewEngine(local.Config{ConfigHome: t.TempDir()})
	defer cleanEng.Close()
	if err := cleanEng.Clear(ctx, local.ScopeUser, true); err != nil {
		t.Fatalf("Clear non-existent scope should succeed: %v", err)
	}
	if err := cleanEng.Clear(ctx, local.Scope("bad"), true); err == nil {
		t.Fatalf("Clear bad scope should fail")
	}
}

func TestLocalMemoryAdditionalBranches(t *testing.T) {
	ctx := context.Background()
	configHome := filepath.Join(t.TempDir(), "cfg")
	repoDir := initTempGitRepo(t)

	cfg := local.DefaultConfig(configHome, repoDir)
	eng, err := local.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	// Default Scope ("") -> ScopeProject on Write & Delete; empty content falls back summary to title.
	if _, err := eng.Write(ctx, local.WriteRequest{
		Category: local.CategoryProject,
		Name:     "empty_body",
		Title:    "Empty Body Title",
		Content:  "",
	}); err != nil {
		t.Fatalf("Write default scope: %v", err)
	}
	if _, err := eng.Write(ctx, local.WriteRequest{
		Scope:   local.Scope("bad"),
		Name:    "x",
		Content: "y",
	}); err == nil {
		t.Fatalf("Write bad scope should fail")
	}
	if _, err := eng.Read(ctx, local.ReadRequest{Name: "../bad.md"}); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("Read bad name = %v", err)
	}
	if _, err := eng.Delete(ctx, local.DeleteRequest{Name: "project_empty_body.md"}); err != nil {
		t.Fatalf("Delete default scope: %v", err)
	}

	// Write entries across user + project to test Search scoring (filename match, >5 occurrences, duplicate tokens, tie-breaking, snippet fallback).
	if _, err := eng.Write(ctx, local.WriteRequest{
		Scope:    local.ScopeUser,
		Category: local.CategoryUser,
		Name:     "alpha_match",
		Title:    "Alpha",
		Summary:  "Alpha summary fallback",
		Content:  "\n\nalpha alpha alpha alpha alpha alpha alpha",
	}); err != nil {
		t.Fatalf("write user alpha: %v", err)
	}
	if _, err := eng.Write(ctx, local.WriteRequest{
		Scope:    local.ScopeProject,
		Category: local.CategoryProject,
		Name:     "alpha_match",
		Title:    "Alpha",
		Summary:  "Alpha summary",
		Content:  "only title/name match here",
	}); err != nil {
		t.Fatalf("write proj alpha: %v", err)
	}
	if _, err := eng.Write(ctx, local.WriteRequest{
		Scope:    local.ScopeProject,
		Category: local.CategoryFeedback,
		Name:     "other_cat",
		Title:    "Other",
		Content:  "alpha mentioned once",
	}); err != nil {
		t.Fatalf("write feedback: %v", err)
	}

	// Duplicate query tokens, filename match, category skip, score ordering & scope tie-break.
	hits, err := eng.Search(ctx, local.SearchRequest{Query: "alpha alpha", Category: local.CategoryProject})
	if err != nil || len(hits) != 1 {
		t.Fatalf("category filtered Search = %+v, err=%v", hits, err)
	}
	allHits, err := eng.Search(ctx, local.SearchRequest{Query: "alpha_match alpha_match"})
	if err != nil || len(allHits) != 2 {
		t.Fatalf("dual-scope tie Search = %+v, err=%v", allHits, err)
	}

	// CombinedSearch with Limit=0 (default 10), tie scores sorting by SourceTag & Name, and Limit trimming.
	remote := &mockRemoteSearcher{
		hits: []local.RemoteHit{
			{Name: "z_remote.md", Title: "Z", Snippet: "s", Score: allHits[0].Score},
			{Name: "a_remote.md", Title: "A", Snippet: "s", Score: allHits[0].Score},
			{Name: "low_remote.md", Title: "L", Snippet: "s", Score: 0.1},
		},
	}
	cAll, err := eng.CombinedSearch(ctx, local.SearchRequest{Query: "alpha_match"}, remote)
	if err != nil || len(cAll) < 4 {
		t.Fatalf("CombinedSearch default limit = %d, err=%v", len(cAll), err)
	}
	cLim, err := eng.CombinedSearch(ctx, local.SearchRequest{Query: "alpha_match", Limit: 2}, remote)
	if err != nil || len(cLim) != 2 {
		t.Fatalf("CombinedSearch limit=2 = %d, err=%v", len(cLim), err)
	}

	// Prune fast path (fits within cap) and empty scope.
	if pRes, err := eng.Prune(ctx, local.PruneOptions{Scope: local.ScopeUser}); err != nil || len(pRes.Reports) != 1 {
		t.Fatalf("Prune user fast path = %+v, %v", pRes, err)
	}

	// Non-matching .txt file & non-RFC3339Nano timestamp + malformed frontmatter line in scope dir.
	projDir, _ := eng.ScopeDir(local.ScopeProject)
	_ = os.WriteFile(filepath.Join(projDir, "ignored.txt"), []byte("not md"), 0o600)
	_ = os.WriteFile(filepath.Join(projDir, "project_rfc3339.md"),
		[]byte("---\nbadline\ntitle: RFC\nupdated_at: 2026-06-01T10:00:00Z\n---\n\nbody\n"), 0o600)
	if rRes, err := eng.Read(ctx, local.ReadRequest{Scope: local.ScopeProject, Name: "project_rfc3339.md"}); err != nil || rRes.Entry.Title != "RFC" {
		t.Fatalf("parse RFC3339 topic = %+v, %v", rRes, err)
	}

	// Symlinked topic blocked on Delete and Promote; symlinked MEMORY.md blocked on Freeze.
	outside := filepath.Join(t.TempDir(), "ext.md")
	_ = os.WriteFile(outside, []byte("ext"), 0o600)
	_ = os.Symlink(outside, filepath.Join(projDir, "project_symdel.md"))
	if _, err := eng.Delete(ctx, local.DeleteRequest{Scope: local.ScopeProject, Name: "project_symdel.md"}); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("Delete symlink = %v, want ErrSecurityBlocked", err)
	}
	engPromCfg := local.DefaultConfig(configHome, repoDir)
	engPromCfg.Promoter = &mockPromoter{}
	engProm, _ := local.NewEngine(engPromCfg)
	defer engProm.Close()
	if err := engProm.Promote(ctx, local.PromoteRequest{Scope: local.ScopeProject, Name: "project_symdel.md", KnowledgeBase: "kb", Confirmed: true}); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("Promote symlink = %v, want ErrSecurityBlocked", err)
	}
	if err := engProm.Promote(ctx, local.PromoteRequest{Scope: local.Scope("bad"), Name: "a", KnowledgeBase: "kb", Confirmed: true}); err == nil {
		t.Fatalf("Promote bad scope should fail")
	}
	if err := engProm.Promote(ctx, local.PromoteRequest{Scope: local.ScopeProject, Name: "../bad", KnowledgeBase: "kb", Confirmed: true}); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("Promote bad name = %v", err)
	}

	// User MEMORY.md exceeding tiny cap exercises user PruneHint, tiny degenerate cap, and single-long-line cap.
	tinyHome := filepath.Join(t.TempDir(), "tiny")
	tinyUserDir := filepath.Join(tinyHome, "memory")
	_ = os.MkdirAll(tinyUserDir, 0o700)
	_ = os.WriteFile(filepath.Join(tinyUserDir, local.IndexFileName), []byte(strings.Repeat("x", 200)+"\n"), 0o600)
	tinyEng1, _ := local.NewEngine(local.Config{ConfigHome: tinyHome, IndexMaxLines: 2, IndexMaxBytes: 120})
	defer tinyEng1.Close()
	snapTiny1, err := tinyEng1.FreezeSessionSnapshot(ctx)
	if err != nil || !snapTiny1.User.Truncated || len(snapTiny1.PruneHints) == 0 {
		t.Fatalf("single long line cap = %+v, err=%v", snapTiny1, err)
	}
	tinyEng2, _ := local.NewEngine(local.Config{ConfigHome: tinyHome, IndexMaxLines: 1, IndexMaxBytes: 10})
	defer tinyEng2.Close()
	snapTiny2, err := tinyEng2.FreezeSessionSnapshot(ctx)
	if err != nil || !snapTiny2.User.Truncated || snapTiny2.User.ByteCount > 10 {
		t.Fatalf("degenerate tiny cap = %+v, err=%v", snapTiny2, err)
	}

	// Symlinked MEMORY.md rejected during FreezeSessionSnapshot.
	symIdxHome := filepath.Join(t.TempDir(), "symidx")
	_ = os.MkdirAll(filepath.Join(symIdxHome, "memory"), 0o700)
	_ = os.Symlink(outside, filepath.Join(symIdxHome, "memory", local.IndexFileName))
	symIdxEng, _ := local.NewEngine(local.Config{ConfigHome: symIdxHome})
	defer symIdxEng.Close()
	if _, err := symIdxEng.FreezeSessionSnapshot(ctx); !errors.Is(err, local.ErrSecurityBlocked) {
		t.Fatalf("symlink MEMORY.md freeze = %v, want ErrSecurityBlocked", err)
	}

	// TriggerAsyncDistill with nil ctx and empty candidate scope (defaults to ScopeProject).
	nilCtxDistCfg := local.DefaultConfig(filepath.Join(t.TempDir(), "dcfg"), repoDir)
	nilCtxDistCfg.AutoExtract = true
	nilCtxDistCfg.Distiller = &mockDistiller{
		candidates: []local.DistillCandidate{{Category: local.CategoryProject, Name: "auto_default_scope", Content: "durable fact"}},
	}
	nilCtxEng, _ := local.NewEngine(nilCtxDistCfg)
	defer nilCtxEng.Close()
	if out := <-nilCtxEng.TriggerAsyncDistill(nil, local.DistillInput{}); out.Err != nil || len(out.Written) != 1 {
		t.Fatalf("nil-ctx async distill = %+v", out)
	}

	// Disabled Search/Clear & Ephemeral Prune.
	disEng, _ := local.NewEngine(local.Config{ConfigHome: configHome, RepoRoot: repoDir, Disabled: true})
	defer disEng.Close()
	if h, err := disEng.Search(ctx, local.SearchRequest{Query: "alpha"}); err != nil || len(h) != 0 {
		t.Fatalf("disabled Search = %v, %v", h, err)
	}
	if err := disEng.Clear(ctx, local.ScopeUser, true); !errors.Is(err, local.ErrMemoryDisabled) {
		t.Fatalf("disabled Clear = %v", err)
	}
	ephEng, _ := local.NewEngine(local.Config{ConfigHome: configHome, RepoRoot: repoDir, Ephemeral: true})
	defer ephEng.Close()
	if _, err := ephEng.Prune(ctx, local.PruneOptions{DryRun: false}); !errors.Is(err, local.ErrEphemeralReadOnly) {
		t.Fatalf("ephemeral Prune = %v", err)
	}

	// isRepoGitignored comments/negations/non-matching rules -> ErrGitignoreRequired.
	noMatchRepo := initTempGitRepo(t)
	_ = os.WriteFile(filepath.Join(noMatchRepo, ".gitignore"), []byte("# comment\n!.gag/memory/\nbuild/\n"), 0o644)
	rgCfg := local.DefaultConfig(configHome, noMatchRepo)
	rgCfg.ProjectStorage = local.ProjectStorageRepoGitignored
	rgEng, _ := local.NewEngine(rgCfg)
	defer rgEng.Close()
	if _, err := rgEng.Write(ctx, local.WriteRequest{Scope: local.ScopeProject, Category: local.CategoryProject, Name: "x", Content: "y"}); !errors.Is(err, local.ErrGitignoreRequired) {
		t.Fatalf("expected ErrGitignoreRequired for non-matching .gitignore, got %v", err)
	}
}
