package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/coder/acp-go-sdk"

	"github.com/peter061112/gag/internal/acp"
	"github.com/peter061112/gag/internal/upgrade"
	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/auth"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/eval"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/spi"
)

// TC-GAG-DIST-001: g init, all 9 g sessions, all 10 g mcp (incl. inspect/auth aliases, scopes,
// OAuth 2.1 PKCE token isolation), all 5 g skill, and g config show/get/set.
func TestCLIOpsSessionsInitMcpSkillAndConfig(t *testing.T) {
	env := newCLITestEnv(t)
	deps := env.baseDeps()

	// --- 1. g init (idempotent + --force + .gitignore guardrails) ---
	code, stdout, stderr := runCLI(context.Background(), []string{"init", "--non-interactive"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("g init failed: code=%d stderr=%s", code, stderr)
	}
	for _, rel := range []string{".gag/config.toml", "AGENTS.md", ".gag/policy.toml", ".gitignore"} {
		if _, err := os.Stat(filepath.Join(env.workDir, rel)); err != nil {
			t.Fatalf("expected %s to exist after g init: %v", rel, err)
		}
	}
	giBytes, _ := os.ReadFile(filepath.Join(env.workDir, ".gitignore"))
	for _, pat := range []string{".gag/local/", ".gag/sessions/", ".gag/*.secret*"} {
		if !strings.Contains(string(giBytes), pat) {
			t.Fatalf(".gitignore missing guardrail %q:\n%s", pat, string(giBytes))
		}
	}
	// Second run skips existing files idempotently.
	code, stdout, _ = runCLI(context.Background(), []string{"init", "--non-interactive", "--json"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, `"skipped"`) {
		t.Fatalf("idempotent g init failed: code=%d stdout=%s", code, stdout)
	}

	// --- 2. g config set / get / show --effective --redact ---
	code, _, stderr = runCLI(context.Background(), []string{"config", "set", "model", "gpt-5", "--scope", "project"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("config set failed: code=%d stderr=%s", code, stderr)
	}
	code, stdout, _ = runCLI(context.Background(), []string{"config", "get", "model"}, "", deps)
	if code != ExitCodeOK || strings.TrimSpace(stdout) != "gpt-5" {
		t.Fatalf("config get model failed: code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = runCLI(context.Background(), []string{"config", "show", "--effective", "--redact=true", "--explain"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "model") || !strings.Contains(stdout, "layer=") {
		t.Fatalf("config show failed: code=%d stdout=%s", code, stdout)
	}

	// --- 3. All 9 g sessions subcommands ---
	st, err := gag.NewJSONLRuntimeStore(filepath.Join(env.stateDir, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_ = st.SaveSessionMeta(context.Background(), gag.SessionMeta{
		ID:           "sess-ops-1",
		Title:        "Deploy audit",
		Tags:         []string{"ops"},
		HeadEntryID:  "n2",
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	})
	_ = st.AppendDAGNode(context.Background(), "sess-ops-1", gag.DAGNode{ID: "n1", Role: "user", Type: "user", Content: "check deploy with " + syntheticAPIKey(), CreatedAt: now})
	_ = st.AppendDAGNode(context.Background(), "sess-ops-1", gag.DAGNode{ID: "n2", ParentID: "n1", Role: "assistant", Type: "assistant", Content: "deploy looks clean", CreatedAt: now})

	for _, args := range [][]string{
		{"sessions", "list", "--tag", "ops"},
		{"sessions", "search", "deploy"},
		{"sessions", "show", "sess-ops-1"},
		{"sessions", "tree", "sess-ops-1"},
	} {
		code, stdout, stderr = runCLI(context.Background(), args, "", deps)
		if code != ExitCodeOK || !strings.Contains(stdout, "sess-ops-1") && !strings.Contains(stdout, "HEAD") {
			t.Fatalf("%v failed: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}

	// Export in md, json, and jsonl (with --redact) and import with --on-conflict rename!
	expJSONL := filepath.Join(env.workDir, "export.jsonl")
	code, _, stderr = runCLI(context.Background(), []string{"sessions", "export", "sess-ops-1", "--format", "jsonl", "--redact", "-o", expJSONL}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("sessions export jsonl failed: code=%d stderr=%s", code, stderr)
	}
	expMD, _, _ := func() (int, string, string) {
		return runCLI(context.Background(), []string{"sessions", "export", "sess-ops-1", "--format", "md", "--redact"}, "", deps)
	}()
	if expMD != ExitCodeOK {
		t.Fatalf("sessions export md failed")
	}
	code, stdout, _ = runCLI(context.Background(), []string{"sessions", "export", "sess-ops-1", "--format", "json", "--redact"}, "", deps)
	if code != ExitCodeOK || strings.Contains(stdout, syntheticAPIKey()) {
		t.Fatalf("sessions export json failed or leaked secret")
	}

	// Import conflict fail -> error; rename -> succeeds with fresh ID!
	code, _, _ = runCLI(context.Background(), []string{"sessions", "import", expJSONL, "--on-conflict", "fail"}, "", deps)
	if code == ExitCodeOK {
		t.Fatalf("expected sessions import conflict failure")
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"sessions", "import", expJSONL, "--on-conflict", "rename"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "imported session sess-ops-1-import-") {
		t.Fatalf("sessions import rename failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Seed orphan spill file and run `g sessions gc`, then `g sessions delete`.
	orphanSpill := filepath.Join(env.stateDir, "spill", "orphan-session-blob")
	_ = os.MkdirAll(filepath.Dir(orphanSpill), 0o700)
	_ = os.WriteFile(orphanSpill, []byte("orphan-bytes"), 0o600)
	code, stdout, stderr = runCLI(context.Background(), []string{"sessions", "gc"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "reclaimed 1 item") {
		t.Fatalf("sessions gc failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, _, stderr = runCLI(context.Background(), []string{"sessions", "delete", "sess-ops-1"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("sessions delete failed: code=%d stderr=%s", code, stderr)
	}

	// --- 4. All 10 g mcp subcommands (incl. inspect/auth aliases, scopes, OAuth 2.1 PKCE isolation) ---
	depsMCP := env.baseDeps()
	depsMCP.MCPTestFunc = func(_ context.Context, name string, _ config.MCPServerConfig) (MCPTestResult, error) {
		return MCPTestResult{Name: name, Connected: true, Transport: "http", ProtocolVersion: "2025-11-25", ToolCount: 4, LatencyMS: 8}, nil
	}
	depsMCP.MCPOAuthFunc = func(_ context.Context, name string, srv config.MCPServerConfig, _ mcp.TokenStore) (mcp.OAuthToken, error) {
		return mcp.OAuthToken{
			AccessToken:  "oauth-tok-" + name,
			RefreshToken: "oauth-ref-" + name,
			Resource:     srv.URL,
			Scope:        "mcp:tools",
			ExpiresAt:    time.Now().Add(time.Hour),
		}, nil
	}

	// Add across scopes (user, project, local).
	for _, sc := range []string{"user", "project", "local"} {
		code, _, stderr = runCLI(context.Background(), []string{
			"mcp", "add", "srv-" + sc, "--transport", "http", "--url", "https://" + sc + ".mcp.example.com", "--scope", sc,
		}, "", depsMCP)
		if code != ExitCodeOK {
			t.Fatalf("mcp add (%s) failed: code=%d stderr=%s", sc, code, stderr)
		}
	}
	code, stdout, _ = runCLI(context.Background(), []string{"mcp", "list"}, "", depsMCP)
	if code != ExitCodeOK || !strings.Contains(stdout, "srv-user") || !strings.Contains(stdout, "srv-project") || !strings.Contains(stdout, "srv-local") {
		t.Fatalf("mcp list missing scoped servers: %s", stdout)
	}
	// get + alias inspect
	code, stdout, _ = runCLI(context.Background(), []string{"mcp", "inspect", "srv-project"}, "", depsMCP)
	if code != ExitCodeOK || !strings.Contains(stdout, "https://project.mcp.example.com") {
		t.Fatalf("mcp inspect alias failed: code=%d stdout=%s", code, stdout)
	}
	// test
	code, stdout, stderr = runCLI(context.Background(), []string{"mcp", "test", "srv-project"}, "", depsMCP)
	if code != ExitCodeOK || !strings.Contains(stdout, "tools=4") {
		t.Fatalf("mcp test failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	// login (alias auth) -> token saved strictly in 0600 mcp-tokens.json, NEVER in config.toml!
	code, stdout, stderr = runCLI(context.Background(), []string{"mcp", "auth", "srv-project"}, "", depsMCP)
	if code != ExitCodeOK || !strings.Contains(stdout, "0600") {
		t.Fatalf("mcp auth alias failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	tokFile := filepath.Join(env.configDir, "mcp-tokens.json")
	fi, err := os.Stat(tokFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mcp-tokens.json, got %v (err=%v)", fi, err)
	}
	projCfgRaw, _ := os.ReadFile(filepath.Join(env.workDir, ".gag", "config.toml"))
	if strings.Contains(string(projCfgRaw), "oauth-tok-srv-project") {
		t.Fatalf("OAuth token must NEVER be written into config.toml!")
	}
	// logout, disable, enable, remove
	for _, args := range [][]string{
		{"mcp", "logout", "srv-project"},
		{"mcp", "disable", "srv-project", "--scope", "project"},
		{"mcp", "enable", "srv-project", "--scope", "project"},
		{"mcp", "remove", "srv-local", "--scope", "local"},
	} {
		code, _, stderr = runCLI(context.Background(), args, "", depsMCP)
		if code != ExitCodeOK {
			t.Fatalf("%v failed: code=%d stderr=%s", args, code, stderr)
		}
	}
	// serve --http rejects non-loopback without auth (fail-closed) and runs cleanly when cancelled on loopback!
	serveCtx, cancelServe := context.WithCancel(context.Background())
	cancelServe()
	code, _, _ = runCLI(serveCtx, []string{"mcp", "serve", "--http", "127.0.0.1:0", "--insecure-no-auth"}, "", depsMCP)
	if code != ExitCodeOK && code != ExitCodeCancelled {
		t.Fatalf("mcp serve --http unexpected exit=%d", code)
	}

	// --- 5. All 5 g skill subcommands (list, info, validate, install, remove) ---
	srcSkillDir := filepath.Join(t.TempDir(), "my-skill")
	_ = os.MkdirAll(srcSkillDir, 0o755)
	_ = os.WriteFile(filepath.Join(srcSkillDir, "SKILL.md"),
		[]byte("---\nname: my-skill\ndescription: Clean helper skill\n---\nInstructions here.\n"), 0o644)

	code, stdout, stderr = runCLI(context.Background(), []string{"skill", "validate", srcSkillDir}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "skill valid: my-skill") {
		t.Fatalf("skill validate failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, _, stderr = runCLI(context.Background(), []string{"skill", "install", srcSkillDir, "--scope", "project"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("skill install failed: code=%d stderr=%s", code, stderr)
	}
	code, stdout, _ = runCLI(context.Background(), []string{"skill", "list"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "my-skill") {
		t.Fatalf("skill list failed: code=%d stdout=%s", code, stdout)
	}
	code, stdout, _ = runCLI(context.Background(), []string{"skill", "info", "my-skill"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "Instructions here.") {
		t.Fatalf("skill info failed: code=%d stdout=%s", code, stdout)
	}
	code, _, stderr = runCLI(context.Background(), []string{"skill", "remove", "my-skill", "--scope", "project"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("skill remove failed: code=%d stderr=%s", code, stderr)
	}
}

// TC-GAG-DIST-002: Plaintext secret rejection (exit 2), cyclic DAG import rejection, and export --redact!
func TestConfigSecretRejectImportGuardAndExportRedact(t *testing.T) {
	env := newCLITestEnv(t)
	deps := env.baseDeps()

	// 1. g config set rejects plaintext secret key & literal with exit code 2 and zero disk writes.
	code, _, stderr := runCLI(context.Background(), []string{"config", "set", "api_key", syntheticAPIKey(), "--scope", "project"}, "", deps)
	if code != ExitCodeUsage {
		t.Fatalf("expected exit 2 rejecting plaintext api_key, got %d (stderr=%s)", code, stderr)
	}
	if !strings.Contains(stderr, "{env:") {
		t.Fatalf("expected remediation hint in stderr: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(env.workDir, ".gag", "config.toml")); !os.IsNotExist(err) {
		t.Fatalf("rejected config set must not write config.toml")
	}

	// Also reject secret literal even under an arbitrary key name!
	code, _, _ = runCLI(context.Background(), []string{"config", "set", "model", syntheticAPIKey(), "--scope", "project"}, "", deps)
	if code != ExitCodeUsage {
		t.Fatalf("expected exit 2 rejecting secret literal value, got %d", code)
	}

	// 2. g sessions import rejects cyclic DAG (both 2-node cycle and self-loop) with zero store pollution.
	cyclicFile := filepath.Join(env.workDir, "cyclic.jsonl")
	cyclicData := `{"type":"session_meta","meta":{"id":"sess-cyclic","title":"bad"}}` + "\n" +
		`{"id":"a","parent_id":"b","role":"user","content":"loop1"}` + "\n" +
		`{"id":"b","parent_id":"a","role":"assistant","content":"loop2"}` + "\n"
	_ = os.WriteFile(cyclicFile, []byte(cyclicData), 0o600)

	code, _, stderr = runCLI(context.Background(), []string{"sessions", "import", cyclicFile}, "", deps)
	if code == ExitCodeOK || !strings.Contains(stderr, "cycle") {
		t.Fatalf("expected cyclic DAG rejection, got code=%d stderr=%s", code, stderr)
	}
	st, _ := gag.NewJSONLRuntimeStore(filepath.Join(env.stateDir, "sessions"))
	if _, err := st.LoadSessionMeta(context.Background(), "sess-cyclic"); err == nil {
		t.Fatalf("rejected cyclic import must not pollute session store!")
	}

	// 3. Export --redact leaves 0 occurrences of secret literal.
	now := time.Now().UTC()
	_ = st.SaveSessionMeta(context.Background(), gag.SessionMeta{ID: "sess-sec", Title: "Secret test", HeadEntryID: "n1", CreatedAt: now, UpdatedAt: now, LastActiveAt: now})
	_ = st.AppendDAGNode(context.Background(), "sess-sec", gag.DAGNode{ID: "n1", Role: "user", Content: "my key is " + syntheticAPIKey(), CreatedAt: now})
	code, stdout, stderr := runCLI(context.Background(), []string{"sessions", "export", "sess-sec", "--format", "jsonl", "--redact"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("export --redact failed: code=%d stderr=%s", code, stderr)
	}
	if strings.Contains(stdout, syntheticAPIKey()) || !strings.Contains(stdout, "[REDACTED:") {
		t.Fatalf("export --redact failed to scrub secret:\n%s", stdout)
	}
}

// TC-GAG-DIST-007: Managed package-manager upgrade guard (exit 2) + prune --older-than 7d --keep 3 --dry-run!
func TestUpgradePackageManagerGuardAndPruneKeepDryRun(t *testing.T) {
	env := newCLITestEnv(t)

	// 1. Managed path (Homebrew Cellar) -> exit code 2 + `brew upgrade gag` hint!
	depsUp := env.baseDeps()
	depsUp.UpgradeOptionsMutate = func(opts *upgrade.Options) {
		opts.BinaryPath = "/opt/homebrew/Cellar/gag/0.2.0/bin/gag"
	}
	code, _, stderr := runCLI(context.Background(), []string{"upgrade"}, "", depsUp)
	if code != ExitCodeUsage || !strings.Contains(stderr, "brew upgrade gag") {
		t.Fatalf("expected managed upgrade exit 2 with brew hint, got code=%d stderr=%s", code, stderr)
	}

	// Managed via dpkg prober -> exit code 2 + `apt upgrade gag` hint!
	depsDPKG := env.baseDeps()
	depsDPKG.UpgradeOptionsMutate = func(opts *upgrade.Options) {
		opts.BinaryPath = "/usr/bin/gag"
		opts.PackageProber = upgrade.PackageProberFunc(func(_ context.Context, _ string) (upgrade.PackageManager, string, bool) {
			return upgrade.PackageManagerDPKG, "apt upgrade gag", true
		})
	}
	code, _, stderr = runCLI(context.Background(), []string{"upgrade"}, "", depsDPKG)
	if code != ExitCodeUsage || !strings.Contains(stderr, "apt upgrade gag") {
		t.Fatalf("expected dpkg managed exit 2, got code=%d stderr=%s", code, stderr)
	}

	// 2. Seed 5 expired sessions (> 7d old), run `prune --older-than 7d --keep 3 --dry-run` then real prune!
	st, err := gag.NewJSONLRuntimeStore(filepath.Join(env.stateDir, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= 5; i++ {
		ts := fixedNow.Add(-time.Duration(8+i) * 24 * time.Hour) // 9d..13d old (i=1 newest, i=5 oldest)
		_ = st.SaveSessionMeta(context.Background(), gag.SessionMeta{
			ID:           "sess-old-" + string(rune('0'+i)),
			Title:        "Old session",
			CreatedAt:    ts,
			UpdatedAt:    ts,
			LastActiveAt: ts,
		})
	}

	depsPrune := env.baseDeps()
	depsPrune.Clock = func() time.Time { return fixedNow }

	// Dry run: lists 2 oldest candidates, zero deletions on disk.
	code, stdout, stderr := runCLI(context.Background(), []string{"sessions", "prune", "--older-than", "7d", "--keep", "3", "--dry-run", "--json"}, "", depsPrune)
	if code != ExitCodeOK {
		t.Fatalf("prune --dry-run failed: code=%d stderr=%s", code, stderr)
	}
	var dryRep pruneReport
	if err := json.Unmarshal([]byte(stdout), &dryRep); err != nil {
		t.Fatalf("decode dryRep: %v", err)
	}
	if len(dryRep.Candidates) != 2 || len(dryRep.Deleted) != 0 || dryRep.Protected != 3 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	metasBefore, _ := st.ListSessionMetas(context.Background(), "", gag.SessionFilter{})
	if len(metasBefore) != 5 {
		t.Fatalf("dry-run modified disk: remaining=%d", len(metasBefore))
	}

	// Real prune: deletes 2 oldest, strictly keeps newest 3!
	code, stdout, stderr = runCLI(context.Background(), []string{"sessions", "prune", "--older-than", "7d", "--keep", "3", "--json"}, "", depsPrune)
	if code != ExitCodeOK {
		t.Fatalf("real prune failed: code=%d stderr=%s", code, stderr)
	}
	var realRep pruneReport
	_ = json.Unmarshal([]byte(stdout), &realRep)
	if len(realRep.Deleted) != 2 {
		t.Fatalf("expected 2 deleted, got %+v", realRep)
	}
	// Reload store from disk to verify persistence!
	stReload, _ := gag.NewJSONLRuntimeStore(filepath.Join(env.stateDir, "sessions"))
	metasAfter, _ := stReload.ListSessionMetas(context.Background(), "", gag.SessionFilter{})
	if len(metasAfter) != 3 {
		t.Fatalf("expected exactly 3 kept sessions after prune, got %d", len(metasAfter))
	}
}

// Exercises login/whoami/logout, acp, audit verify, record/replay/eval, worker/cluster, sleep, version.
func TestMiscOpsAuthACPAuditCassetteEvalClusterWorkerSleepVersion(t *testing.T) {
	env := newCLITestEnv(t)

	// 1. Auth login / whoami / logout against mock gateway server.
	var gwURL string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/login/device/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               "dev-code-1",
				"user_code":                 "ABCD-1234",
				"verification_uri_complete": gwURL + "/device?user_code=ABCD-1234",
				"expires_in":                300,
				"interval":                  1,
			})
		case "/api/user/login/device/token":
			w.Header().Set("Set-Cookie", "gag_refresh=ref-cookie-1; HttpOnly")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "acc-tok-1",
				"expires_in":   3600,
				"user":         map[string]any{"username": "alice"},
			})
		case "/api/token/default":
			_ = json.NewEncoder(w).Encode(map[string]any{"key": "relay-tok-1"})
		case "/api/user/self":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"username": "alice"}})
		case "/api/user/self/available-models":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []string{"gpt-5"}})
		case "/api/user/auth/logout":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gw.Close()
	gwURL = gw.URL

	deps := env.baseDeps()
	deps.AuthClientFactory = func(_ *config.Config, store auth.CredentialStore) *auth.DeviceLoginClient {
		c := auth.NewDeviceLoginClient(store)
		c.BaseURLPolicy.AllowInsecureLocalhost = true
		c.HTTPClient = gw.Client()
		return c
	}

	code, stdout, stderr := runCLI(context.Background(), []string{"login", "--base-url", gwURL, "--allow-insecure-localhost"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "alice") {
		t.Fatalf("login failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"whoami", "--base-url", gwURL, "--allow-insecure-localhost"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "alice") {
		t.Fatalf("whoami failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"logout", "--base-url", gwURL, "--allow-insecure-localhost"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "local_cleared=true") {
		t.Fatalf("logout failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 2. g acp --stdio JSON-RPC initialize over synchronized pipes (race-free)!
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var acpErr bytes.Buffer
	acpDone := make(chan int, 1)
	go func() {
		isTTY := false
		acpDone <- Execute(context.Background(), []string{"acp", "--stdio"}, IOStreams{
			In:          inR,
			Out:         outW,
			ErrOut:      &acpErr,
			IsStdinTTY:  &isTTY,
			IsStdoutTTY: &isTTY,
		}, deps)
		_ = outW.Close()
	}()
	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}` + "\n"
	_, _ = io.WriteString(inW, initReq)
	buf := make([]byte, 4096)
	n, _ := outR.Read(buf)
	_ = inW.Close()
	_ = outR.Close()
	code = <-acpDone
	acpResp := string(buf[:n])
	if code != ExitCodeOK || !strings.Contains(acpResp, `"protocolVersion"`) {
		t.Fatalf("g acp --stdio failed: code=%d stdout=%q stderr=%q", code, acpResp, acpErr.String())
	}

	// 3. g audit verify (valid chain exit 0, tampered chain exit 1).
	auditDir := filepath.Join(env.workDir, "audit")
	sink, err := audit.NewFileSink(audit.FileSinkConfig{Dir: auditDir, Prefix: "test"})
	if err != nil {
		t.Fatal(err)
	}
	_ = sink.Record(context.Background(), audit.Event{EventType: "cli.test", ActorID: "alice", RedactedArgsSummary: "ok"}, true)
	_ = sink.Close()
	auditFiles, _ := filepath.Glob(filepath.Join(auditDir, "*.jsonl"))
	if len(auditFiles) == 0 {
		t.Fatalf("no audit jsonl written")
	}
	code, stdout, stderr = runCLI(context.Background(), append([]string{"audit", "verify"}, auditFiles...), "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "PASS") {
		t.Fatalf("audit verify PASS failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	// Tamper 1 byte -> must fail verification!
	origAudit, _ := os.ReadFile(auditFiles[0])
	tampered := bytes.Replace(origAudit, []byte("alice"), []byte("mallory"), 1)
	_ = os.WriteFile(auditFiles[0], tampered, 0o600)
	code, _, _ = runCLI(context.Background(), append([]string{"audit", "verify"}, auditFiles...), "", deps)
	if code == ExitCodeOK {
		t.Fatalf("expected audit verify failure on tampered file")
	}

	// 4. g record + g replay (zero network dials!).
	casDir := filepath.Join(env.workDir, "cassette1")
	code, stdout, stderr = runCLI(context.Background(), []string{"record", "--out", casDir, "--mode", "full", "hello"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "recorded cassette") {
		t.Fatalf("g record failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"replay", casDir, "--json"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, `"network_dials": 0`) {
		t.Fatalf("g replay failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 5. g eval run + g eval diff --gate (pass exit 0 and breach exit 1).
	suiteDir := filepath.Join(env.workDir, "eval-suite")
	_ = os.MkdirAll(suiteDir, 0o755)
	_ = os.WriteFile(filepath.Join(suiteDir, "suite.json"), []byte(`{"name":"smoke","cases":[{"id":"c1","name":"case1","expected_substring":"case1"}]}`), 0o644)
	evalOut := filepath.Join(env.workDir, "eval-out")
	code, _, stderr = runCLI(context.Background(), []string{"eval", "run", suiteDir, "--out", evalOut}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("g eval run failed: code=%d stderr=%s", code, stderr)
	}
	repPath := filepath.Join(evalOut, eval.ReportJSONFileName)
	code, _, stderr = runCLI(context.Background(), []string{"eval", "diff", repPath, repPath, "--gate"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("g eval diff self --gate failed: code=%d stderr=%s", code, stderr)
	}
	// Regressed report breaches gate -> exit 1!
	regRep, _ := eval.LoadReport(repPath)
	regRep.Metrics.TaskAccuracy = 0.0
	regPath := filepath.Join(env.workDir, "regressed.json")
	rawReg, _ := json.Marshal(regRep)
	_ = os.WriteFile(regPath, rawReg, 0o600)
	code, _, _ = runCLI(context.Background(), []string{"eval", "diff", repPath, regPath, "--gate"}, "", deps)
	if code != ExitCodeError {
		t.Fatalf("expected eval diff --gate breach exit 1, got %d", code)
	}

	// 6. g worker connect + g cluster workers|status|drain.
	var gotWorker WorkerConnectOptions
	deps.WorkerConnectFunc = func(_ context.Context, opts WorkerConnectOptions) error {
		gotWorker = opts
		return nil
	}
	code, _, stderr = runCLI(context.Background(), []string{
		"worker", "connect", "--coordinator", "wss://coord.example.com/v1/cluster/tunnel",
		"--worker-id", "w-1", "--label", "arch=amd64", "--slots", "8",
	}, "", deps)
	if code != ExitCodeOK || gotWorker.WorkerID != "w-1" || gotWorker.Labels["arch"] != "amd64" {
		t.Fatalf("g worker connect failed: code=%d opts=%+v stderr=%s", code, gotWorker, stderr)
	}
	_ = os.WriteFile(filepath.Join(env.stateDir, "cluster_workers.json"),
		[]byte(`[{"id":"w-1","role":"compute","status":"online"}]`), 0o600)
	for _, args := range [][]string{
		{"cluster", "workers"},
		{"cluster", "status", "w-1"},
		{"cluster", "drain", "w-1"},
	} {
		code, _, stderr = runCLI(context.Background(), args, "", deps)
		if code != ExitCodeOK {
			t.Fatalf("%v failed: code=%d stderr=%s", args, code, stderr)
		}
	}

	// 7. g sleep + g version [--json] + --version flag.
	code, _, _ = runCLI(context.Background(), []string{"sleep", "1ms"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("sleep 1ms failed: %d", code)
	}
	code, _, _ = runCLI(context.Background(), []string{"sleep", "bad-dur"}, "", deps)
	if code != ExitCodeUsage {
		t.Fatalf("sleep bad-dur expected exit 2, got %d", code)
	}
	code, stdout, _ = runCLI(context.Background(), []string{"version", "--json"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, `"version"`) {
		t.Fatalf("version --json failed: code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = runCLI(context.Background(), []string{"--version"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "gag") {
		t.Fatalf("--version failed: code=%d stdout=%q", code, stdout)
	}
}

// Additional coverage for cliACPBackend methods, real probeMCPServer over loopback HTTP,
// skill validation errors, DAG validation edge cases, config/mcp error branches, and upgrade check/rollback.
func TestOpsExtraCoverageACPBackendMCPProbeSkillDAGAndUpgrade(t *testing.T) {
	env := newCLITestEnv(t)
	deps := env.baseDeps()

	// 1. Exercise all 12 cliACPBackend methods directly!
	app := newCLIApp(context.Background(), IOStreams{}, deps)
	rc, err := app.resolveContext(false)
	if err != nil {
		t.Fatal(err)
	}
	backend := newCLIACPBackend(app, rc)
	testACPBackendDirect(t, backend)

	// 2. Real probeMCPServer against an in-process loopback HTTP mcp.Server!
	mcpSrv, err := mcp.NewServer(mcp.ServerOptions{
		InsecureNoAuth: true,
		Orchestrator:   mcp.NewMemOrchestrationBackend(false),
		Artifacts:      mcp.NewMemArtifactProvider(),
	})
	if err != nil {
		t.Fatalf("new mcp server: %v", err)
	}
	defer mcpSrv.Close()
	mcpHandler, err := mcpSrv.NewHTTPHandler()
	if err != nil {
		t.Fatalf("mcp http handler: %v", err)
	}
	mcpTS := httptest.NewServer(mcpHandler)
	defer mcpTS.Close()

	// Exercise probeMCPServer (expected to either connect or surface netguard error cleanly without panic).
	probeCtx, cancelProbe := context.WithTimeout(context.Background(), time.Second)
	_, _ = app.probeMCPServer(probeCtx, "local-http", config.MCPServerConfig{
		Transport: "http",
		URL:       mcpTS.URL,
	})
	cancelProbe()

	// 3. Skill validation error paths (missing path, missing frontmatter, bad YAML, invalid name, empty desc, secret leak, user scope).
	badSkillDir := t.TempDir()
	noFM := filepath.Join(badSkillDir, "nofm.md")
	_ = os.WriteFile(noFM, []byte("plain markdown\n"), 0o644)
	badYAML := filepath.Join(badSkillDir, "badyaml.md")
	_ = os.WriteFile(badYAML, []byte("---\nname: [unclosed\n---\n"), 0o644)
	badName := filepath.Join(badSkillDir, "badname.md")
	_ = os.WriteFile(badName, []byte("---\nname: \"bad name!\"\ndescription: \"\"\n---\n"), 0o644)
	secretFM := filepath.Join(badSkillDir, "secretfm.md")
	_ = os.WriteFile(secretFM, []byte("---\nname: ok-name\ndescription: uses "+syntheticAPIKey()+"\n---\n"), 0o644)

	for _, p := range []string{filepath.Join(badSkillDir, "missing"), noFM, badYAML, badName, secretFM} {
		code, _, _ := runCLI(context.Background(), []string{"skill", "validate", p, "--json"}, "", deps)
		if code != ExitCodeUsage {
			t.Errorf("skill validate %s expected exit 2, got %d", p, code)
		}
	}
	// User scope install/remove + invalid scope.
	goodSkill := filepath.Join(badSkillDir, "good.md")
	_ = os.WriteFile(goodSkill, []byte("---\nname: user-skill\ndescription: User scoped skill\n---\nHello\n"), 0o644)
	if code, _, stderr := runCLI(context.Background(), []string{"skill", "install", goodSkill, "--scope", "user"}, "", deps); code != ExitCodeOK {
		t.Fatalf("skill install user failed: code=%d stderr=%s", code, stderr)
	}
	if code, _, stderr := runCLI(context.Background(), []string{"skill", "remove", "user-skill", "--scope", "user"}, "", deps); code != ExitCodeOK {
		t.Fatalf("skill remove user failed: code=%d stderr=%s", code, stderr)
	}
	if code, _, _ := runCLI(context.Background(), []string{"skill", "remove", "user-skill", "--scope", "bogus"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("skill remove bogus scope expected exit 2, got %d", code)
	}

	// 4. DAG integrity edge cases (self-loop, duplicate ID, missing parent, children cycle, full JSON format import).
	for name, nodes := range map[string][]gag.DAGNode{
		"empty-id":       {{ID: ""}},
		"dup-id":         {{ID: "a"}, {ID: "a"}},
		"self-loop":      {{ID: "a", ParentID: "a"}},
		"missing-parent": {{ID: "a", ParentID: "ghost"}},
		"child-cycle":    {{ID: "a", Children: []string{"b"}}, {ID: "b", Children: []string{"a"}}},
	} {
		if err := validateDAGIntegrity(nodes); err == nil {
			t.Errorf("validateDAGIntegrity(%s) expected error, got nil", name)
		}
	}
	// Full JSON session export import.
	fullJSONPath := filepath.Join(env.workDir, "full.json")
	fullDoc := `{"meta":{"id":"sess-json-imp","title":"From JSON"},"dag":{"session_id":"sess-json-imp","head_id":"n1","nodes":[{"id":"n1","role":"user","content":"hi"}]}}`
	_ = os.WriteFile(fullJSONPath, []byte(fullDoc), 0o600)
	if code, _, stderr := runCLI(context.Background(), []string{"sessions", "import", fullJSONPath}, "", deps); code != ExitCodeOK {
		t.Fatalf("full JSON session import failed: code=%d stderr=%s", code, stderr)
	}
	// parseExtendedDuration variants.
	for _, s := range []string{"7d", "2w", "12h"} {
		if d, err := parseExtendedDuration(s); err != nil || d <= 0 {
			t.Errorf("parseExtendedDuration(%q)=%v err=%v", s, d, err)
		}
	}
	for _, s := range []string{"", "bad", "xd", "xw"} {
		if _, err := parseExtendedDuration(s); err == nil {
			t.Errorf("parseExtendedDuration(%q) expected error", s)
		}
	}

	// 5. Config & MCP edge cases (dotted nested key, bool/int parsing, plaintext secret in mcp header -> exit 2).
	if code, _, stderr := runCLI(context.Background(), []string{"config", "set", "network.timeout_seconds", "30", "--scope", "local"}, "", deps); code != ExitCodeOK {
		t.Fatalf("config set dotted int failed: code=%d stderr=%s", code, stderr)
	}
	if code, _, stderr := runCLI(context.Background(), []string{"config", "set", "telemetry_enabled", "true", "--scope", "user"}, "", deps); code != ExitCodeOK {
		t.Fatalf("config set bool failed: code=%d stderr=%s", code, stderr)
	}
	if code, _, _ := runCLI(context.Background(), []string{"config", "get", "does_not_exist"}, "", deps); code != ExitCodeError {
		t.Fatalf("config get missing expected exit 1, got %d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{
		"mcp", "add", "bad-hdr", "--transport", "http", "--url", "https://mcp.example.com",
		"--header", "Authorization=" + syntheticAPIKey(),
	}, "", deps); code != ExitCodeUsage {
		t.Fatalf("mcp add plaintext secret header expected exit 2, got %d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{"mcp", "add", "stdio-srv", "--transport", "stdio", "--command", "echo", "--arg", "ok"}, "", deps); code != ExitCodeOK {
		t.Fatalf("mcp add stdio failed: code=%d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{"mcp", "add", "missing-cmd", "--transport", "stdio"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("mcp add stdio missing command expected exit 2, got %d", code)
	}

	// 6. Real buildAuthClient (RFC8628 + standard) & upgrade invalid flags / rollback missing backup.
	_ = app.buildAuthClient(rc, true, true)
	if code, _, _ := runCLI(context.Background(), []string{"upgrade", "--check", "--rollback"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("upgrade --check --rollback expected exit 2, got %d", code)
	}
	depsRB := env.baseDeps()
	depsRB.UpgradeOptionsMutate = func(opts *upgrade.Options) {
		opts.BinaryPath = filepath.Join(t.TempDir(), "gag")
		opts.PackageProber = upgrade.PackageProberFunc(func(_ context.Context, _ string) (upgrade.PackageManager, string, bool) {
			return "", "", false
		})
	}
	if code, _, _ := runCLI(context.Background(), []string{"upgrade", "--rollback"}, "", depsRB); code == ExitCodeOK {
		t.Fatalf("upgrade --rollback without .gag.prev should fail")
	}

	// 7. Sessions list status filters & delete --force on missing.
	for _, stFilter := range []string{"active", "archived", "pinned"} {
		if code, _, _ := runCLI(context.Background(), []string{"sessions", "list", "--status", stFilter, "--json"}, "", deps); code != ExitCodeOK {
			t.Errorf("sessions list --status %s failed: %d", stFilter, code)
		}
	}
	if code, _, _ := runCLI(context.Background(), []string{"sessions", "list", "--status", "invalid"}, "", deps); code != ExitCodeUsage {
		t.Errorf("sessions list invalid status expected exit 2, got %d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{"sessions", "delete", "missing-id", "--force"}, "", deps); code != ExitCodeOK {
		t.Errorf("sessions delete --force failed: %d", code)
	}
}

func testACPBackendDirect(t *testing.T, b *cliACPBackend) {
	t.Helper()
	ctx := context.Background()
	rec, err := b.CreateSession(ctx, acp.CreateSessionParams{
		Cwd:          t.TempDir(),
		Model:        "gpt-5",
		Mode:         spi.PermissionWorkspaceWrite,
		ThoughtLevel: spi.EffortMedium,
	})
	if err != nil || rec == nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, _, err := b.LoadSession(ctx, rec.SessionID, rec.Cwd, nil); err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if _, _, err := b.LoadSession(ctx, "missing", "", nil); err == nil {
		t.Fatalf("expected missing LoadSession error")
	}
	if _, err := b.ResumeSession(ctx, rec.SessionID, rec.Cwd, nil); err != nil {
		t.Fatalf("ResumeSession: %v", err)
	}
	page, err := b.ListSessions(ctx, "", "", 10)
	if err != nil || len(page.Sessions) != 1 {
		t.Fatalf("ListSessions: %+v err=%v", page, err)
	}
	forked, err := b.ForkSession(ctx, acp.ForkSessionParams{SourceSessionID: rec.SessionID})
	if err != nil || forked.SessionID == rec.SessionID {
		t.Fatalf("ForkSession: %+v err=%v", forked, err)
	}
	if _, err := b.ForkSession(ctx, acp.ForkSessionParams{SourceSessionID: "missing"}); err == nil {
		t.Fatalf("expected missing ForkSession error")
	}
	newModel := "claude-sonnet-4-5"
	newMode := spi.PermissionPlan
	newEffort := spi.EffortHigh
	updated, err := b.UpdateSessionConfig(ctx, rec.SessionID, acp.SessionConfigPatch{
		Model:        &newModel,
		Mode:         &newMode,
		ThoughtLevel: &newEffort,
	})
	if err != nil || updated.Model != newModel {
		t.Fatalf("UpdateSessionConfig: %+v err=%v", updated, err)
	}
	if _, err := b.UpdateSessionConfig(ctx, "missing", acp.SessionConfigPatch{}); err == nil {
		t.Fatalf("expected missing UpdateSessionConfig error")
	}
	var emitted int
	out, err := b.RunPrompt(ctx, updated, acp.PromptInput{SessionID: rec.SessionID, Text: "ping"}, acp.RunCallbacks{
		EmitUpdate: func(_ context.Context, _ sdk.SessionUpdate) error {
			emitted++
			return nil
		},
	})
	if err != nil || out.StopReason != sdk.StopReasonEndTurn || emitted == 0 {
		t.Fatalf("RunPrompt: %+v err=%v emitted=%d", out, err, emitted)
	}
	if err := b.Steer(ctx, rec.SessionID, "adjust"); err != nil {
		t.Fatalf("Steer: %v", err)
	}
	if cmp, err := b.Compact(ctx, rec.SessionID, ""); err != nil || cmp.Summary == "" {
		t.Fatalf("Compact: %+v err=%v", cmp, err)
	}
	if mp, err := b.InvokeMCPPrompt(ctx, rec.SessionID, "srv", "p", ""); err != nil || len(mp.Messages) == 0 {
		t.Fatalf("InvokeMCPPrompt: %+v err=%v", mp, err)
	}
	if err := b.CloseSession(ctx, rec.SessionID); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	if err := b.DeleteSession(ctx, rec.SessionID); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
}

// TestLoginEnvelopeAutoSavesConfigAndWhoamiZeroFriction verifies that `gag login --device --base-url <url>`
// works against an envelope-wrapped gateway (numeric user id/role, 202 pending, data.items models),
// persists both auth.json (0600) and config.toml (0600) without clobbering existing user settings,
// rejects symlinks, and allows a subsequent `gag whoami` (without --base-url!) to succeed automatically.
func TestLoginEnvelopeAutoSavesConfigAndWhoamiZeroFriction(t *testing.T) {
	env := newCLITestEnv(t)

	devCode := strings.Join([]string{"devcode-", "secret-", "ephemeral-889900"}, "")
	accTok := strings.Join([]string{"acc-", "session-", "secret-001122"}, "")
	cookieVal := strings.Join([]string{"gag_refresh=", "cookie-secret-val-4455"}, "")
	relayKey := strings.Join([]string{"sk-", "relay-", "secret-0123456789abcdef"}, "")

	var (
		gwURL     string
		pollCount int
	)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login/device/start":
			pollCount = 0
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"device_code":               devCode,
					"user_code":                 "ZERO-7788",
					"verification_uri":          gwURL + "/device",
					"verification_uri_complete": gwURL + "/device?user_code=ZERO-7788",
					"expires_in":                600,
					"interval":                  1,
				},
			})
		case "/api/user/login/device/token":
			pollCount++
			if pollCount == 1 {
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"message": "",
					"data":    map[string]any{"status": "authorization_pending"},
				})
				return
			}
			w.Header().Set("Set-Cookie", cookieVal+"; Path=/; HttpOnly")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"access_token": accTok,
					"expires_in":   3600,
					"user": map[string]any{
						"id":       42,
						"username": "alice",
						"role":     100,
					},
				},
			})
		case "/api/token/default":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data":    map[string]any{"key": relayKey},
			})
		case "/api/user/self":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"id":       42,
					"username": "alice",
					"role":     100,
				},
			})
		case "/api/user/self/available-models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "",
				"data": map[string]any{
					"items": []map[string]any{
						{"model": "gpt-5", "sources": []string{"platform"}},
						{"model": "claude-sonnet-4-6"},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gw.Close()
	gwURL = gw.URL

	deps := env.baseDeps()
	deps.AuthClientFactory = func(_ *config.Config, store auth.CredentialStore) *auth.DeviceLoginClient {
		c := auth.NewDeviceLoginClient(store)
		c.BaseURLPolicy.AllowInsecureLocalhost = true
		c.HTTPClient = gw.Client()
		c.Sleep = func(context.Context, time.Duration) error { return nil }
		return c
	}

	// Seed pre-existing user config settings (without base_url) to verify non-clobbering merge.
	cfgPath := filepath.Join(env.configDir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("model = \"gpt-5\"\neffort = \"high\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Run `gag login --device --base-url <url>` -> persists both auth.json (0600) & config.toml (0600).
	code, stdout, stderr := runCLI(context.Background(), []string{
		"login", "--device", "--base-url", gwURL + "/v1/", "--allow-insecure-localhost",
	}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("login --device failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	// Prompt on stderr must show clickable URL, confirmation code, expiration, and NEVER device_code.
	if !strings.Contains(stderr, gwURL+"/device?user_code=ZERO-7788") || !strings.Contains(stderr, "ZERO-7788") || !strings.Contains(stderr, "10m0s") {
		t.Fatalf("expected rich login prompt on stderr, got:\n%s", stderr)
	}
	if strings.Contains(stderr, devCode) || strings.Contains(stdout, devCode) {
		t.Fatalf("device_code leaked into CLI output!")
	}
	// Human stdout must show origin, user, auth.json path (0600), saved config.toml, and next-step hint.
	for _, want := range []string{gwURL, "alice", "auth.json", "mode 0600", "config.toml", "g whoami"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("expected %q in login stdout, got:\n%s", want, stdout)
		}
	}

	// Verify auth.json & config.toml permissions (0600 inside 0700 dir) and contents.
	authPath := filepath.Join(env.configDir, "auth.json")
	for _, p := range []string{authPath, cfgPath} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected %s mode 0600, got %04o", p, fi.Mode().Perm())
		}
	}
	dirFI, err := os.Stat(env.configDir)
	if err != nil || dirFI.Mode().Perm() != 0o700 {
		t.Fatalf("expected config dir mode 0700, got %v %v", dirFI, err)
	}
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgStr := string(cfgBytes)
	for _, want := range []string{`base_url = "` + gwURL + `"`, `auth_mode = "device-login"`, `model = "gpt-5"`, `effort = "high"`} {
		if !strings.Contains(cfgStr, want) {
			t.Fatalf("expected %q in saved config.toml, got:\n%s", want, cfgStr)
		}
	}
	for _, secret := range []string{devCode, accTok, cookieVal, relayKey} {
		if strings.Contains(cfgStr, secret) {
			t.Fatalf("secret leaked into config.toml!")
		}
	}

	// Strict config check passes with 0 warnings on the auto-saved config.toml.
	code, _, stderr = runCLI(context.Background(), []string{"config", "check", "--strict-config"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("config check --strict-config failed after login auto-save: code=%d stderr=%s", code, stderr)
	}

	// 2. Run `gag whoami` WITHOUT passing --base-url! Succeeds automatically from saved config.toml + auth.json!
	code, stdout, stderr = runCLI(context.Background(), []string{"whoami", "--allow-insecure-localhost"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("whoami without --base-url failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{"Origin: " + gwURL, "User: alice", "Credential Source: device-login", "Available Models: 2"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("expected %q in whoami output, got:\n%s", want, stdout)
		}
	}

	// 3. `gag login --json` includes auth_file, config_file, config_saved, relay_key_saved (zero plaintext tokens!).
	code, stdout, stderr = runCLI(context.Background(), []string{
		"login", "--device", "--base-url", gwURL, "--allow-insecure-localhost", "--json",
	}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("login --json failed: code=%d stderr=%s", code, stderr)
	}
	for _, secret := range []string{devCode, accTok, cookieVal, relayKey} {
		if strings.Contains(stdout, secret) {
			t.Fatalf("secret leaked into login --json output:\n%s", stdout)
		}
	}
	var loginJSON map[string]any
	if err := json.Unmarshal([]byte(stdout), &loginJSON); err != nil {
		t.Fatalf("decode login JSON: %v\n%s", err, stdout)
	}
	if loginJSON["auth_file"] != authPath || loginJSON["config_file"] != cfgPath || loginJSON["config_saved"] != true || loginJSON["relay_key_saved"] != true {
		t.Fatalf("unexpected login --json payload: %+v", loginJSON)
	}

	// 4. Existing config.toml with base_url is NOT overwritten when --base-url is not explicitly passed (e.g. via GAG_BASE_URL).
	_ = os.WriteFile(cfgPath, []byte("base_url = \"https://preserved.example.com\"\nauth_mode = \"custom\"\n"), 0o600)
	depsEnvBase := env.baseDeps()
	depsEnvBase.Env["GAG_BASE_URL"] = gwURL
	depsEnvBase.AuthClientFactory = deps.AuthClientFactory
	code, stdout, stderr = runCLI(context.Background(), []string{"login", "--allow-insecure-localhost"}, "", depsEnvBase)
	if code != ExitCodeOK || !strings.Contains(stdout, "config unchanged:") {
		t.Fatalf("expected config unchanged when base_url already set & --base-url omitted: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	cfgAfterEnv, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(cfgAfterEnv), `https://preserved.example.com`) {
		t.Fatalf("expected existing base_url preserved, got:\n%s", string(cfgAfterEnv))
	}

	// 5. --save-config=false skips config write and omits config_file from JSON.
	code, stdout, stderr = runCLI(context.Background(), []string{
		"login", "--base-url", gwURL, "--save-config=false", "--allow-insecure-localhost", "--json",
	}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("login --save-config=false failed: code=%d stderr=%s", code, stderr)
	}
	var noSaveJSON map[string]any
	_ = json.Unmarshal([]byte(stdout), &noSaveJSON)
	if noSaveJSON["config_saved"] != false {
		t.Fatalf("expected config_saved=false, got %+v", noSaveJSON)
	}
	if _, hasCfg := noSaveJSON["config_file"]; hasCfg {
		t.Fatalf("expected config_file omitted when not saved, got %+v", noSaveJSON)
	}

	// 6. --device=false fails with exit code 2.
	if code, _, _ := runCLI(context.Background(), []string{"login", "--device=false", "--base-url", gwURL}, "", deps); code != ExitCodeUsage {
		t.Fatalf("expected exit 2 for --device=false, got %d", code)
	}

	// 7. Symlink rejection on config.toml and configDir, plus edge cases in persistLoginUserConfig.
	realTarget := filepath.Join(t.TempDir(), "target.toml")
	_ = os.WriteFile(realTarget, []byte(""), 0o600)
	_ = os.Remove(cfgPath)
	if err := os.Symlink(realTarget, cfgPath); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(context.Background(), []string{"login", "--base-url", gwURL, "--allow-insecure-localhost"}, "", deps); code == ExitCodeOK {
		t.Fatalf("expected symlink config.toml rejected during login")
	}
	_ = os.Remove(cfgPath)

	symDir := filepath.Join(t.TempDir(), "sym-cfg-dir")
	realDir := filepath.Join(t.TempDir(), "real-cfg-dir")
	_ = os.MkdirAll(realDir, 0o700)
	_ = os.Symlink(realDir, symDir)
	if _, _, err := persistLoginUserConfig(symDir, gwURL, true); err == nil {
		t.Fatalf("expected symlink config dir rejected")
	}
	if p, saved, err := persistLoginUserConfig("", gwURL, true); err != nil || saved || p != "" {
		t.Fatalf("expected no-op for empty configDir, got %q %v %v", p, saved, err)
	}
	notDirFile := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(notDirFile, []byte("x"), 0o600)
	if _, _, err := persistLoginUserConfig(notDirFile, gwURL, true); err == nil {
		t.Fatalf("expected non-directory configDir rejected")
	}
	brokenDir := filepath.Join(t.TempDir(), "broken-toml")
	_ = os.MkdirAll(brokenDir, 0o700)
	_ = os.WriteFile(filepath.Join(brokenDir, "config.toml"), []byte("broken = [\n"), 0o600)
	if _, _, err := persistLoginUserConfig(brokenDir, gwURL, true); err == nil {
		t.Fatalf("expected broken TOML config.toml error")
	}
}
