package scratch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Synthetic secret fixtures assembled at runtime from short fragments so static
// secret scanners never false-positive on test source code.
func synthOpenAI() string { return "sk-proj-" + "TestKey012" + "3456789AbC" + "dEfGhIj" }
func synthGitHub() string { return "ghp_" + "TestGH0123" + "456789AbCd" + "EfGhIjKl" }
func synthGitLab() string { return "glpat-" + "TestGL0123" + "456789AbCd" + "EfGh" }
func synthAWS() string    { return "AKIA" + "TESTKEY0" + "12345678" }
func synthSlack() string  { return "xoxb-" + "987654321-" + "123456789-" + "TestSlackTok" }
func synthPEM() string {
	return "-----BEGIN " + "RSA PRIVATE" + " KEY-----\n" +
		"MIIEowIBAAK" + "CAQEAtest01\n" +
		"-----END " + "RSA PRIVATE" + " KEY-----"
}
func synthAuthURL() string {
	return "https://ciuser:" + "Sup3rSec" + "retPass99@example.com/api/v1?token=abc123"
}

// TC-GAG-SCRATCH-001: Pure-Go Python VM in FROM scratch environment with AST, CSV, RE2, work, open, ARGS, and non-null JSON arrays.
func TestPureGoPythonVMInScratchEnv(t *testing.T) {
	// Simulate FROM scratch distroless container (empty PATH, zero python3/sh available).
	t.Setenv("PATH", "")

	sc := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = sc.Destroy() }()

	sampleGo := `package demo

import (
	"context"
	"fmt"
)

const MaxRetries = 3
var DefaultName = "worker"

type Config struct {
	Host string
	Port int
}

type Runner interface {
	Run(ctx context.Context) error
}

func (c *Config) Addr() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

func Helper(a int, b []string) (int, error) {
	return a, nil
}
`

	repoVFS := map[string]string{
		"pkg/demo.go":  sampleGo,
		"data/log.csv": "service,latency_ms,status\napi,12,ok\napi,18,ok\nworker,45,err\napi,15,ok\n",
	}

	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}

	tool := NewWorkspaceExecTool(WorkspaceExecConfig{
		Scratch: sc,
		VMConfig: VMConfig{
			RepoVFS: repoVFS,
		},
		Metrics: metrics,
	})
	if tool.Descriptor().VisibleOnlyToSubagent {
		t.Fatalf("workspace_exec should be visible to both parent and subagent")
	}

	script := `
import json, re, csv, math, collections, statistics, hashlib, base64, repo, work, go_ast
from collections import Counter, defaultdict

# 1. Read-only repo & go_ast parsing
files = repo.list()
ast_info = go_ast.parse_file("pkg/demo.go")
ast_inline = go_ast.parse("package empty\n")
search_hits = repo.search("Addr", "pkg/*.go")
empty_hits = repo.search("NO_MATCH_XYZ")

# 2. CSV & statistics & collections
csv_text = repo.read("data/log.csv")
raw_rows = csv.reader(csv_text)
dict_rows = csv.DictReader(csv_text)
latencies = [int(r["latency_ms"]) for r in dict_rows if r["status"] == "ok"]
svc_counts = Counter([r["service"] for r in dict_rows])
grouped = defaultdict(list)
for r in dict_rows:
    grouped[r["service"]].append(int(r["latency_ms"]))

# 3. RE2 regex operations
pat = re.compile(r"([a-z]+),(\d+),(\w+)")
found = pat.findall(csv_text)
m_search = re.search(r"worker,(\d+)", csv_text)
m_match = re.match(r"service,(\w+)", csv_text)
subbed = re.sub(r"\d+", "N", "a1b22")
split_res = re.split(r"[,;]", "x,y;z")

# 4. Scratch work module + restricted open()
work.write("out.txt", "line1\n")
work.append("out.txt", "line2\n")
with open("notes.txt", "w") as f:
    f.write("hello ")
    f.write(ARGS["tag"])
with open("notes.txt", "r") as f:
    note_lines = f.readlines()

# 5. Math, hashlib, base64, language features
def calc(x, mult=2):
    total = 0
    for i in range(1, x + 1):
        if i == 2:
            continue
        if i > 4:
            break
        total += i * mult
    return total

sq_map = {k: k * k for k in [1, 2, 3]}
uniq = {v % 2 for v in [1, 2, 3, 4]}
uniq.add(5)
uniq.discard(99)
uniq.remove(5)
union_len = len(uniq.union([7, 8]))
inter_len = len(uniq.intersection([1, 7]))
gen_sum = sum(n * 2 for n in range(4) if n > 0)
rev_str = "abcdef"[::-1]
sliced = [10, 20, 30, 40, 50][1:4:2]
chained = 1 <= 2 < 3 and (not False) and (None is None) and (1 is not None)
ternary = "yes" if chained else "no"
sorted_items = sorted([{"k": "b", "v": 2}, {"k": "a", "v": 1}], key=lambda x: x["v"], reverse=True)

caught = ""
try:
    bad = 1 / 0
except ZeroDivisionError as e:
    caught = "zero_div"
finally:
    fin_ran = True

summary = {
    "tag": ARGS["tag"],
    "files": files,
    "pkg": ast_info["package"],
    "funcs": [fn["name"] for fn in ast_info["functions"]],
    "types": [tp["name"] for tp in ast_info["types"]],
    "empty_imports": ast_inline["imports"],
    "empty_search": empty_hits,
    "empty_set": set(),
    "empty_tuple": (),
    "search_count": len(search_hits),
    "csv_row_count": len(raw_rows),
    "mean": round(statistics.mean(latencies), 2),
    "median": statistics.median(latencies),
    "stdev_pos": statistics.stdev(latencies) > 0,
    "var_pos": statistics.variance(latencies) > 0,
    "top_svc": svc_counts.most_common(1)[0][0],
    "grouped_api": grouped["api"],
    "re_found_len": len(found),
    "re_worker_lat": m_search.group(1),
    "re_match_ok": m_match is not None and m_match.groups()[0] == "latency_ms",
    "re_sub": subbed,
    "re_split": split_res,
    "work_read": work.read("out.txt").strip(),
    "work_exists": work.exists("notes.txt"),
    "work_list": work.list(),
    "note_lines": note_lines,
    "calc": calc(6),
    "math_check": math.ceil(math.sqrt(10)) + math.floor(math.fabs(-2.7)) + int(math.pow(2, 3)),
    "sha_len": len(hashlib.sha256("gag").hexdigest()),
    "md5_len": len(hashlib.md5("gag").hexdigest()),
    "b64": base64.b64decode(base64.b64encode("pure-go")),
    "sq_map": sq_map,
    "union_len": union_len,
    "inter_len": inter_len,
    "gen_sum": gen_sum,
    "rev_str": rev_str,
    "sliced": sliced,
    "ternary": ternary,
    "sorted_first": sorted_items[0]["k"],
    "caught": caught,
    "fin_ran": fin_ran,
    "fstr": f"{ARGS['tag']}:{3.14159:.2f}",
    "builtins_ok": all([isinstance(1, int), isinstance("a", (int, str)), any([0, 1]), abs(-5) == 5, min(3, 1, 2) == 1, max([3, 1, 2]) == 3]),
}
print(json.dumps(summary))
`

	res, err := tool.Execute(context.Background(), WorkspaceExecRequest{
		Action:  ActionWriteAndRun,
		Path:    "analyze.py",
		Content: script,
		Args:    map[string]any{"tag": "wave2a"},
	})
	if err != nil {
		t.Fatalf("workspace_exec write_and_run failed: %v\nstderr=%s", err, res.Stderr)
	}
	if res.RunnerKind != RunnerKindPyVM {
		t.Fatalf("expected runner_kind=%q, got %q", RunnerKindPyVM, res.RunnerKind)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit_code=0, got %d (stderr=%s)", res.ExitCode, res.Stderr)
	}
	// Verify empty arrays serialize as [] and NEVER null!
	if strings.Contains(res.Stdout, ":null") {
		t.Fatalf("JSON stdout unexpectedly contained null: %s", res.Stdout)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(res.Stdout), &got); err != nil {
		t.Fatalf("unmarshal VM json output: %v (stdout=%s)", err, res.Stdout)
	}
	if got["pkg"] != "demo" || got["tag"] != "wave2a" || got["top_svc"] != "api" {
		t.Fatalf("unexpected parsed summary: %+v", got)
	}
	if got["re_worker_lat"] != "45" || got["re_match_ok"] != true || got["re_sub"] != "aNbN" {
		t.Fatalf("unexpected regex outputs: %+v", got)
	}
	if got["b64"] != "pure-go" || got["rev_str"] != "fedcba" || got["caught"] != "zero_div" || got["fstr"] != "wave2a:3.14" {
		t.Fatalf("unexpected vm eval outputs: %+v", got)
	}
	if got["builtins_ok"] != true || got["fin_ran"] != true || got["sorted_first"] != "b" {
		t.Fatalf("unexpected builtins/sort/finally: %+v", got)
	}
	for _, emptyKey := range []string{"empty_imports", "empty_search", "empty_set", "empty_tuple"} {
		arr, ok := got[emptyKey].([]any)
		if !ok || len(arr) != 0 {
			t.Fatalf("expected %s to decode as non-nil empty JSON array [], got %#v", emptyKey, got[emptyKey])
		}
	}
	// Verify WorkspaceExecResult JSON also has non-nil files array.
	resJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal WorkspaceExecResult: %v", err)
	}
	if strings.Contains(string(resJSON), `"files":null`) {
		t.Fatalf("WorkspaceExecResult.files marshaled as null: %s", string(resJSON))
	}
}

// TC-GAG-SCRATCH-002: Path traversal, absolute paths, symlink escape, reserved names, unsafeText, and 0700/0600 permissions.
func TestScratchPathSymlinkAndUnsafeTextGuard(t *testing.T) {
	base := t.TempDir()
	outsideFile := filepath.Join(base, "host_secret.txt")
	if err := os.WriteFile(outsideFile, []byte("untouched-host"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	sc := NewScratchDir(ScratchConfig{BaseDir: base})
	defer func() { _ = sc.Destroy() }()
	tool := NewWorkspaceExecTool(WorkspaceExecConfig{Scratch: sc})

	// 1. Invalid paths (absolute, traversal, backslash, empty, control char).
	badPaths := []string{
		"",
		"/etc/passwd",
		"../escape.txt",
		"sub/../../escape.txt",
		`a\b.txt`,
		"C:/windows/win.ini",
		"bad\x00name.txt",
		"./dot.txt",
	}
	for _, p := range badPaths {
		res, err := tool.Execute(context.Background(), WorkspaceExecRequest{
			Action:  ActionWrite,
			Path:    p,
			Content: "payload",
		})
		if !errors.Is(err, ErrInvalidPath) {
			t.Errorf("path %q: expected ErrInvalidPath, got %v (code=%s)", p, err, res.ErrorCode)
		}
		if res.ErrorCode != "INVALID_PATH" {
			t.Errorf("path %q: expected error_code=INVALID_PATH, got %q", p, res.ErrorCode)
		}
	}

	// 2. Reserved & sensitive filenames.
	reservedPaths := []string{
		".env",
		".env.local",
		".git/config",
		"sub/.hidden",
		"id_rsa",
		"id_ed25519",
		"credentials",
		"credentials.json",
		"CON",
		"NUL.txt",
		"COM1",
		"LPT9.log",
		"tls.pem",
		"priv.key",
	}
	for _, p := range reservedPaths {
		res, err := tool.Execute(context.Background(), WorkspaceExecRequest{
			Action:  ActionWrite,
			Path:    p,
			Content: "data",
		})
		if !errors.Is(err, ErrReservedFilename) {
			t.Errorf("reserved %q: expected ErrReservedFilename, got %v", p, err)
		}
		if res.ErrorCode != "RESERVED_FILENAME" {
			t.Errorf("reserved %q: expected RESERVED_FILENAME, got %q", p, res.ErrorCode)
		}
	}

	// 3. Unsafe text payloads (NUL, ANSI ESC, BiDi Trojan Source, C0 control, invalid UTF-8).
	unsafePayloads := []string{
		"hello\x00world",
		"color \x1b[31mred\x1b[0m",
		"bidi \u202Eoverride",
		"bell \x07ring",
		"del \x7fchar",
		string([]byte{0xff, 0xfe, 0xfd}),
	}
	for i, payload := range unsafePayloads {
		res, err := tool.Execute(context.Background(), WorkspaceExecRequest{
			Action:  ActionWrite,
			Path:    fmt.Sprintf("unsafe_%d.txt", i),
			Content: payload,
		})
		if !errors.Is(err, ErrUnsafeText) {
			t.Errorf("unsafe payload #%d: expected ErrUnsafeText, got %v", i, err)
		}
		if res.ErrorCode != "UNSAFE_TEXT" {
			t.Errorf("unsafe payload #%d: expected UNSAFE_TEXT, got %q", i, res.ErrorCode)
		}
	}

	// 4. Write a valid nested file and verify 0700 dir / 0600 file permissions.
	if _, err := tool.Execute(context.Background(), WorkspaceExecRequest{
		Action:  ActionWrite,
		Path:    "nested/ok.txt",
		Content: "clean text\twith\nnewline\r\n",
	}); err != nil {
		t.Fatalf("valid nested write failed: %v", err)
	}
	rootInfo, err := os.Stat(sc.RootDir())
	if err != nil {
		t.Fatalf("stat root: %v", err)
	}
	if perm := rootInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected root dir perm 0700, got %04o", perm)
	}
	subInfo, err := os.Stat(filepath.Join(sc.RootDir(), "nested"))
	if err != nil {
		t.Fatalf("stat nested dir: %v", err)
	}
	if perm := subInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected nested dir perm 0700, got %04o", perm)
	}
	fileInfo, err := os.Stat(filepath.Join(sc.RootDir(), "nested", "ok.txt"))
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected file perm 0600, got %04o", perm)
	}

	// 5. Symlink escape detection (both file symlink and directory symlink).
	symFile := filepath.Join(sc.RootDir(), "escape_link.txt")
	if err := os.Symlink(outsideFile, symFile); err != nil {
		t.Fatalf("create file symlink: %v", err)
	}
	symDir := filepath.Join(sc.RootDir(), "escape_dir")
	if err := os.Symlink(base, symDir); err != nil {
		t.Fatalf("create dir symlink: %v", err)
	}
	for _, action := range []WorkspaceExecAction{ActionWrite, ActionAppend, ActionRead} {
		for _, target := range []string{"escape_link.txt", "escape_dir/host_secret.txt"} {
			res, err := tool.Execute(context.Background(), WorkspaceExecRequest{
				Action:  action,
				Path:    target,
				Content: "overwritten",
			})
			if !errors.Is(err, ErrSymlinkEscape) || !errors.Is(err, spi.ErrSymlinkEscape) {
				t.Errorf("symlink %s %q: expected ErrSymlinkEscape, got %v", action, target, err)
			}
			if res.ErrorCode != "SYMLINK_ESCAPE" {
				t.Errorf("symlink %s %q: expected SYMLINK_ESCAPE, got %q", action, target, res.ErrorCode)
			}
		}
	}
	// Verify host file remained completely untouched.
	hostRaw, err := os.ReadFile(outsideFile)
	if err != nil || string(hostRaw) != "untouched-host" {
		t.Fatalf("host file was modified! content=%q err=%v", string(hostRaw), err)
	}
}

// TC-GAG-SCRATCH-003: Scratch file/size/total quotas + VM step/stack/timeout/stdout resource budgets.
func TestScratchQuotasAndVMResourceBudgets(t *testing.T) {
	// 1. Max file count (32 -> 33rd fails, existing intact).
	scCount := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = scCount.Destroy() }()
	for i := 0; i < DefaultMaxScratchFiles; i++ {
		if err := scCount.WriteFile(fmt.Sprintf("f_%02d.txt", i), []byte("ok")); err != nil {
			t.Fatalf("write file %d failed: %v", i, err)
		}
	}
	if err := scCount.WriteFile("f_33.txt", []byte("too many")); !errors.Is(err, ErrScratchFileLimit) {
		t.Fatalf("expected ErrScratchFileLimit on 33rd file, got %v", err)
	}
	// Overwriting an existing file still succeeds within 32 files.
	if err := scCount.WriteFile("f_00.txt", []byte("updated")); err != nil {
		t.Fatalf("overwrite existing file should succeed: %v", err)
	}

	// 2. Single file size limit (257 KiB rejected, append overflow preserves original file).
	scSize := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = scSize.Destroy() }()
	bigFile := bytes.Repeat([]byte("a"), 257*1024)
	if err := scSize.WriteFile("huge.txt", bigFile); !errors.Is(err, ErrScratchFileTooLarge) {
		t.Fatalf("expected ErrScratchFileTooLarge for 257 KiB, got %v", err)
	}
	orig := bytes.Repeat([]byte("b"), 200*1024)
	if err := scSize.WriteFile("keep.txt", orig); err != nil {
		t.Fatalf("write 200 KiB failed: %v", err)
	}
	extra := bytes.Repeat([]byte("c"), 60*1024)
	if err := scSize.AppendFile("keep.txt", extra); !errors.Is(err, ErrScratchFileTooLarge) {
		t.Fatalf("expected ErrScratchFileTooLarge on overflowing append, got %v", err)
	}
	after, err := scSize.ReadFile("keep.txt")
	if err != nil || !bytes.Equal(after, orig) {
		t.Fatalf("original file damaged after rejected append: len=%d err=%v", len(after), err)
	}

	// 3. Total workspace size limit (4 MiB: 16 * 256 KiB fills 4 MiB, 17th fails).
	scTotal := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = scTotal.Destroy() }()
	chunk256K := bytes.Repeat([]byte("x"), DefaultMaxScratchFileBytes)
	for i := 0; i < 16; i++ {
		if err := scTotal.WriteFile(fmt.Sprintf("chunk_%02d.txt", i), chunk256K); err != nil {
			t.Fatalf("write chunk %d: %v", i, err)
		}
	}
	if err := scTotal.WriteFile("overflow.txt", []byte("1")); !errors.Is(err, ErrScratchQuotaExceeded) {
		t.Fatalf("expected ErrScratchQuotaExceeded at >4 MiB, got %v", err)
	}
	if st := scTotal.Stats(); st.FileCount != 16 || st.TotalBytes != DefaultMaxScratchTotalBytes {
		t.Fatalf("unexpected stats after quota rejection: %+v", st)
	}

	// 4. VM step limit (default 500,000 steps; verify frozen default and interception).
	if DefaultVMMaxSteps != 500_000 || DefaultVMMaxStackDepth != 64 || DefaultVMTimeout != 10*time.Second || DefaultVMMaxOutputBytes != 128*1024 {
		t.Fatalf("VM default constants drifted from spec")
	}
	// Test step limit cleanly with both default config check and bounded fast loop.
	vmSteps := NewPyVM(VMConfig{MaxSteps: 5_000})
	resSteps, err := vmSteps.Run(context.Background(), "i = 0\nwhile True:\n    i += 1\n")
	if !errors.Is(err, ErrStepLimitExceeded) || resSteps.ExitCode == 0 {
		t.Fatalf("expected ErrStepLimitExceeded, got err=%v res=%+v", err, resSteps)
	}
	if ClassifyErrorCode(err) != "VM_STEP_LIMIT" {
		t.Fatalf("expected VM_STEP_LIMIT, got %s", ClassifyErrorCode(err))
	}

	// 5. VM call stack depth limit (64 -> 65th call fails).
	vmStack := NewPyVM(VMConfig{})
	resStack, err := vmStack.Run(context.Background(), "def rec(n):\n    return rec(n + 1)\nrec(1)\n")
	if !errors.Is(err, ErrStackDepthExceeded) || resStack.ExitCode == 0 {
		t.Fatalf("expected ErrStackDepthExceeded at depth 65, got err=%v res=%+v", err, resStack)
	}

	// 6. VM wall-clock timeout (fast 30ms test proving timeout enforcement without slowing test suite).
	vmTimeout := NewPyVM(VMConfig{Timeout: 30 * time.Millisecond, MaxSteps: 50_000_000})
	resTO, err := vmTimeout.Run(context.Background(), "x = 0\nwhile True:\n    x += 1\n")
	if !errors.Is(err, ErrTimeoutExceeded) || resTO.ExitCode == 0 {
		t.Fatalf("expected ErrTimeoutExceeded, got err=%v res=%+v", err, resTO)
	}

	// 7. VM stdout 128 KiB truncation (256 KiB emitted -> capped at <= 128 KiB, truncated=true).
	vmOut := NewPyVM(VMConfig{})
	resOut, err := vmOut.Run(context.Background(), "line = 'A' * 1024\nfor i in range(256):\n    print(line)\n")
	if err != nil {
		t.Fatalf("stdout truncation script failed: %v", err)
	}
	if !resOut.Truncated || len(resOut.Stdout) > DefaultVMMaxOutputBytes {
		t.Fatalf("expected truncated=true and len<=%d, got truncated=%v len=%d", DefaultVMMaxOutputBytes, resOut.Truncated, len(resOut.Stdout))
	}
}

type mockSPIBackend struct {
	available bool
	lastReq   spi.ExecRequest
	stdout    []byte
	stderr    []byte
	exitCode  int
	execErr   error
}

func (m *mockSPIBackend) Probe(_ context.Context) (spi.ProbeResult, error) {
	return spi.ProbeResult{Backend: "mock-sandbox", Available: m.available}, nil
}
func (m *mockSPIBackend) Provision(_ context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	return spi.SandboxHandle{LeaseID: spec.LeaseID, Backend: "mock-sandbox", WorkspacePath: spec.WorkspaceDir}, nil
}
func (m *mockSPIBackend) Exec(_ context.Context, _ spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error) {
	m.lastReq = req
	if m.execErr != nil {
		return spi.ExecResult{ExitCode: 1, Stderr: []byte(m.execErr.Error())}, m.execErr
	}
	return spi.ExecResult{ExitCode: m.exitCode, Stdout: m.stdout, Stderr: m.stderr, DurationMS: 7}, nil
}
func (m *mockSPIBackend) SyncIn(_ context.Context, _ spi.SandboxHandle, _ spi.WorkspaceSource) error {
	return nil
}
func (m *mockSPIBackend) DiffOut(_ context.Context, _ spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	return nil, nil
}
func (m *mockSPIBackend) Teardown(_ context.Context, _ spi.SandboxHandle) error { return nil }
func (m *mockSPIBackend) ReapOrphans(_ context.Context, _ spi.ReapPolicy) (spi.ReapReport, error) {
	return spi.ReapReport{Backend: "mock-sandbox"}, nil
}

// TC-GAG-SCRATCH-004: Pluggable SandboxRunner backend (FUN-114 SPI adapter) across write/append/list/read/run.
func TestWorkspaceExecSandboxRunnerBackend(t *testing.T) {
	t.Setenv("HOST_SECRET_SHOULD_NOT_LEAK", "must-never-appear-in-sandbox")

	sc := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = sc.Destroy() }()

	// Emit >128 KiB from sandbox to verify output truncation boundary on Backend B too.
	mockBackend := &mockSPIBackend{
		available: true,
		stdout:    bytes.Repeat([]byte("S"), 150*1024),
		exitCode:  0,
	}
	runner := &SPISandboxRunner{
		Backend: mockBackend,
		Handle:  spi.SandboxHandle{LeaseID: "lease-1", Backend: "linux-ns"},
	}
	if runner.Name() != "linux-ns" {
		t.Fatalf("unexpected runner name %q", runner.Name())
	}

	tool := NewWorkspaceExecTool(WorkspaceExecConfig{
		Scratch:       sc,
		SandboxRunner: runner,
		PreferSandbox: true,
	})

	// write -> append -> list -> read -> run
	if _, err := tool.Execute(context.Background(), WorkspaceExecRequest{
		Action:  ActionWrite,
		Path:    "job.py",
		Content: "print('part1')\n",
	}); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if _, err := tool.Execute(context.Background(), WorkspaceExecRequest{
		Action:  ActionAppend,
		Path:    "job.py",
		Content: "print('part2')\n",
	}); err != nil {
		t.Fatalf("append failed: %v", err)
	}
	listRes, err := tool.Execute(context.Background(), WorkspaceExecRequest{Action: ActionList})
	if err != nil || len(listRes.Files) != 1 || listRes.Files[0].Path != "job.py" {
		t.Fatalf("list failed: res=%+v err=%v", listRes, err)
	}
	readRes, err := tool.Execute(context.Background(), WorkspaceExecRequest{Action: ActionRead, Path: "job.py"})
	if err != nil || !strings.Contains(readRes.Content, "part1") || !strings.Contains(readRes.Content, "part2") {
		t.Fatalf("read failed: res=%+v err=%v", readRes, err)
	}

	runRes, err := tool.Execute(context.Background(), WorkspaceExecRequest{
		Action: ActionRun,
		Path:   "job.py",
		Args:   map[string]any{"mode": "isolated"},
	})
	if err != nil {
		t.Fatalf("sandbox run failed: %v", err)
	}
	if runRes.RunnerKind != RunnerKindSandbox {
		t.Fatalf("expected runner_kind=sandbox, got %q", runRes.RunnerKind)
	}
	if !runRes.Truncated || len(runRes.Stdout) != DefaultVMMaxOutputBytes {
		t.Fatalf("expected sandbox stdout truncated to %d bytes, got len=%d trunc=%v", DefaultVMMaxOutputBytes, len(runRes.Stdout), runRes.Truncated)
	}
	// Verify zero host credential env leaked into sandbox ExecRequest.
	if _, leaked := mockBackend.lastReq.EnvAllowlist["HOST_SECRET_SHOULD_NOT_LEAK"]; leaked {
		t.Fatalf("host secret env var leaked into sandbox EnvAllowlist!")
	}
	if mockBackend.lastReq.Command[0] != "python3" || mockBackend.lastReq.Command[1] != "job.py" {
		t.Fatalf("unexpected sandbox command: %+v", mockBackend.lastReq.Command)
	}

	// Verify graceful fallback to PyVM when sandbox backend reports unavailable.
	mockBackend.available = false
	fbRes, err := tool.Execute(context.Background(), WorkspaceExecRequest{
		Action:  ActionWriteAndRun,
		Path:    "fallback.py",
		Content: "print(2 + 3)\n",
	})
	if err != nil || fbRes.RunnerKind != RunnerKindPyVM || strings.TrimSpace(fbRes.Stdout) != "5" {
		t.Fatalf("expected PyVM fallback when sandbox unavailable, got res=%+v err=%v", fbRes, err)
	}
}

// TC-GAG-SCRATCH-005: submit_summary early-exit (saves 1 LLM turn), snapshot-before-cleanup, redaction, and subagent-only visibility.
func TestSubmitSummaryEarlyExitScrubAndCleanup(t *testing.T) {
	// 1. Visibility check: parent session MUST NOT see submit_summary; subagent MUST see it.
	allTools := []ToolDescriptor{
		NewWorkspaceExecTool(WorkspaceExecConfig{}).Descriptor(),
		SubmitSummaryToolDescriptor(),
	}
	parentTools := FilterToolsForScope(allTools, false)
	for _, td := range parentTools {
		if td.Name == "submit_summary" {
			t.Fatalf("submit_summary leaked into parent tool table!")
		}
	}
	subTools := FilterToolsForScope(allTools, true)
	if len(subTools) != 2 {
		t.Fatalf("expected subagent to see 2 tools including submit_summary, got %d", len(subTools))
	}
	if _, err := SubmitSummary(SubmitSummaryInput{Summary: "x"}, SubmitSummaryOptions{IsSubagent: false}); !errors.Is(err, ErrToolNotVisible) {
		t.Fatalf("expected ErrToolNotVisible when called from parent scope, got %v", err)
	}

	// 2. Subagent loop writes report containing synthetic secret token, submits summary on step 2 -> early stops immediately (2 LLM calls instead of 3).
	sc := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	secretTok := synthOpenAI()
	var scratchPath string

	outcome := RunSubagentLoop(context.Background(), SubagentLoopConfig{
		MaxSteps: 5,
		Scratch:  sc,
		Redactor: redactor.New(),
	}, func(_ context.Context, step int, s *ScratchDir) (SubagentLoopStepResult, error) {
		switch step {
		case 1:
			if err := s.WriteFile("report.md", []byte("Found leaked key: "+secretTok+"\nAll checks done.")); err != nil {
				return SubagentLoopStepResult{}, err
			}
			scratchPath = s.RootDir()
			return SubagentLoopStepResult{AssistantMessage: "Analyzing report", ToolCalls: 1}, nil
		case 2:
			return SubagentLoopStepResult{
				ToolCalls: 1,
				SubmitInput: &SubmitSummaryInput{
					Summary:     "Audit completed; see report.md",
					KeyFindings: []string{"Detected hardcoded credential in report"},
					Evidence:    []EvidenceItem{{File: "report.md", Line: 1, Detail: "Contains token " + secretTok}},
					Metrics:     map[string]any{"files_checked": 1},
					Gaps:        []string{},
					AttachFiles: []string{"report.md"},
				},
			}, nil
		default:
			t.Errorf("unexpected extra LLM call on step %d after submit_summary early-stop!", step)
			return SubagentLoopStepResult{Done: true}, nil
		}
	})

	if !outcome.EarlyStopped || outcome.LLMCalls != 2 {
		t.Fatalf("expected early stop on step 2 (saving extra final-text LLM turn), got early=%v calls=%d", outcome.EarlyStopped, outcome.LLMCalls)
	}
	if outcome.Summary.StopReason != StopReasonSummarySubmitted || outcome.Summary.SummarySource != SummarySourceSubmitted {
		t.Fatalf("unexpected stop/source: %+v", outcome.Summary)
	}
	if len(outcome.Summary.AttachFiles) != 1 {
		t.Fatalf("expected 1 snapshotted attachment before cleanup, got %d", len(outcome.Summary.AttachFiles))
	}
	snap := outcome.Summary.AttachFiles[0]
	if strings.Contains(snap.Content, secretTok) || !strings.Contains(snap.Content, "[REDACTED:") {
		t.Fatalf("attached snapshot was not properly redacted: %q", snap.Content)
	}
	if snap.RedactedCount == 0 || outcome.Summary.RedactedCount < 2 {
		t.Fatalf("expected redaction count >= 2, got snap=%d total=%d", snap.RedactedCount, outcome.Summary.RedactedCount)
	}
	// Verify scratch directory has been completely deleted after subagent exit!
	if scratchPath == "" {
		t.Fatalf("expected scratchPath to be recorded")
	}
	if _, err := os.Stat(scratchPath); !os.IsNotExist(err) {
		t.Fatalf("expected scratch dir %q to be deleted after exit, stat err=%v", scratchPath, err)
	}
}

// TC-GAG-SCRATCH-006: submit_summary strict/truncate bounds + 6 concurrent subagents -> DispatchSubagentOutput <= 16 KiB + telemetry.
func TestSubmitSummaryBoundsAndDispatchOutput(t *testing.T) {
	sc := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = sc.Destroy() }()
	for i := 0; i < 5; i++ {
		body := strings.Repeat("Z", 13*1024) // > 12 KiB single attachment limit
		if err := sc.WriteFile(fmt.Sprintf("att_%d.txt", i), []byte(body)); err != nil {
			t.Fatalf("write att_%d: %v", i, err)
		}
	}

	bigMetrics := make(map[string]any, 400)
	for i := 0; i < 400; i++ {
		bigMetrics[fmt.Sprintf("metric_key_%03d", i)] = strings.Repeat("v", 64)
	}
	overInput := SubmitSummaryInput{
		Summary:     strings.Repeat("S", MaxSummaryBytes+500),
		KeyFindings: make([]string, MaxKeyFindings+4),
		Evidence:    make([]EvidenceItem, MaxEvidenceItems+3),
		Metrics:     bigMetrics,
		Gaps:        make([]string, MaxGaps+3),
		AttachFiles: []string{"att_0.txt", "att_1.txt", "att_2.txt", "att_3.txt", "att_4.txt"},
	}
	for i := range overInput.KeyFindings {
		overInput.KeyFindings[i] = fmt.Sprintf("finding-%d", i)
	}
	for i := range overInput.Evidence {
		overInput.Evidence[i] = EvidenceItem{File: "f.go", Line: i + 1, Detail: "detail"}
	}
	for i := range overInput.Gaps {
		overInput.Gaps[i] = fmt.Sprintf("gap-%d", i)
	}

	// 1. Strict validation mode returns clear *SummaryValidationError listing all violations.
	_, err := SubmitSummary(overInput, SubmitSummaryOptions{
		IsSubagent:   true,
		StrictBounds: true,
		Scratch:      sc,
	})
	var valErr *SummaryValidationError
	if !errors.As(err, &valErr) || len(valErr.Violations) < 7 {
		t.Fatalf("expected SummaryValidationError with >=7 violations, got %v", err)
	}

	// 2. Truncation mode safely enforces every frozen bound and records TruncatedFields.
	truncSum, err := SubmitSummary(overInput, SubmitSummaryOptions{
		IsSubagent:   true,
		StrictBounds: false,
		Scratch:      sc,
	})
	if err != nil {
		t.Fatalf("truncate mode SubmitSummary failed: %v", err)
	}
	if len(truncSum.Summary) > MaxSummaryBytes ||
		len(truncSum.KeyFindings) > MaxKeyFindings ||
		len(truncSum.Evidence) > MaxEvidenceItems ||
		len(truncSum.Gaps) > MaxGaps ||
		len(truncSum.AttachFiles) > MaxAttachFiles {
		t.Fatalf("truncated summary exceeded frozen limits: %+v", truncSum)
	}
	metricsRaw, _ := json.Marshal(truncSum.Metrics)
	if len(metricsRaw) > MaxMetricsBytes {
		t.Fatalf("truncated metrics JSON %d bytes > %d", len(metricsRaw), MaxMetricsBytes)
	}
	for _, a := range truncSum.AttachFiles {
		if len(a.Content) > MaxAttachFileBytes || !a.Truncated {
			t.Fatalf("expected attached file truncated to <= %d bytes, got len=%d trunc=%v", MaxAttachFileBytes, len(a.Content), a.Truncated)
		}
	}
	if len(truncSum.TruncatedFields) < 6 {
		t.Fatalf("expected all 6 oversized fields recorded in TruncatedFields, got %v", truncSum.TruncatedFields)
	}

	// 3. Concurrently aggregate 6 subagent tasks into DispatchSubagentOutput and verify <= 16 KiB cap + telemetry.
	const numTasks = 6
	results := make([]SubagentTaskResult, numTasks)
	var wg sync.WaitGroup
	var active, peak atomic.Int32
	for i := 0; i < numTasks; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cur := active.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			sub, sErr := SubmitSummary(SubmitSummaryInput{
				Summary:     fmt.Sprintf("Subagent %d analysis: %s", idx, strings.Repeat("data ", 900)),
				KeyFindings: []string{fmt.Sprintf("finding-%d", idx)},
			}, SubmitSummaryOptions{IsSubagent: true})
			if sErr != nil {
				t.Errorf("subagent %d submit failed: %v", idx, sErr)
				return
			}
			results[idx] = SubagentTaskResult{
				TaskID:     fmt.Sprintf("task-%d", idx),
				Name:       fmt.Sprintf("worker-%d", idx),
				Status:     spi.SubagentStatusCompleted,
				Summary:    sub,
				Steps:      2,
				ToolCalls:  3,
				DurationMS: 42,
			}
			active.Add(-1)
		}(i)
	}
	wg.Wait()

	out, err := BuildDispatchSubagentOutput(results, DispatchTelemetry{
		PeakConcurrency: int(peak.Load()),
		GoroutineCount:  runtime.NumGoroutine(),
		ProcessCount:    1,
		PrefixReused:    true,
		CacheHitPct:     91.5,
		PID:             os.Getpid(),
	}, redactor.New())
	if err != nil {
		t.Fatalf("BuildDispatchSubagentOutput failed: %v", err)
	}
	if len(out.AggregatedSummary) > MaxAggregatedSummaryBytes || !out.AggregatedTruncated {
		t.Fatalf("expected aggregated_summary <= %d bytes and truncated=true, got len=%d trunc=%v",
			MaxAggregatedSummaryBytes, len(out.AggregatedSummary), out.AggregatedTruncated)
	}
	if out.PeakConcurrency < 1 || out.GoroutineCount < 1 || out.ProcessCount != 1 || !out.PrefixReused || out.CacheHitPct != 91.5 || out.PID <= 0 {
		t.Fatalf("missing dispatch telemetry fields: %+v", out)
	}
	if out.TotalTasks != 6 || out.SucceededTasks != 6 || out.FailedTasks != 0 {
		t.Fatalf("unexpected task counters: %+v", out)
	}
	rawOut, err := json.Marshal(out)
	if err != nil || strings.Contains(string(rawOut), ":null") {
		t.Fatalf("DispatchSubagentOutput JSON invalid or contains null: err=%v json=%s", err, string(rawOut))
	}
}

// TC-GAG-SCRATCH-007: Parent lazy turn scratch creation (0 dirs if unused) + race-free concurrent cleanup.
func TestParentLazyTurnScratchAndRaceFreeCleanup(t *testing.T) {
	base := t.TempDir()
	mgr := NewTurnScratchManager(base)

	// Turn 1: Ordinary QA turn never writes scratch -> 0 dirs created!
	turn1 := mgr.BeginTurn("turn-qa-1", false)
	files, err := turn1.ListFiles()
	if err != nil || len(files) != 0 {
		t.Fatalf("lazy list should return empty without creating dir: files=%v err=%v", files, err)
	}
	if turn1.Created() || turn1.RootDir() != "" || mgr.CreatedDirCount() != 0 {
		t.Fatalf("unused parent turn must create 0 directories on disk")
	}
	if err := mgr.EndTurn("turn-qa-1"); err != nil {
		t.Fatalf("EndTurn turn-qa-1: %v", err)
	}

	// Turn 2: Local analysis turn writes on demand -> creates 0700 dir, 100% removed on EndTurn.
	turn2 := mgr.BeginTurn("turn-analyze-2", false)
	if err := turn2.WriteFile("calc.txt", []byte("42")); err != nil {
		t.Fatalf("turn2 write: %v", err)
	}
	t2Dir := turn2.RootDir()
	if !turn2.Created() || mgr.CreatedDirCount() != 1 {
		t.Fatalf("expected exactly 1 dir created on first write, count=%d", mgr.CreatedDirCount())
	}
	if info, err := os.Stat(t2Dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 turn dir, err=%v info=%v", err, info)
	}
	if err := mgr.EndTurn("turn-analyze-2"); err != nil {
		t.Fatalf("EndTurn turn-analyze-2: %v", err)
	}
	if _, err := os.Stat(t2Dir); !os.IsNotExist(err) {
		t.Fatalf("turn2 dir %q was not cleaned up", t2Dir)
	}

	// Concurrent turns + concurrent subagent scratch dirs with cancellation under -race.
	var wg sync.WaitGroup
	var mu sync.Mutex
	seenPaths := make(map[string]struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			turnID := fmt.Sprintf("conc-turn-%d", id)
			tsc := mgr.BeginTurn(turnID, false)
			subSC := NewScratchDir(ScratchConfig{BaseDir: base, Prefix: fmt.Sprintf("sub-%d-", id)})
			defer func() {
				_ = mgr.EndTurn(turnID)
				_ = subSC.Cleanup()
			}()
			if err := tsc.WriteFile("p.txt", []byte("parent")); err != nil {
				t.Errorf("turn %d write: %v", id, err)
				return
			}
			if err := subSC.WriteFile("s.txt", []byte("sub")); err != nil {
				t.Errorf("sub %d write: %v", id, err)
				return
			}
			mu.Lock()
			if _, dup := seenPaths[tsc.RootDir()]; dup {
				t.Errorf("duplicate turn scratch path %s", tsc.RootDir())
			}
			if _, dup := seenPaths[subSC.RootDir()]; dup {
				t.Errorf("duplicate subagent scratch path %s", subSC.RootDir())
			}
			seenPaths[tsc.RootDir()] = struct{}{}
			seenPaths[subSC.RootDir()] = struct{}{}
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	// Verify 0 residual directories remain in base!
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatalf("readdir base: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 residual scratch dirs after cleanup, found %d: %v", len(entries), entries)
	}
}

// TC-GAG-SCRATCH-008: PyVM 32 MiB OOM bomb interception, RE2 linear-time anti-ReDoS, repo hard caps, all-field secret redaction, and read-only sync_repo denial.
func TestPythonVMMemoryBombReDoSGuardAllFieldSecretAndNoParentMutation(t *testing.T) {
	// 1. OOM bombs intercepted BEFORE allocation (and uncatchable by Python try/except!).
	bombs := []struct {
		name string
		code string
	}{
		{
			name: "1GiB_string_repeat_with_try_except",
			code: "try:\n    s = 'A' * (1 << 30)\nexcept Exception:\n    pass\n",
		},
		{
			name: "100MiB_string_repeat",
			code: "s = 'x' * 100_000_000\n",
		},
		{
			name: "10M_list_repeat",
			code: "xs = [0] * 10_000_000\n",
		},
		{
			name: "exponential_list_doubling",
			code: "x = [1, 2, 3, 4]\nfor i in range(30):\n    x = x + x\n",
		},
		{
			name: "cumulative_32MiB_heap_exhaustion",
			code: "chunk = 'B' * (1024 * 1024)\nacc = []\nfor i in range(40):\n    acc.append(chunk + str(i))\n",
		},
	}
	for _, tc := range bombs {
		t.Run(tc.name, func(t *testing.T) {
			vm := NewPyVM(VMConfig{})
			res, err := vm.Run(context.Background(), tc.code)
			if !errors.Is(err, ErrVMMemoryLimitExceeded) || !errors.Is(err, ErrMemoryLimitExceeded) {
				t.Fatalf("%s: expected ErrVMMemoryLimitExceeded, got err=%v res=%+v", tc.name, err, res)
			}
			if ClassifyErrorCode(err) != "VM_MEMORY_LIMIT" {
				t.Fatalf("%s: expected VM_MEMORY_LIMIT, got %s", tc.name, ClassifyErrorCode(err))
			}
		})
	}

	// 2. RE2 linear-time ReDoS immunity + pattern/input limits.
	vmRE := NewPyVM(VMConfig{MaxRegexLen: 256, MaxRegexInput: 4096})
	start := time.Now()
	reRes, err := vmRE.Run(context.Background(), `
import re
evil = "a" * 50 + "!"
m = re.search(r"^(a+)+$", evil)
print("none" if m is None else "matched")
`)
	if err != nil || strings.TrimSpace(reRes.Stdout) != "none" {
		t.Fatalf("RE2 ReDoS test failed: err=%v res=%+v", err, reRes)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("RE2 took too long (%v), suspected backtracking", elapsed)
	}
	if _, err := vmRE.Run(context.Background(), "import re\nre.search('a' * 300, 'a')\n"); !errors.Is(err, ErrRegexLimitExceeded) {
		t.Fatalf("expected ErrRegexLimitExceeded for huge pattern, got %v", err)
	}
	if _, err := vmRE.Run(context.Background(), "import re\nre.search('a', 'a' * 5000)\n"); !errors.Is(err, ErrRegexLimitExceeded) {
		t.Fatalf("expected ErrRegexLimitExceeded for huge input, got %v", err)
	}

	// 3. Repo read-only scan hard caps (max files & max bytes) + path/symlink guards.
	vfsMany := make(map[string]string, 25)
	for i := 0; i < 25; i++ {
		vfsMany[fmt.Sprintf("f_%02d.txt", i)] = strings.Repeat("r", 100)
	}
	vmRepoFiles := NewPyVM(VMConfig{RepoVFS: vfsMany, RepoMaxScanFiles: 10})
	if _, err := vmRepoFiles.Run(context.Background(), "import repo\nrepo.list()\n"); !errors.Is(err, ErrRepoScanLimitExceeded) {
		t.Fatalf("expected ErrRepoScanLimitExceeded on max files, got %v", err)
	}
	vmRepoBytes := NewPyVM(VMConfig{RepoVFS: vfsMany, RepoMaxScanFiles: 100, RepoMaxScanBytes: 250})
	if _, err := vmRepoBytes.Run(context.Background(), "import repo\nrepo.search('r')\n"); !errors.Is(err, ErrRepoScanLimitExceeded) {
		t.Fatalf("expected ErrRepoScanLimitExceeded on max bytes, got %v", err)
	}
	// Real filesystem repo traversal & symlink escape guard.
	repoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDir, "ok.go"), []byte("package ok\n"), 0o600)
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	_ = os.Symlink(outside, filepath.Join(repoDir, "sym.go"))
	vmRepoFS := NewPyVM(VMConfig{RepoRoot: repoDir})
	if _, err := vmRepoFS.Run(context.Background(), "import repo\nrepo.read('../escape')\n"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for repo traversal, got %v", err)
	}
	if _, err := vmRepoFS.Run(context.Background(), "import repo\nrepo.read('sym.go')\n"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for repo symlink, got %v", err)
	}

	// 4. All-field FUN-143 secret redaction in submit_summary.
	sc := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = sc.Destroy() }()
	sOpenAI := synthOpenAI()
	sGitHub := synthGitHub()
	sGitLab := synthGitLab()
	sAWS := synthAWS()
	sSlack := synthSlack()
	sPEM := synthPEM()
	sURL := synthAuthURL()
	if err := sc.WriteFile("diag.log", []byte("attached secret="+sPEM+"\nslack="+sSlack)); err != nil {
		t.Fatalf("write diag.log: %v", err)
	}

	redSum, err := SubmitSummary(SubmitSummaryInput{
		Summary:     "Found OpenAI key " + sOpenAI,
		KeyFindings: []string{"GitHub token exposed: " + sGitHub},
		Evidence: []EvidenceItem{{
			File:   "cfg.go",
			Symbol: "LoadKey",
			Line:   12,
			Detail: "AWS key " + sAWS,
			URL:    sURL,
		}},
		Metrics: map[string]any{
			"nested": map[string]any{
				"gitlab": sGitLab,
				"list":   []any{sOpenAI},
			},
			"tags": []string{"ok", sGitHub},
		},
		Gaps:        []string{"Rotate slack token " + sSlack},
		AttachFiles: []string{"diag.log"},
	}, SubmitSummaryOptions{
		IsSubagent: true,
		Scratch:    sc,
		Redactor:   redactor.New(),
	})
	if err != nil {
		t.Fatalf("SubmitSummary all-field redaction failed: %v", err)
	}
	rawJSON, err := json.Marshal(redSum)
	if err != nil {
		t.Fatalf("marshal redSum: %v", err)
	}
	jsonStr := string(rawJSON)
	for _, rawSecret := range []string{sOpenAI, sGitHub, sGitLab, sAWS, sSlack, "Sup3rSec" + "retPass99", "MIIEowIBAAK" + "CAQEAtest01"} {
		if strings.Contains(jsonStr, rawSecret) {
			t.Fatalf("secret leaked in SubmittedSummary JSON: %s", jsonStr)
		}
	}
	if redSum.RedactedCount < 8 || !strings.Contains(jsonStr, "[REDACTED:") {
		t.Fatalf("expected >=8 redactions across all fields, got count=%d json=%s", redSum.RedactedCount, jsonStr)
	}

	// 5. Read-only subagent cannot mutate parent repo state via sync_repo.
	if err := CheckReadOnlyToolPermission(true, "sync_repo"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for read-only sync_repo, got %v", err)
	}
	if err := CheckReadOnlyToolPermission(true, "git_checkout"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for read-only git_checkout, got %v", err)
	}
	if err := CheckReadOnlyToolPermission(true, "workspace_exec"); err != nil {
		t.Fatalf("workspace_exec should be allowed in read-only subagent, got %v", err)
	}
	if err := CheckReadOnlyToolPermission(false, "sync_repo"); err != nil {
		t.Fatalf("sync_repo should be allowed when not read-only, got %v", err)
	}
}

// TC-GAG-SCRATCH-009: Frozen default constants, 8 MiB RPC line cap, synthesized fallback, Diff/patch_artifact_id linkage, and RetainScratchOnDormant.
func TestSynthesizedFallbackSummaryBudgetsDiffLinkageAndDormantRetain(t *testing.T) {
	// 1. Frozen 5 runtime hard constants & batch limit & 8 MiB RPC line cap.
	if DefaultMaxTasks != 8 ||
		DefaultMaxSteps != 12 ||
		DefaultMaxToolCalls != 32 ||
		DefaultSubagentTimeout != 90*time.Second ||
		DefaultRPCMaxLineBytes != 8*1024*1024 {
		t.Fatalf("frozen runtime guardrail constants mismatch")
	}
	if err := ValidateDispatchBatchCount(8); err != nil {
		t.Fatalf("batch size 8 should be valid: %v", err)
	}
	if err := ValidateDispatchBatchCount(9); !errors.Is(err, ErrBatchLimitExceeded) {
		t.Fatalf("batch size 9 should fail with ErrBatchLimitExceeded, got %v", err)
	}
	if err := ValidateDispatchBatchCount(0); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("batch size 0 should fail with ErrInvalidArgument, got %v", err)
	}
	// RPC 8 MiB single-line fail-closed guard.
	if err := ValidateRPCLine(make([]byte, DefaultRPCMaxLineBytes)); err != nil {
		t.Fatalf("exact 8 MiB RPC line should pass: %v", err)
	}
	if err := ValidateRPCLine(make([]byte, DefaultRPCMaxLineBytes+1)); !errors.Is(err, ErrRPCLineTooLarge) {
		t.Fatalf("8 MiB + 1 RPC line should fail closed: %v", err)
	}
	rSmall := bufio.NewReader(strings.NewReader("{\"ok\":true}\n" + strings.Repeat("x", 100) + "\n"))
	line1, err := ReadBoundedRPCLine(rSmall, 64)
	if err != nil || string(line1) != `{"ok":true}` {
		t.Fatalf("expected valid first RPC line, got %q err=%v", string(line1), err)
	}
	if _, err := ReadBoundedRPCLine(rSmall, 64); !errors.Is(err, ErrRPCLineTooLarge) {
		t.Fatalf("expected ErrRPCLineTooLarge on oversized framed line, got %v", err)
	}

	// 2. Synthesized fallback summary across max_steps, max_tool_calls, timeout, cancelled + Diff linkage.
	isolatedDiff := &spi.WorkspaceDiff{
		BaseTreeHash:  "sha256:base001",
		HeadTreeHash:  "sha256:head002",
		BaseCommitSHA: "abcdef123456",
		Added:         []string{"pkg/new.go"},
		Modified:      []string{"pkg/existing.go"},
		Files: []spi.DiffFile{
			{Path: "pkg/new.go", FileKind: spi.DiffFileAdded, Insertions: 42},
			{Path: "pkg/existing.go", FileKind: spi.DiffFileModified, Insertions: 5, Deletions: 2},
		},
	}

	// 2a. MaxSteps termination without submit_summary.
	secretInObs := synthGitLab()
	outSteps := RunSubagentLoop(context.Background(), SubagentLoopConfig{
		MaxSteps: 2,
		Scratch:  NewScratchDir(ScratchConfig{BaseDir: t.TempDir()}),
		Diff:     isolatedDiff,
		PatchID:  "art-patch-001",
	}, func(_ context.Context, step int, _ *ScratchDir) (SubagentLoopStepResult, error) {
		return SubagentLoopStepResult{
			AssistantMessage: fmt.Sprintf("step %d partial finding", step),
			ToolCalls:        1,
			Observations: []ToolObservation{
				{ToolName: "workspace_exec", File: "pkg/existing.go", Detail: "observed " + secretInObs},
			},
		}, nil
	})
	if outSteps.EarlyStopped || outSteps.Summary.SummarySource != SummarySourceSynthesized || outSteps.Summary.TerminationReason != StopReasonMaxSteps {
		t.Fatalf("expected synthesized max_steps fallback, got %+v", outSteps)
	}
	if outSteps.Summary.WorkspaceDiffSummary == nil || outSteps.Summary.PatchArtifactID != "art-patch-001" {
		t.Fatalf("expected isolated diff & patch_artifact_id linkage, got %+v", outSteps.Summary)
	}
	if outSteps.Summary.WorkspaceDiffSummary.ChangedFilesCount != 2 || outSteps.Summary.WorkspaceDiffSummary.TotalInsertions != 47 || outSteps.Summary.WorkspaceDiffSummary.TotalDeletions != 2 {
		t.Fatalf("unexpected diff summary counts: %+v", outSteps.Summary.WorkspaceDiffSummary)
	}
	// Verify zero null fields and redacted observations in synthesized JSON.
	synthRaw, err := json.Marshal(outSteps.Summary)
	if err != nil {
		t.Fatalf("marshal synthesized summary: %v", err)
	}
	if strings.Contains(string(synthRaw), ":null") {
		t.Fatalf("synthesized summary JSON contained null: %s", string(synthRaw))
	}
	if strings.Contains(string(synthRaw), secretInObs) {
		t.Fatalf("synthesized summary leaked secret from observation")
	}

	// 2b. MaxToolCalls termination.
	outTools := RunSubagentLoop(context.Background(), SubagentLoopConfig{
		MaxSteps:     5,
		MaxToolCalls: 2,
		Scratch:      NewScratchDir(ScratchConfig{BaseDir: t.TempDir()}),
	}, func(_ context.Context, _ int, _ *ScratchDir) (SubagentLoopStepResult, error) {
		return SubagentLoopStepResult{ToolCalls: 3}, nil
	})
	if outTools.Summary.SummarySource != SummarySourceSynthesized || outTools.Summary.TerminationReason != StopReasonMaxToolCalls {
		t.Fatalf("expected max_tool_calls fallback, got %+v", outTools.Summary)
	}

	// 2c. Cancelled context termination.
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	outCancel := RunSubagentLoop(cCtx, SubagentLoopConfig{
		MaxSteps: 3,
		Scratch:  NewScratchDir(ScratchConfig{BaseDir: t.TempDir()}),
	}, func(_ context.Context, _ int, _ *ScratchDir) (SubagentLoopStepResult, error) {
		return SubagentLoopStepResult{}, nil
	})
	if outCancel.Summary.SummarySource != SummarySourceSynthesized || outCancel.Summary.TerminationReason != StopReasonCancelled {
		t.Fatalf("expected cancelled fallback, got %+v", outCancel.Summary)
	}

	// 2d. Timeout error termination.
	outTimeout := RunSubagentLoop(context.Background(), SubagentLoopConfig{
		MaxSteps: 3,
		Scratch:  NewScratchDir(ScratchConfig{BaseDir: t.TempDir()}),
	}, func(_ context.Context, _ int, _ *ScratchDir) (SubagentLoopStepResult, error) {
		return SubagentLoopStepResult{}, context.DeadlineExceeded
	})
	if outTimeout.Summary.SummarySource != SummarySourceSynthesized || outTimeout.Summary.TerminationReason != StopReasonTimeout {
		t.Fatalf("expected timeout fallback, got %+v", outTimeout.Summary)
	}

	// 3. RetainScratchOnDormant=true preserves scratch across dormancy & cleans 100% on Evict/Destroy!
	dormantSC := NewScratchDir(ScratchConfig{
		BaseDir:                t.TempDir(),
		RetainScratchOnDormant: true,
		DormantTTL:             5 * time.Minute,
	})
	if err := dormantSC.WriteFile("checkpoint.txt", []byte("phase-1")); err != nil {
		t.Fatalf("dormant write: %v", err)
	}
	retainedDir := dormantSC.RootDir()
	if err := dormantSC.MarkDormant(); err != nil {
		t.Fatalf("MarkDormant: %v", err)
	}
	// Cleanup during dormancy MUST keep the directory intact when RetainScratchOnDormant=true.
	if err := dormantSC.Cleanup(); err != nil {
		t.Fatalf("Cleanup while dormant: %v", err)
	}
	if _, err := os.Stat(retainedDir); err != nil {
		t.Fatalf("expected dormant scratch dir to remain retained, stat err=%v", err)
	}
	if st := dormantSC.Stats(); !st.Dormant || !st.RetainScratchOnDormant || st.FileCount != 1 {
		t.Fatalf("unexpected dormant stats: %+v", st)
	}
	// Resume reuses existing file cleanly.
	if err := dormantSC.Resume(); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if err := dormantSC.AppendFile("checkpoint.txt", []byte("-phase-2")); err != nil {
		t.Fatalf("append after resume: %v", err)
	}
	gotData, err := dormantSC.ReadFile("checkpoint.txt")
	if err != nil || string(gotData) != "phase-1-phase-2" {
		t.Fatalf("expected preserved scratch content after resume, got %q err=%v", string(gotData), err)
	}
	// Final Evict/Destroy removes directory 100% and marks closed.
	if err := dormantSC.Evict(); err != nil {
		t.Fatalf("Evict: %v", err)
	}
	if _, err := os.Stat(retainedDir); !os.IsNotExist(err) {
		t.Fatalf("expected scratch dir deleted after Evict, stat err=%v", err)
	}
	if err := dormantSC.WriteFile("after.txt", []byte("no")); !errors.Is(err, ErrScratchClosed) {
		t.Fatalf("expected ErrScratchClosed after Evict, got %v", err)
	}

	// Verify RetainScratchOnDormant=false removes directory immediately on MarkDormant.
	ephemeralSC := NewScratchDir(ScratchConfig{BaseDir: t.TempDir(), RetainScratchOnDormant: false})
	if err := ephemeralSC.WriteFile("tmp.txt", []byte("gone")); err != nil {
		t.Fatalf("ephemeral write: %v", err)
	}
	ephDir := ephemeralSC.RootDir()
	if err := ephemeralSC.MarkDormant(); err != nil {
		t.Fatalf("ephemeral MarkDormant: %v", err)
	}
	if _, err := os.Stat(ephDir); !os.IsNotExist(err) {
		t.Fatalf("expected ephemeral scratch deleted on MarkDormant, stat err=%v", err)
	}
}

// TestPyVMLanguageAndStdlibEdgeCoverage exercises remaining VM operators, methods, and error branches.
func TestPyVMLanguageAndStdlibEdgeCoverage(t *testing.T) {
	sc := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = sc.Destroy() }()

	vm := NewPyVM(VMConfig{Scratch: sc})
	res, err := vm.Run(context.Background(), `
import json, math

# Operators: arithmetic, floor div, mod, pow, bitwise, unary, tuple concat, dict/list methods
a = 17 // 5
b = -7 // 2
c = -7 % 2
d = 2 ** 5
e = (1 << 4) | (3 & 6) ^ 1
f = (e >> 1) + (+3) - (-2)
fl = 7.5 / 2.5 + 7.5 // 2.0 + 7.5 % 2.0 + 2.0 ** 3.0
tup = (1, 2) + (3,)
lst = [3, 1, 2]
lst.extend([4])
lst.sort()
lst.reverse()
popped = lst.pop(1)
lst_cp = lst.copy()
lst_cp[0] = 99
s = "  Hello, World!  "
s_ops = [s.strip(), s.lstrip(), s.rstrip(), s.lower(), s.upper(), s.startswith("  H"), s.endswith("  "), s.replace("World", "Go", 1), s.find("World"), s.count("l")]
d1 = dict([("x", 1)], y=2)
d1.update({"z": 3})
sd = d1.setdefault("w", 4)
pv = d1.pop("y")
dk = list(d1.keys())
dv = list(d1.values())
di = list(d1.items())
del d1["z"]
del popped

# Tuple unpacking, enumerate, zip, range with negative step, dict/list equality
p, q = 10, 20
enum_list = enumerate(["a", "b"], 1)
zipped = zip([1, 2], ["x", "y"])
neg_range = range(5, 0, -2)
eq_ok = ([1, 2] == [1, 2]) and ((1, 2) == (1, 2)) and ({"a": 1} == {"a": 1}) and ({1, 2} == {2, 1}) and (1 == True) and (1 == 1.0)
in_ok = ("el" in "hello") and (2 in [1, 2]) and (1 in (1, 2)) and ("x" in d1) and (1 in {1, 2}) and (9 not in [1, 2])
math_extra = math.sin(0) + math.cos(0) + math.log(math.e) + math.log10(100)
pass

# Dict & set comprehensions + nested loops
dc = {i: i * 10 for i in range(3)}
sc_set = {i for i in range(3)}
print(json.dumps({"a": a, "b": b, "c": c, "d": d, "e": e, "f": f, "fl": fl, "tup": tup, "sd": sd, "pv": pv, "eq_ok": eq_ok, "in_ok": in_ok, "neg_range": neg_range, "math_extra": round(math_extra, 2), "dc_len": len(dc), "sc_len": len(sc_set)}))
`)
	if err != nil {
		t.Fatalf("edge coverage script failed: %v\nstderr=%s", err, res.Stderr)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(res.Stdout), &got); err != nil {
		t.Fatalf("unmarshal: %v (stdout=%s)", err, res.Stdout)
	}
	if got["a"] != float64(3) || got["b"] != float64(-4) || got["c"] != float64(1) || got["d"] != float64(32) {
		t.Fatalf("unexpected arithmetic results: %+v", got)
	}
	if got["eq_ok"] != true || got["in_ok"] != true || got["sd"] != float64(4) || got["pv"] != float64(2) {
		t.Fatalf("unexpected container/eq results: %+v", got)
	}

	// Forbidden module import MUST be blocked (zero os/subprocess/socket access).
	for _, forbidden := range []string{"import os", "import subprocess", "import socket", "from os import system"} {
		if _, err := vm.Run(context.Background(), forbidden+"\n"); err == nil {
			t.Fatalf("expected forbidden import %q to fail", forbidden)
		}
	}

	// Verify syntax/runtime error handling and raise statement.
	if _, err := vm.Run(context.Background(), "raise 'boom'\n"); err == nil {
		t.Fatalf("expected raise error")
	}
	if _, err := vm.Run(context.Background(), "x = 'unterminated\n"); err == nil {
		t.Fatalf("expected syntax error for unterminated string")
	}

	// Verify TurnScratchManager DestroyAll cleans even dormant retained dirs.
	mgr := NewTurnScratchManager(t.TempDir())
	tDorm := mgr.BeginTurn("dormant-turn", true)
	_ = tDorm.WriteFile("keep.txt", []byte("kept"))
	dPath := tDorm.RootDir()
	_ = tDorm.MarkDormant()
	_ = mgr.EndTurn("dormant-turn")
	if _, err := os.Stat(dPath); err != nil {
		t.Fatalf("expected dormant turn dir retained after EndTurn: %v", err)
	}
	if err := mgr.DestroyAll(); err != nil {
		t.Fatalf("DestroyAll: %v", err)
	}
	if _, err := os.Stat(dPath); !os.IsNotExist(err) {
		t.Fatalf("expected DestroyAll to remove dormant dir")
	}
}

// TestCoverageConstantsScratchWorkspaceAndSummary covers edge branches in constants,
// ScratchDir, WorkspaceExecTool, SPISandboxRunner, and summary/dispatch helpers.
func TestCoverageConstantsScratchWorkspaceAndSummary(t *testing.T) {
	// 1. TruncateUTF8 & ReadBoundedRPCLine & ValidateSafeText edges.
	if s, trunc := TruncateUTF8("hello", -1); s != "" || !trunc {
		t.Fatalf("TruncateUTF8 negative: %q %v", s, trunc)
	}
	if s, trunc := TruncateUTF8("hello", 0); s != "" || !trunc {
		t.Fatalf("TruncateUTF8 zero: %q %v", s, trunc)
	}
	// Multi-byte UTF-8 boundary: "你好世界" (each rune is 3 bytes).
	if s, trunc := TruncateUTF8("你好世界", 4); s != "你" || !trunc {
		t.Fatalf("TruncateUTF8 utf8 boundary: %q %v", s, trunc)
	}
	// C1 control character (U+0085) rejected by ValidateSafeText.
	if err := ValidateSafeText([]byte("abc\u0085def")); !errors.Is(err, ErrUnsafeText) {
		t.Fatalf("expected ErrUnsafeText for C1 control, got %v", err)
	}
	if err := ValidateSafeText(nil); err != nil {
		t.Fatalf("empty data should be safe: %v", err)
	}
	// ReadBoundedRPCLine: multi-chunk line (>4096 bytes) + EOF without trailing newline + default maxLineBytes + oversized line spanning multiple bufio chunks.
	longOK := strings.Repeat("a", 5000)
	r := bufio.NewReaderSize(strings.NewReader(longOK+"\nno_newline_eof"), 64)
	got1, err := ReadBoundedRPCLine(r, 0)
	if err != nil || string(got1) != longOK {
		t.Fatalf("ReadBoundedRPCLine long line failed: len=%d err=%v", len(got1), err)
	}
	got2, err := ReadBoundedRPCLine(r, 1024)
	if err != nil || string(got2) != "no_newline_eof" {
		t.Fatalf("ReadBoundedRPCLine EOF line failed: %q err=%v", string(got2), err)
	}
	rBig := bufio.NewReaderSize(strings.NewReader(strings.Repeat("z", 500)+"\nnext\n"), 32)
	if _, err := ReadBoundedRPCLine(rBig, 64); !errors.Is(err, ErrRPCLineTooLarge) {
		t.Fatalf("expected ErrRPCLineTooLarge for multi-chunk oversized line, got %v", err)
	}
	gotNext, err := ReadBoundedRPCLine(rBig, 64)
	if err != nil || string(gotNext) != "next" {
		t.Fatalf("expected stream resynced to 'next', got %q err=%v", string(gotNext), err)
	}

	// 2. ScratchDir edge cases.
	sc := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	if sc.Exists("nope.txt") {
		t.Fatalf("Exists on uncreated scratch should be false")
	}
	if _, err := sc.ReadFile("nope.txt"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("ReadFile on uncreated scratch should return ErrNotFound, got %v", err)
	}
	if err := sc.WriteFile("sub/file.txt", []byte("hi")); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := sc.ReadFile("sub"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("ReadFile on directory should return ErrInvalidPath, got %v", err)
	}
	if err := sc.WriteFile("sub", []byte("x")); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("WriteFile over directory should return ErrInvalidPath, got %v", err)
	}
	if err := sc.WriteFile("sub/file.txt/child.txt", []byte("x")); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("WriteFile with file-as-parent-dir should return ErrInvalidPath, got %v", err)
	}
	if !sc.Exists("sub/file.txt") || sc.Exists("sub") || sc.Exists("../bad") {
		t.Fatalf("unexpected Exists results")
	}
	// SnapshotAttachments edge cases: duplicates, empty, nil redactor, missing file.
	snaps, trunc, err := sc.SnapshotAttachments(nil, 0, 0, false, nil)
	if err != nil || trunc || len(snaps) != 0 {
		t.Fatalf("empty SnapshotAttachments failed: %v %v %v", snaps, trunc, err)
	}
	snaps, _, err = sc.SnapshotAttachments([]string{"sub/file.txt", "sub/file.txt"}, 0, 0, false, nil)
	if err != nil || len(snaps) != 1 {
		t.Fatalf("dedup SnapshotAttachments failed: len=%d err=%v", len(snaps), err)
	}
	if _, _, err := sc.SnapshotAttachments([]string{"missing.txt"}, 0, 0, false, nil); err == nil {
		t.Fatalf("expected error for missing attachment")
	}
	if err := sc.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := sc.EnsureDir(); !errors.Is(err, ErrScratchClosed) {
		t.Fatalf("EnsureDir after Destroy should fail with ErrScratchClosed, got %v", err)
	}
	if err := sc.Resume(); !errors.Is(err, ErrScratchClosed) {
		t.Fatalf("Resume after Destroy should fail with ErrScratchClosed, got %v", err)
	}
	if _, err := sc.ReadFile("sub/file.txt"); !errors.Is(err, ErrScratchClosed) {
		t.Fatalf("ReadFile after Destroy should fail with ErrScratchClosed, got %v", err)
	}
	if _, err := sc.ListFiles(); !errors.Is(err, ErrScratchClosed) {
		t.Fatalf("ListFiles after Destroy should fail with ErrScratchClosed, got %v", err)
	}
	if err := sc.MarkDormant(); err != nil {
		t.Fatalf("MarkDormant on closed scratch should be no-op, got %v", err)
	}

	// 3. WorkspaceExecTool + SPISandboxRunner + ClassifyErrorCode + telemetry security block edges.
	var nilRunner *SPISandboxRunner
	if nilRunner.Name() != "sandbox" || nilRunner.Available(context.Background()) {
		t.Fatalf("nil SPISandboxRunner methods unexpected")
	}
	if _, err := nilRunner.RunScript(context.Background(), SandboxExecRequest{}); !errors.Is(err, ErrSandboxUnavailable) {
		t.Fatalf("nil SPISandboxRunner.RunScript should return ErrSandboxUnavailable, got %v", err)
	}
	errBackend := &mockSPIBackend{available: true, execErr: errors.New("container crash")}
	errRunner := &SPISandboxRunner{Backend: errBackend}
	if errRunner.Name() != "sandbox" {
		t.Fatalf("default SPISandboxRunner Name should be sandbox")
	}
	if _, err := errRunner.RunScript(context.Background(), SandboxExecRequest{ScriptPath: "a.py"}); err == nil {
		t.Fatalf("expected backend exec error")
	}

	reg := telemetry.NewRegistry()
	metrics, _ := telemetry.NewStandardMetrics(reg)
	sc2 := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = sc2.Destroy() }()
	tool := NewWorkspaceExecTool(WorkspaceExecConfig{Scratch: sc2, Metrics: metrics})
	if _, err := tool.Execute(nil, WorkspaceExecRequest{Action: "bogus"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for unknown action, got %v", err)
	}
	// Security block triggers telemetry SecurityBlocksTotal.
	if _, err := tool.Execute(context.Background(), WorkspaceExecRequest{Action: ActionWrite, Path: ".env", Content: "x=1"}); !errors.Is(err, ErrReservedFilename) {
		t.Fatalf("expected ErrReservedFilename")
	}
	if _, err := tool.Execute(context.Background(), WorkspaceExecRequest{Action: ActionRun, Path: "../bad.py"}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for run")
	}
	// ClassifyErrorCode full matrix.
	codeCases := map[error]string{
		nil:                      "",
		ErrSymlinkEscape:         "SYMLINK_ESCAPE",
		ErrReservedFilename:      "RESERVED_FILENAME",
		ErrInvalidPath:           "INVALID_PATH",
		ErrUnsafeText:            "UNSAFE_TEXT",
		ErrScratchFileLimit:      "QUOTA_FILES_EXCEEDED",
		ErrScratchFileTooLarge:   "QUOTA_FILE_SIZE_EXCEEDED",
		ErrScratchQuotaExceeded:  "QUOTA_TOTAL_BYTES_EXCEEDED",
		ErrStepLimitExceeded:     "VM_STEP_LIMIT",
		ErrStackDepthExceeded:    "VM_STACK_DEPTH",
		ErrTimeoutExceeded:       "VM_TIMEOUT",
		ErrMemoryLimitExceeded:   "VM_MEMORY_LIMIT",
		ErrRepoScanLimitExceeded: "REPO_SCAN_LIMIT",
		ErrRegexLimitExceeded:    "REGEX_LIMIT",
		ErrPermissionDenied:      "PERMISSION_DENIED",
		ErrRPCLineTooLarge:       "RPC_LINE_TOO_LARGE",
		ErrSandboxUnavailable:    "SANDBOX_UNAVAILABLE",
		errors.New("other"):      "EXEC_ERROR",
	}
	for e, want := range codeCases {
		if got := ClassifyErrorCode(e); got != want {
			t.Errorf("ClassifyErrorCode(%v) = %q, want %q", e, got, want)
		}
	}

	// 4. Summary & Dispatch edges.
	if BuildWorkspaceDiffSummary(nil, "p1") != nil {
		t.Fatalf("nil diff should yield nil summary")
	}
	if BuildWorkspaceDiffSummary(&spi.WorkspaceDiff{}, "p1") != nil {
		t.Fatalf("empty diff should yield nil summary")
	}
	filesOnly := BuildWorkspaceDiffSummary(&spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "a.go", Insertions: 3, Deletions: 1}},
	}, "p2")
	if filesOnly == nil || filesOnly.ChangedFilesCount != 1 {
		t.Fatalf("files-only diff failed: %+v", filesOnly)
	}
	// Oversized individual finding / evidence detail / gap (>1024 B) triggers appendUnique.
	longItem := strings.Repeat("q", 1200)
	truncItemSum, err := SubmitSummary(SubmitSummaryInput{
		Summary:     "ok",
		KeyFindings: []string{longItem, longItem},
		Evidence:    []EvidenceItem{{Detail: longItem}, {Detail: longItem}},
		Gaps:        []string{longItem, longItem},
	}, SubmitSummaryOptions{IsSubagent: true})
	if err != nil || len(truncItemSum.TruncatedFields) != 3 {
		t.Fatalf("expected 3 deduplicated truncated fields, got %v err=%v", truncItemSum.TruncatedFields, err)
	}
	// Strict mode validation error formatting + missing scratch attachment error.
	if _, err := SubmitSummary(SubmitSummaryInput{AttachFiles: []string{"a.txt"}}, SubmitSummaryOptions{IsSubagent: true}); err == nil {
		t.Fatalf("expected error for attach_files without scratch")
	}
	errStrict := ValidateSubmitSummaryInput(SubmitSummaryInput{
		Summary:     strings.Repeat("x", MaxSummaryBytes+1),
		Metrics:     map[string]any{"bad": func() {}},
		AttachFiles: []string{"missing.txt"},
	}, sc2)
	if errStrict == nil || !strings.Contains(errStrict.Error(), "submit_summary validation failed") {
		t.Fatalf("expected formatted SummaryValidationError, got %v", errStrict)
	}
	// RunSubagentLoop: strict SubmitSummary validation failure followed by Done=true -> synthesized fallback; and runtime error.
	scLoop := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	outFailSubmit := RunSubagentLoop(nil, SubagentLoopConfig{
		MaxSteps:     3,
		StrictBounds: true,
		Scratch:      scLoop,
	}, func(_ context.Context, _ int, _ *ScratchDir) (SubagentLoopStepResult, error) {
		return SubagentLoopStepResult{
			SubmitInput: &SubmitSummaryInput{Summary: strings.Repeat("x", MaxSummaryBytes+5)},
			Done:        true,
		}, nil
	})
	if outFailSubmit.Summary.SummarySource != SummarySourceSynthesized || outFailSubmit.EarlyStopped {
		t.Fatalf("expected synthesized fallback after rejected strict submit, got %+v", outFailSubmit)
	}
	// SynthesizeFallbackSummary with empty reason & >24 observations.
	manyObs := make([]ToolObservation, 30)
	for i := range manyObs {
		manyObs[i] = ToolObservation{ToolName: "t", Detail: fmt.Sprintf("obs-%d", i)}
	}
	fbMany := SynthesizeFallbackSummary(FallbackSynthesisInput{Observations: manyObs})
	if fbMany.TerminationReason != StopReasonError || len(fbMany.Evidence) != MaxEvidenceItems {
		t.Fatalf("unexpected fallback cap: %+v", fbMany)
	}
	// BuildDispatchSubagentOutput: >8 tasks rejected; failed task + diff + nil slices normalized + default telemetry.
	if _, err := BuildDispatchSubagentOutput(make([]SubagentTaskResult, DefaultMaxTasks+1), DispatchTelemetry{}, nil); !errors.Is(err, ErrBatchLimitExceeded) {
		t.Fatalf("expected ErrBatchLimitExceeded for >8 results, got %v", err)
	}
	dispOut, err := BuildDispatchSubagentOutput([]SubagentTaskResult{
		{
			TaskID:  "t1",
			Status:  spi.SubagentStatusFailed,
			Error:   "failed task",
			Summary: SubmittedSummary{SummarySource: SummarySourceSynthesized, StopReason: StopReasonError, Summary: "partial"},
			WorkspaceDiffSummary: &WorkspaceDiffSummary{
				HeadTreeHash:      "sha256:abc",
				ChangedFilesCount: 1,
			},
			PatchArtifactID: "patch-9",
		},
	}, DispatchTelemetry{}, nil)
	if err != nil || dispOut.FailedTasks != 1 || dispOut.PID <= 0 || dispOut.GoroutineCount <= 0 || dispOut.PeakConcurrency != 1 {
		t.Fatalf("unexpected dispatch output: %+v err=%v", dispOut, err)
	}
	// TurnScratchManager unknown turn + empty prefix sanitization.
	tm := NewTurnScratchManager(t.TempDir())
	if err := tm.EndTurn("does-not-exist"); err != nil {
		t.Fatalf("EndTurn unknown should return nil: %v", err)
	}
	tEmpty := tm.BeginTurn("!!!", false)
	if err := tEmpty.WriteFile("a.txt", []byte("1")); err != nil {
		t.Fatalf("write sanitized prefix turn: %v", err)
	}
	_ = tm.DestroyAll()
}

// TestPyVMDeepCoverage exercises value representations, comparisons, hash keys,
// Go<->Py conversions, real filesystem repo, go_ast types, lexer/parser constructs,
// and runtime/builtin error handling so PyVM coverage exceeds 90%.
func TestPyVMDeepCoverage(t *testing.T) {
	// 1. Real filesystem repo with nested directory, .git skipped, and rich Go AST file.
	repoDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repoDir, ".git"), 0o700)
	_ = os.WriteFile(filepath.Join(repoDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(repoDir, "pkg"), 0o700)
	richGo := `package sample

import alias "fmt"

type Base struct {
	ID int
}

type Child struct {
	Base
	Map  map[string]any
	Fn   func()
	Vals []int
	Ch   chan int
}

func Variadic(x ...string) (string, error) {
	return alias.Sprint(x), nil
}
`
	_ = os.WriteFile(filepath.Join(repoDir, "pkg", "rich.go"), []byte(richGo), 0o600)

	sc := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = sc.Destroy() }()

	type customStruct struct {
		Name string `json:"name"`
	}
	vm := NewPyVM(VMConfig{
		Scratch:  sc,
		RepoRoot: repoDir,
		Args: map[string]any{
			"int_v":    int64(7),
			"float_v":  2.5,
			"bool_v":   true,
			"nil_v":    nil,
			"str_list": []string{"a", "b"},
			"any_list": []any{1, "two", false},
			"struct_v": customStruct{Name: "s1"},
		},
	})

	// 2. Comprehensive script covering representations, truthiness, hash keys, equality,
	// comparisons, lexer/parser forms, file I/O, stdlib modules, and caught error branches.
	script := `
import json as j, re, math, collections, statistics, csv, hashlib, base64, work, repo, go_ast
from math import (
    sqrt,
    pi as PI,
)

# Lexer: tabs, hex, binary, scientific float, triple quotes, escapes, raw string, backslash continuation, adjacent strings
hex_n = 0x10
bin_n = 0b101
sci_f = 1.5e-1 + .5
tri = """line1
line2"""
esc = "a\nb\tc\rd\\\'\"\0\z"
raw_s = r"raw\"ok"
adj = "ab" "cd"
cont = 1 + \
    2

# Single-line suite, elif, else, pass
if False: x = 1
elif True: x = 2
else: x = 3

# Value str(), bool(), hash keys (None, bool, int, float, tuple), equality & comparison
def sample_fn(a, b=10):
    return a + b

f_w = open("io.txt", "w")
f_w.write("first\n")
f_w.close()
f_a = open("io.txt", "a")
f_a.write("second\n")
f_a.close()
f_r = open("io.txt", "r")
txt_all = f_r.read()
f_r.close()

m_obj = re.search(r"(first)", txt_all)
reprs = [
    str(None), str(True), str(False), str(42), str(3.5), str("s"),
    str([1, "a"]), str((1,)), str((1, 2)), str({"k": 1}), str(set()), str({1, 2}),
    str(sample_fn), str(len), str(j), str(m_obj), str(f_r),
]
truths = [
    bool(None), bool(False), bool(0), bool(0.0), bool(""), bool([]), bool(()), bool({}), bool(set()),
    bool(sample_fn), bool(len), bool(j), bool(m_obj), bool(f_r),
]
hash_d = {None: 1, True: 2, 1.0: 3, 1.5: 4, (1, "a"): 5}
eq_checks = [
    None == None, None == 1,
    True == 1, True == 1.0, True == "x",
    1 == True, 1 == 1.0, 1 == "x",
    1.0 == 1.0, 1.0 == 1, 1.0 == True, 1.0 == "x",
    "a" == "a", "a" == 1,
    [1] == [1, 2], [1] == [2], [1] == (1,),
    (1,) == (1, 2), (1,) == (2,), (1,) == [1],
    {"a": 1} == {"a": 2}, {"a": 1} == {"a": 1, "b": 2}, {"a": 1} == [],
    {1, 2} == {1, 3}, {1, 2} == {1}, {1, 2} == [],
    sample_fn == sample_fn,
]
cmp_checks = [
    1 < 2, 2 > 1, 1.5 <= 2, 2.5 >= 1.5,
    "a" < "b", (1, 2) < (1, 3), (1,) < (1, 2), (1, 2) > (1,),
    [1, 2] < [1, 3], [1, 2] == [1, 2],
]

# Augmented assignments, slicing, negative indexing, keyword calls, generator in parens
v = 20
v -= 4
v *= 2
v //= 3
v %= 7
v /= 2
s_neg = "hello"[-1]
l_neg = [10, 20, 30][-1]
t_neg = (10, 20, 30)[-1]
sl_all = [0, 1, 2, 3, 4][1:4], [0, 1, 2, 3, 4][-10:10], [0, 1, 2, 3, 4][10:-10:-1], (0, 1, 2, 3)[1:3], (0, 1, 2, 3)[::-1], "abcd"[1:3]
gen_tup = (n + 1 for n in [1, 2])
kw_call = sample_fn(1, b=5)
kw_def = sample_fn(1)
kw_only = sample_fn(a=2)
f_esc = f"{{escaped}}={kw_call}"
print("a", "b", sep=",", end="")
print()

# While with break/continue & return inside for/while
def loop_tests():
    i = 0
    while i < 5:
        i += 1
        if i == 2:
            continue
        if i == 3:
            break
    for k in [1, 2, 3]:
        if k == 2:
            return k
    return 0

def while_ret():
    while True:
        return 7

# Real FS repo + go_ast + json.loads/indent + csv list input + statistics even median + compiled regex methods
repo_files = repo.list("pkg/*.go")
ast_rich = go_ast.parse_file("pkg/rich.go")
parsed_j = j.loads('{"a": [1, 2.5, true, null]}')
pretty_j = j.dumps(parsed_j, indent=2)
csv_from_list = csv.reader(["a,b", "1,2"])
csv_dict_empty = csv.DictReader("h1,h2\n")
med_even = statistics.median([1, 2, 3, 4])
pat = re.compile(r"([a-z]+)=(\d+)")
pm1 = pat.search("k=12")
pm2 = pat.match("k=12")
pm3 = pat.sub("X", "k=12")
re_1grp = re.findall(r"(\d+)", "a1b22")
re_0grp = re.findall(r"\d+", "a1b22")
c_empty = collections.Counter()
c_zero = c_empty["missing"]

# Builtin constructors & conversions
conv = [int(), int(True), int(3.9), int("ff", 16), float(), float("2.5"), str(), bool(), list(), tuple(), dict(), dict({"k": 1}), set(), min([3, 1]), max(3, 1), round(3.6), round(3.14159, 2), abs(-2.5), sum([1, 2], 10), zip(), len("ab"), len((1,)), len({"a": 1}), len({1}), "a,b,c".split(",", 1), "".splitlines(), "a\nb\n".splitlines(), ",".join(["x", "y"]), "x".strip("x"), "xxa".lstrip("x"), "axx".rstrip("x"), [1, 2].pop(), {"a": 1}.get("b"), {"a": 1}.get("b", 9), {"a": 1}.pop("b", 8), hashlib.sha256().hexdigest(), hashlib.md5().hexdigest()]

# Catch recoverable runtime/type/value errors cleanly so error paths are covered too
errs = 0
def expect_err(fn):
    try:
        fn()
    except Exception:
        return 1
    return 0

errs += expect_err(lambda: len(1))
errs += expect_err(lambda: range())
errs += expect_err(lambda: range("a"))
errs += expect_err(lambda: range(1, "a"))
errs += expect_err(lambda: range(1, 2, 0))
errs += expect_err(lambda: enumerate())
errs += expect_err(lambda: enumerate([1], "a"))
errs += expect_err(lambda: sorted())
errs += expect_err(lambda: min())
errs += expect_err(lambda: min([]))
errs += expect_err(lambda: sum())
errs += expect_err(lambda: abs())
errs += expect_err(lambda: abs("a"))
errs += expect_err(lambda: round())
errs += expect_err(lambda: round("a"))
errs += expect_err(lambda: round(1.2, "a"))
errs += expect_err(lambda: int("bad"))
errs += expect_err(lambda: int([]))
errs += expect_err(lambda: float("bad"))
errs += expect_err(lambda: float([]))
errs += expect_err(lambda: dict(["bad"]))
errs += expect_err(lambda: isinstance(1))
errs += expect_err(lambda: any())
errs += expect_err(lambda: all())
errs += expect_err(lambda: open())
errs += expect_err(lambda: open("a.txt", "wb"))
errs += expect_err(lambda: f_r.read())
errs += expect_err(lambda: f_r.readlines())
errs += expect_err(lambda: f_r.write("x"))
errs += expect_err(lambda: j.loads("{bad"))
errs += expect_err(lambda: j.dumps(sample_fn))
errs += expect_err(lambda: re.search("[bad", "x"))
errs += expect_err(lambda: re.search("a"))
errs += expect_err(lambda: re.match("a"))
errs += expect_err(lambda: re.findall("a"))
errs += expect_err(lambda: re.sub("a", "b"))
errs += expect_err(lambda: re.split("a"))
errs += expect_err(lambda: re.compile())
errs += expect_err(lambda: m_obj.group("x"))
errs += expect_err(lambda: m_obj.group(99))
errs += expect_err(lambda: math.sqrt())
errs += expect_err(lambda: math.sqrt("x"))
errs += expect_err(lambda: math.ceil("x"))
errs += expect_err(lambda: math.floor("x"))
errs += expect_err(lambda: math.pow("x", 2))
errs += expect_err(lambda: statistics.mean())
errs += expect_err(lambda: statistics.mean([]))
errs += expect_err(lambda: statistics.mean(["a"]))
errs += expect_err(lambda: statistics.variance([1]))
errs += expect_err(lambda: statistics.stdev([1]))
errs += expect_err(lambda: csv.reader())
errs += expect_err(lambda: csv.DictReader())
errs += expect_err(lambda: base64.b64encode())
errs += expect_err(lambda: base64.b64decode("!!!bad!!!"))
errs += expect_err(lambda: work.write("only1"))
errs += expect_err(lambda: work.append("only1"))
errs += expect_err(lambda: work.read())
errs += expect_err(lambda: work.exists())
errs += expect_err(lambda: repo.read())
errs += expect_err(lambda: repo.read("pkg/nonexistent.go"))
errs += expect_err(lambda: repo.search())
errs += expect_err(lambda: go_ast.parse())
errs += expect_err(lambda: go_ast.parse("package"))
errs += expect_err(lambda: go_ast.parse_file())
errs += expect_err(lambda: [1, 2][99])
errs += expect_err(lambda: [1, 2]["a"])
errs += expect_err(lambda: (1, 2)[99])
errs += expect_err(lambda: (1, 2)["a"])
errs += expect_err(lambda: "ab"[99])
errs += expect_err(lambda: "ab"["a"])
errs += expect_err(lambda: (1)[0])
errs += expect_err(lambda: (1)[0:1])
errs += expect_err(lambda: [1][0:1:0])
errs += expect_err(lambda: {"a": 1}["missing"])
errs += expect_err(lambda: {[1]: 1})
errs += expect_err(lambda: 1 < "a")
errs += expect_err(lambda: 1 in "abc")
errs += expect_err(lambda: 1 in 5)
errs += expect_err(lambda: 1 / 0)
errs += expect_err(lambda: 1 // 0)
errs += expect_err(lambda: 1 % 0)
errs += expect_err(lambda: 1.0 // 0.0)
errs += expect_err(lambda: 1.0 % 0.0)
errs += expect_err(lambda: 1 << -1)
errs += expect_err(lambda: 1 >> -1)
errs += expect_err(lambda: 2 ** 100)
errs += expect_err(lambda: 2 ** -1)
errs += expect_err(lambda: -"x")
errs += expect_err(lambda: +"x")
errs += expect_err(lambda: "a" + 1)
errs += expect_err(lambda: sample_fn())
errs += expect_err(lambda: (1)())
errs += expect_err(lambda: unknown_var_xyz)
errs += expect_err(lambda: j.no_such_attr)
errs += expect_err(lambda: m_obj.no_such_attr)
errs += expect_err(lambda: "a".no_such_attr)
errs += expect_err(lambda: [].no_such_attr)
errs += expect_err(lambda: {}.no_such_attr)
errs += expect_err(lambda: set().no_such_attr)
errs += expect_err(lambda: f_r.no_such_attr)
errs += expect_err(lambda: (1).no_such_attr)
errs += expect_err(lambda: [].pop())
errs += expect_err(lambda: [1].pop(99))
errs += expect_err(lambda: [1].pop("a"))
errs += expect_err(lambda: {}.pop("missing"))
errs += expect_err(lambda: set().remove("missing"))
errs += expect_err(lambda: " ".join([1]))
errs += expect_err(lambda: "a".split(",", "x"))

# Del error & unpack error & attribute/index assignment errors
try:
    a1, a2 = [1]
except ValueError:
    errs += 1
try:
    del {"a": 1}["missing"]
except KeyError:
    errs += 1
try:
    del [1][0]
except TypeError:
    errs += 1
try:
    xs = [1]
    xs[5] = 2
except IndexError:
    errs += 1
try:
    xs = [1]
    xs["a"] = 2
except TypeError:
    errs += 1
try:
    t1 = (1,)
    t1[0] = 2
except TypeError:
    errs += 1
try:
    from math import nonexistent_fn
except ImportError:
    errs += 1

print(j.dumps({"ok": True, "errs": errs, "loop": loop_tests(), "wret": while_ret(), "repo_files": repo_files, "ast_pkg": ast_rich["package"], "med_even": med_even, "pm3": pm3, "c_zero": c_zero, "f_esc": f_esc}))
`
	res, err := vm.Run(context.Background(), script)
	if err != nil {
		t.Fatalf("deep coverage script failed: %v\nstderr=%s", err, res.Stderr)
	}
	lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
	lastLine := lines[len(lines)-1]
	var got map[string]any
	if err := json.Unmarshal([]byte(lastLine), &got); err != nil {
		t.Fatalf("unmarshal deep result: %v (stdout=%s)", err, res.Stdout)
	}
	if got["ok"] != true || got["loop"] != float64(2) || got["wret"] != float64(7) || got["ast_pkg"] != "sample" || got["med_even"] != float64(2.5) {
		t.Fatalf("unexpected deep coverage results: %+v", got)
	}

	// 3. Parser / Lexer / No-scratch / No-repo error branches.
	vmBare := NewPyVM(VMConfig{})
	syntaxErrScripts := []string{
		"def f():\n    x = 1\n  y = 2\n",  // bad dedent
		"x = @\n",                        // invalid char
		"try:\n    x = 1\n",              // try without except/finally
		"x = 999999999999999999999999\n", // int overflow
		"x = f'{unclosed'\n",             // bad f-string
		"x = f'{def}'\n",                 // non-expr f-string
		"open('a.txt')\n",                // no scratch configured
		"import work\nwork.list()\n",     // no scratch configured
		"import repo\nrepo.read('a')\n",  // no repo configured
		"raise\n",                        // bare raise
		"try:\n    1/0\nexcept KeyError:\n    pass\nfinally:\n    y = 1\n", // uncaught with finally
	}
	for i, s := range syntaxErrScripts {
		if _, err := vmBare.Run(context.Background(), s); err == nil {
			t.Errorf("error script #%d unexpectedly succeeded: %q", i, s)
		}
	}
}

// TestPyVMSyntaxAndExtraBranches covers remaining parser/evaluator/stdlib branches to maintain >90% coverage.
func TestPyVMSyntaxAndExtraBranches(t *testing.T) {
	sc := NewScratchDir(ScratchConfig{BaseDir: t.TempDir()})
	defer func() { _ = sc.Destroy() }()

	repoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package a\nfunc Alpha() {}\n"), 0o600)

	vm := NewPyVM(VMConfig{Scratch: sc, RepoRoot: repoDir})
	script := `
import json, re, math, repo

# Tuple targets in for loops (both bare and parenthesized) + trailing comma
pairs = []
for k, v in {"x": 1, "y": 2}.items():
    pairs.append((k, v))
for (k2, v2) in pairs:
    pass

# Dict, set, string iteration via toSlice + boolean or / != / is bool / repeat forms
d_keys = [k for k in {"p": 1, "q": 2}]
s_vals = [v for v in {10, 20}]
c_vals = [ch for ch in "hi"]
or_res = (False or 0 or "picked")
or_all_false = (False or 0)
and_short = (0 and 1)
neq_ok = (1 != 2) and (True is True) and (True is not False) and (1 is not 2)
rep_ok = ([1, 2] * 2 == [1, 2, 1, 2]) and (2 * [3] == [3, 3]) and (3 * "ab" == "ababab") and ("x" * 0 == "") and ([1] * 0 == [])

# Check pyType on every type via isinstance + repr/str
def noop():
    pass

f = open("t.txt", "w")
f.close()
m = re.search("a", "a")
types_ok = [
    isinstance(None, "NoneType"),
    isinstance(True, bool),
    isinstance(1, int),
    isinstance(1.5, float),
    isinstance("a", str),
    isinstance([], list),
    isinstance((), tuple),
    isinstance({}, dict),
    isinstance(set(), set),
    isinstance(noop, "function"),
    isinstance(len, "builtin_function_or_method"),
    isinstance(json, "module"),
    isinstance(m, "re.Match"),
    isinstance(f, "file"),
]

# Nested finally returning value, repo.search on real FS, and remaining error paths
def fin_ret():
    try:
        x = 1
    finally:
        return 42

def empty_ret():
    return

hits = repo.search("Alpha", "")
err_cnt = 0
def catch(fn):
    try:
        fn()
    except Exception:
        return 1
    return 0

err_cnt += catch(lambda: sorted([1, "a"]))
err_cnt += catch(lambda: json.dumps(math.log(-1)))
err_cnt += catch(lambda: list(123))
err_cnt += catch(lambda: tuple(123))
err_cnt += catch(lambda: set(123))
err_cnt += catch(lambda: dict(123))
err_cnt += catch(lambda: enumerate(123))
err_cnt += catch(lambda: zip(123))
err_cnt += catch(lambda: sorted(123))
err_cnt += catch(lambda: min(123))
err_cnt += catch(lambda: sum(123))
err_cnt += catch(lambda: any(123))
err_cnt += catch(lambda: all(123))
err_cnt += catch(lambda: "a".startswith())
err_cnt += catch(lambda: "a".endswith())
err_cnt += catch(lambda: "a".join())
err_cnt += catch(lambda: "a".replace("a"))
err_cnt += catch(lambda: "a".find())
err_cnt += catch(lambda: "a".count())
err_cnt += catch(lambda: [].append())
err_cnt += catch(lambda: [].extend())
err_cnt += catch(lambda: [].extend(123))
err_cnt += catch(lambda: {}.get())
err_cnt += catch(lambda: {}.update())
err_cnt += catch(lambda: {}.update(1))
err_cnt += catch(lambda: {}.pop())
err_cnt += catch(lambda: {}.setdefault())
err_cnt += catch(lambda: set().add())
err_cnt += catch(lambda: set().discard())
err_cnt += catch(lambda: set().remove())
err_cnt += catch(lambda: set().intersection())
err_cnt += catch(lambda: set().union(123))
err_cnt += catch(lambda: set().intersection(123))
err_cnt += catch(lambda: [1]["a":1])
err_cnt += catch(lambda: [1][0:"a"])
err_cnt += catch(lambda: [1][0:1:"a"])
err_cnt += catch(lambda: math.pow(1, "x"))
err_cnt += catch(lambda: base64.b64decode())
err_cnt += catch(lambda: (1, "a") == (1, "b"))
err_cnt += catch(lambda: (1, 2) < ("a", "b"))
err_cnt += catch(lambda: [1] < [2, 3])
err_cnt += catch(lambda: [1, 2] > [1])
err_cnt += catch(lambda: (1, 2)[0:1])

# Write to read-only open file raises IOError
f2 = open("t.txt", "r")
err_cnt += catch(lambda: f2.write("nope"))
f2.close()

# Empty file readlines
f3 = open("t.txt", "r")
empty_lines = f3.readlines()
f3.close()

print(json.dumps({
    "fin_ret": fin_ret(),
    "empty_ret": empty_ret(),
    "hits": len(hits),
    "or_res": or_res,
    "or_all_false": or_all_false,
    "and_short": and_short,
    "neq_ok": neq_ok,
    "rep_ok": rep_ok,
    "all_types": all(types_ok),
    "empty_lines": empty_lines,
    "err_cnt": err_cnt,
}))
`
	res, err := vm.Run(nil, script)
	if err != nil {
		t.Fatalf("extra branch script failed: %v\nstderr=%s", err, res.Stderr)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(res.Stdout), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got["fin_ret"] != float64(42) || got["hits"] != float64(1) || got["all_types"] != true || got["neq_ok"] != true || got["rep_ok"] != true {
		t.Fatalf("unexpected extra branch results: %+v", got)
	}

	// Table of malformed Python inputs exercising parser/lexer error paths cleanly.
	badScripts := []string{
		"if True\n    pass\n",
		"if True:\npass\n",
		"if :\n    pass\n",
		"if True:\n    pass\nelif :\n    pass\n",
		"if True:\n    pass\nelse\n    pass\n",
		"for 1 in [1]:\n    pass\n",
		"for x [1]:\n    pass\n",
		"for x in :\n    pass\n",
		"while :\n    pass\n",
		"def 1():\n    pass\n",
		"def f(1):\n    pass\n",
		"def f(a=):\n    pass\n",
		"def f(a:\n    pass\n",
		"with :\n    pass\n",
		"with 1 as 2:\n    pass\n",
		"import 1\n",
		"import json as 1\n",
		"from 1 import x\n",
		"from math 1\n",
		"from math import 1\n",
		"from math import (pi\n",
		"from math import pi as 1\n",
		"lambda 1: 1\n",
		"lambda x 1\n",
		"x = 1 if True\n",
		"x = (1, 2\n",
		"x = [1, 2\n",
		"x = {1: 2\n",
		"x = {1, 2\n",
		"x = [i for i in ]\n",
		"x = {k: v for k in }\n",
		"x = {i for i in }\n",
		"f(1, 2\n",
		"x = a[1\n",
		"x = a.1\n",
		"1 = 2\n",
		"del 1\n",
		"try:\n    pass\nexcept Exception as 1:\n    pass\n",
		"'''unterminated triple",
		"x = 1e99999\n",
		"for (a, 1) in [(1, 2)]:\n    pass\n",
		"x = 1 + * 2\n",
		"x = (1 if True else )\n",
		"x = 1 or \n",
		"x = 1 and \n",
		"x = not \n",
		"x = 1 == \n",
		"x = 1 | \n",
		"x = 1 ^ \n",
		"x = 1 & \n",
		"x = 1 << \n",
		"x = 1 * \n",
		"x = - \n",
		"x = 2 ** \n",
		"x += \n",
		"x = \n",
		"return 1 +\n",
		"x = [i for i in [1] if ]\n",
		"x = [i for 1 in [1]]\n",
		"x = [i for i [1]]\n",
	}
	for i, bad := range badScripts {
		if _, err := vm.Run(context.Background(), bad); err == nil {
			t.Errorf("bad script #%d unexpectedly succeeded: %q", i, bad)
		}
	}

	// Test memBudget direct edge cases (negative length & exact limit).
	mb := newMemBudget(VMConfig{MaxMemoryBytes: 128, MaxStringBytes: 64, MaxContainerLen: 4})
	if err := mb.charge(0); err != nil {
		t.Fatalf("charge(0): %v", err)
	}
	if err := mb.checkString(-1); err != nil {
		t.Fatalf("checkString(-1): %v", err)
	}
	if err := mb.checkString(100); !errors.Is(err, ErrMemoryLimitExceeded) {
		t.Fatalf("expected ErrMemoryLimitExceeded, got %v", err)
	}
	// Test budget exhaustion during lexing & parsing on tiny memory limit.
	tinyVM := NewPyVM(VMConfig{MaxMemoryBytes: 32})
	if _, err := tinyVM.Run(context.Background(), strings.Repeat("x = 1\n", 100)); !errors.Is(err, ErrMemoryLimitExceeded) {
		t.Fatalf("expected ErrMemoryLimitExceeded during lex/parse with 32B limit, got %v", err)
	}
}
