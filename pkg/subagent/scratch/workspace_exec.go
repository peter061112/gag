package scratch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// WorkspaceExecAction enumerates the 6 supported workspace_exec operations.
type WorkspaceExecAction string

const (
	ActionWriteAndRun WorkspaceExecAction = "write_and_run"
	ActionWrite       WorkspaceExecAction = "write"
	ActionAppend      WorkspaceExecAction = "append"
	ActionRun         WorkspaceExecAction = "run"
	ActionRead        WorkspaceExecAction = "read"
	ActionList        WorkspaceExecAction = "list"
)

// RunnerKind identifies which execution backend ran a workspace_exec script.
type RunnerKind string

const (
	RunnerKindPyVM    RunnerKind = "pyvm"
	RunnerKindSandbox RunnerKind = "sandbox"
)

// SandboxExecRequest carries parameters for Backend B (real OS/container sandbox execution).
// EnvAllowlist strictly contains explicit non-secret allowlisted variables (zero host credentials).
type SandboxExecRequest struct {
	ScratchDir   string            `json:"scratch_dir"`
	ScriptPath   string            `json:"script_path"`
	Args         map[string]any    `json:"args,omitempty"`
	Timeout      time.Duration     `json:"timeout,omitempty"`
	MaxOutBytes  int               `json:"max_output_bytes,omitempty"`
	EnvAllowlist map[string]string `json:"env_allowlist,omitempty"`
	ReadOnlyRepo string            `json:"read_only_repo,omitempty"`
}

// SandboxExecResponse holds raw output from a SandboxRunner execution.
type SandboxExecResponse struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	DurationMS int64  `json:"duration_ms"`
}

// SandboxRunner is the pluggable Backend B interface delegating workspace_exec
// script runs to an isolated OS/container sandbox (FUN-114) when available.
type SandboxRunner interface {
	Name() string
	Available(ctx context.Context) bool
	RunScript(ctx context.Context, req SandboxExecRequest) (SandboxExecResponse, error)
}

// SPISandboxRunner adapts a Layer 0 spi.SandboxBackend + spi.SandboxHandle to SandboxRunner,
// enforcing explicit EnvAllowlist (zero host env leakage), timeout, and 128 KiB output cap.
type SPISandboxRunner struct {
	Backend     spi.SandboxBackend
	Handle      spi.SandboxHandle
	Interpreter string // defaults to "python3"
}

// Name returns the backend identifier.
func (r *SPISandboxRunner) Name() string {
	if r == nil {
		return "sandbox"
	}
	if r.Handle.Backend != "" {
		return r.Handle.Backend
	}
	return "sandbox"
}

// Available probes the underlying spi.SandboxBackend for availability.
func (r *SPISandboxRunner) Available(ctx context.Context) bool {
	if r == nil || r.Backend == nil {
		return false
	}
	probe, err := r.Backend.Probe(ctx)
	return err == nil && probe.Available
}

// RunScript executes req.ScriptPath inside the provisioned isolated sandbox.
func (r *SPISandboxRunner) RunScript(ctx context.Context, req SandboxExecRequest) (SandboxExecResponse, error) {
	if r == nil || r.Backend == nil {
		return SandboxExecResponse{}, ErrSandboxUnavailable
	}
	interp := strings.TrimSpace(r.Interpreter)
	if interp == "" {
		interp = "python3"
	}
	env := make(map[string]string, len(req.EnvAllowlist)+2)
	for k, v := range req.EnvAllowlist {
		env[k] = v
	}
	if len(req.Args) > 0 {
		if raw, err := json.Marshal(req.Args); err == nil {
			env["GAG_SCRATCH_ARGS"] = string(raw)
		}
	}
	env["GAG_SCRATCH_DIR"] = req.ScratchDir

	execReq := spi.ExecRequest{
		Command:      []string{interp, req.ScriptPath},
		WorkDir:      req.ScratchDir,
		EnvAllowlist: env,
		Timeout:      req.Timeout,
	}
	res, err := r.Backend.Exec(ctx, r.Handle, execReq)
	if err != nil {
		return SandboxExecResponse{ExitCode: 1, Stderr: err.Error()}, err
	}
	maxOut := req.MaxOutBytes
	if maxOut <= 0 {
		maxOut = DefaultVMMaxOutputBytes
	}
	stdout, truncOut := TruncateUTF8(string(res.Stdout), maxOut)
	stderr, truncErr := TruncateUTF8(string(res.Stderr), maxOut)
	return SandboxExecResponse{
		ExitCode:   res.ExitCode,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  truncOut || truncErr,
		DurationMS: res.DurationMS,
	}, nil
}

// WorkspaceExecConfig configures a WorkspaceExecTool instance.
type WorkspaceExecConfig struct {
	Scratch       *ScratchDir
	VMConfig      VMConfig
	SandboxRunner SandboxRunner
	PreferSandbox bool
	ReadOnlyMode  bool
	Metrics       *telemetry.StandardMetrics
}

// WorkspaceExecRequest describes one workspace_exec tool invocation.
type WorkspaceExecRequest struct {
	Action  WorkspaceExecAction `json:"action"`
	Path    string              `json:"path,omitempty"`
	Content string              `json:"content,omitempty"`
	Args    map[string]any      `json:"args,omitempty"`
	Timeout time.Duration       `json:"timeout,omitempty"`
}

// WorkspaceExecResult is the unified structured return contract for workspace_exec.
// Files is always initialized to a non-nil slice so JSON never emits null.
type WorkspaceExecResult struct {
	Action     WorkspaceExecAction `json:"action"`
	Path       string              `json:"path,omitempty"`
	ExitCode   int                 `json:"exit_code"`
	Stdout     string              `json:"stdout"`
	Stderr     string              `json:"stderr"`
	Truncated  bool                `json:"truncated"`
	DurationMS int64               `json:"duration_ms"`
	RunnerKind RunnerKind          `json:"runner_kind"`
	Content    string              `json:"content,omitempty"`
	Files      []ScratchFileInfo   `json:"files"`
	ErrorCode  string              `json:"error_code,omitempty"`
}

// WorkspaceExecTool implements the dual-backend workspace_exec tool bound to a ScratchDir.
type WorkspaceExecTool struct {
	cfg WorkspaceExecConfig
}

// NewWorkspaceExecTool constructs a workspace_exec tool instance.
func NewWorkspaceExecTool(cfg WorkspaceExecConfig) *WorkspaceExecTool {
	if cfg.Scratch == nil {
		cfg.Scratch = NewScratchDir(ScratchConfig{})
	}
	return &WorkspaceExecTool{cfg: cfg}
}

// Descriptor returns the tool visibility metadata for workspace_exec.
func (t *WorkspaceExecTool) Descriptor() ToolDescriptor {
	return ToolDescriptor{
		Name:                  "workspace_exec",
		Description:           "Read, write, list, and execute isolated scratch scripts via pure-Go PyVM or sandbox runner.",
		VisibleOnlyToSubagent: false,
	}
}

// Execute runs one of the 6 workspace_exec actions and returns a normalized structured result.
func (t *WorkspaceExecTool) Execute(ctx context.Context, req WorkspaceExecRequest) (WorkspaceExecResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	runnerKind := t.selectRunnerKind(ctx)
	res := WorkspaceExecResult{
		Action:     req.Action,
		Path:       req.Path,
		RunnerKind: runnerKind,
		Files:      make([]ScratchFileInfo, 0),
	}

	var execErr error
	switch req.Action {
	case ActionWrite:
		execErr = t.cfg.Scratch.WriteFile(req.Path, []byte(req.Content))
		if execErr == nil {
			res.Files, _ = t.cfg.Scratch.ListFiles()
		}
	case ActionAppend:
		execErr = t.cfg.Scratch.AppendFile(req.Path, []byte(req.Content))
		if execErr == nil {
			res.Files, _ = t.cfg.Scratch.ListFiles()
		}
	case ActionRead:
		raw, err := t.cfg.Scratch.ReadFile(req.Path)
		execErr = err
		if err == nil {
			maxOut := t.cfg.VMConfig.withDefaults().MaxOutputBytes
			content, trunc := TruncateUTF8(string(raw), maxOut)
			res.Content = content
			res.Stdout = content
			res.Truncated = trunc
		}
	case ActionList:
		files, err := t.cfg.Scratch.ListFiles()
		execErr = err
		if files != nil {
			res.Files = files
		}
	case ActionRun:
		execErr = t.runScript(ctx, req, runnerKind, &res)
	case ActionWriteAndRun:
		if err := t.cfg.Scratch.WriteFile(req.Path, []byte(req.Content)); err != nil {
			execErr = err
		} else {
			execErr = t.runScript(ctx, req, runnerKind, &res)
		}
	default:
		execErr = fmt.Errorf("%w: unsupported workspace_exec action %q", spi.ErrInvalidArgument, req.Action)
	}

	if res.Files == nil {
		res.Files = make([]ScratchFileInfo, 0)
	}
	if res.DurationMS == 0 {
		res.DurationMS = time.Since(start).Milliseconds()
	}
	if execErr != nil {
		if res.ExitCode == 0 {
			res.ExitCode = 1
		}
		if res.Stderr == "" {
			res.Stderr = execErr.Error()
		}
		res.ErrorCode = ClassifyErrorCode(execErr)
		t.recordMetrics("error", res.ErrorCode, time.Since(start))
		return res, execErr
	}
	t.recordMetrics("ok", "", time.Since(start))
	return res, nil
}

func (t *WorkspaceExecTool) selectRunnerKind(ctx context.Context) RunnerKind {
	if t.cfg.PreferSandbox && t.cfg.SandboxRunner != nil && t.cfg.SandboxRunner.Available(ctx) {
		return RunnerKindSandbox
	}
	return RunnerKindPyVM
}

func (t *WorkspaceExecTool) runScript(ctx context.Context, req WorkspaceExecRequest, kind RunnerKind, res *WorkspaceExecResult) error {
	norm, err := ValidateRelativePath(req.Path)
	if err != nil {
		return err
	}
	res.Path = norm

	if kind == RunnerKindSandbox {
		return t.runInSandbox(ctx, norm, req, res)
	}
	return t.runInPyVM(ctx, norm, req, res)
}

func (t *WorkspaceExecTool) runInPyVM(ctx context.Context, normPath string, req WorkspaceExecRequest, res *WorkspaceExecResult) error {
	raw, err := t.cfg.Scratch.ReadFile(normPath)
	if err != nil {
		return err
	}
	vmCfg := t.cfg.VMConfig.withDefaults()
	vmCfg.Scratch = t.cfg.Scratch
	if req.Timeout > 0 {
		vmCfg.Timeout = req.Timeout
	}
	if req.Args != nil {
		vmCfg.Args = req.Args
	}
	vm := NewPyVM(vmCfg)
	vmRes, runErr := vm.Run(ctx, string(raw))
	res.RunnerKind = RunnerKindPyVM
	res.ExitCode = vmRes.ExitCode
	res.Stdout = vmRes.Stdout
	res.Stderr = vmRes.Stderr
	res.Truncated = vmRes.Truncated
	res.DurationMS = vmRes.DurationMS
	if files, lerr := t.cfg.Scratch.ListFiles(); lerr == nil && files != nil {
		res.Files = files
	}
	return runErr
}

func (t *WorkspaceExecTool) runInSandbox(ctx context.Context, normPath string, req WorkspaceExecRequest, res *WorkspaceExecResult) error {
	if t.cfg.SandboxRunner == nil || !t.cfg.SandboxRunner.Available(ctx) {
		return ErrSandboxUnavailable
	}
	// Verify script exists and is safe inside scratch before delegating.
	if _, err := t.cfg.Scratch.ReadFile(normPath); err != nil {
		return err
	}
	rootDir, err := t.cfg.Scratch.EnsureDir()
	if err != nil {
		return err
	}
	vmCfg := t.cfg.VMConfig.withDefaults()
	timeout := vmCfg.Timeout
	if req.Timeout > 0 {
		timeout = req.Timeout
	}
	maxOut := vmCfg.MaxOutputBytes
	sbReq := SandboxExecRequest{
		ScratchDir:   rootDir,
		ScriptPath:   normPath,
		Args:         req.Args,
		Timeout:      timeout,
		MaxOutBytes:  maxOut,
		EnvAllowlist: map[string]string{"PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8"},
		ReadOnlyRepo: vmCfg.RepoRoot,
	}
	sbRes, runErr := t.cfg.SandboxRunner.RunScript(ctx, sbReq)
	stdout, truncOut := TruncateUTF8(sbRes.Stdout, maxOut)
	stderr, truncErr := TruncateUTF8(sbRes.Stderr, maxOut)
	res.RunnerKind = RunnerKindSandbox
	res.ExitCode = sbRes.ExitCode
	res.Stdout = stdout
	res.Stderr = stderr
	res.Truncated = sbRes.Truncated || truncOut || truncErr
	res.DurationMS = sbRes.DurationMS
	if files, lerr := t.cfg.Scratch.ListFiles(); lerr == nil && files != nil {
		res.Files = files
	}
	return runErr
}

func (t *WorkspaceExecTool) recordMetrics(status, errCode string, elapsed time.Duration) {
	m := t.cfg.Metrics
	if m == nil {
		return
	}
	if m.ToolCallsTotal != nil {
		m.ToolCallsTotal.Inc("workspace_exec", status)
	}
	if m.ToolExecutionDurationSeconds != nil {
		m.ToolExecutionDurationSeconds.Observe(elapsed.Seconds(), "workspace_exec")
	}
	if errCode != "" && isSecurityErrorCode(errCode) && m.SecurityBlocksTotal != nil {
		m.SecurityBlocksTotal.Inc("scratch", errCode)
	}
}

func isSecurityErrorCode(code string) bool {
	switch code {
	case "INVALID_PATH", "RESERVED_FILENAME", "SYMLINK_ESCAPE", "UNSAFE_TEXT",
		"PERMISSION_DENIED", "VM_MEMORY_LIMIT", "REGEX_LIMIT", "REPO_SCAN_LIMIT":
		return true
	default:
		return false
	}
}

// ClassifyErrorCode maps scratch / VM sentinel errors to stable uppercase machine codes.
func ClassifyErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrSymlinkEscape):
		return "SYMLINK_ESCAPE"
	case errors.Is(err, ErrReservedFilename):
		return "RESERVED_FILENAME"
	case errors.Is(err, ErrInvalidPath):
		return "INVALID_PATH"
	case errors.Is(err, ErrUnsafeText):
		return "UNSAFE_TEXT"
	case errors.Is(err, ErrScratchFileLimit):
		return "QUOTA_FILES_EXCEEDED"
	case errors.Is(err, ErrScratchFileTooLarge):
		return "QUOTA_FILE_SIZE_EXCEEDED"
	case errors.Is(err, ErrScratchQuotaExceeded):
		return "QUOTA_TOTAL_BYTES_EXCEEDED"
	case errors.Is(err, ErrStepLimitExceeded):
		return "VM_STEP_LIMIT"
	case errors.Is(err, ErrStackDepthExceeded):
		return "VM_STACK_DEPTH"
	case errors.Is(err, ErrTimeoutExceeded):
		return "VM_TIMEOUT"
	case errors.Is(err, ErrMemoryLimitExceeded):
		return "VM_MEMORY_LIMIT"
	case errors.Is(err, ErrRepoScanLimitExceeded):
		return "REPO_SCAN_LIMIT"
	case errors.Is(err, ErrRegexLimitExceeded):
		return "REGEX_LIMIT"
	case errors.Is(err, ErrPermissionDenied):
		return "PERMISSION_DENIED"
	case errors.Is(err, ErrRPCLineTooLarge):
		return "RPC_LINE_TOO_LARGE"
	case errors.Is(err, ErrSandboxUnavailable):
		return "SANDBOX_UNAVAILABLE"
	default:
		return "EXEC_ERROR"
	}
}
