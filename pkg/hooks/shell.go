package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/peter061112/gag/pkg/security/redactor"
)

// EnvHookDepth is the recursion-depth environment variable propagated across shell hooks.
const EnvHookDepth = "GAG_HOOK_DEPTH"

const maxShellCaptureBytes = 256 * 1024 // bounded in-memory capture before 24 KiB redaction/truncation

// HookRule defines a configured Shell or HTTP Webhook lifecycle hook rule.
type HookRule struct {
	Event     HookEvent
	Carrier   string // "shell" or "http"
	Scope     HookScope
	Matcher   string
	matcherRE *regexp.Regexp

	// Shell fields
	Command     []string
	CommandLine string
	WorkDir     string

	// HTTP Webhook fields
	URL     string
	Headers map[string]string
	Async   bool

	// Shared runtime policies
	TimeoutMS int
	OnError   ErrorPolicy
}

// Compile compiles the RE2 matcher regex once at load time and validates the rule.
func (r *HookRule) Compile() error {
	r.Event = NormalizeHookEvent(string(r.Event))
	if !r.Event.Valid() {
		return fmt.Errorf("hooks: unsupported hook event %q", r.Event)
	}
	if r.Matcher != "" {
		re, err := regexp.Compile(r.Matcher)
		if err != nil {
			return fmt.Errorf("hooks: invalid matcher %q: %w", r.Matcher, err)
		}
		r.matcherRE = re
	}
	if r.OnError == "" {
		r.OnError = ErrorPolicyFailClosed
	}
	if r.Scope == "" {
		r.Scope = ScopeUser
	}
	if r.Carrier == "" {
		if strings.TrimSpace(r.URL) != "" {
			r.Carrier = "http"
		} else {
			r.Carrier = "shell"
		}
	}
	return nil
}

// Matches reports whether target matches the rule's precompiled RE2 matcher (empty matches all).
func (r *HookRule) Matches(target string) bool {
	if r.matcherRE == nil {
		return true
	}
	return r.matcherRE.MatchString(target)
}

func (r *HookRule) effectiveTimeout(fallback time.Duration) time.Duration {
	if r.TimeoutMS > 0 {
		return time.Duration(r.TimeoutMS) * time.Millisecond
	}
	if fallback > 0 {
		return fallback
	}
	return DefaultHookTimeout
}

type tomlHookEntry struct {
	Matcher     string            `toml:"matcher"`
	Command     []string          `toml:"command"`
	CommandLine string            `toml:"command_line"`
	URL         string            `toml:"url"`
	Headers     map[string]string `toml:"headers"`
	Async       bool              `toml:"async"`
	TimeoutMS   int               `toml:"timeout_ms"`
	OnError     string            `toml:"on_error"`
	WorkDir     string            `toml:"work_dir"`
}

type tomlHooksDocument struct {
	Hooks map[string][]tomlHookEntry `toml:"hooks"`
}

// ParseHooksTOML parses a hooks.toml or config.toml [[hooks.<Event>]] section and precompiles all RE2 matchers.
func ParseHooksTOML(data []byte, scope HookScope) ([]HookRule, error) {
	var doc tomlHooksDocument
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("hooks: parse TOML: %w", err)
	}
	var rules []HookRule
	for rawEvent, entries := range doc.Hooks {
		ev := NormalizeHookEvent(rawEvent)
		for _, e := range entries {
			rule := HookRule{
				Event:       ev,
				Scope:       scope,
				Matcher:     e.Matcher,
				Command:     e.Command,
				CommandLine: e.CommandLine,
				URL:         e.URL,
				Headers:     e.Headers,
				Async:       e.Async,
				TimeoutMS:   e.TimeoutMS,
				OnError:     ErrorPolicy(strings.TrimSpace(e.OnError)),
				WorkDir:     e.WorkDir,
			}
			if err := rule.Compile(); err != nil {
				return nil, err
			}
			rules = append(rules, rule)
		}
	}
	return rules, nil
}

// ShellRunnerConfig configures subprocess execution guards for Shell hooks.
type ShellRunnerConfig struct {
	MaxHookDepth   int
	MaxOutputBytes int
	DefaultTimeout time.Duration
	KillGrace      time.Duration
	Redactor       *redactor.Redactor
	ExtraEnv       []string
}

// ShellRunner executes Shell hooks with GAG_HOOK_DEPTH recursion protection, Setpgid
// process-group timeout termination, 24 KiB UTF-8 redaction/truncation, and exit 0/2 semantics.
type ShellRunner struct {
	cfg      ShellRunnerConfig
	redactor *redactor.Redactor
}

// NewShellRunner constructs a ShellRunner with safe defaults.
func NewShellRunner(cfg ShellRunnerConfig) *ShellRunner {
	if cfg.MaxHookDepth <= 0 {
		cfg.MaxHookDepth = DefaultMaxHookDepth
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = DefaultMaxHookOutputBytes
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = DefaultHookTimeout
	}
	if cfg.KillGrace <= 0 {
		cfg.KillGrace = DefaultKillGrace
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	return &ShellRunner{cfg: cfg, redactor: red}
}

// Run executes a single Shell HookRule with stdin JSON input and returns its structured HookOutcome.
func (s *ShellRunner) Run(ctx context.Context, rule HookRule, input HookInput) (HookOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()

	// Check recursion depth before spawning any child process.
	curDepth := input.HookDepth
	if envStr := strings.TrimSpace(os.Getenv(EnvHookDepth)); envStr != "" {
		if v, err := strconv.Atoi(envStr); err == nil && v > curDepth {
			curDepth = v
		}
	}
	nextDepth := curDepth + 1
	if curDepth > s.cfg.MaxHookDepth || nextDepth > s.cfg.MaxHookDepth {
		return HookOutcome{
			Decision:   DecisionDeny,
			Reason:     ErrHookMaxDepth.Error(),
			ErrorCode:  "ERR_HOOK_MAX_DEPTH",
			Carrier:    "shell",
			DurationMS: time.Since(start).Milliseconds(),
		}, fmt.Errorf("%w: depth %d exceeds max %d", ErrHookMaxDepth, nextDepth, s.cfg.MaxHookDepth)
	}

	argv := rule.Command
	if len(argv) == 0 && strings.TrimSpace(rule.CommandLine) != "" {
		argv = []string{"sh", "-c", rule.CommandLine}
	}
	if len(argv) == 0 {
		return HookOutcome{Decision: DecisionDeny, Carrier: "shell", Reason: "empty shell hook command"}, errors.New("hooks: empty shell hook command")
	}

	input.HookDepth = nextDepth
	stdinPayload, err := json.Marshal(input)
	if err != nil {
		return HookOutcome{Decision: DecisionDeny, Carrier: "shell"}, fmt.Errorf("hooks: marshal hook stdin: %w", err)
	}

	timeout := rule.effectiveTimeout(s.cfg.DefaultTimeout)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(argv[0], argv[1:]...)
	setProcessGroup(cmd)
	if rule.WorkDir != "" {
		cmd.Dir = rule.WorkDir
	} else if input.CWD != "" {
		cmd.Dir = input.CWD
	}
	cmd.Stdin = bytes.NewReader(stdinPayload)

	stdoutBuf := &cappedBuffer{limit: maxShellCaptureBytes}
	stderrBuf := &cappedBuffer{limit: maxShellCaptureBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf
	cmd.Env = buildHookEnv(nextDepth, s.cfg.ExtraEnv)

	if err := cmd.Start(); err != nil {
		return s.handleExecFailure(rule, start, err)
	}

	pgid := cmd.Process.Pid
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-waitCh:
	case <-runCtx.Done():
		timedOut = true
		// Terminate entire process group (-pgid): SIGTERM -> grace -> SIGKILL.
		signalProcessGroupTerm(pgid)
		timer := time.NewTimer(s.cfg.KillGrace)
		select {
		case waitErr = <-waitCh:
			timer.Stop()
		case <-timer.C:
			signalProcessGroupKill(pgid)
			waitErr = <-waitCh
		}
	}

	elapsedMS := time.Since(start).Milliseconds()
	rawStdout := stdoutBuf.String()
	rawStderr := stderrBuf.String()

	if timedOut {
		err := fmt.Errorf("%w: shell hook exceeded %v", ErrHookTimeout, timeout)
		if rule.OnError == ErrorPolicyObserveOnly {
			return HookOutcome{
				Decision:   DecisionAllow,
				Reason:     err.Error(),
				ErrorCode:  "hook_timeout",
				Carrier:    "shell",
				DurationMS: elapsedMS,
			}, nil
		}
		return HookOutcome{
			Decision:   DecisionDeny,
			Reason:     err.Error(),
			ErrorCode:  "hook_timeout",
			Carrier:    "shell",
			DurationMS: elapsedMS,
		}, err
	}

	if waitErr == nil {
		// Exit code 0: allow; parse decision JSON if stdout is a valid JSON object, else treat as additional_context.
		return s.parseZeroExitOutcome(rawStdout, elapsedMS), nil
	}

	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) && exitErr.ExitCode() == 2 {
		// Exit code 2: deterministic veto/block with redacted+truncated stderr feedback.
		feedback := strings.TrimSpace(rawStderr)
		if feedback == "" {
			feedback = strings.TrimSpace(rawStdout)
		}
		feedback = TruncateAndRedactOutput(s.redactor, feedback, s.cfg.MaxOutputBytes)
		if feedback == "" {
			feedback = "blocked by shell hook (exit code 2)"
		}
		return HookOutcome{
			Decision:          DecisionDeny,
			Reason:            feedback,
			AdditionalContext: feedback,
			ErrorCode:         "hook_exit_2_block",
			Carrier:           "shell",
			DurationMS:        elapsedMS,
		}, nil
	}

	return s.handleExecFailure(rule, start, fmt.Errorf("shell hook failed: %w (stderr=%s)", waitErr, TruncateAndRedactOutput(s.redactor, rawStderr, 512)))
}

func (s *ShellRunner) parseZeroExitOutcome(rawStdout string, elapsedMS int64) HookOutcome {
	trimmed := strings.TrimSpace(rawStdout)
	out := HookOutcome{
		Decision:   DecisionAllow,
		Carrier:    "shell",
		DurationMS: elapsedMS,
	}
	if trimmed == "" {
		return out
	}

	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var dec struct {
			Decision          string          `json:"decision"`
			Reason            string          `json:"reason"`
			UpdatedInput      json.RawMessage `json:"updated_input"`
			AdditionalContext string          `json:"additional_context"`
			Cancel            bool            `json:"cancel"`
			Instructions      string          `json:"instructions"`
			CustomSummary     string          `json:"custom_summary"`
		}
		if err := json.Unmarshal([]byte(trimmed), &dec); err == nil {
			switch strings.ToLower(strings.TrimSpace(dec.Decision)) {
			case "deny":
				out.Decision = DecisionDeny
			case "ask":
				out.Decision = DecisionAsk
			default:
				out.Decision = DecisionAllow
			}
			out.Reason = TruncateAndRedactOutput(s.redactor, dec.Reason, s.cfg.MaxOutputBytes)
			out.UpdatedInput = dec.UpdatedInput
			out.AdditionalContext = TruncateAndRedactOutput(s.redactor, dec.AdditionalContext, s.cfg.MaxOutputBytes)
			out.Cancel = dec.Cancel
			out.Instructions = TruncateAndRedactOutput(s.redactor, dec.Instructions, s.cfg.MaxOutputBytes)
			out.CustomSummary = TruncateAndRedactOutput(s.redactor, dec.CustomSummary, s.cfg.MaxOutputBytes)
			return out
		}
	}

	out.AdditionalContext = TruncateAndRedactOutput(s.redactor, trimmed, s.cfg.MaxOutputBytes)
	return out
}

func (s *ShellRunner) handleExecFailure(rule HookRule, start time.Time, err error) (HookOutcome, error) {
	redMsg := TruncateAndRedactOutput(s.redactor, err.Error(), s.cfg.MaxOutputBytes)
	elapsedMS := time.Since(start).Milliseconds()
	if rule.OnError == ErrorPolicyObserveOnly {
		return HookOutcome{
			Decision:   DecisionAllow,
			Reason:     redMsg,
			ErrorCode:  "hook_error_observed",
			Carrier:    "shell",
			DurationMS: elapsedMS,
		}, nil
	}
	return HookOutcome{
		Decision:   DecisionDeny,
		Reason:     redMsg,
		ErrorCode:  "hook_exec_error",
		Carrier:    "shell",
		DurationMS: elapsedMS,
	}, errors.New(redMsg)
}

func buildHookEnv(nextDepth int, extra []string) []string {
	base := os.Environ()
	env := make([]string, 0, len(base)+len(extra)+1)
	prefix := EnvHookDepth + "="
	for _, kv := range base {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, extra...)
	env = append(env, fmt.Sprintf("%s=%d", EnvHookDepth, nextDepth))
	return env
}

type cappedBuffer struct {
	mu    sync.Mutex
	limit int
	buf   bytes.Buffer
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	// Always report full len(p) written so the child process does not receive EPIPE.
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
