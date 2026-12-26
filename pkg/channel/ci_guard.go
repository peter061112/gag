package channel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
)

// AskUserPolicy defines deterministic behavior when ask_user.request occurs in non-interactive mode.
type AskUserPolicy string

const (
	AskUserFail               AskUserPolicy = "fail"
	AskUserDefaultRecommended AskUserPolicy = "default-recommended"
	AskUserSkip               AskUserPolicy = "skip"
)

// ParseAskUserPolicy validates and normalizes --on-ask-user values.
func ParseAskUserPolicy(raw string) (AskUserPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "fail":
		return AskUserFail, nil
	case "default-recommended", "default_recommended":
		return AskUserDefaultRecommended, nil
	case "skip":
		return AskUserSkip, nil
	default:
		return "", fmt.Errorf("%w: unknown --on-ask-user policy %q", ErrInvalidMatrix, raw)
	}
}

// ApprovalPolicyMode defines deterministic behavior when approval.request occurs in non-interactive mode.
type ApprovalPolicyMode string

const (
	ApprovalDeny          ApprovalPolicyMode = "deny"
	ApprovalAllowReadOnly ApprovalPolicyMode = "allow-readonly"
	ApprovalPolicyFile    ApprovalPolicyMode = "policy"
)

// ApprovalPolicyRule represents one declarative rule in a policy:<file> document.
type ApprovalPolicyRule struct {
	Tool   string `json:"tool"`   // exact tool name or "*" wildcard
	Action string `json:"action"` // "allow" or "deny"
	Reason string `json:"reason,omitempty"`
}

// ApprovalPolicyFileDoc is the declarative JSON schema loaded by --on-approval policy:<file>.
type ApprovalPolicyFileDoc struct {
	DefaultAction string               `json:"default_action"` // default "deny"
	Rules         []ApprovalPolicyRule `json:"rules"`
}

// ApprovalPolicyConfig holds the parsed --on-approval setting and optional loaded policy document.
type ApprovalPolicyConfig struct {
	Mode       ApprovalPolicyMode
	PolicyPath string
	Doc        *ApprovalPolicyFileDoc
}

// ParseApprovalPolicy parses "deny", "allow-readonly", or "policy:<file>".
func ParseApprovalPolicy(raw string) (ApprovalPolicyConfig, error) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	switch {
	case lower == "" || lower == "deny":
		return ApprovalPolicyConfig{Mode: ApprovalDeny}, nil
	case lower == "allow-readonly" || lower == "allow_readonly":
		return ApprovalPolicyConfig{Mode: ApprovalAllowReadOnly}, nil
	case strings.HasPrefix(lower, "policy:"):
		path := strings.TrimSpace(trimmed[len("policy:"):])
		if path == "" {
			return ApprovalPolicyConfig{}, fmt.Errorf("%w: empty policy file path", ErrInvalidMatrix)
		}
		rawBytes, err := readFileNoSymlink(path)
		if err != nil {
			return ApprovalPolicyConfig{}, fmt.Errorf("channel: read approval policy %q: %w", path, err)
		}
		var doc ApprovalPolicyFileDoc
		if err := json.Unmarshal(rawBytes, &doc); err != nil {
			return ApprovalPolicyConfig{}, fmt.Errorf("channel: parse approval policy %q: %w", path, err)
		}
		if doc.DefaultAction == "" {
			doc.DefaultAction = "deny"
		}
		return ApprovalPolicyConfig{
			Mode:       ApprovalPolicyFile,
			PolicyPath: path,
			Doc:        &doc,
		}, nil
	default:
		return ApprovalPolicyConfig{}, fmt.Errorf("%w: unknown --on-approval policy %q", ErrInvalidMatrix, raw)
	}
}

// CIDetectionOptions configures environment and TTY probes for DetectNonInteractiveCI.
type CIDetectionOptions struct {
	// LookupEnv overrides os.LookupEnv for deterministic testing.
	LookupEnv func(key string) (string, bool)
	// StdinFD and StdoutFD override fd TTY detection (defaults to os.Stdin.Fd() / os.Stdout.Fd()).
	StdinFD  *uintptr
	StdoutFD *uintptr
	// IsTTYOverride, when non-nil, overrides OS termios ioctl detection.
	IsTTYOverride *bool
}

// CIDetectionResult captures whether non-interactive fail-closed mode must be enforced.
type CIDetectionResult struct {
	NonInteractive    bool     `json:"non_interactive"`
	DisableTUI        bool     `json:"disable_tui"`
	DisableANSI       bool     `json:"disable_ansi"`
	ForceFailClosed   bool     `json:"force_fail_closed"`
	PseudoTTYDetected bool     `json:"pseudo_tty_detected"`
	Reasons           []string `json:"reasons,omitempty"`
}

func isTruthyEnv(val string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	return v != "" && v != "0" && v != "false" && v != "no"
}

// DetectNonInteractiveCI detects CI / headless signals (`CI`, `GITLAB_CI`, `GITHUB_ACTIONS`,
// `JENKINS_URL`, `BUILDKITE`, `TERM=dumb`, `NO_COLOR`, `GAG_NON_INTERACTIVE=1`) and forces
// non-interactive fail-closed mode with zero TUI and zero ANSI even under a pseudo-TTY.
func DetectNonInteractiveCI(opts *CIDetectionOptions) CIDetectionResult {
	lookup := os.LookupEnv
	var isTTY bool

	if opts != nil && opts.LookupEnv != nil {
		lookup = opts.LookupEnv
	}
	if opts != nil && opts.IsTTYOverride != nil {
		isTTY = *opts.IsTTYOverride
	} else {
		inFD := os.Stdin.Fd()
		outFD := os.Stdout.Fd()
		if opts != nil && opts.StdinFD != nil {
			inFD = *opts.StdinFD
		}
		if opts != nil && opts.StdoutFD != nil {
			outFD = *opts.StdoutFD
		}
		isTTY = IsTerminalFD(inFD) || IsTerminalFD(outFD)
	}

	var reasons []string
	checkTruthy := func(name string) {
		if v, ok := lookup(name); ok && isTruthyEnv(v) {
			reasons = append(reasons, name+"="+strings.TrimSpace(v))
		}
	}

	checkTruthy("CI")
	checkTruthy("GITLAB_CI")
	checkTruthy("GITHUB_ACTIONS")
	checkTruthy("BUILDKITE")
	checkTruthy("GAG_NON_INTERACTIVE")

	if v, ok := lookup("JENKINS_URL"); ok && strings.TrimSpace(v) != "" {
		reasons = append(reasons, "JENKINS_URL")
	}
	if v, ok := lookup("TERM"); ok && strings.EqualFold(strings.TrimSpace(v), "dumb") {
		reasons = append(reasons, "TERM=dumb")
	}
	if v, ok := lookup("NO_COLOR"); ok && strings.TrimSpace(v) != "" {
		reasons = append(reasons, "NO_COLOR")
	}

	res := CIDetectionResult{
		PseudoTTYDetected: isTTY,
		Reasons:           reasons,
	}

	if len(reasons) > 0 {
		// CI / non-interactive env signal ALWAYS overrides pseudo-TTY allocation.
		res.NonInteractive = true
		res.DisableTUI = true
		res.DisableANSI = true
		res.ForceFailClosed = true
		return res
	}

	if !isTTY {
		res.NonInteractive = true
		res.DisableTUI = true
		res.DisableANSI = true
		res.ForceFailClosed = true
		res.Reasons = append(res.Reasons, "no_tty")
	}
	return res
}

// ansiEscapePattern strips CSI, OSC, and 2-byte ESC terminal control sequences.
var ansiEscapePattern = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]`)

// StripANSI removes all ANSI/VT100 escape sequences from s.
func StripANSI(s string) string {
	return ansiEscapePattern.ReplaceAllString(s, "")
}

// NonInteractiveWriter wraps an io.Writer and strips ANSI escape sequences when DisableANSI is true.
type NonInteractiveWriter struct {
	dst         io.Writer
	disableANSI bool
	mu          sync.Mutex
}

// NewNonInteractiveWriter constructs an output writer honoring guard.DisableANSI.
func NewNonInteractiveWriter(dst io.Writer, disableANSI bool) *NonInteractiveWriter {
	return &NonInteractiveWriter{dst: dst, disableANSI: disableANSI}
}

// Write strips ANSI sequences when disableANSI is active before writing to dst.
func (w *NonInteractiveWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.disableANSI {
		return w.dst.Write(p)
	}
	cleaned := ansiEscapePattern.ReplaceAll(p, nil)
	if len(cleaned) == 0 {
		return len(p), nil
	}
	if _, err := w.dst.Write(cleaned); err != nil {
		return 0, err
	}
	return len(p), nil
}

// AskUserResolution represents the deterministic outcome of ResolveAskUser.
type AskUserResolution struct {
	Action  AskUserPolicy     `json:"action"`
	Answers map[string]string `json:"answers,omitempty"` // question_id -> selected option_id
	Skipped bool              `json:"skipped"`
}

// ApprovalResolution represents the deterministic outcome of ResolveApproval.
type ApprovalResolution struct {
	Allowed  bool   `json:"allowed"`
	Decision string `json:"decision"` // "allow" | "deny"
	Reason   string `json:"reason"`
	ExitCode int    `json:"exit_code"`
}

// NonInteractiveGuardConfig configures the CI anti-hang guard, deterministic prompt/approval policies,
// and wall-clock/cost hard ceilings.
type NonInteractiveGuardConfig struct {
	Detection      CIDetectionResult
	OnAskUser      AskUserPolicy
	OnApproval     ApprovalPolicyConfig
	Timeout        time.Duration
	MaxCostUSD     float64
	MaxTokens      int64
}

// NonInteractiveGuard prevents headless/CI jobs from ever hanging on interactive stdin prompts,
// enforces deterministic ask_user/approval policies, and trips time/budget circuit breakers.
type NonInteractiveGuard struct {
	cfg NonInteractiveGuardConfig

	mu         sync.Mutex
	spentUSD   float64
	spentToken int64
}

// NewNonInteractiveGuard creates a NonInteractiveGuard with fail-closed defaults.
func NewNonInteractiveGuard(cfg NonInteractiveGuardConfig) *NonInteractiveGuard {
	if cfg.OnAskUser == "" {
		cfg.OnAskUser = AskUserFail
	}
	if cfg.OnApproval.Mode == "" {
		cfg.OnApproval = ApprovalPolicyConfig{Mode: ApprovalDeny}
	}
	return &NonInteractiveGuard{cfg: cfg}
}

// Detection returns the underlying CI/non-interactive detection verdict.
func (g *NonInteractiveGuard) Detection() CIDetectionResult {
	return g.cfg.Detection
}

// WrapContext attaches the configured wall-clock --timeout hard ceiling to ctx.
func (g *NonInteractiveGuard) WrapContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if g.cfg.Timeout <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, g.cfg.Timeout)
}

// RecordSpend adds cost and token consumption and immediately fails closed when either hard ceiling is exceeded.
func (g *NonInteractiveGuard) RecordSpend(costUSD float64, tokens int64) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if costUSD > 0 {
		g.spentUSD += costUSD
	}
	if tokens > 0 {
		g.spentToken += tokens
	}
	if g.cfg.MaxCostUSD > 0 && g.spentUSD > g.cfg.MaxCostUSD {
		return ExitCodeFatal, fmt.Errorf("%w: cost $%.4f exceeds ceiling $%.4f", ErrBudgetExceeded, g.spentUSD, g.cfg.MaxCostUSD)
	}
	if g.cfg.MaxTokens > 0 && g.spentToken > g.cfg.MaxTokens {
		return ExitCodeFatal, fmt.Errorf("%w: tokens %d exceeds ceiling %d", ErrBudgetExceeded, g.spentToken, g.cfg.MaxTokens)
	}
	return ExitCodeOK, nil
}

// ResolveAskUser resolves an ask_user.request immediately without blocking on stdin.
func (g *NonInteractiveGuard) ResolveAskUser(ctx context.Context, req events.AskUserRequestPayload) (AskUserResolution, int, error) {
	if ctx != nil && ctx.Err() != nil {
		return AskUserResolution{}, ExitCodeTimeout, ctx.Err()
	}

	switch g.cfg.OnAskUser {
	case AskUserFail:
		return AskUserResolution{Action: AskUserFail}, ExitCodeFatal, fmt.Errorf("%w: ask_user.request %q rejected in non-interactive mode", ErrNonInteractiveAbort, req.RequestID)

	case AskUserSkip:
		return AskUserResolution{Action: AskUserSkip, Skipped: true}, ExitCodeOK, nil

	case AskUserDefaultRecommended:
		answers := make(map[string]string, len(req.Questions))
		for _, q := range req.Questions {
			chosen := ""
			for _, opt := range q.Options {
				if opt.Recommended {
					chosen = opt.ID
					break
				}
			}
			if chosen == "" && len(q.Options) > 0 {
				chosen = q.Options[0].ID
			}
			answers[q.ID] = chosen
		}
		return AskUserResolution{
			Action:  AskUserDefaultRecommended,
			Answers: answers,
		}, ExitCodeOK, nil

	default:
		return AskUserResolution{}, ExitCodeUsage, fmt.Errorf("%w: invalid ask_user policy %q", ErrInvalidMatrix, g.cfg.OnAskUser)
	}
}

// ResolveApproval evaluates an approval.request deterministically without blocking for human input.
// Any tainted approval request (len(req.TaintSources) > 0) is strictly hard-blocked fail-closed.
func (g *NonInteractiveGuard) ResolveApproval(ctx context.Context, req events.ApprovalRequestPayload, toolIsReadOnly bool) (ApprovalResolution, error) {
	if ctx != nil && ctx.Err() != nil {
		return ApprovalResolution{
			Allowed:  false,
			Decision: "deny",
			Reason:   ctx.Err().Error(),
			ExitCode: ExitCodeTimeout,
		}, ctx.Err()
	}

	// Coordinate with taint hard-block: tainted approval requests ALWAYS fail closed in non-interactive mode.
	if len(req.TaintSources) > 0 {
		reason := fmt.Sprintf("tainted approval request (%s) hard-blocked in non-interactive mode", strings.Join(req.TaintSources, ","))
		return ApprovalResolution{
			Allowed:  false,
			Decision: "deny",
			Reason:   reason,
			ExitCode: ExitCodeFatal,
		}, fmt.Errorf("%w: %s", ErrApprovalDenied, reason)
	}

	switch g.cfg.OnApproval.Mode {
	case ApprovalDeny:
		reason := fmt.Sprintf("approval.request %q for tool %q denied by fail-closed policy", req.RequestID, req.ToolName)
		return ApprovalResolution{
			Allowed:  false,
			Decision: "deny",
			Reason:   reason,
			ExitCode: ExitCodeFatal,
		}, fmt.Errorf("%w: %s", ErrApprovalDenied, reason)

	case ApprovalAllowReadOnly:
		if toolIsReadOnly {
			return ApprovalResolution{
				Allowed:  true,
				Decision: "allow",
				Reason:   "read-only tool permitted by allow-readonly policy",
				ExitCode: ExitCodeOK,
			}, nil
		}
		reason := fmt.Sprintf("mutating tool %q denied by allow-readonly policy", req.ToolName)
		return ApprovalResolution{
			Allowed:  false,
			Decision: "deny",
			Reason:   reason,
			ExitCode: ExitCodeFatal,
		}, fmt.Errorf("%w: %s", ErrApprovalDenied, reason)

	case ApprovalPolicyFile:
		doc := g.cfg.OnApproval.Doc
		if doc == nil {
			return ApprovalResolution{
				Allowed:  false,
				Decision: "deny",
				Reason:   "missing declarative approval policy document",
				ExitCode: ExitCodeFatal,
			}, ErrApprovalDenied
		}
		for _, rule := range doc.Rules {
			if rule.Tool == "*" || strings.EqualFold(strings.TrimSpace(rule.Tool), strings.TrimSpace(req.ToolName)) {
				act := strings.ToLower(strings.TrimSpace(rule.Action))
				if act == "allow" {
					reason := rule.Reason
					if reason == "" {
						reason = "matched allow rule in policy file"
					}
					return ApprovalResolution{
						Allowed:  true,
						Decision: "allow",
						Reason:   reason,
						ExitCode: ExitCodeOK,
					}, nil
				}
				reason := rule.Reason
				if reason == "" {
					reason = fmt.Sprintf("denied by policy rule for tool %q", req.ToolName)
				}
				return ApprovalResolution{
					Allowed:  false,
					Decision: "deny",
					Reason:   reason,
					ExitCode: ExitCodeFatal,
				}, fmt.Errorf("%w: %s", ErrApprovalDenied, reason)
			}
		}
		if strings.EqualFold(strings.TrimSpace(doc.DefaultAction), "allow") {
			return ApprovalResolution{
				Allowed:  true,
				Decision: "allow",
				Reason:   "permitted by policy default_action=allow",
				ExitCode: ExitCodeOK,
			}, nil
		}
		reason := fmt.Sprintf("tool %q denied by policy default_action", req.ToolName)
		return ApprovalResolution{
			Allowed:  false,
			Decision: "deny",
			Reason:   reason,
			ExitCode: ExitCodeFatal,
		}, fmt.Errorf("%w: %s", ErrApprovalDenied, reason)

	default:
		return ApprovalResolution{
			Allowed:  false,
			Decision: "deny",
			Reason:   "unknown approval policy mode",
			ExitCode: ExitCodeUsage,
		}, errors.New("channel: unknown approval policy mode")
	}
}
