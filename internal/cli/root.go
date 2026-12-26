package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"

	"github.com/peter061112/gag/internal/acp"
	"github.com/peter061112/gag/internal/buildinfo"
	"github.com/peter061112/gag/internal/uiembed"
	"github.com/peter061112/gag/internal/upgrade"
	"github.com/peter061112/gag/pkg/auth"
	"github.com/peter061112/gag/pkg/channel"
	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/subagent/isolated"
	"github.com/peter061112/gag/pkg/workspace"
)

// IOStreams encapsulates standard input/output/error streams and optional TTY overrides
// so the entire CLI is cleanly testable without touching process globals or os.Exit.
type IOStreams struct {
	In          io.Reader
	Out         io.Writer
	ErrOut      io.Writer
	IsStdinTTY  *bool
	IsStdoutTTY *bool
}

func (s IOStreams) normalized() IOStreams {
	if s.In == nil {
		s.In = strings.NewReader("")
	}
	if s.Out == nil {
		s.Out = io.Discard
	}
	if s.ErrOut == nil {
		s.ErrOut = io.Discard
	}
	return s
}

func (s IOStreams) stdinIsTTY() bool {
	if s.IsStdinTTY != nil {
		return *s.IsStdinTTY
	}
	if f, ok := s.In.(*os.File); ok {
		return term.IsTerminal(f.Fd())
	}
	return false
}

func (s IOStreams) stdoutIsTTY() bool {
	if s.IsStdoutTTY != nil {
		return *s.IsStdoutTTY
	}
	if f, ok := s.Out.(*os.File); ok {
		return term.IsTerminal(f.Fd())
	}
	return false
}

// ServeOptions configures the injected ServerRunner for `gag serve` / `gag server`.
type ServeOptions struct {
	Listen                  string        `json:"listen"`
	MetricsAddr             string        `json:"metrics_addr"`
	DrainTimeout            time.Duration `json:"drain_timeout"`
	MountPrefix             string        `json:"mount_prefix,omitempty"`
	BaseURL                 string        `json:"base_url,omitempty"`
	StateDir                string        `json:"state_dir,omitempty"`
	InsecureNoAuth          bool          `json:"insecure_no_auth,omitempty"`
	EnablePasswordTestLogin bool          `json:"enable_password_test_login,omitempty"`
	AuthToken               string        `json:"-"`
}

// ServerRunner launches the long-lived HTTP/SSE/WS/UI control plane without coupling
// internal/cli directly to internal/server.
type ServerRunner func(ctx context.Context, opts ServeOptions) error

// AttachOptions configures `gag attach <url>`.
type AttachOptions struct {
	SessionID string
	Token     string
	JSON      bool
}

// AttachRunner connects to a remote `gag serve` instance.
type AttachRunner func(ctx context.Context, targetURL string, opts AttachOptions, ioStreams IOStreams) error

// WorkerConnectOptions configures `gag worker connect`.
type WorkerConnectOptions struct {
	WorkerID       string
	TenantID       string
	CoordinatorURL string
	Transport      string
	AuthToken      string
	ProxyURL       string
	Labels         map[string]string
	SlotsCapacity  int
}

// ClusterOptions configures `gag cluster` subcommands.
type ClusterOptions struct {
	Action         string
	WorkerID       string
	CoordinatorURL string
	AuthToken      string
	StateDir       string
	JSON           bool
}

// MCPTestResult captures the outcome of `g mcp test <name>`.
type MCPTestResult struct {
	Name            string `json:"name"`
	Connected       bool   `json:"connected"`
	Transport       string `json:"transport"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	ToolCount       int    `json:"tool_count"`
	LatencyMS       int64  `json:"latency_ms"`
	Error           string `json:"error,omitempty"`
}

// DiskStat summarizes filesystem capacity and inode availability for `g doctor`.
type DiskStat struct {
	Path        string  `json:"path"`
	FreeBytes   uint64  `json:"free_bytes"`
	TotalBytes  uint64  `json:"total_bytes"`
	FreeInodes  uint64  `json:"free_inodes"`
	TotalInodes uint64  `json:"total_inodes"`
	UsedPercent float64 `json:"used_percent"`
}

// GitProbeResult summarizes Git and worktree availability for `g doctor`.
type GitProbeResult struct {
	Available         bool   `json:"available"`
	Version           string `json:"version,omitempty"`
	InRepo            bool   `json:"in_repo"`
	WorktreeAvailable bool   `json:"worktree_available"`
	Error             string `json:"error,omitempty"`
}

// DoctorProbes provides injectable diagnostic probes for deterministic testing of `g doctor`.
type DoctorProbes struct {
	HTTPClient       *http.Client
	LinuxHooks       *isolated.LinuxProbeHooks
	PlatformOS       string
	SeatbeltProbe    func(ctx context.Context) (bool, string)
	DTFSProbe        func(ctx context.Context, workDir string) (status, summary string, details map[string]any)
	GitProbe         func(ctx context.Context, workDir string) GitProbeResult
	DiskProbe        func(path string) (DiskStat, error)
	MCPProbe         func(ctx context.Context, name string, srv config.MCPServerConfig) (MCPTestResult, error)
	LookPath         func(name string) (string, error)
	AliasTargetProbe func() (path string, resolved string, isGag bool, err error)
	CompletionProbe  func(homeDir string) (installed bool, rcPath string)
	AuthStore        auth.CredentialStore
}

// Dependencies collects optional injectable collaborators for deterministic testing
// and decoupled host wiring (such as ServerRunner).
type Dependencies struct {
	ServerRunner         ServerRunner
	AttachRunner         AttachRunner
	RuntimeFactory       func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error)
	AuthStoreFactory     func(path string) auth.CredentialStore
	AuthClientFactory    func(cfg *config.Config, store auth.CredentialStore) *auth.DeviceLoginClient
	UpgradeOptionsMutate func(opts *upgrade.Options)
	MCPTestFunc          func(ctx context.Context, name string, srv config.MCPServerConfig) (MCPTestResult, error)
	MCPOAuthFunc         func(ctx context.Context, name string, srv config.MCPServerConfig, store mcp.TokenStore) (mcp.OAuthToken, error)
	MCPServerFactory     func(opts mcp.ServerOptions) (*mcp.Server, error)
	ACPServerFactory     func(cfg acp.ServerConfig) (*acp.Server, error)
	WorkerConnectFunc    func(ctx context.Context, opts WorkerConnectOptions) error
	ClusterClientFunc    func(ctx context.Context, opts ClusterOptions) (any, error)
	BatchExecutorFactory func(ctx context.Context, rc *ResolvedCLIContext) (channel.BatchExecutor, error)
	EditorFunc           func(ctx context.Context, initial string) (string, error)
	ShellExecFunc        func(ctx context.Context, dir, command string) (string, int, error)
	ClipboardFunc        func(text string) error
	BrowserOpener        func(ctx context.Context, targetURL string) error
	TUIRunner            func(ctx context.Context, rc *ResolvedCLIContext, ioStreams IOStreams) error
	DoctorProbes         *DoctorProbes
	Env                  map[string]string
	WorkDir              string
	HomeDir              string
	XDGConfigHome        string
	SystemConfigPath     string
	SkipSystemConfig     bool
	Clock                func() time.Time
	Redactor             *redactor.Redactor
}

// GlobalFlags stores all top-level CLI flags shared by interactive, headless, and ops commands.
type GlobalFlags struct {
	Print              bool
	Model              string
	MaxOutputTokens    int
	Effort             string
	PermissionMode     string
	Profile            string
	BaseURL            string
	TokenStdin         bool
	StrictConfig       bool
	Ephemeral          bool
	StateDir           string
	AppendSystemPrompt string
	MaxTurns           int
	Resume             string
	SessionID          string
	Continue           bool
	OutputFile         string
	OutputFormat       string
	OutputSchema       string
	WritableDirs       []string
	Worktree           bool
	JSON               bool
	Version            bool
}

// ResolvedCLIContext contains the loaded 7-layer config, resolved paths, model catalog,
// normalized writable directories, Zone 4 prompt addition, and redactor for a command invocation.
type ResolvedCLIContext struct {
	Flags              GlobalFlags
	LoadResult         *config.LoadResult
	Config             config.Config
	Catalog            *config.ModelCatalog
	HomeDir            string
	XDGConfigHome      string
	ConfigDir          string
	StateDir           string
	SessionsDir        string
	WorkDir            string
	RepoRoot           string
	WritableDirs       []string
	AppendSystemPrompt string
	AuthFilePath       string
	TokenStdinValue    string
	Redactor           *redactor.Redactor
	Env                map[string]string
	Deps               Dependencies
}

type cliApp struct {
	ctx   context.Context
	io    IOStreams
	deps  Dependencies
	flags GlobalFlags
	red   *redactor.Redactor
}

func newCLIApp(ctx context.Context, ioStreams IOStreams, deps Dependencies) *cliApp {
	if ctx == nil {
		ctx = context.Background()
	}
	red := deps.Redactor
	if red == nil {
		red = redactor.New()
	}
	return &cliApp{
		ctx:  ctx,
		io:   ioStreams.normalized(),
		deps: deps,
		red:  red,
	}
}

func (a *cliApp) now() time.Time {
	if a.deps.Clock != nil {
		return a.deps.Clock().UTC()
	}
	return time.Now().UTC()
}

func (a *cliApp) lookupEnv(key string) (string, bool) {
	if a.deps.Env != nil {
		v, ok := a.deps.Env[key]
		return v, ok
	}
	return os.LookupEnv(key)
}

func (a *cliApp) resolvePaths() (homeDir, xdgConfigHome, configDir, stateDir, workDir, repoRoot string) {
	homeDir = strings.TrimSpace(a.deps.HomeDir)
	if homeDir == "" {
		if h, ok := a.lookupEnv("HOME"); ok && strings.TrimSpace(h) != "" {
			homeDir = strings.TrimSpace(h)
		} else {
			homeDir, _ = os.UserHomeDir()
		}
	}

	xdgConfigHome = strings.TrimSpace(a.deps.XDGConfigHome)
	if xdgConfigHome == "" {
		if x, ok := a.lookupEnv("XDG_CONFIG_HOME"); ok && strings.TrimSpace(x) != "" {
			xdgConfigHome = strings.TrimSpace(x)
		} else if homeDir != "" {
			xdgConfigHome = filepath.Join(homeDir, ".config")
		}
	}

	if xdgConfigHome != "" {
		configDir = filepath.Join(xdgConfigHome, "gag")
	} else if homeDir != "" {
		configDir = filepath.Join(homeDir, ".config", "gag")
	}

	workDir = strings.TrimSpace(a.deps.WorkDir)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	if abs, err := filepath.Abs(workDir); err == nil {
		workDir = abs
	}

	repoRoot = findRepoRoot(workDir)
	if repoRoot == "" {
		repoRoot = workDir
	}

	// Precedence: --state-dir CLI flag > GAG_STATE_DIR env > XDG_STATE_HOME/gag > ~/.local/state/gag.
	stateDir = strings.TrimSpace(a.flags.StateDir)
	if stateDir == "" {
		if envState, ok := a.lookupEnv("GAG_STATE_DIR"); ok && strings.TrimSpace(envState) != "" {
			stateDir = strings.TrimSpace(envState)
		} else if xdgState, ok := a.lookupEnv("XDG_STATE_HOME"); ok && strings.TrimSpace(xdgState) != "" {
			stateDir = filepath.Join(strings.TrimSpace(xdgState), "gag")
		} else if homeDir != "" {
			stateDir = filepath.Join(homeDir, ".local", "state", "gag")
		} else {
			stateDir = filepath.Join(os.TempDir(), "gag-state")
		}
	}
	if abs, err := filepath.Abs(stateDir); err == nil {
		stateDir = abs
	}

	return homeDir, xdgConfigHome, configDir, stateDir, workDir, repoRoot
}

func findRepoRoot(start string) string {
	dir := strings.TrimSpace(start)
	if dir == "" {
		return ""
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	cur := dir
	for {
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		if _, err := os.Stat(filepath.Join(cur, ".gag")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func (a *cliApp) buildLoadOptions(strict bool) config.LoadOptions {
	homeDir, xdgConfigHome, _, _, workDir, repoRoot := a.resolvePaths()
	skipSys := a.deps.SkipSystemConfig
	if !skipSys && a.deps.SystemConfigPath == "" && a.deps.HomeDir != "" {
		// Isolated home tests default to skipping host /etc/gag/config.toml unless explicitly configured.
		skipSys = true
	}

	cliOverrides := config.CLIOverrides{
		BaseURL:        strings.TrimSpace(a.flags.BaseURL),
		Profile:        strings.TrimSpace(a.flags.Profile),
		Model:          strings.TrimSpace(a.flags.Model),
		Effort:         strings.TrimSpace(a.flags.Effort),
		PermissionMode: strings.TrimSpace(a.flags.PermissionMode),
	}
	if a.flags.MaxOutputTokens > 0 {
		v := a.flags.MaxOutputTokens
		cliOverrides.MaxOutputTokens = &v
	}

	return config.LoadOptions{
		WorkDir:          workDir,
		RepoRoot:         repoRoot,
		HomeDir:          homeDir,
		XDGConfigHome:    xdgConfigHome,
		SystemConfigPath: a.deps.SystemConfigPath,
		SkipSystemConfig: skipSys,
		Profile:          strings.TrimSpace(a.flags.Profile),
		Strict:           strict,
		Env:              a.deps.Env,
		CLI:              cliOverrides,
		Redactor:         a.red,
	}
}

// resolveContext loads configuration (enforcing --strict-config BEFORE any auth/network I/O),
// merges the model catalog, normalizes --writable-dir paths, and loads --append-system-prompt.
func (a *cliApp) resolveContext(emitWarnings bool) (*ResolvedCLIContext, error) {
	// Validate CLI flags upfront before touching config/auth/network.
	if strings.TrimSpace(a.flags.Effort) != "" {
		if _, _, err := spi.ParseEffort(a.flags.Effort); err != nil {
			return nil, usageError("invalid --effort %q: %v", a.flags.Effort, err)
		}
	}
	if strings.TrimSpace(a.flags.PermissionMode) != "" {
		if _, err := spi.ParsePermissionMode(a.flags.PermissionMode); err != nil {
			return nil, usageError("invalid --permission-mode %q: %v", a.flags.PermissionMode, err)
		}
	}
	if a.flags.MaxTurns < 0 {
		return nil, usageError("--max-turns must be non-negative")
	}
	outFmt := strings.ToLower(strings.TrimSpace(a.flags.OutputFormat))
	if outFmt != "" && outFmt != "text" && outFmt != "json" {
		return nil, usageError("invalid --output-format %q (want text or json)", a.flags.OutputFormat)
	}

	homeDir, xdgConfigHome, configDir, stateDir, workDir, repoRoot := a.resolvePaths()
	loadOpts := a.buildLoadOptions(a.flags.StrictConfig)

	// Strictly run config.Load BEFORE any auth store read or network call!
	loadRes, err := config.Load(loadOpts)
	if err != nil {
		return nil, err
	}
	if emitWarnings && len(loadRes.Diagnostics) > 0 {
		for _, diag := range loadRes.Diagnostics {
			a.writeRedactedErr("warning: %s\n", diag.String())
		}
	}

	catalog := buildMergedModelCatalog(&loadRes.Config)

	// Normalize --writable-dir with symlink resolution so directory traversal is prevented.
	writableDirs := make([]string, 0, len(a.flags.WritableDirs))
	for _, rawDir := range a.flags.WritableDirs {
		if strings.TrimSpace(rawDir) == "" {
			continue
		}
		canon, _, _ := policy.ResolveCanonicalPath(rawDir, workDir, homeDir)
		writableDirs = append(writableDirs, canon)
	}

	// Resolve --append-system-prompt (supports inline text or @file).
	appendPrompt, err := resolveAppendSystemPrompt(a.flags.AppendSystemPrompt, workDir)
	if err != nil {
		return nil, usageError("invalid --append-system-prompt: %v", err)
	}

	authPath := auth.DefaultAuthFilePath(homeDir, xdgConfigHome)
	if !a.flags.Ephemeral {
		if mkErr := ensureSecureDir(stateDir); mkErr != nil {
			return nil, fmt.Errorf("create state dir %q: %w", stateDir, mkErr)
		}
	}

	rc := &ResolvedCLIContext{
		Flags:              a.flags,
		LoadResult:         loadRes,
		Config:             loadRes.Config,
		Catalog:            catalog,
		HomeDir:            homeDir,
		XDGConfigHome:      xdgConfigHome,
		ConfigDir:          configDir,
		StateDir:           stateDir,
		SessionsDir:        filepath.Join(stateDir, "sessions"),
		WorkDir:            workDir,
		RepoRoot:           repoRoot,
		WritableDirs:       writableDirs,
		AppendSystemPrompt: appendPrompt,
		AuthFilePath:       authPath,
		Redactor:           a.red,
		Env:                a.deps.Env,
		Deps:               a.deps,
	}
	return rc, nil
}

func buildMergedModelCatalog(cfg *config.Config) *config.ModelCatalog {
	cat := config.NewModelCatalog()
	if cfg == nil {
		return cat
	}
	for _, f := range cfg.ModelCatalogFiles {
		if strings.TrimSpace(f) != "" {
			_ = cat.MergeOverlayFile(f)
		}
	}
	if len(cfg.Models.Catalog) > 0 {
		_ = cat.MergeOverlayMap(cfg.Models.Catalog)
	}
	return cat
}

func resolveAppendSystemPrompt(raw, workDir string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.HasPrefix(trimmed, "@") {
		path := strings.TrimSpace(trimmed[1:])
		if path == "" {
			return "", errors.New("empty @file path")
		}
		if !filepath.IsAbs(path) && workDir != "" {
			path = filepath.Join(workDir, path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(data)), nil
	}
	return trimmed, nil
}

func ensureSecureDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func (a *cliApp) authStoreFor(authPath string) auth.CredentialStore {
	if a.deps.AuthStoreFactory != nil {
		return a.deps.AuthStoreFactory(authPath)
	}
	return auth.NewFileCredentialStore(authPath)
}

func (a *cliApp) writeRedactedErr(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if a.red != nil {
		msg, _ = a.red.RedactString(msg)
	}
	_, _ = io.WriteString(a.io.ErrOut, msg)
}

func (a *cliApp) writeJSONOut(v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	out := string(raw)
	if a.red != nil {
		out, _ = a.red.RedactString(out)
	}
	_, err = fmt.Fprintln(a.io.Out, out)
	return err
}

func (a *cliApp) createRuntime(ctx context.Context, rc *ResolvedCLIContext, ephemeral bool) (*gag.Runtime, error) {
	if a.deps.RuntimeFactory != nil {
		return a.deps.RuntimeFactory(ctx, rc)
	}
	return a.buildDefaultRuntime(ctx, rc, ephemeral)
}

// zone4AppendInterceptor injects --append-system-prompt strictly into Zone 4
// so Zone 2 BaseSystemPrompt and BasePrefixHash remain 100% byte-identical.
type zone4AppendInterceptor struct {
	hooks.BaseInterceptor
	text string
}

func (z *zone4AppendInterceptor) OnLLMRequest(_ context.Context, ev *hooks.LLMRequestEvent) error {
	if strings.TrimSpace(z.text) != "" {
		ev.Zone4Additions = append(ev.Zone4Additions, z.text)
	}
	return nil
}

func buildCLIInterceptors(appendSystemPrompt string) *hooks.InterceptorChain {
	if strings.TrimSpace(appendSystemPrompt) == "" {
		return nil
	}
	ic := hooks.NewInterceptorChain(nil, nil)
	ic.Register(hooks.InterceptorEntry{
		Name:        "cli-append-system-prompt-zone4",
		Priority:    100,
		FailureMode: hooks.FailureModeObserveOnly,
		Handler:     &zone4AppendInterceptor{text: appendSystemPrompt},
	})
	return ic
}

func (a *cliApp) buildDefaultRuntime(ctx context.Context, rc *ResolvedCLIContext, ephemeral bool) (*gag.Runtime, error) {
	baseURL := strings.TrimSpace(rc.Config.BaseURL)
	if baseURL == "" {
		return nil, auth.ErrMissingBaseURL
	}

	resolveOpts := auth.CredentialResolveOptions{
		TokenStdinValue: rc.TokenStdinValue,
		Env:             a.deps.Env,
		Store:           a.authStoreFor(rc.AuthFilePath),
		ForInference:    true,
	}
	var apiKey string
	if strings.EqualFold(rc.Config.AuthMode, "none") {
		apiKey = ""
	} else {
		cred, err := auth.ResolveCredential(baseURL, resolveOpts)
		if err != nil {
			if rc.Config.APIKey != "" {
				apiKey = rc.Config.APIKey
			} else {
				return nil, err
			}
		} else {
			apiKey = cred.Token
		}
	}
	if apiKey != "" {
		rc.Redactor.RegisterLiteral("api_key", apiKey)
	}

	proto := llm.ProtocolOpenAIChat
	model := strings.TrimSpace(rc.Config.Model)
	if model == "" {
		model = "gpt-5"
	}
	var caps llm.ModelCapabilities
	if spec, ok := rc.Catalog.Get(model); ok {
		switch spec.WireAPI {
		case "anthropic_messages":
			proto = llm.ProtocolAnthropic
		case "openai_responses":
			proto = llm.ProtocolOpenAIResponses
		default:
			proto = llm.ProtocolOpenAIChat
		}
		caps = modelCapabilitiesFromSpec(&spec)
	}

	authMode := llm.AuthBearer
	if strings.EqualFold(rc.Config.AuthMode, "none") {
		authMode = llm.AuthNone
	} else if proto == llm.ProtocolAnthropic {
		authMode = llm.AuthXAPIKey
	}

	client, err := llm.NewClient(llm.Config{
		ProviderName: rc.Config.Provider,
		Protocol:     proto,
		BaseURL:      baseURL,
		APIKey:       apiKey,
		AuthMode:     authMode,
		Capabilities: caps,
		Redactor:     rc.Redactor,
	})
	if err != nil {
		return nil, err
	}

	ws, err := workspace.New(workspace.Config{
		RootDir:  rc.WorkDir,
		Redactor: rc.Redactor,
		ReadOnly: rc.Config.PermissionMode == spi.PermissionReadOnly,
	})
	if err != nil {
		return nil, err
	}

	polEngine, _, err := policy.NewEngine(policy.EngineConfig{
		InitialMode:   string(rc.Config.PermissionMode),
		WorkspaceRoot: rc.WorkDir,
		WritableDirs:  rc.WritableDirs,
		HomeDir:       rc.HomeDir,
		Headless:      rc.Flags.Print || rc.Flags.JSON,
	})
	if err != nil {
		return nil, err
	}

	var spiller compaction.ArtifactSpiller
	if !ephemeral && strings.TrimSpace(rc.StateDir) != "" {
		spiller = &compaction.FileSpiller{Dir: filepath.Join(rc.StateDir, "spill")}
	}
	defaultCompactor := compaction.NewCompactor(compaction.CompactorConfig{
		Summarizer: gag.NewProviderSummarizer(client, caps),
		Spiller:    spiller,
	})

	var opts []gag.Option
	opts = append(opts,
		gag.WithProvider(client),
		gag.WithWorkspace(ws),
		gag.WithPolicy(polEngine),
		gag.WithRedactor(rc.Redactor),
		gag.WithCompactor(defaultCompactor),
	)
	if ic := buildCLIInterceptors(rc.AppendSystemPrompt); ic != nil {
		opts = append(opts, gag.WithInterceptors(ic))
	}
	if ephemeral {
		opts = append(opts, gag.WithRuntimeStore(gag.NewMemRuntimeStore()))
	} else {
		if mkErr := ensureSecureDir(rc.SessionsDir); mkErr != nil {
			return nil, mkErr
		}
		st, stErr := gag.NewJSONLRuntimeStore(rc.SessionsDir)
		if stErr != nil {
			return nil, stErr
		}
		opts = append(opts, gag.WithRuntimeStore(st))
	}

	return gag.Start(ctx, gag.Config{
		Model:                 model,
		Protocol:              proto,
		ModelCapabilities:     caps,
		CompactionOptions:     compaction.PolicyOptions{MaxOutputCap: int64(rc.Config.MaxOutputTokens)},
		WorkspaceDir:          rc.WorkDir,
		Surface:               "cli",
		DefaultEffort:         rc.Config.Effort,
		DefaultMaxTurns:       rc.Flags.MaxTurns,
		DefaultPermissionMode: rc.Config.PermissionMode,
	}, opts...)
}

func modelCapabilitiesFromSpec(spec *config.ModelSpec) llm.ModelCapabilities {
	if spec == nil {
		return llm.ModelCapabilities{}
	}
	caps := llm.ModelCapabilities{
		ModelFamily:                        spec.Dialect,
		TokenizerFamily:                    spec.TokenizerFamily,
		ContextLimit:                       int64(spec.ContextWindow),
		MaxOutput:                          spec.MaxOutput,
		DefaultMaxOutput:                   spec.DefaultMaxOutput,
		MaxImageBytes:                      int(spec.MaxImageBytes),
		InputModalities:                    append([]string(nil), spec.InputModalities...),
		RequireReasoningRoundtripWithTools: spec.RequireReasoningRoundtripTools,
		IgnoreSamplingParamsWhenThinking:   spec.IgnoreSamplingParamsWhenThink,
	}
	if len(spec.EffortMaxOutput) > 0 {
		caps.EffortMaxOutput = make(map[spi.EffortLevel]int, len(spec.EffortMaxOutput))
		for lvl, capTok := range spec.EffortMaxOutput {
			caps.EffortMaxOutput[lvl] = capTok
		}
	}
	if len(spec.EffortWireMap) > 0 {
		caps.EffortWireMap = make(map[spi.EffortLevel]llm.EffortWireSpec, len(spec.EffortWireMap))
		for lvl, wire := range spec.EffortWireMap {
			caps.EffortWireMap[lvl] = llm.EffortWireSpec{
				ReasoningEffort: wire.ReasoningEffort,
				AnthropicEffort: wire.OutputEffort,
				ThinkingType:    wire.ThinkingType,
				BudgetTokens:    wire.ThinkingBudget,
			}
		}
	}
	if spec.WireQuirks != nil {
		caps.WireQuirks = llm.WireQuirks{
			OmitStreamOptions:      spec.WireQuirks.OmitStreamOptions,
			OmitPromptCacheKey:     spec.WireQuirks.OmitPromptCacheKey,
			ExtractInlineThinkTags: spec.WireQuirks.ExtractInlineThinkTags,
			MaxToolCallIDLen:       spec.WireQuirks.MaxToolCallIDLen,
		}
	}
	if spec.Pricing != nil {
		caps.Pricing = llm.ModelPricing{
			InputPerMillion:      spec.Pricing.InputPer1M,
			OutputPerMillion:     spec.Pricing.OutputPer1M,
			CacheReadPerMillion:  spec.Pricing.CacheReadPer1M,
			CacheWritePerMillion: spec.Pricing.CacheWritePer1M,
			Currency:             spec.Pricing.Currency,
			Known:                true,
		}
	}
	return caps
}

// NewRootCmd constructs the complete Cobra command tree for `gag` (and its `g` alias).
func NewRootCmd(ctx context.Context, ioStreams IOStreams, deps Dependencies) *cobra.Command {
	app := newCLIApp(ctx, ioStreams, deps)

	rootCmd := &cobra.Command{
		Use:           "gag [prompt]",
		Short:         "Standalone general-purpose agent CLI and automation worker",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.flags.Version {
				return app.runVersion(app.flags.JSON)
			}
			return app.runRoot(cmd, args)
		},
	}

	rootCmd.SetIn(app.io.In)
	rootCmd.SetOut(app.io.Out)
	rootCmd.SetErr(app.io.ErrOut)

	pf := rootCmd.PersistentFlags()
	pf.BoolVarP(&app.flags.Print, "print", "p", false, "headless single-shot execution printing output directly to stdout")
	pf.StringVar(&app.flags.Model, "model", "", "model ID or alias")
	pf.IntVar(&app.flags.MaxOutputTokens, "max-output-tokens", 0, "override per-turn max output tokens (0 = use model effort-aware default)")
	pf.StringVar(&app.flags.Effort, "effort", "", "reasoning effort tier (none|low|medium|high|xhigh|max|ultra, optional +ultra)")
	pf.StringVar(&app.flags.PermissionMode, "permission-mode", "", "permission mode (read-only|plan|workspace-write|auto|danger-full-access|bypassPermissions)")
	pf.StringVar(&app.flags.Profile, "profile", "", "named configuration profile")
	pf.StringVar(&app.flags.BaseURL, "base-url", "", "upstream API or gateway base URL (unconfigured by default)")
	pf.BoolVar(&app.flags.TokenStdin, "token-stdin", false, "read authentication token from a single line on stdin")
	pf.BoolVar(&app.flags.StrictConfig, "strict-config", false, "fail closed (exit 2) on unknown/deprecated config keys before auth or network")
	pf.BoolVar(&app.flags.Ephemeral, "ephemeral", false, "disable on-disk session persistence and history writes")
	pf.StringVar(&app.flags.StateDir, "state-dir", "", "override runtime state and session directory (overrides GAG_STATE_DIR)")
	pf.StringVar(&app.flags.AppendSystemPrompt, "append-system-prompt", "", "append task-level guidance into Zone 4 (inline text or @file)")
	pf.IntVar(&app.flags.MaxTurns, "max-turns", 0, "maximum ReAct turns before pausing cleanly with exit code 5")
	pf.StringVar(&app.flags.Resume, "resume", "", "resume an existing persisted session ID")
	pf.StringVar(&app.flags.SessionID, "session-id", "", "bind execution to a specific session ID")
	pf.BoolVarP(&app.flags.Continue, "continue", "c", false, "continue the most recently active session in the current workspace")
	pf.StringVarP(&app.flags.OutputFile, "output", "o", "", "atomically write final result to file")
	pf.StringVar(&app.flags.OutputFormat, "output-format", "text", "final output format in headless mode (text|json)")
	pf.StringVar(&app.flags.OutputSchema, "output-schema", "", "JSON Schema file path or inline JSON constraining final output")
	pf.StringArrayVar(&app.flags.WritableDirs, "writable-dir", nil, "repeatable allowlist of directories permitted for writes")
	pf.BoolVar(&app.flags.Worktree, "worktree", false, "run inside an isolated git worktree")
	pf.BoolVar(&app.flags.JSON, "json", false, "emit structured JSON (or canonical NDJSON event stream in exec/print mode)")
	rootCmd.Flags().BoolVarP(&app.flags.Version, "version", "v", false, "print build version and exit")

	// Register subcommands.
	rootCmd.AddCommand(
		app.newExecCmd(),
		app.newCompletionCmd(rootCmd),
		app.newSetupCompletionCmd(),
		app.newConfigCmd(),
		app.newDoctorCmd(),
		app.newSessionsCmd(),
		app.newInitCmd(),
		app.newMCPCmd(),
		app.newSkillCmd(),
		app.newLoginCmd(),
		app.newLogoutCmd(),
		app.newWhoamiCmd(),
		app.newACPCmd(),
		app.newServeCmd(),
		app.newAttachCmd(),
		app.newWorkerCmd(),
		app.newClusterCmd(),
		app.newAuditCmd(),
		app.newRecordCmd(),
		app.newReplayCmd(),
		app.newEvalCmd(),
		app.newUpgradeCmd(),
		app.newAliasCmd(),
		app.newSleepCmd(),
		app.newVersionCmd(),
	)

	// Register fast offline (<100ms, zero-network) dynamic completion callbacks.
	app.registerDynamicCompletions(rootCmd)

	return rootCmd
}

func (a *cliApp) runRoot(cmd *cobra.Command, args []string) error {
	// Resolve context (strict-config runs BEFORE auth/network!).
	rc, err := a.resolveContext(true)
	if err != nil {
		return err
	}

	// Read optional --token-stdin before inspecting piped prompt stdin.
	if a.flags.TokenStdin {
		tok, tErr := auth.ReadTokenFromStdin(a.io.In)
		if tErr != nil {
			return tErr
		}
		rc.TokenStdinValue = tok
		rc.Redactor.RegisterLiteral("token_stdin", tok)
	}

	stdinTTY := a.io.stdinIsTTY()
	stdoutTTY := a.io.stdoutIsTTY()
	ciRes := channel.DetectNonInteractiveCI(&channel.CIDetectionOptions{
		LookupEnv:     a.lookupEnv,
		IsTTYOverride: boolPtr(stdinTTY && stdoutTTY),
	})

	forceHeadless := a.flags.Print ||
		a.flags.JSON ||
		strings.TrimSpace(a.flags.OutputSchema) != "" ||
		strings.EqualFold(strings.TrimSpace(a.flags.OutputFormat), "json") ||
		strings.TrimSpace(a.flags.OutputFile) != "" ||
		len(args) > 0 ||
		!stdinTTY ||
		!stdoutTTY

	// When stdin is piped (and not consumed by --token-stdin) or headless flags/prompt args are present:
	if forceHeadless || (ciRes.DisableTUI && !isOnlyTermOrNoColor(ciRes.Reasons)) {
		return a.runHeadless(rc, args, !stdinTTY && !a.flags.TokenStdin, ciRes)
	}

	// Interactive TTY TUI mode (also supports TERM=dumb / NO_COLOR / narrow width degradation).
	if a.deps.TUIRunner != nil {
		return a.deps.TUIRunner(a.ctx, rc, a.io)
	}
	return a.runInteractiveTUI(rc)
}

func isOnlyTermOrNoColor(reasons []string) bool {
	if len(reasons) == 0 {
		return false
	}
	for _, r := range reasons {
		if r != "TERM=dumb" && r != "NO_COLOR" {
			return false
		}
	}
	return true
}

func boolPtr(v bool) *bool { return &v }

// Execute runs the CLI with the provided context, argument vector, I/O streams, and dependencies,
// returning the deterministic exit code without ever calling os.Exit.
func Execute(ctx context.Context, args []string, ioStreams IOStreams, deps Dependencies) int {
	ioStreams = ioStreams.normalized()
	red := deps.Redactor
	if red == nil {
		red = redactor.New()
		deps.Redactor = red
	}

	rootCmd := NewRootCmd(ctx, ioStreams, deps)
	rootCmd.SetArgs(args)

	// Guard Cobra's internal flag error reporting so errors never leak to stdout.
	var errBuf bytes.Buffer
	origErr := ioStreams.ErrOut
	rootCmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return &ExitError{Code: ExitCodeUsage, Err: err}
	})

	err := rootCmd.ExecuteContext(ctx)
	if errBuf.Len() > 0 {
		msg, _ := red.RedactString(errBuf.String())
		_, _ = io.WriteString(origErr, msg)
	}
	if err == nil {
		return ExitCodeOK
	}

	code := ClassifyExitCode(err)
	// Map unknown command / Cobra argument validation errors to ExitCodeUsage (2).
	if code == ExitCodeError && isCobraUsageError(err) {
		code = ExitCodeUsage
	}

	var exitErr *ExitError
	silent := errors.As(err, &exitErr) && exitErr.Silent
	if !silent {
		msg := err.Error()
		msg, _ = red.RedactString(msg)
		if msg != "" && !strings.HasSuffix(msg, "\n") {
			msg += "\n"
		}
		_, _ = io.WriteString(origErr, msg)
	}
	return code
}

func isCobraUsageError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.HasPrefix(msg, "unknown command ") ||
		strings.HasPrefix(msg, "unknown flag: ") ||
		strings.HasPrefix(msg, "unknown shorthand flag: ") ||
		strings.HasPrefix(msg, "accepts ") ||
		strings.HasPrefix(msg, "requires at least ") ||
		strings.HasPrefix(msg, "required flag(s) ") ||
		strings.HasPrefix(msg, "invalid argument ")
}

func currentBuildInfo() buildinfo.Info {
	info := buildinfo.Current()
	info.Variant = uiembed.Variant()
	return info
}
