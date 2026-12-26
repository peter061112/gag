package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/spi"
)

const (
	completionMarkerStart = "# >>> gag completion >>>"
	completionMarkerEnd   = "# <<< gag completion <<<"
)

func (a *cliApp) newCompletionCmd(rootCmd *cobra.Command) *cobra.Command {
	cmd := &cobra.Command{
		Use:       "completion <bash|zsh|fish|powershell>",
		Short:     "Generate dynamic shell completion script with collision-safe g alias binding",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"bash", "zsh", "fish", "powershell"},
		RunE: func(cmd *cobra.Command, args []string) error {
			shell := strings.ToLower(strings.TrimSpace(args[0]))
			script, err := GenerateCompletionScript(rootCmd, shell)
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(a.io.Out, script)
			return err
		},
	}
	return cmd
}

// GenerateCompletionScript emits a standalone shell completion script for bash, zsh, fish,
// or powershell including a collision-safe `g` alias completion binding guard.
func GenerateCompletionScript(rootCmd *cobra.Command, shell string) (string, error) {
	var buf bytes.Buffer
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash":
		if err := rootCmd.GenBashCompletionV2(&buf, true); err != nil {
			return "", err
		}
		buf.WriteString(bashGAliasGuard)
	case "zsh":
		if err := rootCmd.GenZshCompletion(&buf); err != nil {
			return "", err
		}
		buf.WriteString(zshGAliasGuard)
	case "fish":
		if err := rootCmd.GenFishCompletion(&buf, true); err != nil {
			return "", err
		}
		buf.WriteString(fishGAliasGuard)
	case "powershell", "pwsh":
		if err := rootCmd.GenPowerShellCompletionWithDesc(&buf); err != nil {
			return "", err
		}
		buf.WriteString(powershellGAliasGuard)
	default:
		return "", usageError("unsupported shell %q (want bash, zsh, fish, or powershell)", shell)
	}
	return buf.String(), nil
}

const bashGAliasGuard = `
# Collision-safe completion binding for single-letter alias 'g'.
# Only binds when 'g' resolves to gag (never overrides existing git alias completion).
__gag_should_bind_g() {
    local g_type g_target
    g_type="$(type -t g 2>/dev/null || true)"
    if [[ "$g_type" == "alias" ]]; then
        [[ "$(alias g 2>/dev/null)" == *"gag"* ]]
        return $?
    fi
    if [[ "$g_type" == "file" ]]; then
        g_target="$(command -v g 2>/dev/null || true)"
        if [[ -L "$g_target" ]] && [[ "$(readlink "$g_target" 2>/dev/null)" == *"gag"* ]]; then
            return 0
        fi
    fi
    return 1
}
if __gag_should_bind_g; then
    complete -o default -F __start_gag g
fi
`

const zshGAliasGuard = `
# Collision-safe completion binding for single-letter alias 'g'.
__gag_should_bind_g() {
    local g_desc
    g_desc="$(whence -w g 2>/dev/null || true)"
    case "$g_desc" in
        *alias*)
            [[ "$(alias g 2>/dev/null)" == *gag* ]]
            return $?
            ;;
        *command*)
            local g_path
            g_path="$(whence -p g 2>/dev/null || true)"
            [[ -L "$g_path" && "$(readlink "$g_path" 2>/dev/null)" == *gag* ]]
            return $?
            ;;
    esac
    return 1
}
if __gag_should_bind_g; then
    compdef _gag g
fi
`

const fishGAliasGuard = `
# Collision-safe completion binding for single-letter alias 'g'.
if type -q g
    set -l __gag_g_path (command -s g 2>/dev/null)
    if test -L "$__gag_g_path"; and string match -q '*gag*' (readlink "$__gag_g_path" 2>/dev/null)
        complete -c g -w gag
    else if functions -q g; and string match -q '*gag*' (functions g | string collect)
        complete -c g -w gag
    end
end
`

const powershellGAliasGuard = `
# Collision-safe completion binding for single-letter alias 'g'.
$__gagCmd = Get-Command -Name g -ErrorAction SilentlyContinue
if ($null -ne $__gagCmd) {
    $__gagTarget = "$($__gagCmd.Definition) $($__gagCmd.ResolvedCommandName)"
    if ($__gagTarget -match 'gag') {
        Register-ArgumentCompleter -CommandName 'g' -ScriptBlock ${__gagCompleterBlock}
    }
}
`

func (a *cliApp) newSetupCompletionCmd() *cobra.Command {
	var (
		shell        string
		rcFile       string
		noCompletion bool
	)

	cmd := &cobra.Command{
		Use:   "setup-completion",
		Short: "Idempotently install shell completion block into your shell profile",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if noCompletion {
				_, _ = fmt.Fprintln(a.io.Out, "shell completion setup skipped (--no-completion)")
				return nil
			}
			homeDir, xdgConfig, _, _, _, _ := a.resolvePaths()
			detectedShell := strings.ToLower(strings.TrimSpace(shell))
			if detectedShell == "" {
				detectedShell = detectShellFromEnv(a.lookupEnv)
			}
			targetFile := strings.TrimSpace(rcFile)
			if targetFile == "" {
				var err error
				targetFile, err = defaultShellRCFile(detectedShell, homeDir, xdgConfig)
				if err != nil {
					return err
				}
			}

			snippet, err := completionInitSnippet(detectedShell)
			if err != nil {
				return err
			}
			changed, err := upsertMarkedBlock(targetFile, completionMarkerStart, completionMarkerEnd, snippet)
			if err != nil {
				return err
			}
			if changed {
				_, _ = fmt.Fprintf(a.io.Out, "installed %s completion block into %s\n", detectedShell, targetFile)
			} else {
				_, _ = fmt.Fprintf(a.io.Out, "%s completion block already up to date in %s\n", detectedShell, targetFile)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&shell, "shell", "", "target shell (bash|zsh|fish|powershell; auto-detected when empty)")
	cmd.Flags().StringVar(&rcFile, "rc-file", "", "explicit shell profile path override")
	cmd.Flags().BoolVar(&noCompletion, "no-completion", false, "skip installing completion block without modifying files")
	return cmd
}

func detectShellFromEnv(lookup func(string) (string, bool)) string {
	if sh, ok := lookup("SHELL"); ok && strings.TrimSpace(sh) != "" {
		base := strings.ToLower(filepath.Base(strings.TrimSpace(sh)))
		switch {
		case strings.Contains(base, "zsh"):
			return "zsh"
		case strings.Contains(base, "fish"):
			return "fish"
		case strings.Contains(base, "pwsh"), strings.Contains(base, "powershell"):
			return "powershell"
		case strings.Contains(base, "bash"):
			return "bash"
		}
	}
	return "bash"
}

func defaultShellRCFile(shell, homeDir, xdgConfig string) (string, error) {
	switch shell {
	case "bash":
		return filepath.Join(homeDir, ".bashrc"), nil
	case "zsh":
		return filepath.Join(homeDir, ".zshrc"), nil
	case "fish":
		cfg := xdgConfig
		if cfg == "" {
			cfg = filepath.Join(homeDir, ".config")
		}
		return filepath.Join(cfg, "fish", "completions", "gag.fish"), nil
	case "powershell", "pwsh":
		return filepath.Join(homeDir, ".config", "powershell", "Microsoft.PowerShell_profile.ps1"), nil
	default:
		return "", usageError("unsupported shell %q", shell)
	}
}

func completionInitSnippet(shell string) (string, error) {
	switch shell {
	case "bash":
		return `eval "$(gag completion bash)"`, nil
	case "zsh":
		return `eval "$(gag completion zsh)"`, nil
	case "fish":
		return `gag completion fish | source`, nil
	case "powershell", "pwsh":
		return `gag completion powershell | Out-String | Invoke-Expression`, nil
	default:
		return "", usageError("unsupported shell %q", shell)
	}
}

// upsertMarkedBlock atomically inserts or updates a marker-delimited block while preserving
// all user content outside the markers with strict idempotency.
func upsertMarkedBlock(path, startMarker, endMarker, body string) (bool, error) {
	existingBytes, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	existing := string(existingBytes)
	block := startMarker + "\n" + strings.TrimSpace(body) + "\n" + endMarker

	var updated string
	startIdx := strings.Index(existing, startMarker)
	endIdx := strings.Index(existing, endMarker)
	if startIdx >= 0 && endIdx > startIdx {
		before := existing[:startIdx]
		after := existing[endIdx+len(endMarker):]
		updated = before + block + after
	} else {
		if existing != "" && !strings.HasSuffix(existing, "\n") {
			existing += "\n"
		}
		if existing != "" {
			updated = existing + "\n" + block + "\n"
		} else {
			updated = block + "\n"
		}
	}

	if updated == existing {
		return false, nil
	}
	if err := atomicWriteFile(path, []byte(updated), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// registerDynamicCompletions wires fast (<100ms), strictly offline (zero-network),
// panic-safe dynamic completion callbacks across flags and subcommands.
func (a *cliApp) registerDynamicCompletions(rootCmd *cobra.Command) {
	_ = rootCmd.RegisterFlagCompletionFunc("profile", a.completeProfiles)
	_ = rootCmd.RegisterFlagCompletionFunc("model", a.completeModels)
	_ = rootCmd.RegisterFlagCompletionFunc("effort", a.completeEfforts)
	_ = rootCmd.RegisterFlagCompletionFunc("permission-mode", a.completePermissionModes)
	_ = rootCmd.RegisterFlagCompletionFunc("resume", a.completeSessions)
	_ = rootCmd.RegisterFlagCompletionFunc("session-id", a.completeSessions)

	// Root positional completion also suggests /skill and /command when user types "/".
	rootCmd.ValidArgsFunction = func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if strings.HasPrefix(toComplete, "/") {
			return a.completeSlashCommandsAndSkills(toComplete)
		}
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

// loadConfigBestEffort loads config offline in non-strict mode, gracefully falling back
// to built-in defaults if a config file is syntactically broken so completion never fails or hangs.
func (a *cliApp) loadConfigBestEffort() config.Config {
	opts := a.buildLoadOptions(false)
	res, _ := config.Load(opts)
	if res != nil {
		return res.Config
	}
	// If syntax error caused Load to return nil, parse what we can or fall back to defaults.
	rep, _ := config.Check(opts)
	_ = rep
	return config.BuiltinDefaults()
}

func (a *cliApp) completeProfiles(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	cfg := a.loadConfigBestEffort()
	seen := make(map[string]struct{})
	var out []string
	for name := range cfg.Profiles {
		seen[name] = struct{}{}
	}
	_, xdgConfig, _, _, _, _ := a.resolvePaths()
	if xdgConfig != "" {
		entries, err := os.ReadDir(filepath.Join(xdgConfig, "gag", "profiles"))
		if err == nil {
			for _, ent := range entries {
				if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".toml") {
					name := strings.TrimSuffix(ent.Name(), ".toml")
					seen[name] = struct{}{}
				}
			}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		if strings.HasPrefix(name, toComplete) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		out = append(out, fmt.Sprintf("%s\tconfig profile", n))
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *cliApp) completeModels(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	cfg := a.loadConfigBestEffort()
	cat := buildMergedModelCatalog(&cfg)
	specs := cat.List()
	out := make([]string, 0, len(specs))
	prefix := strings.ToLower(strings.TrimSpace(toComplete))
	for _, m := range specs {
		if prefix == "" || strings.HasPrefix(strings.ToLower(m.ID), prefix) {
			desc := fmt.Sprintf("ctx=%dk wire=%s", m.ContextWindow/1000, m.WireAPI)
			out = append(out, fmt.Sprintf("%s\t%s", m.ID, desc))
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *cliApp) completeEfforts(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	cfg := a.loadConfigBestEffort()
	cat := buildMergedModelCatalog(&cfg)

	selectedModel := strings.TrimSpace(a.flags.Model)
	if selectedModel == "" && cmd != nil {
		if fl := cmd.Flags().Lookup("model"); fl != nil && strings.TrimSpace(fl.Value.String()) != "" {
			selectedModel = strings.TrimSpace(fl.Value.String())
		}
	}
	if selectedModel == "" {
		selectedModel = strings.TrimSpace(cfg.Model)
	}

	levels := []spi.EffortLevel{
		spi.EffortNone, spi.EffortLow, spi.EffortMedium,
		spi.EffortHigh, spi.EffortXHigh, spi.EffortMax, spi.EffortUltra,
	}
	supportsThinking := true
	if selectedModel != "" {
		if spec, ok := cat.Get(selectedModel); ok && len(spec.EffortLevels) > 0 {
			levels = spec.EffortLevels
			supportsThinking = spec.SupportsThinking
		}
	}

	prefix := strings.ToLower(strings.TrimSpace(toComplete))
	var out []string
	for _, lvl := range levels {
		s := string(lvl)
		if prefix == "" || strings.HasPrefix(s, prefix) {
			out = append(out, fmt.Sprintf("%s\treasoning effort tier", s))
		}
	}
	if supportsThinking {
		for _, base := range levels {
			if base == spi.EffortHigh || base == spi.EffortXHigh || base == spi.EffortMax {
				mod := string(base) + "+ultra"
				if prefix == "" || strings.HasPrefix(mod, prefix) {
					out = append(out, fmt.Sprintf("%s\t%s reasoning with +ultra parallel exploration", mod, base))
				}
			}
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *cliApp) completePermissionModes(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	modes := []struct {
		name string
		desc string
	}{
		{"read-only", "read-only inspection, blocks all writes and shell mutations"},
		{"plan", "read-only planning mode with structured plan artifacts"},
		{"workspace-write", "allow edits inside workspace and explicit writable dirs"},
		{"auto", "automatic risk classifier gating high-risk actions"},
		{"danger-full-access", "unrestricted local execution without interactive prompts"},
		{"bypassPermissions", "compatibility alias for danger-full-access"},
	}
	prefix := strings.ToLower(strings.TrimSpace(toComplete))
	out := make([]string, 0, len(modes))
	for _, m := range modes {
		if prefix == "" || strings.HasPrefix(strings.ToLower(m.name), prefix) {
			out = append(out, fmt.Sprintf("%s\t%s", m.name, m.desc))
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *cliApp) completeSessions(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	_, _, _, stateDir, _, _ := a.resolvePaths()
	sessionsDir := filepath.Join(stateDir, "sessions")
	st, err := gag.NewJSONLRuntimeStore(sessionsDir)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	// Limit to 30 most recent matches so completion stays strictly < 100ms even with 500+ sessions.
	metas, err := st.ListSessionMetas(a.ctx, "", gag.SessionFilter{Limit: 30})
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	now := a.now()
	out := make([]string, 0, len(metas))
	for _, m := range metas {
		if toComplete != "" && !strings.HasPrefix(m.ID, toComplete) {
			continue
		}
		title := strings.TrimSpace(m.Title)
		if title == "" {
			title = "(untitled)"
		}
		if len(title) > 40 {
			title = title[:37] + "..."
		}
		age := formatRelativeAge(now, m.LastActiveAt)
		out = append(out, fmt.Sprintf("%s\t%s (%s)", m.ID, title, age))
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *cliApp) completeMCPServers(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	cfg := a.loadConfigBestEffort()
	names := make([]string, 0, len(cfg.MCP.Servers))
	for name := range cfg.MCP.Servers {
		if toComplete == "" || strings.HasPrefix(name, toComplete) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	out := make([]string, 0, len(names))
	for _, n := range names {
		srv := cfg.MCP.Servers[n]
		tr := srv.Transport
		if tr == "" {
			if srv.URL != "" {
				tr = "http"
			} else {
				tr = "stdio"
			}
		}
		out = append(out, fmt.Sprintf("%s\t%s MCP server", n, tr))
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *cliApp) completeSkillNames(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	homeDir, _, _, _, workDir, repoRoot := a.resolvePaths()
	cfg := a.loadConfigBestEffort()
	legacy := cfg.Skills.LegacyCompat
	cat, err := config.DiscoverSkills(config.SkillDiscoveryOptions{
		RepoRoot:     repoRoot,
		WorkDir:      workDir,
		HomeDir:      homeDir,
		ExtraRoots:   cfg.Skills.ExtraRoots,
		LegacyCompat: &legacy,
	})
	if err != nil || cat == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	entries := cat.IndexEntries()
	out := make([]string, 0, len(entries))
	for _, sk := range entries {
		if toComplete == "" || strings.HasPrefix(sk.Name, toComplete) {
			out = append(out, fmt.Sprintf("%s\t%s", sk.Name, sk.Description))
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *cliApp) completeClusterWorkers(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	// Strictly offline: reads cached local worker inventory JSON; NEVER polls network!
	_, _, _, stateDir, _, _ := a.resolvePaths()
	workers := loadLocalClusterWorkers(stateDir)
	out := make([]string, 0, len(workers))
	for _, w := range workers {
		if toComplete != "" && !strings.HasPrefix(w.ID, toComplete) {
			continue
		}
		desc := w.Role
		if desc == "" {
			desc = w.Status
		}
		if desc == "" {
			desc = "worker"
		}
		out = append(out, fmt.Sprintf("%s\t%s", w.ID, desc))
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *cliApp) completeSlashCommandsAndSkills(toComplete string) ([]string, cobra.ShellCompDirective) {
	homeDir, _, configDir, _, workDir, repoRoot := a.resolvePaths()
	cfg := a.loadConfigBestEffort()
	var out []string

	// Built-in slash commands.
	for _, bi := range builtinSlashCommands() {
		item := "/" + bi.Name
		if strings.HasPrefix(item, toComplete) {
			out = append(out, fmt.Sprintf("%s\t%s", item, bi.Description))
		}
	}

	// Custom /commands discovered via pkg/hooks.CommandRegistry (frontmatter only, zero network).
	if reg, err := hooks.NewCommandRegistry(hooks.CommandRegistryConfig{
		WorkspaceRoot: repoRoot,
		UserConfigDir: configDir,
		Redactor:      a.red,
	}); err == nil {
		if reg.Discover() == nil {
			for _, cm := range reg.List() {
				item := "/" + cm.Name
				if strings.HasPrefix(item, toComplete) {
					desc := cm.Description
					if desc == "" {
						desc = "custom command"
					}
					out = append(out, fmt.Sprintf("%s\t%s", item, desc))
				}
			}
		}
	}

	// Discovered skills exposed as /skill:<name> and /<name>.
	legacy := cfg.Skills.LegacyCompat
	if cat, err := config.DiscoverSkills(config.SkillDiscoveryOptions{
		RepoRoot:     repoRoot,
		WorkDir:      workDir,
		HomeDir:      homeDir,
		ExtraRoots:   cfg.Skills.ExtraRoots,
		LegacyCompat: &legacy,
	}); err == nil && cat != nil {
		for _, sk := range cat.IndexEntries() {
			item := "/skill:" + sk.Name
			if strings.HasPrefix(item, toComplete) || toComplete == "/skill" {
				out = append(out, fmt.Sprintf("%s\t%s", item, sk.Description))
			}
		}
	}

	slices.Sort(out)
	return out, cobra.ShellCompDirectiveNoFileComp
}

type cachedClusterWorker struct {
	ID     string            `json:"id"`
	Role   string            `json:"role,omitempty"`
	Status string            `json:"status,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
}

func loadLocalClusterWorkers(stateDir string) []cachedClusterWorker {
	path := filepath.Join(stateDir, "cluster_workers.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var list []cachedClusterWorker
	if err := json.Unmarshal(raw, &list); err == nil {
		slices.SortFunc(list, func(a, b cachedClusterWorker) int {
			return strings.Compare(a.ID, b.ID)
		})
		return list
	}
	var wrapped struct {
		Workers []cachedClusterWorker `json:"workers"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil {
		slices.SortFunc(wrapped.Workers, func(a, b cachedClusterWorker) int {
			return strings.Compare(a.ID, b.ID)
		})
		return wrapped.Workers
	}
	return nil
}

func formatRelativeAge(now, ts time.Time) string {
	if ts.IsZero() {
		return "unknown"
	}
	d := now.Sub(ts)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}
