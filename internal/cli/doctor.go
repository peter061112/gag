package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/peter061112/gag/pkg/auth"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/subagent/isolated"
)

// DoctorCheck represents one subsystem health diagnostic in `g doctor`.
type DoctorCheck struct {
	Name        string         `json:"name"`
	Status      string         `json:"status"` // "ok", "warn", "fail", "skipped"
	Summary     string         `json:"summary"`
	Remediation string         `json:"remediation,omitempty"`
	FaultLayer  string         `json:"fault_layer,omitempty"` // local-proxy|egress-proxy|gateway|upstream
	RequestID   string         `json:"request_id,omitempty"`
	Details     map[string]any `json:"details,omitempty"`
}

// DoctorReport is the structured diagnostic report emitted by `g doctor [--json]`.
type DoctorReport struct {
	OK        bool          `json:"ok"`
	Checks    []DoctorCheck `json:"checks"`
	Timestamp time.Time     `json:"timestamp"`
}

func (a *cliApp) newDoctorCmd() *cobra.Command {
	var (
		asJSON  bool
		verbose bool
	)

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run 8-item end-to-end configuration, auth, network, sandbox, git, storage, and MCP/LSP diagnostics",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report := a.runDoctor(a.ctx)
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(report)
			}
			a.renderDoctorReport(report, verbose)
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output structured JSON diagnostic report")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "include expanded diagnostic details (redacted)")
	return cmd
}

func (a *cliApp) runDoctor(ctx context.Context) DoctorReport {
	homeDir, xdgConfig, configDir, stateDir, workDir, _ := a.resolvePaths()
	probes := a.deps.DoctorProbes
	if probes == nil {
		probes = &DoctorProbes{}
	}

	// 1. Config / strict validation check.
	opts := a.buildLoadOptions(false)
	cfgReport, cfgErr := config.Check(opts)
	loadRes, _ := config.Load(opts)
	cfg := config.BuiltinDefaults()
	if loadRes != nil {
		cfg = loadRes.Config
	}

	checks := make([]DoctorCheck, 0, 8)
	checks = append(checks, a.doctorCheckConfig(cfgReport, cfgErr))
	checks = append(checks, a.doctorCheckAuth(ctx, &cfg, homeDir, xdgConfig, probes))
	checks = append(checks, a.doctorCheckNetwork(ctx, &cfg, probes))
	checks = append(checks, a.doctorCheckSandboxAndDTFS(ctx, workDir, probes))
	checks = append(checks, a.doctorCheckGit(ctx, workDir, probes))
	checks = append(checks, a.doctorCheckDirectories(configDir, stateDir, homeDir, probes))
	checks = append(checks, a.doctorCheckStorage(stateDir, probes))
	checks = append(checks, a.doctorCheckMCPLSP(ctx, &cfg, probes))

	allOK := true
	for i := range checks {
		checks[i] = a.redactDoctorCheck(checks[i])
		if checks[i].Status == "fail" {
			allOK = false
		}
	}

	return DoctorReport{
		OK:        allOK,
		Checks:    checks,
		Timestamp: a.now(),
	}
}

func (a *cliApp) redactDoctorCheck(c DoctorCheck) DoctorCheck {
	if a.red == nil {
		return c
	}
	c.Summary, _ = a.red.RedactString(c.Summary)
	c.Remediation, _ = a.red.RedactString(c.Remediation)
	c.RequestID, _ = a.red.RedactString(c.RequestID)
	if c.Details != nil {
		c.Details = redactAnyMap(a.red, c.Details)
	}
	return c
}

func redactAnyMap(red interface{ RedactString(string) (string, int) }, m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch val := v.(type) {
		case string:
			s, _ := red.RedactString(val)
			out[k] = s
		case map[string]any:
			out[k] = redactAnyMap(red, val)
		case []string:
			cp := make([]string, len(val))
			for i, item := range val {
				cp[i], _ = red.RedactString(item)
			}
			out[k] = cp
		default:
			out[k] = v
		}
	}
	return out
}

// Check 1: Configuration & strict schema check.
func (a *cliApp) doctorCheckConfig(rep *config.CheckReport, err error) DoctorCheck {
	c := DoctorCheck{
		Name:   "config",
		Status: "ok",
		Details: map[string]any{
			"loaded_files": []string{},
			"diagnostics":  0,
		},
	}
	if rep != nil {
		c.Details["loaded_files"] = rep.LoadedFiles
		c.Details["diagnostics"] = len(rep.Diagnostics)
	}
	if err != nil {
		c.Status = "fail"
		c.Summary = fmt.Sprintf("config parse/load failed: %v", err)
		c.Remediation = "Fix TOML syntax or run `gag config check --strict-config` for exact file:line diagnostics"
		return c
	}
	if rep != nil && len(rep.Diagnostics) > 0 {
		c.Status = "warn"
		c.Summary = fmt.Sprintf("%d config diagnostic(s) detected across %d file(s)", len(rep.Diagnostics), len(rep.LoadedFiles))
		c.Remediation = "Run `gag config check --strict-config` to inspect unknown/deprecated keys and secrets"
		return c
	}
	fileCount := 0
	if rep != nil {
		fileCount = len(rep.LoadedFiles)
	}
	c.Summary = fmt.Sprintf("configuration valid (%d loaded file(s), 0 diagnostics)", fileCount)
	return c
}

// Check 2: Auth & 0600 auth.json permissions health.
func (a *cliApp) doctorCheckAuth(_ context.Context, cfg *config.Config, homeDir, xdgConfig string, probes *DoctorProbes) DoctorCheck {
	authPath := auth.DefaultAuthFilePath(homeDir, xdgConfig)
	c := DoctorCheck{
		Name:   "auth",
		Status: "ok",
		Details: map[string]any{
			"auth_file": authPath,
		},
	}

	var store auth.CredentialStore
	if probes.AuthStore != nil {
		store = probes.AuthStore
	} else {
		fstore := auth.NewFileCredentialStore(authPath)
		if err := fstore.CheckPermissions(); err != nil {
			c.Status = "fail"
			c.Summary = fmt.Sprintf("auth store permission check failed: %v", err)
			c.Remediation = fmt.Sprintf("Run `chmod 0600 %s` and ensure parent dir is 0700", authPath)
			c.Details["permissions_ok"] = false
			return c
		}
		c.Details["permissions_ok"] = true
		store = fstore
	}

	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		c.Status = "skipped"
		c.Summary = "base_url not configured; credential file permissions verified"
		return c
	}

	cred, err := auth.ResolveCredential(baseURL, auth.CredentialResolveOptions{
		Env:          a.deps.Env,
		Store:        store,
		ForInference: true,
	})
	if err != nil {
		if cfg.APIKey != "" {
			c.Summary = "credential resolved via config reference; auth.json permissions healthy"
			c.Details["source"] = "config-ref"
			return c
		}
		c.Status = "warn"
		c.Summary = fmt.Sprintf("no active credential for %s: %v", baseURL, err)
		c.Remediation = "Run `gag login --base-url <url>` or set GAG_API_KEY"
		return c
	}

	if cred.Token != "" {
		a.red.RegisterLiteral("auth_token", cred.Token)
	}
	c.Details["source"] = string(cred.Source)
	c.Details["origin"] = cred.Origin

	// Check stored access token expiration if backed by device login.
	if cred.Source == auth.SourceDeviceLogin && store != nil && cred.Origin != "" {
		if orig, gErr := store.Get(cred.Origin); gErr == nil && orig != nil && !orig.AccessExpiresAt.IsZero() {
			remaining := orig.AccessExpiresAt.Sub(a.now())
			c.Details["token_remaining_seconds"] = int64(remaining.Seconds())
			if remaining <= 0 {
				if strings.TrimSpace(orig.RefreshCookie) != "" {
					c.Status = "warn"
					c.Summary = "access token expired (refresh cookie available for silent refresh)"
					return c
				}
				c.Status = "fail"
				c.Summary = "access token expired and no refresh cookie available"
				c.Remediation = "Run `gag login` to re-authenticate"
				return c
			}
		}
	}

	c.Summary = fmt.Sprintf("authenticated via %s (0600 store healthy)", cred.Source)
	return c
}

// Check 3: Network / Proxy / Enterprise CA probe with 4-layer open-source fault attribution.
func (a *cliApp) doctorCheckNetwork(ctx context.Context, cfg *config.Config, probes *DoctorProbes) DoctorCheck {
	baseURL := strings.TrimSpace(cfg.BaseURL)
	c := DoctorCheck{
		Name:   "network",
		Status: "ok",
		Details: map[string]any{
			"base_url": baseURL,
		},
	}
	if baseURL == "" {
		c.Status = "skipped"
		c.Summary = "base_url unconfigured; skipping upstream connectivity probe"
		return c
	}

	proxyURL := strings.TrimSpace(cfg.Network.HTTPSProxy)
	if proxyURL == "" {
		if v, ok := a.lookupEnv("HTTPS_PROXY"); ok {
			proxyURL = strings.TrimSpace(v)
		} else if v, ok := a.lookupEnv("https_proxy"); ok {
			proxyURL = strings.TrimSpace(v)
		}
	}
	if proxyURL != "" {
		c.Details["proxy_configured"] = true
	}

	hc := probes.HTTPClient
	if hc == nil {
		tlsCfg, tErr := auth.NewTLSConfig(cfg.Network.CABundle, cfg.Network.TLS.CertFile, cfg.Network.TLS.KeyFile, a.lookupEnv)
		if tErr != nil {
			c.Status = "fail"
			c.Summary = fmt.Sprintf("invalid TLS/CA bundle config: %v", tErr)
			c.Remediation = "Check network.ca_bundle / SSL_CERT_FILE and client cert/key paths"
			return c
		}
		timeout := 3 * time.Second
		if cfg.Network.TimeoutSeconds > 0 && cfg.Network.TimeoutSeconds < 3 {
			timeout = time.Duration(cfg.Network.TimeoutSeconds) * time.Second
		}
		tr := &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: tlsCfg,
		}
		hc = &http.Client{Transport: tr, Timeout: timeout}
	}

	probeURL := strings.TrimRight(baseURL, "/") + "/v1/models"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		c.Status = "fail"
		c.Summary = fmt.Sprintf("invalid probe URL: %v", err)
		return c
	}
	req.Header.Set("Accept", "application/json")

	start := time.Now()
	resp, err := hc.Do(req)
	latencyMS := time.Since(start).Milliseconds()
	c.Details["latency_ms"] = latencyMS

	if err != nil {
		attr := auth.ClassifyUpstreamError(auth.UpstreamErrorInput{
			Err:       err,
			TargetURL: probeURL,
			ProxyURL:  proxyURL,
		}, nil, a.red)
		c.Status = "fail"
		c.FaultLayer = attr.Layer
		c.RequestID = attr.RequestID
		c.Summary = attr.Summary
		c.Remediation = attr.RemediationHint
		c.Details["is_cert_error"] = attr.IsCertError
		return c
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	c.Details["http_status"] = resp.StatusCode

	// 2xx (or 401 on an unauthenticated probe to a live gateway) proves reachability unless classified as error.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		c.Summary = fmt.Sprintf("upstream reachable (HTTP %d, %dms)", resp.StatusCode, latencyMS)
		return c
	}

	attr := auth.ClassifyUpstreamError(auth.UpstreamErrorInput{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header,
		Body:       body,
		TargetURL:  probeURL,
		ProxyURL:   proxyURL,
	}, nil, a.red)
	c.Status = "fail"
	c.FaultLayer = attr.Layer
	c.RequestID = attr.RequestID
	c.Summary = attr.Summary
	c.Remediation = attr.RemediationHint
	return c
}

// Check 4: OS Sandbox kernel capabilities (Linux userns/seccomp/cgroupv2 or macOS Seatbelt) + DTFS contract.
func (a *cliApp) doctorCheckSandboxAndDTFS(ctx context.Context, workDir string, probes *DoctorProbes) DoctorCheck {
	plat := strings.ToLower(strings.TrimSpace(probes.PlatformOS))
	if plat == "" {
		plat = runtime.GOOS
	}

	details := map[string]any{
		"os": plat,
	}

	// Probe DTFS mount & snapshot contract (gracefully "skipped" on non-DTFS machines).
	dtfsStatus := "skipped"
	dtfsSummary := "not mounted on DTFS (skipped)"
	if probes.DTFSProbe != nil {
		var dtfsDet map[string]any
		dtfsStatus, dtfsSummary, dtfsDet = probes.DTFSProbe(ctx, workDir)
		details["dtfs_details"] = dtfsDet
	} else {
		mgr := isolated.NewDTFSManager(isolated.DTFSManagerConfig{})
		if entry, found, err := mgr.DetectMount(workDir); err == nil && found {
			if contract, cErr := mgr.VerifyContract(ctx, entry.MountPoint); cErr == nil {
				dtfsStatus = "ok"
				dtfsSummary = fmt.Sprintf("DTFS mount %s ready (snapshot=%v)", entry.MountPoint, contract.SupportsSnapshot)
			} else {
				dtfsStatus = "warn"
				dtfsSummary = fmt.Sprintf("DTFS mount %s degraded: %v", entry.MountPoint, cErr)
			}
		}
	}
	details["dtfs_status"] = dtfsStatus
	details["dtfs_summary"] = dtfsSummary

	c := DoctorCheck{
		Name:    "sandbox",
		Status:  "ok",
		Details: details,
	}

	switch plat {
	case "linux":
		var hooks isolated.LinuxProbeHooks
		if probes.LinuxHooks != nil {
			hooks = *probes.LinuxHooks
		}
		caps := isolated.ProbeLinuxCapabilities(hooks)
		details["user_namespaces"] = caps.UserNamespaces
		details["pivot_root"] = caps.PivotRoot
		details["seccomp_tsync"] = caps.SeccompTSYNC
		details["cgroup_v2_delegated"] = caps.CgroupV2Delegated
		details["cgroup_controllers"] = caps.CgroupControllers
		details["missing_prereqs"] = caps.MissingPrereqs
		if caps.Ready() {
			c.Summary = fmt.Sprintf("Linux sandbox ready (userns+seccomp+cgroupv2); DTFS: %s", dtfsStatus)
		} else {
			c.Status = "warn"
			c.Summary = fmt.Sprintf("Linux sandbox degraded (missing: %s); DTFS: %s", strings.Join(caps.MissingPrereqs, ", "), dtfsStatus)
			c.Remediation = "Enable unprivileged user namespaces (kernel.unprivileged_userns_clone=1) and systemd cgroup v2 delegation"
		}
	case "darwin":
		var ok bool
		var msg string
		if probes.SeatbeltProbe != nil {
			ok, msg = probes.SeatbeltProbe(ctx)
		} else {
			lookPath := exec.LookPath
			if probes.LookPath != nil {
				lookPath = probes.LookPath
			}
			if p, err := lookPath("sandbox-exec"); err == nil {
				ok = true
				msg = p
			} else {
				ok = false
				msg = "sandbox-exec not found"
			}
		}
		details["seatbelt_available"] = ok
		details["seatbelt_detail"] = msg
		if ok {
			c.Summary = fmt.Sprintf("macOS Seatbelt sandbox ready (%s); DTFS: %s", msg, dtfsStatus)
		} else {
			c.Status = "warn"
			c.Summary = fmt.Sprintf("macOS Seatbelt unavailable (%s); DTFS: %s", msg, dtfsStatus)
			c.Remediation = "Ensure macOS sandbox-exec is available or use container isolation backend"
		}
	default:
		c.Status = "skipped"
		c.Summary = fmt.Sprintf("native OS sandbox probe skipped on %s; DTFS: %s", plat, dtfsStatus)
	}

	return c
}

// Check 5: Git & worktree availability.
func (a *cliApp) doctorCheckGit(ctx context.Context, workDir string, probes *DoctorProbes) DoctorCheck {
	var res GitProbeResult
	if probes.GitProbe != nil {
		res = probes.GitProbe(ctx, workDir)
	} else {
		res = defaultGitProbe(ctx, workDir)
	}

	c := DoctorCheck{
		Name:   "git",
		Status: "ok",
		Details: map[string]any{
			"available":          res.Available,
			"version":            res.Version,
			"in_repo":            res.InRepo,
			"worktree_available": res.WorktreeAvailable,
		},
	}
	if !res.Available {
		c.Status = "warn"
		c.Summary = fmt.Sprintf("git binary unavailable: %s", res.Error)
		c.Remediation = "Install git >= 2.25 to enable checkpoints and isolated worktrees"
		return c
	}
	if !res.InRepo {
		c.Summary = fmt.Sprintf("%s available (current directory is not a git repository)", res.Version)
		return c
	}
	if !res.WorktreeAvailable {
		c.Status = "warn"
		c.Summary = fmt.Sprintf("%s detected, but git worktree unavailable: %s", res.Version, res.Error)
		c.Remediation = "Upgrade git or check repository permissions for `git worktree`"
		return c
	}
	c.Summary = fmt.Sprintf("%s and git worktree ready", res.Version)
	return c
}

func defaultGitProbe(ctx context.Context, workDir string) GitProbeResult {
	out, err := exec.CommandContext(ctx, "git", "--version").CombinedOutput()
	if err != nil {
		return GitProbeResult{Available: false, Error: err.Error()}
	}
	res := GitProbeResult{
		Available: true,
		Version:   strings.TrimSpace(string(out)),
	}
	if err := exec.CommandContext(ctx, "git", "-C", workDir, "rev-parse", "--is-inside-work-tree").Run(); err == nil {
		res.InRepo = true
		if wtOut, wtErr := exec.CommandContext(ctx, "git", "-C", workDir, "worktree", "list").CombinedOutput(); wtErr == nil {
			res.WorktreeAvailable = true
		} else {
			res.Error = strings.TrimSpace(string(wtOut))
		}
	}
	return res
}

// Check 6: Data/config directory 0700 permissions + alias/completion check.
func (a *cliApp) doctorCheckDirectories(configDir, stateDir, homeDir string, probes *DoctorProbes) DoctorCheck {
	details := map[string]any{
		"config_dir": configDir,
		"state_dir":  stateDir,
	}
	var issues []string
	var fixes []string

	checkDir := func(label, dir string) {
		if strings.TrimSpace(dir) == "" {
			return
		}
		fi, err := os.Lstat(dir)
		if err != nil {
			if os.IsNotExist(err) {
				details[label+"_mode"] = "not_created"
				return
			}
			issues = append(issues, fmt.Sprintf("%s unreadable: %v", label, err))
			return
		}
		perm := fi.Mode().Perm()
		details[label+"_mode"] = fmt.Sprintf("%04o", perm)
		if perm&0o077 != 0 {
			issues = append(issues, fmt.Sprintf("%s %q has permissive mode %04o (require 0700)", label, dir, perm))
			fixes = append(fixes, fmt.Sprintf("chmod 0700 %s", dir))
		}
	}

	checkDir("config_dir", configDir)
	checkDir("state_dir", stateDir)

	// Also verify g alias & shell completion status (FUN-102 §2.3 item 5).
	if probes.AliasTargetProbe != nil {
		p, resolved, isGag, err := probes.AliasTargetProbe()
		details["g_alias_path"] = p
		details["g_alias_resolved"] = resolved
		details["g_alias_is_gag"] = isGag
		if err != nil {
			details["g_alias_error"] = err.Error()
		}
	}
	if probes.CompletionProbe != nil {
		installed, rcPath := probes.CompletionProbe(homeDir)
		details["completion_installed"] = installed
		details["completion_rc_file"] = rcPath
	} else {
		installed, rcPath := detectInstalledCompletion(homeDir)
		details["completion_installed"] = installed
		details["completion_rc_file"] = rcPath
	}

	c := DoctorCheck{
		Name:    "directories",
		Status:  "ok",
		Details: details,
	}
	if len(issues) > 0 {
		c.Status = "warn"
		c.Summary = strings.Join(issues, "; ")
		c.Remediation = strings.Join(fixes, " && ")
		return c
	}
	c.Summary = "config and state directories meet strict 0700 permission requirements"
	return c
}

func detectInstalledCompletion(homeDir string) (bool, string) {
	if homeDir == "" {
		return false, ""
	}
	candidates := []string{
		filepath.Join(homeDir, ".zshrc"),
		filepath.Join(homeDir, ".bashrc"),
		filepath.Join(homeDir, ".config", "fish", "completions", "gag.fish"),
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err == nil && strings.Contains(string(raw), completionMarkerStart) {
			return true, p
		}
	}
	return false, ""
}

// Check 7: Disk space, inode headroom, and spill LRU health.
func (a *cliApp) doctorCheckStorage(stateDir string, probes *DoctorProbes) DoctorCheck {
	probeTarget := stateDir
	if _, err := os.Stat(probeTarget); err != nil {
		probeTarget = filepath.Dir(probeTarget)
		if _, err2 := os.Stat(probeTarget); err2 != nil {
			probeTarget = os.TempDir()
		}
	}

	var stat DiskStat
	var err error
	if probes.DiskProbe != nil {
		stat, err = probes.DiskProbe(probeTarget)
	} else {
		stat, err = defaultDiskProbe(probeTarget)
	}

	spillDir := filepath.Join(stateDir, "spill")
	spillFiles, spillBytes := measureDirUsage(spillDir)

	c := DoctorCheck{
		Name:   "storage",
		Status: "ok",
		Details: map[string]any{
			"path":        probeTarget,
			"spill_dir":   spillDir,
			"spill_files": spillFiles,
			"spill_bytes": spillBytes,
		},
	}
	if err != nil {
		c.Status = "warn"
		c.Summary = fmt.Sprintf("unable to stat disk space for %s: %v", probeTarget, err)
		return c
	}

	c.Details["free_bytes"] = stat.FreeBytes
	c.Details["total_bytes"] = stat.TotalBytes
	c.Details["free_inodes"] = stat.FreeInodes
	c.Details["used_percent"] = stat.UsedPercent

	const minFreeBytes = 256 * 1024 * 1024 // 256 MiB low-watermark
	if stat.FreeBytes < minFreeBytes || stat.UsedPercent >= 95.0 {
		c.Status = "warn"
		c.Summary = fmt.Sprintf("low disk headroom on %s (free=%d MiB, used=%.1f%%, spill=%d bytes)",
			probeTarget, stat.FreeBytes/(1024*1024), stat.UsedPercent, spillBytes)
		c.Remediation = "Run `gag sessions gc` or `gag sessions prune --older-than 14d --keep 10` to reclaim disk space"
		return c
	}

	c.Summary = fmt.Sprintf("disk healthy (free=%d MiB, used=%.1f%%, spill=%d file(s)/%d bytes)",
		stat.FreeBytes/(1024*1024), stat.UsedPercent, spillFiles, spillBytes)
	return c
}

func measureDirUsage(dir string) (int, int64) {
	var count int
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if fi, sErr := d.Info(); sErr == nil {
			count++
			total += fi.Size()
		}
		return nil
	})
	return count, total
}

// Check 8: MCP server handshake health & LSP binary availability.
func (a *cliApp) doctorCheckMCPLSP(ctx context.Context, cfg *config.Config, probes *DoctorProbes) DoctorCheck {
	lookPath := exec.LookPath
	if probes.LookPath != nil {
		lookPath = probes.LookPath
	}

	lspCandidates := []string{"gopls", "typescript-language-server", "pyright-langserver", "rust-analyzer"}
	foundLSP := make([]string, 0)
	for _, bin := range lspCandidates {
		if _, err := lookPath(bin); err == nil {
			foundLSP = append(foundLSP, bin)
		}
	}

	mcpNames := make([]string, 0, len(cfg.MCP.Servers))
	for name := range cfg.MCP.Servers {
		mcpNames = append(mcpNames, name)
	}
	slices.Sort(mcpNames)

	mcpResults := make([]MCPTestResult, 0, len(mcpNames))
	var failedServers []string

	for _, name := range mcpNames {
		srv := cfg.MCP.Servers[name]
		if srv.Enabled != nil && !*srv.Enabled {
			continue
		}
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		var res MCPTestResult
		var err error
		if probes.MCPProbe != nil {
			res, err = probes.MCPProbe(probeCtx, name, srv)
		} else if a.deps.MCPTestFunc != nil {
			res, err = a.deps.MCPTestFunc(probeCtx, name, srv)
		} else {
			res, err = a.probeMCPServer(probeCtx, name, srv)
		}
		cancel()
		if err != nil {
			res.Name = name
			res.Connected = false
			res.Error = err.Error()
			failedServers = append(failedServers, fmt.Sprintf("%s (%v)", name, err))
		} else if !res.Connected {
			failedServers = append(failedServers, fmt.Sprintf("%s (%s)", name, res.Error))
		}
		mcpResults = append(mcpResults, res)
	}

	c := DoctorCheck{
		Name:   "mcp_lsp",
		Status: "ok",
		Details: map[string]any{
			"mcp_servers_checked": len(mcpResults),
			"mcp_results":         mcpResults,
			"lsp_binaries":        foundLSP,
		},
	}

	if len(failedServers) > 0 {
		c.Status = "fail"
		c.Summary = fmt.Sprintf("MCP probe failed for: %s (LSP detected: %d)", strings.Join(failedServers, ", "), len(foundLSP))
		c.Remediation = "Run `gag mcp test <name>` to verify server command/URL and authentication"
		return c
	}

	if len(mcpResults) == 0 {
		c.Summary = fmt.Sprintf("no MCP servers configured; %d LSP binary(ies) available", len(foundLSP))
		return c
	}
	c.Summary = fmt.Sprintf("%d/%d MCP server(s) healthy; %d LSP binary(ies) available",
		len(mcpResults), len(mcpResults), len(foundLSP))
	return c
}

func (a *cliApp) renderDoctorReport(rep DoctorReport, verbose bool) {
	statusLabel := "OK"
	if !rep.OK {
		statusLabel = "ISSUES DETECTED"
	}
	_, _ = fmt.Fprintf(a.io.Out, "gag doctor: %s (%d checks)\n", statusLabel, len(rep.Checks))
	for _, c := range rep.Checks {
		tag := strings.ToUpper(c.Status)
		line := fmt.Sprintf("  [%-7s] %-12s %s", tag, c.Name, c.Summary)
		if c.FaultLayer != "" {
			line += fmt.Sprintf(" [layer=%s]", c.FaultLayer)
		}
		if c.RequestID != "" {
			line += fmt.Sprintf(" [request_id=%s]", c.RequestID)
		}
		if a.red != nil {
			line, _ = a.red.RedactString(line)
		}
		_, _ = fmt.Fprintln(a.io.Out, line)
		if c.Remediation != "" {
			rem := c.Remediation
			if a.red != nil {
				rem, _ = a.red.RedactString(rem)
			}
			_, _ = fmt.Fprintf(a.io.Out, "            -> %s\n", rem)
		}
		if verbose && len(c.Details) > 0 {
			keys := make([]string, 0, len(c.Details))
			for k := range c.Details {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				dv := fmt.Sprintf("%v", c.Details[k])
				if a.red != nil {
					dv, _ = a.red.RedactString(dv)
				}
				_, _ = fmt.Fprintf(a.io.Out, "            %s=%s\n", k, dv)
			}
		}
	}
}
