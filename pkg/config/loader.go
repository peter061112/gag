package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// deprecatedKeyMigration maps legacy/deprecated TOML keys to their canonical replacements.
var deprecatedKeyMigration = map[string]string{
	"reasoning_effort":  "effort",
	"approval_policy":   "permission_mode",
	"model_catalog_json": "model_catalog_files (or [models.catalog])",
	"subagent_model":    "subagent.default_model",
	"endpoint":          "base_url",
	"gateway_url":       "base_url",
}

// rawFileConfig mirrors Config with pointer/presence types so we know which fields
// a layer explicitly set while letting BurntSushi/toml detect every undecoded key.
type rawFileConfig struct {
	BaseURL              *string                   `toml:"base_url"`
	Provider             *string                   `toml:"provider"`
	Profile              *string                   `toml:"profile"`
	Model                *string                   `toml:"model"`
	MaxOutputTokens      *int                      `toml:"max_output_tokens"`
	Effort               *string                   `toml:"effort"`
	UltraMode            *bool                     `toml:"ultra_mode"`
	PermissionMode       *string                   `toml:"permission_mode"`
	AuthMode             *string                   `toml:"auth_mode"`
	APIKey               *string                   `toml:"api_key"`
	APIKeyRef            *string                   `toml:"api_key_ref"`
	CompatClaudeMD       *bool                     `toml:"compat_claude_md"`
	MaxInstructionsBytes *int                      `toml:"max_instructions_bytes"`
	TelemetryEnabled     *bool                     `toml:"telemetry_enabled"`
	ModelCatalogFiles    []string                  `toml:"model_catalog_files"`
	ModelOptions         map[string]any            `toml:"model_options"`
	Routes               []string                  `toml:"routes"`
	Subagent             *rawSubagentConfig        `toml:"subagent"`
	Network              *rawNetworkConfig         `toml:"network"`
	Skills               *rawSkillsConfig          `toml:"skills"`
	Session              *rawSessionConfig         `toml:"session"`
	Models               *rawModelsConfig          `toml:"models"`
	Providers            map[string]ProviderConfig `toml:"providers"`
	Profiles             map[string]ProfileConfig  `toml:"profiles"`
	MCP                  *rawMCPConfig             `toml:"mcp"`
}

type rawSubagentConfig struct {
	DefaultModel     *string `toml:"default_model"`
	DefaultEffort    *string `toml:"default_effort"`
	ForceInherit     *bool   `toml:"force_inherit"`
	DefaultIsolation *string `toml:"default_isolation"`
	MaxConcurrency   *int    `toml:"max_concurrency"`
}

type rawNetworkConfig struct {
	HTTPProxy      *string       `toml:"http_proxy"`
	HTTPSProxy     *string       `toml:"https_proxy"`
	NoProxy        *string       `toml:"no_proxy"`
	CABundle       *string       `toml:"ca_bundle"`
	TLS            *rawTLSConfig `toml:"tls"`
	TimeoutSeconds *int          `toml:"timeout_seconds"`
}

type rawTLSConfig struct {
	CertFile *string `toml:"cert_file"`
	KeyFile  *string `toml:"key_file"`
}

type rawSkillsConfig struct {
	HubURL            *string  `toml:"hub_url"`
	HubEnabled        *bool    `toml:"hub_enabled"`
	HubTimeoutSeconds *int     `toml:"hub_timeout_seconds"`
	ExtraRoots        []string `toml:"extra_roots"`
	LegacyCompat      *bool    `toml:"legacy_compat"`
}

type rawSessionConfig struct {
	Variant *string        `toml:"variant"`
	Options map[string]any `toml:"options"`
}

type rawModelsConfig struct {
	Catalog map[string]ModelOverlay   `toml:"catalog"`
	Options map[string]map[string]any `toml:"options"`
	Roles   *rawAuxRolesConfig        `toml:"roles"`
}

type rawAuxRolesConfig struct {
	Fast       *AuxRoleConfig `toml:"fast"`
	Classifier *AuxRoleConfig `toml:"classifier"`
	Title      *AuxRoleConfig `toml:"title"`
	Memory     *AuxRoleConfig `toml:"memory"`
	Embed      *AuxRoleConfig `toml:"embed"`
}

type rawMCPConfig struct {
	Servers map[string]MCPServerConfig `toml:"servers"`
}

type rawProfileFile struct {
	BaseURL        *string        `toml:"base_url"`
	Provider       *string        `toml:"provider"`
	Model          *string        `toml:"model"`
	Effort         *string        `toml:"effort"`
	UltraMode      *bool          `toml:"ultra_mode"`
	PermissionMode *string        `toml:"permission_mode"`
	AuthMode       *string        `toml:"auth_mode"`
	APIKey         *string        `toml:"api_key"`
	APIKeyRef      *string        `toml:"api_key_ref"`
	Routes         []string       `toml:"routes"`
	Options        map[string]any `toml:"options"`
}

// Load loads the 7-layer configuration with provenance tracking, secret reference
// validation, and optional fail-closed --strict-config enforcement.
// Strict validation runs completely before any auth store read or network I/O.
func Load(opts LoadOptions) (*LoadResult, error) {
	res, fatalErr := loadInternal(opts)
	if opts.Strict && len(res.Diagnostics) > 0 {
		return nil, &StrictConfigError{
			ExitCode:    ExitCodeConfigError,
			Diagnostics: slices.Clone(res.Diagnostics),
		}
	}
	if fatalErr != nil {
		return nil, fatalErr
	}
	return res, nil
}

// Check inspects all configuration layers, collecting all warnings and errors with
// exact file:line coordinates. When opts.Strict is true and any diagnostic exists,
// it returns *StrictConfigError (ExitCode 2) alongside the populated report.
func Check(opts LoadOptions) (*CheckReport, error) {
	res, fatalErr := loadInternal(opts)
	report := &CheckReport{
		Valid:       len(res.Diagnostics) == 0 && fatalErr == nil,
		Strict:      opts.Strict,
		Diagnostics: slices.Clone(res.Diagnostics),
		Effective:   res.Explain(),
		LoadedFiles: slices.Clone(res.LoadedFiles),
	}
	if opts.Strict && len(report.Diagnostics) > 0 {
		report.Valid = false
		return report, &StrictConfigError{
			ExitCode:    ExitCodeConfigError,
			Diagnostics: slices.Clone(report.Diagnostics),
		}
	}
	if fatalErr != nil {
		report.Valid = false
		return report, fatalErr
	}
	return report, nil
}

type parsedLayerFile struct {
	layer    Layer
	path     string
	raw      rawFileConfig
	lineMap  map[string]int
	loaded   bool
}

func loadInternal(opts LoadOptions) (*LoadResult, error) {
	red := opts.Redactor
	if red == nil {
		red = redactor.New()
	}

	envLookup := buildEnvLookup(opts.Env)

	homeDir := opts.HomeDir
	if homeDir == "" {
		if h, ok := envLookup("HOME"); ok && h != "" {
			homeDir = h
		} else {
			homeDir, _ = os.UserHomeDir()
		}
	}

	xdgConfig := opts.XDGConfigHome
	if xdgConfig == "" {
		if x, ok := envLookup("XDG_CONFIG_HOME"); ok && x != "" {
			xdgConfig = x
		} else if homeDir != "" {
			xdgConfig = filepath.Join(homeDir, ".config")
		}
	}

	workDir := opts.WorkDir
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	repoRoot := opts.RepoRoot
	if repoRoot == "" && workDir != "" {
		if found, ok := findGitRepoRoot(workDir); ok {
			repoRoot = found
		} else {
			repoRoot = workDir
		}
	}

	sysPath := opts.SystemConfigPath
	if sysPath == "" && !opts.SkipSystemConfig {
		sysPath = "/etc/gag/config.toml"
	}
	userGlobalPath := ""
	if xdgConfig != "" {
		userGlobalPath = filepath.Join(xdgConfig, "gag", "config.toml")
	}

	repoSharedPath := ""
	repoLocalPaths := []string{}
	if repoRoot != "" {
		repoSharedPath = filepath.Join(repoRoot, ".gag", "config.toml")
		repoLocalPaths = []string{
			filepath.Join(repoRoot, ".gag", "config.local.toml"),
			filepath.Join(repoRoot, ".gag", "local", "config.toml"),
		}
	}

	res := &LoadResult{
		Config:     BuiltinDefaults(),
		Provenance: make(map[string]ProvenanceEntry),
		redactor:   red,
	}
	seedBuiltinProvenance(res)

	var firstFatalErr error
	recordFatal := func(err error) {
		if err != nil && firstFatalErr == nil {
			firstFatalErr = err
		}
	}

	// Pre-parse file layers so we can resolve active profile name before applying LayerProfile.
	sysFile := parseConfigFileLayer(LayerSystem, sysPath, res, recordFatal)
	userFile := parseConfigFileLayer(LayerUserGlobal, userGlobalPath, res, recordFatal)
	repoSharedFile := parseConfigFileLayer(LayerRepoShared, repoSharedPath, res, recordFatal)
	var repoLocalFiles []parsedLayerFile
	for _, p := range repoLocalPaths {
		lf := parseConfigFileLayer(LayerRepoLocal, p, res, recordFatal)
		if lf.loaded {
			repoLocalFiles = append(repoLocalFiles, lf)
		}
	}

	// Determine active profile name using highest precedence source.
	activeProfile := ""
	if sysFile.loaded && sysFile.raw.Profile != nil && *sysFile.raw.Profile != "" {
		activeProfile = *sysFile.raw.Profile
	}
	if userFile.loaded && userFile.raw.Profile != nil && *userFile.raw.Profile != "" {
		activeProfile = *userFile.raw.Profile
	}
	if repoSharedFile.loaded && repoSharedFile.raw.Profile != nil && *repoSharedFile.raw.Profile != "" {
		activeProfile = *repoSharedFile.raw.Profile
	}
	for _, lf := range repoLocalFiles {
		if lf.raw.Profile != nil && *lf.raw.Profile != "" {
			activeProfile = *lf.raw.Profile
		}
	}
	if v, ok := envLookup("GAG_PROFILE"); ok && strings.TrimSpace(v) != "" {
		activeProfile = strings.TrimSpace(v)
	}
	if strings.TrimSpace(opts.CLI.Profile) != "" {
		activeProfile = strings.TrimSpace(opts.CLI.Profile)
	}
	if strings.TrimSpace(opts.Profile) != "" {
		activeProfile = strings.TrimSpace(opts.Profile)
	}

	// Layer 1: Builtin (already seeded).
	res.ActiveLayers = append(res.ActiveLayers, LayerBuiltin)

	// Layer 2: System config (/etc/gag/config.toml).
	if sysFile.loaded {
		res.ActiveLayers = append(res.ActiveLayers, LayerSystem)
		applyFileLayer(res, sysFile, envLookup, homeDir, recordFatal)
	}

	// Layer 3: User global (~/.config/gag/config.toml).
	if userFile.loaded {
		res.ActiveLayers = append(res.ActiveLayers, LayerUserGlobal)
		applyFileLayer(res, userFile, envLookup, homeDir, recordFatal)
	}

	// Layer 4: User profile ([profiles.<name>] inline AND ~/.config/gag/profiles/<name>.toml).
	if activeProfile != "" {
		appliedProfile := false
		// Inline [profiles.<name>] from system/user/repo-shared config.
		if profCfg, exists := res.Config.Profiles[activeProfile]; exists {
			srcFile := userFile.path
			lineMap := userFile.lineMap
			if _, inUser := userFile.raw.Profiles[activeProfile]; !inUser && sysFile.loaded {
				srcFile = sysFile.path
				lineMap = sysFile.lineMap
			}
			applyProfileSection(res, activeProfile, profCfg, srcFile, lineMap, envLookup, homeDir, recordFatal)
			appliedProfile = true
		} else if repoSharedFile.loaded {
			if profCfg, inRepo := repoSharedFile.raw.Profiles[activeProfile]; inRepo {
				applyProfileSection(res, activeProfile, profCfg, repoSharedFile.path, repoSharedFile.lineMap, envLookup, homeDir, recordFatal)
				appliedProfile = true
			}
		}
		// Standalone profile file ~/.config/gag/profiles/<name>.toml.
		if xdgConfig != "" && !strings.ContainsAny(activeProfile, `/\`) && activeProfile != "." && activeProfile != ".." {
			profPath := filepath.Join(xdgConfig, "gag", "profiles", activeProfile+".toml")
			if applyProfileFile(res, activeProfile, profPath, envLookup, homeDir, recordFatal) {
				appliedProfile = true
			}
		}
		if appliedProfile {
			res.ActiveLayers = append(res.ActiveLayers, LayerProfile)
		}
	}

	// Layer 5: Project shared (<repo>/.gag/config.toml).
	if repoSharedFile.loaded {
		res.ActiveLayers = append(res.ActiveLayers, LayerRepoShared)
		applyFileLayer(res, repoSharedFile, envLookup, homeDir, recordFatal)
	}

	// Layer 6: Project local (<repo>/.gag/config.local.toml and/or <repo>/.gag/local/config.toml).
	if len(repoLocalFiles) > 0 {
		res.ActiveLayers = append(res.ActiveLayers, LayerRepoLocal)
		for _, lf := range repoLocalFiles {
			applyFileLayer(res, lf, envLookup, homeDir, recordFatal)
		}
	}

	// Layer 7a: Environment variables (GAG_* > OPENAI_* / ANTHROPIC_*).
	if applyEnvLayer(res, envLookup, recordFatal) {
		res.ActiveLayers = append(res.ActiveLayers, LayerEnv)
	}

	// Layer 7b: CLI flags (highest precedence).
	cli := opts.CLI
	if opts.Profile != "" && cli.Profile == "" {
		cli.Profile = opts.Profile
	}
	if applyCLILayer(res, cli, recordFatal) {
		res.ActiveLayers = append(res.ActiveLayers, LayerCLIFlag)
	}

	return res, firstFatalErr
}

func buildEnvLookup(envMap map[string]string) func(string) (string, bool) {
	if envMap != nil {
		return func(key string) (string, bool) {
			v, ok := envMap[key]
			return v, ok
		}
	}
	return os.LookupEnv
}

func seedBuiltinProvenance(res *LoadResult) {
	c := res.Config
	set := func(k string, v any) {
		res.Provenance[k] = ProvenanceEntry{
			Key:    k,
			Value:  v,
			Layer:  LayerBuiltin,
			Source: string(LayerBuiltin),
		}
	}
	set("base_url", c.BaseURL)
	set("provider", c.Provider)
	set("profile", c.Profile)
	set("model", c.Model)
	set("max_output_tokens", c.MaxOutputTokens)
	set("effort", string(c.Effort))
	set("ultra_mode", c.UltraMode)
	set("permission_mode", string(c.PermissionMode))
	set("auth_mode", c.AuthMode)
	set("compat_claude_md", c.CompatClaudeMD)
	set("max_instructions_bytes", c.MaxInstructionsBytes)
	set("telemetry_enabled", c.TelemetryEnabled)
	set("subagent.default_model", c.Subagent.DefaultModel)
	set("subagent.default_effort", c.Subagent.DefaultEffort)
	set("subagent.force_inherit", c.Subagent.ForceInherit)
	set("subagent.default_isolation", string(c.Subagent.DefaultIsolation))
	set("subagent.max_concurrency", c.Subagent.MaxConcurrency)
	set("network.timeout_seconds", c.Network.TimeoutSeconds)
	set("skills.hub_enabled", c.Skills.HubEnabled)
	set("skills.hub_url", c.Skills.HubURL)
	set("skills.hub_timeout_seconds", c.Skills.HubTimeoutSeconds)
	set("skills.legacy_compat", c.Skills.LegacyCompat)
}

func parseConfigFileLayer(layer Layer, path string, res *LoadResult, recordFatal func(error)) parsedLayerFile {
	out := parsedLayerFile{layer: layer, path: path}
	if path == "" {
		return out
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out
		}
		diag := Diagnostic{
			Kind:     DiagnosticParseError,
			Severity: SeverityError,
			Layer:    layer,
			File:     path,
			Message:  fmt.Sprintf("failed to read config file: %v", err),
		}
		res.Diagnostics = append(res.Diagnostics, diag)
		recordFatal(err)
		return out
	}

	absPath, err := filepath.Abs(path)
	if err == nil {
		path = absPath
	}
	out.path = path
	out.lineMap = indexTOMLLines(string(data))

	meta, err := toml.Decode(string(data), &out.raw)
	if err != nil {
		diag := Diagnostic{
			Kind:     DiagnosticParseError,
			Severity: SeverityError,
			Layer:    layer,
			File:     path,
			Line:     extractTOMLErrorLine(err),
			Message:  fmt.Sprintf("TOML parse error: %v", err),
		}
		res.Diagnostics = append(res.Diagnostics, diag)
		recordFatal(fmt.Errorf("parse %s: %w", path, err))
		return out
	}

	out.loaded = true
	res.LoadedFiles = append(res.LoadedFiles, path)
	recordUndecodedKeys(layer, path, meta, out.lineMap, res)
	return out
}

func recordUndecodedKeys(layer Layer, path string, meta toml.MetaData, lineMap map[string]int, res *LoadResult) {
	undecoded := meta.Undecoded()
	if len(undecoded) == 0 {
		return
	}
	keys := make([]string, 0, len(undecoded))
	for _, k := range undecoded {
		keys = append(keys, k.String())
	}
	slices.Sort(keys)
	for _, key := range keys {
		line := lookupTOMLLine(lineMap, key)
		leaf := key
		if dot := strings.LastIndexByte(key, '.'); dot >= 0 {
			leaf = key[dot+1:]
		}
		if replacement, isDep := deprecatedKeyMigration[key]; isDep {
			res.Diagnostics = append(res.Diagnostics, Diagnostic{
				Kind:       DiagnosticDeprecatedKey,
				Severity:   SeverityWarning,
				Layer:      layer,
				Key:        key,
				File:       path,
				Line:       line,
				Message:    fmt.Sprintf("deprecated configuration key %q", key),
				Suggestion: fmt.Sprintf("migrate %q to %q", key, replacement),
			})
			continue
		}
		if replacement, isDep := deprecatedKeyMigration[leaf]; isDep {
			res.Diagnostics = append(res.Diagnostics, Diagnostic{
				Kind:       DiagnosticDeprecatedKey,
				Severity:   SeverityWarning,
				Layer:      layer,
				Key:        key,
				File:       path,
				Line:       line,
				Message:    fmt.Sprintf("deprecated configuration key %q", key),
				Suggestion: fmt.Sprintf("migrate %q to %q", leaf, replacement),
			})
			continue
		}
		res.Diagnostics = append(res.Diagnostics, Diagnostic{
			Kind:       DiagnosticUnknownKey,
			Severity:   SeverityWarning,
			Layer:      layer,
			Key:        key,
			File:       path,
			Line:       line,
			Message:    fmt.Sprintf("unknown configuration key %q", key),
			Suggestion: "remove the unrecognized key or check spelling",
		})
	}
}

func applyFileLayer(res *LoadResult, lf parsedLayerFile, envLookup func(string) (string, bool), homeDir string, recordFatal func(error)) {
	raw := lf.raw
	setProv := func(key string, val any) {
		line := lookupTOMLLine(lf.lineMap, key)
		src := lf.path
		if line > 0 {
			src = fmt.Sprintf("%s:%d", lf.path, line)
		}
		redVal, redacted := RedactConfigValue(res.redactor, key, val)
		res.Provenance[key] = ProvenanceEntry{
			Key:      key,
			Value:    redVal,
			Layer:    lf.layer,
			Source:   src,
			File:     lf.path,
			Line:     line,
			Redacted: redacted,
		}
	}

	if raw.BaseURL != nil {
		res.Config.BaseURL = strings.TrimSpace(*raw.BaseURL)
		setProv("base_url", res.Config.BaseURL)
	}
	if raw.Provider != nil {
		res.Config.Provider = strings.TrimSpace(*raw.Provider)
		setProv("provider", res.Config.Provider)
	}
	if raw.Profile != nil {
		res.Config.Profile = strings.TrimSpace(*raw.Profile)
		setProv("profile", res.Config.Profile)
	}
	if raw.Model != nil {
		res.Config.Model = strings.TrimSpace(*raw.Model)
		setProv("model", res.Config.Model)
	}
	if raw.MaxOutputTokens != nil {
		if *raw.MaxOutputTokens < 0 {
			addInvalidValueDiag(res, lf.layer, "max_output_tokens", lf.path, lookupTOMLLine(lf.lineMap, "max_output_tokens"), "must be non-negative", recordFatal)
		} else {
			res.Config.MaxOutputTokens = *raw.MaxOutputTokens
			setProv("max_output_tokens", *raw.MaxOutputTokens)
		}
	}
	if raw.Effort != nil {
		applyEffortValue(res, *raw.Effort, lf.layer, lf.path, lookupTOMLLine(lf.lineMap, "effort"), recordFatal)
	}
	if raw.UltraMode != nil {
		res.Config.UltraMode = *raw.UltraMode
		setProv("ultra_mode", *raw.UltraMode)
	}
	if raw.PermissionMode != nil {
		applyPermissionValue(res, *raw.PermissionMode, lf.layer, lf.path, lookupTOMLLine(lf.lineMap, "permission_mode"), recordFatal)
	}
	if raw.AuthMode != nil {
		res.Config.AuthMode = strings.TrimSpace(*raw.AuthMode)
		setProv("auth_mode", res.Config.AuthMode)
	}
	if raw.APIKey != nil {
		resolved, ok := resolveConfigSecretField(res, lf.layer, lf.path, lf.lineMap, "api_key", *raw.APIKey, envLookup, homeDir, recordFatal)
		if ok {
			res.Config.APIKey = resolved
			res.Config.APIKeyRef = *raw.APIKey
		}
	}
	if raw.APIKeyRef != nil {
		resolved, ok := resolveConfigSecretField(res, lf.layer, lf.path, lf.lineMap, "api_key_ref", *raw.APIKeyRef, envLookup, homeDir, recordFatal)
		if ok {
			res.Config.APIKey = resolved
			res.Config.APIKeyRef = *raw.APIKeyRef
		}
	}
	if raw.CompatClaudeMD != nil {
		res.Config.CompatClaudeMD = *raw.CompatClaudeMD
		setProv("compat_claude_md", *raw.CompatClaudeMD)
	}
	if raw.MaxInstructionsBytes != nil {
		if *raw.MaxInstructionsBytes <= 0 {
			addInvalidValueDiag(res, lf.layer, "max_instructions_bytes", lf.path, lookupTOMLLine(lf.lineMap, "max_instructions_bytes"), "must be positive", recordFatal)
		} else {
			res.Config.MaxInstructionsBytes = *raw.MaxInstructionsBytes
			setProv("max_instructions_bytes", *raw.MaxInstructionsBytes)
		}
	}
	if raw.TelemetryEnabled != nil {
		res.Config.TelemetryEnabled = *raw.TelemetryEnabled
		setProv("telemetry_enabled", *raw.TelemetryEnabled)
	}
	if raw.ModelCatalogFiles != nil {
		res.Config.ModelCatalogFiles = slices.Clone(raw.ModelCatalogFiles)
		setProv("model_catalog_files", slices.Clone(raw.ModelCatalogFiles))
	}
	if len(raw.ModelOptions) > 0 {
		res.globalModelOptions = MergeModelOptions(res.globalModelOptions, raw.ModelOptions)
		res.Config.ModelOptions = MergeModelOptions(res.Config.ModelOptions, raw.ModelOptions)
		recordMapProvenance(res, "model_options", raw.ModelOptions, lf.layer, lf.path, lf.lineMap)
	}
	if raw.Routes != nil {
		res.Config.Routes = slices.Clone(raw.Routes)
		setProv("routes", slices.Clone(raw.Routes))
	}

	if raw.Subagent != nil {
		if raw.Subagent.DefaultModel != nil {
			res.Config.Subagent.DefaultModel = strings.TrimSpace(*raw.Subagent.DefaultModel)
			setProv("subagent.default_model", res.Config.Subagent.DefaultModel)
		}
		if raw.Subagent.DefaultEffort != nil {
			res.Config.Subagent.DefaultEffort = strings.TrimSpace(*raw.Subagent.DefaultEffort)
			setProv("subagent.default_effort", res.Config.Subagent.DefaultEffort)
		}
		if raw.Subagent.ForceInherit != nil {
			res.Config.Subagent.ForceInherit = *raw.Subagent.ForceInherit
			setProv("subagent.force_inherit", *raw.Subagent.ForceInherit)
		}
		if raw.Subagent.DefaultIsolation != nil {
			iso, err := spi.ParseSubagentIsolation(*raw.Subagent.DefaultIsolation)
			if err != nil {
				addInvalidValueDiag(res, lf.layer, "subagent.default_isolation", lf.path, lookupTOMLLine(lf.lineMap, "subagent.default_isolation"), err.Error(), recordFatal)
			} else {
				res.Config.Subagent.DefaultIsolation = iso
				setProv("subagent.default_isolation", string(iso))
			}
		}
		if raw.Subagent.MaxConcurrency != nil {
			res.Config.Subagent.MaxConcurrency = *raw.Subagent.MaxConcurrency
			setProv("subagent.max_concurrency", *raw.Subagent.MaxConcurrency)
		}
	}

	if raw.Network != nil {
		if raw.Network.HTTPProxy != nil {
			res.Config.Network.HTTPProxy = strings.TrimSpace(*raw.Network.HTTPProxy)
			setProv("network.http_proxy", res.Config.Network.HTTPProxy)
		}
		if raw.Network.HTTPSProxy != nil {
			res.Config.Network.HTTPSProxy = strings.TrimSpace(*raw.Network.HTTPSProxy)
			setProv("network.https_proxy", res.Config.Network.HTTPSProxy)
		}
		if raw.Network.NoProxy != nil {
			res.Config.Network.NoProxy = strings.TrimSpace(*raw.Network.NoProxy)
			setProv("network.no_proxy", res.Config.Network.NoProxy)
		}
		if raw.Network.CABundle != nil {
			res.Config.Network.CABundle = strings.TrimSpace(*raw.Network.CABundle)
			setProv("network.ca_bundle", res.Config.Network.CABundle)
		}
		if raw.Network.TimeoutSeconds != nil {
			res.Config.Network.TimeoutSeconds = *raw.Network.TimeoutSeconds
			setProv("network.timeout_seconds", *raw.Network.TimeoutSeconds)
		}
		if raw.Network.TLS != nil {
			if raw.Network.TLS.CertFile != nil {
				res.Config.Network.TLS.CertFile = strings.TrimSpace(*raw.Network.TLS.CertFile)
				setProv("network.tls.cert_file", res.Config.Network.TLS.CertFile)
			}
			if raw.Network.TLS.KeyFile != nil {
				res.Config.Network.TLS.KeyFile = strings.TrimSpace(*raw.Network.TLS.KeyFile)
				setProv("network.tls.key_file", res.Config.Network.TLS.KeyFile)
			}
		}
	}

	if raw.Skills != nil {
		if raw.Skills.HubURL != nil {
			res.Config.Skills.HubURL = strings.TrimSpace(*raw.Skills.HubURL)
			setProv("skills.hub_url", res.Config.Skills.HubURL)
		}
		if raw.Skills.HubEnabled != nil {
			res.Config.Skills.HubEnabled = *raw.Skills.HubEnabled
			setProv("skills.hub_enabled", *raw.Skills.HubEnabled)
		}
		if raw.Skills.HubTimeoutSeconds != nil {
			res.Config.Skills.HubTimeoutSeconds = *raw.Skills.HubTimeoutSeconds
			setProv("skills.hub_timeout_seconds", *raw.Skills.HubTimeoutSeconds)
		}
		if raw.Skills.ExtraRoots != nil {
			res.Config.Skills.ExtraRoots = slices.Clone(raw.Skills.ExtraRoots)
			setProv("skills.extra_roots", slices.Clone(raw.Skills.ExtraRoots))
		}
		if raw.Skills.LegacyCompat != nil {
			res.Config.Skills.LegacyCompat = *raw.Skills.LegacyCompat
			setProv("skills.legacy_compat", *raw.Skills.LegacyCompat)
		}
	}

	if raw.Session != nil {
		if raw.Session.Variant != nil {
			res.Config.Session.Variant = strings.TrimSpace(*raw.Session.Variant)
			setProv("session.variant", res.Config.Session.Variant)
		}
		if len(raw.Session.Options) > 0 {
			res.Config.Session.Options = MergeModelOptions(res.Config.Session.Options, raw.Session.Options)
			recordMapProvenance(res, "session.options", raw.Session.Options, lf.layer, lf.path, lf.lineMap)
		}
	}

	if raw.Models != nil {
		for mid, ov := range raw.Models.Catalog {
			if res.Config.Models.Catalog == nil {
				res.Config.Models.Catalog = make(map[string]ModelOverlay)
			}
			res.Config.Models.Catalog[mid] = ov
		}
		for mid, mopts := range raw.Models.Options {
			if res.Config.Models.Options == nil {
				res.Config.Models.Options = make(map[string]map[string]any)
			}
			res.Config.Models.Options[mid] = MergeModelOptions(res.Config.Models.Options[mid], mopts)
		}
		if raw.Models.Roles != nil {
			if raw.Models.Roles.Fast != nil {
				res.Config.Models.Roles.Fast = *raw.Models.Roles.Fast
				setProv("models.roles.fast.model", raw.Models.Roles.Fast.Model)
			}
			if raw.Models.Roles.Classifier != nil {
				res.Config.Models.Roles.Classifier = *raw.Models.Roles.Classifier
				setProv("models.roles.classifier.model", raw.Models.Roles.Classifier.Model)
			}
			if raw.Models.Roles.Title != nil {
				res.Config.Models.Roles.Title = *raw.Models.Roles.Title
				setProv("models.roles.title.model", raw.Models.Roles.Title.Model)
			}
			if raw.Models.Roles.Memory != nil {
				res.Config.Models.Roles.Memory = *raw.Models.Roles.Memory
				setProv("models.roles.memory.model", raw.Models.Roles.Memory.Model)
			}
			if raw.Models.Roles.Embed != nil {
				res.Config.Models.Roles.Embed = *raw.Models.Roles.Embed
				setProv("models.roles.embed.model", raw.Models.Roles.Embed.Model)
			}
		}
	}

	// Merge providers and validate their secrets/headers.
	provNames := make([]string, 0, len(raw.Providers))
	for name := range raw.Providers {
		provNames = append(provNames, name)
	}
	slices.Sort(provNames)
	for _, name := range provNames {
		p := raw.Providers[name]
		cur := res.Config.Providers[name]
		if p.BaseURL != "" {
			cur.BaseURL = strings.TrimSpace(p.BaseURL)
			setProv("providers."+name+".base_url", cur.BaseURL)
		}
		if p.Dialect != "" {
			cur.Dialect = strings.TrimSpace(p.Dialect)
		}
		if p.WireAPI != "" {
			cur.WireAPI = strings.TrimSpace(p.WireAPI)
		}
		if p.AuthMode != "" {
			cur.AuthMode = strings.TrimSpace(p.AuthMode)
		}
		if p.Proxy != "" {
			cur.Proxy = strings.TrimSpace(p.Proxy)
		}
		if p.CABundle != "" {
			cur.CABundle = strings.TrimSpace(p.CABundle)
		}
		if p.APIKey != "" {
			if resolved, ok := resolveConfigSecretField(res, lf.layer, lf.path, lf.lineMap, "providers."+name+".api_key", p.APIKey, envLookup, homeDir, recordFatal); ok {
				cur.APIKey = resolved
				cur.APIKeyRef = p.APIKey
			}
		}
		if p.APIKeyRef != "" {
			if resolved, ok := resolveConfigSecretField(res, lf.layer, lf.path, lf.lineMap, "providers."+name+".api_key_ref", p.APIKeyRef, envLookup, homeDir, recordFatal); ok {
				cur.APIKey = resolved
				cur.APIKeyRef = p.APIKeyRef
			}
		}
		if len(p.ExtraHeaders) > 0 {
			if cur.ExtraHeaders == nil {
				cur.ExtraHeaders = make(map[string]string)
			}
			hdrKeys := make([]string, 0, len(p.ExtraHeaders))
			for hk := range p.ExtraHeaders {
				hdrKeys = append(hdrKeys, hk)
			}
			slices.Sort(hdrKeys)
			for _, hk := range hdrKeys {
				hv := p.ExtraHeaders[hk]
				fullKey := "providers." + name + ".extra_headers." + hk
				if IsSecretRef(hv) || IsSecretKey(hk) {
					if resolved, ok := resolveConfigSecretField(res, lf.layer, lf.path, lf.lineMap, fullKey, hv, envLookup, homeDir, recordFatal); ok {
						cur.ExtraHeaders[hk] = resolved
					}
				} else if err := rejectPlaintextSecretWithRedactor(fullKey, hv, res.redactor); err != nil {
					addSecretDiag(res, lf.layer, fullKey, lf.path, lookupTOMLLine(lf.lineMap, fullKey), err, recordFatal)
				} else {
					cur.ExtraHeaders[hk] = hv
				}
			}
		}
		if len(p.BodyOverrides) > 0 {
			cur.BodyOverrides = MergeModelOptions(cur.BodyOverrides, p.BodyOverrides)
		}
		if len(p.Options) > 0 {
			cur.Options = MergeModelOptions(cur.Options, p.Options)
		}
		res.Config.Providers[name] = cur
	}

	// Store named profiles (and validate any plaintext secrets inside them immediately).
	profNames := make([]string, 0, len(raw.Profiles))
	for name := range raw.Profiles {
		profNames = append(profNames, name)
	}
	slices.Sort(profNames)
	for _, name := range profNames {
		prof := raw.Profiles[name]
		if prof.APIKey != "" {
			if err := rejectPlaintextSecretWithRedactor("profiles."+name+".api_key", prof.APIKey, res.redactor); err != nil {
				addSecretDiag(res, lf.layer, "profiles."+name+".api_key", lf.path, lookupTOMLLine(lf.lineMap, "profiles."+name+".api_key"), err, recordFatal)
			}
		}
		if prof.APIKeyRef != "" {
			if err := rejectPlaintextSecretWithRedactor("profiles."+name+".api_key_ref", prof.APIKeyRef, res.redactor); err != nil {
				addSecretDiag(res, lf.layer, "profiles."+name+".api_key_ref", lf.path, lookupTOMLLine(lf.lineMap, "profiles."+name+".api_key_ref"), err, recordFatal)
			}
		}
		res.Config.Profiles[name] = prof
	}

	// Merge MCP servers.
	if raw.MCP != nil {
		for sname, scfg := range raw.MCP.Servers {
			if res.Config.MCP.Servers == nil {
				res.Config.MCP.Servers = make(map[string]MCPServerConfig)
			}
			res.Config.MCP.Servers[sname] = scfg
		}
	}
}

func applyProfileSection(res *LoadResult, name string, prof ProfileConfig, srcFile string, lineMap map[string]int, envLookup func(string) (string, bool), homeDir string, recordFatal func(error)) {
	prefix := "profiles." + name + "."
	setProv := func(key, lookupKey string, val any) {
		line := lookupTOMLLine(lineMap, lookupKey)
		src := srcFile
		if src == "" {
			src = "profile:" + name
		} else if line > 0 {
			src = fmt.Sprintf("%s:%d", srcFile, line)
		}
		redVal, redacted := RedactConfigValue(res.redactor, key, val)
		res.Provenance[key] = ProvenanceEntry{
			Key:      key,
			Value:    redVal,
			Layer:    LayerProfile,
			Source:   src,
			File:     srcFile,
			Line:     line,
			Redacted: redacted,
		}
	}

	res.Config.Profile = name
	setProv("profile", prefix+"model", name)

	if prof.BaseURL != "" {
		res.Config.BaseURL = strings.TrimSpace(prof.BaseURL)
		setProv("base_url", prefix+"base_url", res.Config.BaseURL)
	}
	if prof.Provider != "" {
		res.Config.Provider = strings.TrimSpace(prof.Provider)
		setProv("provider", prefix+"provider", res.Config.Provider)
	}
	if prof.Model != "" {
		res.Config.Model = strings.TrimSpace(prof.Model)
		setProv("model", prefix+"model", res.Config.Model)
	}
	if prof.Effort != "" {
		applyEffortValue(res, prof.Effort, LayerProfile, srcFile, lookupTOMLLine(lineMap, prefix+"effort"), recordFatal)
	}
	if prof.UltraMode != nil {
		res.Config.UltraMode = *prof.UltraMode
		setProv("ultra_mode", prefix+"ultra_mode", *prof.UltraMode)
	}
	if prof.PermissionMode != "" {
		applyPermissionValue(res, prof.PermissionMode, LayerProfile, srcFile, lookupTOMLLine(lineMap, prefix+"permission_mode"), recordFatal)
	}
	if prof.AuthMode != "" {
		res.Config.AuthMode = strings.TrimSpace(prof.AuthMode)
		setProv("auth_mode", prefix+"auth_mode", res.Config.AuthMode)
	}
	if prof.APIKey != "" {
		if resolved, ok := resolveConfigSecretField(res, LayerProfile, srcFile, lineMap, prefix+"api_key", prof.APIKey, envLookup, homeDir, recordFatal); ok {
			res.Config.APIKey = resolved
			res.Config.APIKeyRef = prof.APIKey
			res.Provenance["api_key"] = res.Provenance[prefix+"api_key"]
			ent := res.Provenance["api_key"]
			ent.Key = "api_key"
			res.Provenance["api_key"] = ent
		}
	}
	if prof.APIKeyRef != "" {
		if resolved, ok := resolveConfigSecretField(res, LayerProfile, srcFile, lineMap, prefix+"api_key_ref", prof.APIKeyRef, envLookup, homeDir, recordFatal); ok {
			res.Config.APIKey = resolved
			res.Config.APIKeyRef = prof.APIKeyRef
			ent := res.Provenance[prefix+"api_key_ref"]
			ent.Key = "api_key_ref"
			res.Provenance["api_key_ref"] = ent
		}
	}
	if prof.Routes != nil {
		res.Config.Routes = slices.Clone(prof.Routes)
		setProv("routes", prefix+"routes", slices.Clone(prof.Routes))
	}
	if len(prof.Options) > 0 {
		res.profileModelOptions = MergeModelOptions(res.profileModelOptions, prof.Options)
		res.Config.ModelOptions = MergeModelOptions(res.Config.ModelOptions, prof.Options)
		recordMapProvenance(res, "model_options", prof.Options, LayerProfile, srcFile, lineMap)
	}
}

func applyProfileFile(res *LoadResult, name, profPath string, envLookup func(string) (string, bool), homeDir string, recordFatal func(error)) bool {
	data, err := os.ReadFile(profPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		res.Diagnostics = append(res.Diagnostics, Diagnostic{
			Kind:     DiagnosticParseError,
			Severity: SeverityError,
			Layer:    LayerProfile,
			File:     profPath,
			Message:  fmt.Sprintf("failed to read profile file: %v", err),
		})
		recordFatal(err)
		return false
	}

	absPath, err := filepath.Abs(profPath)
	if err == nil {
		profPath = absPath
	}
	lineMap := indexTOMLLines(string(data))
	var pf rawProfileFile
	meta, err := toml.Decode(string(data), &pf)
	if err != nil {
		res.Diagnostics = append(res.Diagnostics, Diagnostic{
			Kind:     DiagnosticParseError,
			Severity: SeverityError,
			Layer:    LayerProfile,
			File:     profPath,
			Line:     extractTOMLErrorLine(err),
			Message:  fmt.Sprintf("profile TOML parse error: %v", err),
		})
		recordFatal(err)
		return false
	}
	res.LoadedFiles = append(res.LoadedFiles, profPath)
	recordUndecodedKeys(LayerProfile, profPath, meta, lineMap, res)

	profCfg := ProfileConfig{
		UltraMode: pf.UltraMode,
		Routes:    pf.Routes,
		Options:   pf.Options,
	}
	if pf.BaseURL != nil {
		profCfg.BaseURL = *pf.BaseURL
	}
	if pf.Provider != nil {
		profCfg.Provider = *pf.Provider
	}
	if pf.Model != nil {
		profCfg.Model = *pf.Model
	}
	if pf.Effort != nil {
		profCfg.Effort = *pf.Effort
	}
	if pf.PermissionMode != nil {
		profCfg.PermissionMode = *pf.PermissionMode
	}
	if pf.AuthMode != nil {
		profCfg.AuthMode = *pf.AuthMode
	}
	if pf.APIKey != nil {
		profCfg.APIKey = *pf.APIKey
	}
	if pf.APIKeyRef != nil {
		profCfg.APIKeyRef = *pf.APIKeyRef
	}

	// Merge into Config.Profiles[name] so EffectiveModelOptions sees standalone profile options too.
	existing := res.Config.Profiles[name]
	if len(profCfg.Options) > 0 {
		existing.Options = MergeModelOptions(existing.Options, profCfg.Options)
	}
	if profCfg.Model != "" {
		existing.Model = profCfg.Model
	}
	if profCfg.BaseURL != "" {
		existing.BaseURL = profCfg.BaseURL
	}
	res.Config.Profiles[name] = existing

	// Apply profile file values with file:line provenance.
	setProv := func(key string, val any) {
		line := lookupTOMLLine(lineMap, key)
		src := profPath
		if line > 0 {
			src = fmt.Sprintf("%s:%d", profPath, line)
		}
		redVal, redacted := RedactConfigValue(res.redactor, key, val)
		res.Provenance[key] = ProvenanceEntry{
			Key:      key,
			Value:    redVal,
			Layer:    LayerProfile,
			Source:   src,
			File:     profPath,
			Line:     line,
			Redacted: redacted,
		}
	}
	res.Config.Profile = name
	setProv("profile", name)
	if pf.BaseURL != nil {
		res.Config.BaseURL = strings.TrimSpace(*pf.BaseURL)
		setProv("base_url", res.Config.BaseURL)
	}
	if pf.Provider != nil {
		res.Config.Provider = strings.TrimSpace(*pf.Provider)
		setProv("provider", res.Config.Provider)
	}
	if pf.Model != nil {
		res.Config.Model = strings.TrimSpace(*pf.Model)
		setProv("model", res.Config.Model)
	}
	if pf.Effort != nil {
		applyEffortValue(res, *pf.Effort, LayerProfile, profPath, lookupTOMLLine(lineMap, "effort"), recordFatal)
	}
	if pf.UltraMode != nil {
		res.Config.UltraMode = *pf.UltraMode
		setProv("ultra_mode", *pf.UltraMode)
	}
	if pf.PermissionMode != nil {
		applyPermissionValue(res, *pf.PermissionMode, LayerProfile, profPath, lookupTOMLLine(lineMap, "permission_mode"), recordFatal)
	}
	if pf.AuthMode != nil {
		res.Config.AuthMode = strings.TrimSpace(*pf.AuthMode)
		setProv("auth_mode", res.Config.AuthMode)
	}
	if pf.APIKey != nil {
		if resolved, ok := resolveConfigSecretField(res, LayerProfile, profPath, lineMap, "api_key", *pf.APIKey, envLookup, homeDir, recordFatal); ok {
			res.Config.APIKey = resolved
			res.Config.APIKeyRef = *pf.APIKey
		}
	}
	if pf.APIKeyRef != nil {
		if resolved, ok := resolveConfigSecretField(res, LayerProfile, profPath, lineMap, "api_key_ref", *pf.APIKeyRef, envLookup, homeDir, recordFatal); ok {
			res.Config.APIKey = resolved
			res.Config.APIKeyRef = *pf.APIKeyRef
		}
	}
	if pf.Routes != nil {
		res.Config.Routes = slices.Clone(pf.Routes)
		setProv("routes", slices.Clone(pf.Routes))
	}
	if len(pf.Options) > 0 {
		res.profileModelOptions = MergeModelOptions(res.profileModelOptions, pf.Options)
		res.Config.ModelOptions = MergeModelOptions(res.Config.ModelOptions, pf.Options)
		recordMapProvenance(res, "model_options", pf.Options, LayerProfile, profPath, lineMap)
	}
	return true
}

func applyEnvLayer(res *LoadResult, envLookup func(string) (string, bool), recordFatal func(error)) bool {
	applied := false
	setEnvProv := func(key, envVar string, val any) {
		applied = true
		redVal, redacted := RedactConfigValue(res.redactor, key, val)
		res.Provenance[key] = ProvenanceEntry{
			Key:      key,
			Value:    redVal,
			Layer:    LayerEnv,
			Source:   "env:" + envVar,
			Redacted: redacted,
		}
	}

	// Compatible lower-priority env vars (OPENAI_* / ANTHROPIC_*) first, then GAG_*.
	if v, ok := envLookup("OPENAI_BASE_URL"); ok && strings.TrimSpace(v) != "" {
		res.Config.BaseURL = strings.TrimSpace(v)
		setEnvProv("base_url", "OPENAI_BASE_URL", res.Config.BaseURL)
	}
	if v, ok := envLookup("ANTHROPIC_BASE_URL"); ok && strings.TrimSpace(v) != "" {
		res.Config.BaseURL = strings.TrimSpace(v)
		setEnvProv("base_url", "ANTHROPIC_BASE_URL", res.Config.BaseURL)
	}
	if v, ok := envLookup("GAG_BASE_URL"); ok && strings.TrimSpace(v) != "" {
		res.Config.BaseURL = strings.TrimSpace(v)
		setEnvProv("base_url", "GAG_BASE_URL", res.Config.BaseURL)
	}

	if v, ok := envLookup("GAG_PROVIDER"); ok && strings.TrimSpace(v) != "" {
		res.Config.Provider = strings.TrimSpace(v)
		setEnvProv("provider", "GAG_PROVIDER", res.Config.Provider)
	}
	if v, ok := envLookup("GAG_PROFILE"); ok && strings.TrimSpace(v) != "" {
		res.Config.Profile = strings.TrimSpace(v)
		setEnvProv("profile", "GAG_PROFILE", res.Config.Profile)
	}
	if v, ok := envLookup("GAG_MODEL"); ok && strings.TrimSpace(v) != "" {
		res.Config.Model = strings.TrimSpace(v)
		setEnvProv("model", "GAG_MODEL", res.Config.Model)
	}
	if v, ok := envLookup("GAG_MAX_OUTPUT_TOKENS"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			addInvalidValueDiag(res, LayerEnv, "max_output_tokens", "env:GAG_MAX_OUTPUT_TOKENS", 0, "must be a non-negative integer", recordFatal)
		} else {
			res.Config.MaxOutputTokens = n
			setEnvProv("max_output_tokens", "GAG_MAX_OUTPUT_TOKENS", n)
		}
	}
	if v, ok := envLookup("GAG_EFFORT"); ok && strings.TrimSpace(v) != "" {
		applied = true
		applyEffortValue(res, v, LayerEnv, "env:GAG_EFFORT", 0, recordFatal)
	}
	if v, ok := envLookup("GAG_ULTRA_MODE"); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			addInvalidValueDiag(res, LayerEnv, "ultra_mode", "env:GAG_ULTRA_MODE", 0, err.Error(), recordFatal)
		} else {
			res.Config.UltraMode = b
			setEnvProv("ultra_mode", "GAG_ULTRA_MODE", b)
		}
	}
	if v, ok := envLookup("GAG_PERMISSION_MODE"); ok && strings.TrimSpace(v) != "" {
		applied = true
		applyPermissionValue(res, v, LayerEnv, "env:GAG_PERMISSION_MODE", 0, recordFatal)
	}
	if v, ok := envLookup("GAG_AUTH_MODE"); ok && strings.TrimSpace(v) != "" {
		res.Config.AuthMode = strings.TrimSpace(v)
		setEnvProv("auth_mode", "GAG_AUTH_MODE", res.Config.AuthMode)
	}
	if v, ok := envLookup("GAG_FORCE_INHERIT"); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			addInvalidValueDiag(res, LayerEnv, "subagent.force_inherit", "env:GAG_FORCE_INHERIT", 0, err.Error(), recordFatal)
		} else {
			res.Config.Subagent.ForceInherit = b
			setEnvProv("subagent.force_inherit", "GAG_FORCE_INHERIT", b)
		}
	}
	if v, ok := envLookup("SSL_CERT_FILE"); ok && strings.TrimSpace(v) != "" && res.Config.Network.CABundle == "" {
		res.Config.Network.CABundle = strings.TrimSpace(v)
		setEnvProv("network.ca_bundle", "SSL_CERT_FILE", res.Config.Network.CABundle)
	}

	// API keys from environment variables (registered on redactor, never echoed!).
	for _, envVar := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GAG_API_KEY"} {
		if v, ok := envLookup(envVar); ok && strings.TrimSpace(v) != "" {
			secret := strings.TrimSpace(v)
			res.redactor.RegisterLiteral("api_key", secret)
			res.Config.APIKey = secret
			applied = true
			res.Provenance["api_key"] = ProvenanceEntry{
				Key:      "api_key",
				Value:    "[REDACTED:api_key:fp=" + res.redactor.Fingerprint(secret) + "]",
				RawRef:   "{env:" + envVar + "}",
				Layer:    LayerEnv,
				Source:   "env:" + envVar,
				Redacted: true,
			}
		}
	}

	return applied
}

func applyCLILayer(res *LoadResult, cli CLIOverrides, recordFatal func(error)) bool {
	applied := false
	setCLI := func(key, flag string, val any) {
		applied = true
		res.Provenance[key] = ProvenanceEntry{
			Key:    key,
			Value:  val,
			Layer:  LayerCLIFlag,
			Source: "cli:" + flag,
		}
	}

	if strings.TrimSpace(cli.BaseURL) != "" {
		res.Config.BaseURL = strings.TrimSpace(cli.BaseURL)
		setCLI("base_url", "--base-url", res.Config.BaseURL)
	}
	if strings.TrimSpace(cli.Provider) != "" {
		res.Config.Provider = strings.TrimSpace(cli.Provider)
		setCLI("provider", "--provider", res.Config.Provider)
	}
	if strings.TrimSpace(cli.Profile) != "" {
		res.Config.Profile = strings.TrimSpace(cli.Profile)
		setCLI("profile", "--profile", res.Config.Profile)
	}
	if strings.TrimSpace(cli.Model) != "" {
		res.Config.Model = strings.TrimSpace(cli.Model)
		setCLI("model", "--model", res.Config.Model)
	}
	if cli.MaxOutputTokens != nil {
		if *cli.MaxOutputTokens < 0 {
			addInvalidValueDiag(res, LayerCLIFlag, "max_output_tokens", "cli:--max-output-tokens", 0, "must be non-negative", recordFatal)
		} else {
			res.Config.MaxOutputTokens = *cli.MaxOutputTokens
			setCLI("max_output_tokens", "--max-output-tokens", *cli.MaxOutputTokens)
		}
	}
	if strings.TrimSpace(cli.Effort) != "" {
		applied = true
		applyEffortValue(res, cli.Effort, LayerCLIFlag, "cli:--effort", 0, recordFatal)
	}
	if cli.UltraMode != nil {
		res.Config.UltraMode = *cli.UltraMode
		setCLI("ultra_mode", "--ultra", *cli.UltraMode)
	}
	if strings.TrimSpace(cli.PermissionMode) != "" {
		applied = true
		applyPermissionValue(res, cli.PermissionMode, LayerCLIFlag, "cli:--permission-mode", 0, recordFatal)
	}
	if strings.TrimSpace(cli.AuthMode) != "" {
		res.Config.AuthMode = strings.TrimSpace(cli.AuthMode)
		setCLI("auth_mode", "--auth-mode", res.Config.AuthMode)
	}
	if len(cli.ModelOptions) > 0 {
		applied = true
		res.cliModelOptions = MergeModelOptions(res.cliModelOptions, cli.ModelOptions)
		res.Config.ModelOptions = MergeModelOptions(res.Config.ModelOptions, cli.ModelOptions)
		recordMapProvenance(res, "model_options", cli.ModelOptions, LayerCLIFlag, "cli:--option", nil)
	}

	return applied
}

func applyEffortValue(res *LoadResult, raw string, layer Layer, source string, line int, recordFatal func(error)) {
	lvl, ultra, err := spi.ParseEffort(raw)
	if err != nil {
		addInvalidValueDiag(res, layer, "effort", source, line, err.Error(), recordFatal)
		return
	}
	res.Config.Effort = lvl
	src := source
	file := ""
	if layer != LayerEnv && layer != LayerCLIFlag {
		file = source
		if line > 0 {
			src = fmt.Sprintf("%s:%d", source, line)
		}
	}
	res.Provenance["effort"] = ProvenanceEntry{
		Key:    "effort",
		Value:  string(lvl),
		Layer:  layer,
		Source: src,
		File:   file,
		Line:   line,
	}
	if ultra {
		res.Config.UltraMode = true
		res.Provenance["ultra_mode"] = ProvenanceEntry{
			Key:    "ultra_mode",
			Value:  true,
			Layer:  layer,
			Source: src,
			File:   file,
			Line:   line,
		}
	}
}

func applyPermissionValue(res *LoadResult, raw string, layer Layer, source string, line int, recordFatal func(error)) {
	mode, err := spi.ParsePermissionMode(raw)
	if err != nil {
		addInvalidValueDiag(res, layer, "permission_mode", source, line, err.Error(), recordFatal)
		return
	}
	res.Config.PermissionMode = mode
	src := source
	file := ""
	if layer != LayerEnv && layer != LayerCLIFlag {
		file = source
		if line > 0 {
			src = fmt.Sprintf("%s:%d", source, line)
		}
	}
	res.Provenance["permission_mode"] = ProvenanceEntry{
		Key:    "permission_mode",
		Value:  string(mode),
		Layer:  layer,
		Source: src,
		File:   file,
		Line:   line,
	}
}

func resolveConfigSecretField(res *LoadResult, layer Layer, path string, lineMap map[string]int, key, rawVal string, envLookup func(string) (string, bool), homeDir string, recordFatal func(error)) (string, bool) {
	line := lookupTOMLLine(lineMap, key)
	if err := rejectPlaintextSecretWithRedactor(key, rawVal, res.redactor); err != nil {
		addSecretDiag(res, layer, key, path, line, err, recordFatal)
		return "", false
	}
	resolved, refKind, isRef, err := ResolveSecretRef(rawVal, envLookup, homeDir)
	if err != nil {
		kind := DiagnosticInvalidValue
		if errors.Is(err, ErrInsecureFileMode) {
			kind = DiagnosticInsecureFileMode
		}
		res.Diagnostics = append(res.Diagnostics, Diagnostic{
			Kind:       kind,
			Severity:   SeverityError,
			Layer:      layer,
			Key:        key,
			File:       path,
			Line:       line,
			Message:    err.Error(),
			Suggestion: "ensure credential file has 0600 permissions or environment variable is exported",
		})
		recordFatal(err)
		return "", false
	}
	if !isRef {
		return resolved, true
	}
	// Register secret literal on redactor so explain/error output never echoes raw secret.
	res.redactor.RegisterLiteral("secret_"+refKind, resolved)
	src := path
	if line > 0 {
		src = fmt.Sprintf("%s:%d", path, line)
	}
	res.Provenance[key] = ProvenanceEntry{
		Key:      key,
		Value:    "[REDACTED:secret_" + refKind + ":fp=" + res.redactor.Fingerprint(resolved) + "]",
		RawRef:   rawVal,
		Layer:    layer,
		Source:   src,
		File:     path,
		Line:     line,
		Redacted: true,
	}
	return resolved, true
}

func addSecretDiag(res *LoadResult, layer Layer, key, file string, line int, err error, recordFatal func(error)) {
	res.Diagnostics = append(res.Diagnostics, Diagnostic{
		Kind:       DiagnosticPlaintextSecret,
		Severity:   SeverityError,
		Layer:      layer,
		Key:        key,
		File:       file,
		Line:       line,
		Message:    err.Error(),
		Suggestion: "move credentials to 0600 auth.json or reference via {env:VAR_NAME} / {file:/abs/path}",
	})
	recordFatal(err)
}

func addInvalidValueDiag(res *LoadResult, layer Layer, key, file string, line int, msg string, recordFatal func(error)) {
	res.Diagnostics = append(res.Diagnostics, Diagnostic{
		Kind:     DiagnosticInvalidValue,
		Severity: SeverityError,
		Layer:    layer,
		Key:      key,
		File:     file,
		Line:     line,
		Message:  msg,
	})
	recordFatal(fmt.Errorf("config invalid value for %s: %s", key, msg))
}

func recordMapProvenance(res *LoadResult, prefix string, m map[string]any, layer Layer, source string, lineMap map[string]int) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		full := prefix + "." + k
		if sub, ok := m[k].(map[string]any); ok {
			recordMapProvenance(res, full, sub, layer, source, lineMap)
			continue
		}
		line := 0
		file := ""
		src := source
		if lineMap != nil {
			line = lookupTOMLLine(lineMap, full)
			file = source
			if line > 0 {
				src = fmt.Sprintf("%s:%d", source, line)
			}
		}
		redVal, redacted := RedactConfigValue(res.redactor, full, m[k])
		res.Provenance[full] = ProvenanceEntry{
			Key:      full,
			Value:    redVal,
			Layer:    layer,
			Source:   src,
			File:     file,
			Line:     line,
			Redacted: redacted,
		}
	}
}

// Explain returns the deterministic lexicographically sorted effective configuration
// provenance table with all secret values redacted via FUN-143 fingerprints.
func (r *LoadResult) Explain() []ProvenanceEntry {
	if r == nil || len(r.Provenance) == 0 {
		return nil
	}
	keys := make([]string, 0, len(r.Provenance))
	for k := range r.Provenance {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]ProvenanceEntry, 0, len(keys))
	for _, k := range keys {
		out = append(out, r.Provenance[k])
	}
	return out
}

// ShowEffective is an alias for Explain matching `gag config check --show-effective`.
func (r *LoadResult) ShowEffective() []ProvenanceEntry {
	return r.Explain()
}

// FormatExplain renders the effective provenance table as deterministic text or JSON,
// passing the final serialized output through the redactor as defense-in-depth.
func (r *LoadResult) FormatExplain(asJSON bool) (string, error) {
	entries := r.Explain()
	var out string
	if asJSON {
		raw, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return "", err
		}
		out = string(raw)
	} else {
		var b strings.Builder
		for _, e := range entries {
			fmt.Fprintf(&b, "%s = %v  [%s | %s]", e.Key, e.Value, e.Layer, e.Source)
			if e.RawRef != "" {
				fmt.Fprintf(&b, " (ref=%s)", e.RawRef)
			}
			b.WriteByte('\n')
		}
		out = b.String()
	}
	if r != nil && r.redactor != nil {
		out, _ = r.redactor.RedactString(out)
	}
	return out, nil
}

// EffectiveModelOptions computes the 5-level deep-merged model options for modelID and providerName:
// builtin -> global -> provider -> model -> profile -> session -> cli.
func (r *LoadResult) EffectiveModelOptions(modelID, providerName string, builtinOpts, cliOpts map[string]any) map[string]any {
	if r == nil {
		return MergeModelOptions(builtinOpts, cliOpts)
	}
	if modelID == "" {
		modelID = r.Config.Model
	}
	if providerName == "" {
		providerName = r.Config.Provider
	}

	var providerOpts, modelOpts map[string]any
	if p, ok := r.Config.Providers[providerName]; ok {
		providerOpts = p.Options
	}
	if mopts, ok := r.Config.Models.Options[modelID]; ok {
		modelOpts = mopts
	}
	if ov, ok := r.Config.Models.Catalog[modelID]; ok && len(ov.Options) > 0 {
		modelOpts = MergeModelOptions(ov.Options, modelOpts)
	}
	profileOpts := r.profileModelOptions
	if prof, ok := r.Config.Profiles[r.Config.Profile]; ok && len(prof.Options) > 0 {
		profileOpts = MergeModelOptions(prof.Options, profileOpts)
	}
	mergedCLI := MergeModelOptions(r.cliModelOptions, cliOpts)

	return ResolveModelOptions(ModelOptionsLayers{
		Builtin:  builtinOpts,
		Global:   r.globalModelOptions,
		Provider: providerOpts,
		Model:    modelOpts,
		Profile:  profileOpts,
		Session:  r.Config.Session.Options,
		CLI:      mergedCLI,
	})
}

// indexTOMLLines scans TOML source and maps dotted key paths to 1-based line numbers.
func indexTOMLLines(src string) map[string]int {
	lines := strings.Split(src, "\n")
	out := make(map[string]int)
	currentTable := ""
	inMultiDouble := false
	inMultiSingle := false

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSpace(rawLine)
		if inMultiDouble {
			if strings.Contains(line, `"""`) {
				inMultiDouble = false
			}
			continue
		}
		if inMultiSingle {
			if strings.Contains(line, `'''`) {
				inMultiSingle = false
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Table header [a.b] or [[a.b]]
		if strings.HasPrefix(line, "[") {
			hdr := stripTOMLComment(line)
			hdr = strings.TrimSpace(hdr)
			if strings.HasPrefix(hdr, "[[") && strings.HasSuffix(hdr, "]]") {
				currentTable = normalizeTOMLKeyPath(strings.TrimSpace(hdr[2 : len(hdr)-2]))
				out[currentTable] = lineNo
				continue
			}
			if strings.HasPrefix(hdr, "[") && strings.HasSuffix(hdr, "]") {
				currentTable = normalizeTOMLKeyPath(strings.TrimSpace(hdr[1 : len(hdr)-1]))
				out[currentTable] = lineNo
				continue
			}
		}

		eq := findTOMLEquals(line)
		if eq > 0 {
			lhs := normalizeTOMLKeyPath(strings.TrimSpace(line[:eq]))
			rhs := strings.TrimSpace(line[eq+1:])
			fullKey := lhs
			if currentTable != "" {
				fullKey = currentTable + "." + lhs
			}
			out[fullKey] = lineNo
			if strings.Count(rhs, `"""`)%2 == 1 {
				inMultiDouble = true
			} else if strings.Count(rhs, `'''`)%2 == 1 {
				inMultiSingle = true
			}
		}
	}
	return out
}

func lookupTOMLLine(lineMap map[string]int, key string) int {
	if len(lineMap) == 0 {
		return 0
	}
	if ln, ok := lineMap[key]; ok {
		return ln
	}
	norm := normalizeTOMLKeyPath(key)
	if ln, ok := lineMap[norm]; ok {
		return ln
	}
	// Walk up parent table if leaf wasn't directly indexed.
	for i := strings.LastIndexByte(norm, '.'); i > 0; i = strings.LastIndexByte(norm[:i], '.') {
		if ln, ok := lineMap[norm[:i]]; ok {
			return ln
		}
	}
	return 0
}

func normalizeTOMLKeyPath(raw string) string {
	var parts []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '.' {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, strings.TrimSpace(cur.String()))
	}
	return strings.Join(parts, ".")
}

func findTOMLEquals(line string) int {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(line) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' {
			return -1
		}
		if c == '=' {
			return i
		}
	}
	return -1
}

func stripTOMLComment(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func extractTOMLErrorLine(err error) int {
	if err == nil {
		return 0
	}
	var pe toml.ParseError
	if errors.As(err, &pe) {
		return pe.Position.Line
	}
	return 0
}

// CloneProvenance returns a shallow copy of the provenance map.
func (r *LoadResult) CloneProvenance() map[string]ProvenanceEntry {
	if r == nil {
		return nil
	}
	return maps.Clone(r.Provenance)
}
