package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// ExitCodeConfigError is the deterministic process exit code for --strict-config failures.
const ExitCodeConfigError = 2

// DefaultMaxInstructionsBytes is the hard byte cap (32 KiB) for cascaded project instructions.
const DefaultMaxInstructionsBytes = 32 * 1024

// Sentinel errors returned by pkg/config.
var (
	ErrPlaintextSecret     = errors.New("config: plaintext secret forbidden in configuration")
	ErrInsecureFileMode    = errors.New("config: credential file permissions too permissive (must be 0600 or stricter)")
	ErrUnresolvedSecretRef = errors.New("config: unresolved secret reference")
	ErrInvalidSecretRef    = errors.New("config: invalid secret reference syntax")
	ErrTooManyTemplateVars = errors.New("config: template_vars exceeds maximum count of 24")
	ErrTemplateVarTooLarge = errors.New("config: template_vars value exceeds maximum size of 512 bytes")
	ErrTemplateVarSecret   = errors.New("config: template_vars value contains sensitive credential pattern")
	ErrSkillNotFound       = errors.New("config: skill not found")
	ErrInvalidSkill        = errors.New("config: invalid skill metadata")
	ErrModelNotFound       = errors.New("config: model not found")
	ErrUnsupportedEffort   = errors.New("config: unsupported effort level for model")
	ErrSymlinkEscape       = spi.ErrSymlinkEscape
)

// Layer identifies one of the 7 configuration precedence layers (ordered lowest to highest).
type Layer string

const (
	LayerBuiltin    Layer = "builtin"
	LayerSystem     Layer = "system"
	LayerUserGlobal Layer = "user-global"
	LayerProfile    Layer = "profile"
	LayerRepoShared Layer = "repo-shared"
	LayerRepoLocal  Layer = "repo-local"
	LayerEnv        Layer = "env"
	LayerCLIFlag    Layer = "cli-flag"
)

// DiagnosticKind classifies a configuration or discovery diagnostic.
type DiagnosticKind string

const (
	DiagnosticUnknownKey       DiagnosticKind = "unknown_key"
	DiagnosticDeprecatedKey    DiagnosticKind = "deprecated_key"
	DiagnosticInvalidType      DiagnosticKind = "invalid_type"
	DiagnosticInvalidValue     DiagnosticKind = "invalid_value"
	DiagnosticPlaintextSecret  DiagnosticKind = "plaintext_secret"
	DiagnosticInsecureFileMode DiagnosticKind = "insecure_file_mode"
	DiagnosticParseError       DiagnosticKind = "parse_error"
	DiagnosticSymlinkCycle     DiagnosticKind = "symlink_cycle"
	DiagnosticSymlinkEscape    DiagnosticKind = "symlink_escape"
	DiagnosticTruncated        DiagnosticKind = "truncated"
	DiagnosticLegacyAlias      DiagnosticKind = "legacy_alias"
	DiagnosticHubDegraded      DiagnosticKind = "hub_degraded"
	DiagnosticAdminOverride    DiagnosticKind = "admin_override"
)

// DiagnosticSeverity indicates warning vs error.
type DiagnosticSeverity string

const (
	SeverityWarning DiagnosticSeverity = "warning"
	SeverityError   DiagnosticSeverity = "error"
)

// Diagnostic records a structured configuration or discovery finding with source coordinates.
type Diagnostic struct {
	Kind       DiagnosticKind     `json:"kind"`
	Severity   DiagnosticSeverity `json:"severity"`
	Layer      Layer              `json:"layer,omitempty"`
	Key        string             `json:"key,omitempty"`
	File       string             `json:"file,omitempty"`
	Line       int                `json:"line,omitempty"`
	Message    string             `json:"message"`
	Suggestion string             `json:"suggestion,omitempty"`
}

// Location returns "file:line" when line > 0, "file" when file is set, or "".
func (d Diagnostic) Location() string {
	if d.File != "" && d.Line > 0 {
		return fmt.Sprintf("%s:%d", d.File, d.Line)
	}
	return d.File
}

// String renders a single human-readable diagnostic line.
func (d Diagnostic) String() string {
	var b strings.Builder
	b.WriteString("[")
	b.WriteString(string(d.Severity))
	b.WriteString(":")
	b.WriteString(string(d.Kind))
	b.WriteString("]")
	if loc := d.Location(); loc != "" {
		b.WriteString(" ")
		b.WriteString(loc)
	}
	if d.Key != "" {
		b.WriteString(" key=")
		b.WriteString(d.Key)
	}
	b.WriteString(": ")
	b.WriteString(d.Message)
	if d.Suggestion != "" {
		b.WriteString(" (suggestion: ")
		b.WriteString(d.Suggestion)
		b.WriteString(")")
	}
	return b.String()
}

// StrictConfigError is returned when --strict-config rejects unknown, deprecated,
// invalid, or secret-violating configuration before auth or network I/O begins.
type StrictConfigError struct {
	ExitCode    int          `json:"exit_code"`
	Diagnostics []Diagnostic `json:"diagnostics"`
}

func (e *StrictConfigError) Error() string {
	if e == nil || len(e.Diagnostics) == 0 {
		return "strict config check failed (exit code 2)"
	}
	var parts []string
	for _, d := range e.Diagnostics {
		parts = append(parts, d.String())
	}
	return fmt.Sprintf("strict config check failed (exit code %d): %s", e.Code(), strings.Join(parts, "; "))
}

// Code returns the deterministic process exit code (2).
func (e *StrictConfigError) Code() int {
	if e == nil || e.ExitCode == 0 {
		return ExitCodeConfigError
	}
	return e.ExitCode
}

// ProvenanceEntry tracks the winning source layer and exact coordinate for an effective key.
type ProvenanceEntry struct {
	Key      string `json:"key"`
	Value    any    `json:"value"`
	RawRef   string `json:"raw_ref,omitempty"`
	Layer    Layer  `json:"layer"`
	Source   string `json:"source"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
}

// Config is the unified 7-layer effective configuration structure.
type Config struct {
	BaseURL              string                    `toml:"base_url" json:"base_url"`
	Provider             string                    `toml:"provider" json:"provider"`
	Profile              string                    `toml:"profile" json:"profile"`
	Model                string                    `toml:"model" json:"model"`
	MaxOutputTokens      int                       `toml:"max_output_tokens" json:"max_output_tokens,omitempty"`
	Effort               spi.EffortLevel           `toml:"effort" json:"effort"`
	UltraMode            bool                      `toml:"ultra_mode" json:"ultra_mode"`
	PermissionMode       spi.PermissionMode        `toml:"permission_mode" json:"permission_mode"`
	AuthMode             string                    `toml:"auth_mode" json:"auth_mode"`
	APIKey               string                    `toml:"api_key" json:"-"`
	APIKeyRef            string                    `toml:"api_key_ref" json:"api_key_ref,omitempty"`
	CompatClaudeMD       bool                      `toml:"compat_claude_md" json:"compat_claude_md"`
	MaxInstructionsBytes int                       `toml:"max_instructions_bytes" json:"max_instructions_bytes"`
	TelemetryEnabled     bool                      `toml:"telemetry_enabled" json:"telemetry_enabled"`
	ModelCatalogFiles    []string                  `toml:"model_catalog_files" json:"model_catalog_files,omitempty"`
	ModelOptions         map[string]any            `toml:"model_options" json:"model_options,omitempty"`
	Routes               []string                  `toml:"routes" json:"routes,omitempty"`
	Subagent             SubagentConfig            `toml:"subagent" json:"subagent"`
	Network              NetworkConfig             `toml:"network" json:"network"`
	Skills               SkillsConfig              `toml:"skills" json:"skills"`
	Session              SessionConfig             `toml:"session" json:"session"`
	Models               ModelsConfig              `toml:"models" json:"models"`
	Providers            map[string]ProviderConfig `toml:"providers" json:"providers,omitempty"`
	Profiles             map[string]ProfileConfig  `toml:"profiles" json:"profiles,omitempty"`
	MCP                  MCPConfig                 `toml:"mcp" json:"mcp"`
}

// SubagentConfig governs subagent model/effort inheritance and concurrency bounds.
type SubagentConfig struct {
	DefaultModel     string                `toml:"default_model" json:"default_model"`
	DefaultEffort    string                `toml:"default_effort" json:"default_effort"`
	ForceInherit     bool                  `toml:"force_inherit" json:"force_inherit"`
	DefaultIsolation spi.SubagentIsolation `toml:"default_isolation" json:"default_isolation"`
	MaxConcurrency   int                   `toml:"max_concurrency" json:"max_concurrency"`
}

// NetworkConfig configures enterprise proxy, custom root CA bundle, and optional mTLS.
type NetworkConfig struct {
	HTTPProxy      string    `toml:"http_proxy" json:"http_proxy,omitempty"`
	HTTPSProxy     string    `toml:"https_proxy" json:"https_proxy,omitempty"`
	NoProxy        string    `toml:"no_proxy" json:"no_proxy,omitempty"`
	CABundle       string    `toml:"ca_bundle" json:"ca_bundle,omitempty"`
	TLS            TLSConfig `toml:"tls" json:"tls"`
	TimeoutSeconds int       `toml:"timeout_seconds" json:"timeout_seconds"`
}

// TLSConfig holds optional client certificate paths for mTLS.
type TLSConfig struct {
	CertFile string `toml:"cert_file" json:"cert_file,omitempty"`
	KeyFile  string `toml:"key_file" json:"key_file,omitempty"`
}

// SkillsConfig configures local discovery roots and optional Fail-Open remote Hub sync.
type SkillsConfig struct {
	HubURL            string   `toml:"hub_url" json:"hub_url,omitempty"`
	HubEnabled        bool     `toml:"hub_enabled" json:"hub_enabled"`
	HubTimeoutSeconds int      `toml:"hub_timeout_seconds" json:"hub_timeout_seconds"`
	ExtraRoots        []string `toml:"extra_roots" json:"extra_roots,omitempty"`
	LegacyCompat      bool     `toml:"legacy_compat" json:"legacy_compat"`
}

// SessionConfig holds session variant and session-level model options.
type SessionConfig struct {
	Variant string         `toml:"variant" json:"variant,omitempty"`
	Options map[string]any `toml:"options" json:"options,omitempty"`
}

// ModelsConfig holds inline model catalog overlays, per-model options, and auxiliary role pool.
type ModelsConfig struct {
	Catalog map[string]ModelOverlay   `toml:"catalog" json:"catalog,omitempty"`
	Options map[string]map[string]any `toml:"options" json:"options,omitempty"`
	Roles   AuxRolesConfig            `toml:"roles" json:"roles"`
}

// AuxRolesConfig defines independent lightweight model roles decoupled from subagent force_inherit.
type AuxRolesConfig struct {
	Fast       AuxRoleConfig `toml:"fast" json:"fast"`
	Classifier AuxRoleConfig `toml:"classifier" json:"classifier"`
	Title      AuxRoleConfig `toml:"title" json:"title"`
	Memory     AuxRoleConfig `toml:"memory" json:"memory"`
	Embed      AuxRoleConfig `toml:"embed" json:"embed"`
}

// AuxRoleConfig configures one auxiliary lightweight model role.
type AuxRoleConfig struct {
	Model          string          `toml:"model" json:"model,omitempty"`
	Provider       string          `toml:"provider" json:"provider,omitempty"`
	Effort         spi.EffortLevel `toml:"effort" json:"effort,omitempty"`
	Routes         []string        `toml:"routes" json:"routes,omitempty"`
	TimeoutSeconds int             `toml:"timeout_seconds" json:"timeout_seconds,omitempty"`
}

// ProviderConfig configures an individual upstream provider endpoint.
type ProviderConfig struct {
	BaseURL       string            `toml:"base_url" json:"base_url,omitempty"`
	Dialect       string            `toml:"dialect" json:"dialect,omitempty"`
	WireAPI       string            `toml:"wire_api" json:"wire_api,omitempty"`
	AuthMode      string            `toml:"auth_mode" json:"auth_mode,omitempty"`
	APIKey        string            `toml:"api_key" json:"-"`
	APIKeyRef     string            `toml:"api_key_ref" json:"api_key_ref,omitempty"`
	Proxy         string            `toml:"proxy" json:"proxy,omitempty"`
	CABundle      string            `toml:"ca_bundle" json:"ca_bundle,omitempty"`
	ExtraHeaders  map[string]string `toml:"extra_headers" json:"extra_headers,omitempty"`
	BodyOverrides map[string]any    `toml:"body_overrides" json:"body_overrides,omitempty"`
	Options       map[string]any    `toml:"options" json:"options,omitempty"`
}

// ProfileConfig holds a named profile overlay.
type ProfileConfig struct {
	BaseURL        string         `toml:"base_url" json:"base_url,omitempty"`
	Provider       string         `toml:"provider" json:"provider,omitempty"`
	Model          string         `toml:"model" json:"model,omitempty"`
	Effort         string         `toml:"effort" json:"effort,omitempty"`
	UltraMode      *bool          `toml:"ultra_mode" json:"ultra_mode,omitempty"`
	PermissionMode string         `toml:"permission_mode" json:"permission_mode,omitempty"`
	AuthMode       string         `toml:"auth_mode" json:"auth_mode,omitempty"`
	APIKey         string         `toml:"api_key" json:"-"`
	APIKeyRef      string         `toml:"api_key_ref" json:"api_key_ref,omitempty"`
	Routes         []string       `toml:"routes" json:"routes,omitempty"`
	Options        map[string]any `toml:"options" json:"options,omitempty"`
}

// MCPConfig configures MCP servers for completion and diagnostics.
type MCPConfig struct {
	Servers map[string]MCPServerConfig `toml:"servers" json:"servers,omitempty"`
}

// MCPServerConfig configures a single stdio or HTTP/SSE MCP server.
type MCPServerConfig struct {
	Transport string            `toml:"transport" json:"transport,omitempty"`
	Command   string            `toml:"command" json:"command,omitempty"`
	Args      []string          `toml:"args" json:"args,omitempty"`
	URL       string            `toml:"url" json:"url,omitempty"`
	Env       map[string]string `toml:"env" json:"env,omitempty"`
	Headers   map[string]string `toml:"headers" json:"headers,omitempty"`
	Enabled   *bool             `toml:"enabled" json:"enabled,omitempty"`
}

// CLIOverrides captures explicit command-line flags (highest precedence layer).
type CLIOverrides struct {
	BaseURL        string
	Provider       string
	Profile        string
	Model           string
	MaxOutputTokens *int
	Effort          string
	UltraMode      *bool
	PermissionMode string
	AuthMode       string
	ModelOptions   map[string]any
}

// LoadOptions configures 7-layer loading with full filesystem and env isolation for tests.
type LoadOptions struct {
	WorkDir          string
	RepoRoot         string
	HomeDir          string
	XDGConfigHome    string
	SystemConfigPath string
	SkipSystemConfig bool
	Profile          string
	Strict           bool
	Env              map[string]string
	CLI              CLIOverrides
	Redactor         *redactor.Redactor
}

// LoadResult holds the resolved configuration, provenance table, diagnostics, and merged model options.
type LoadResult struct {
	Config              Config
	Provenance          map[string]ProvenanceEntry
	Diagnostics         []Diagnostic
	LoadedFiles         []string
	ActiveLayers        []Layer
	redactor            *redactor.Redactor
	globalModelOptions  map[string]any
	profileModelOptions map[string]any
	cliModelOptions     map[string]any
}

// CheckReport is returned by Check() for `gag config check` diagnostics.
type CheckReport struct {
	Valid       bool              `json:"valid"`
	Strict      bool              `json:"strict"`
	Diagnostics []Diagnostic      `json:"diagnostics,omitempty"`
	Effective   []ProvenanceEntry `json:"effective,omitempty"`
	LoadedFiles []string          `json:"loaded_files,omitempty"`
}

// BuiltinDefaults returns the clean open-source built-in defaults.
// BaseURL is strictly empty string "" (zero hardcoded internal domains).
func BuiltinDefaults() Config {
	return Config{
		BaseURL:              "",
		Provider:             "",
		Profile:              "",
		Model:                "",
		Effort:               spi.EffortMedium,
		UltraMode:            false,
		PermissionMode:       spi.PermissionWorkspaceWrite,
		AuthMode:             "",
		CompatClaudeMD:       true,
		MaxInstructionsBytes: DefaultMaxInstructionsBytes,
		TelemetryEnabled:     false,
		Subagent: SubagentConfig{
			DefaultModel:     "inherit",
			DefaultEffort:    "inherit",
			ForceInherit:     false,
			DefaultIsolation: spi.IsolationLightweight,
			MaxConcurrency:   4,
		},
		Network: NetworkConfig{
			TimeoutSeconds: 60,
		},
		Skills: SkillsConfig{
			HubURL:            "",
			HubEnabled:        false,
			HubTimeoutSeconds: 5,
			LegacyCompat:      true,
		},
		ModelOptions: map[string]any{},
		Providers:    map[string]ProviderConfig{},
		Profiles:     map[string]ProfileConfig{},
		Models: ModelsConfig{
			Catalog: map[string]ModelOverlay{},
			Options: map[string]map[string]any{},
		},
		MCP: MCPConfig{
			Servers: map[string]MCPServerConfig{},
		},
	}
}

// SessionModelContext describes the parent session's active model and reasoning settings.
type SessionModelContext struct {
	Model     string
	Effort    spi.EffortLevel
	UltraMode bool
}

// SubagentSpec describes a subagent definition requesting a model/effort configuration.
type SubagentSpec struct {
	Name      string
	Role      string
	IsAuxRole bool
	Model     string
	Effort    string
	UltraMode *bool
}

// ResolvedSubagentModel holds the effective model/effort after inheritance and force_inherit rules.
type ResolvedSubagentModel struct {
	Model               string
	Effort              spi.EffortLevel
	UltraMode           bool
	InheritedModel      bool
	InheritedEffort     bool
	ForceInheritApplied bool
	OverrideBlocked     bool
	Reason              string
}

// IsAuxRoleName reports whether role is one of the 5 auxiliary lightweight model roles (FUN-131 §2.3).
func IsAuxRoleName(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "fast", "classifier", "title", "memory", "embed":
		return true
	default:
		return false
	}
}

// ResolveAuxRole returns the configured auxiliary role spec (independent of subagent.force_inherit).
// Per FUN-131 §2.3, when "title" is unconfigured it falls back to "fast".
func ResolveAuxRole(cfg *Config, role string) (AuxRoleConfig, bool) {
	if cfg == nil {
		return AuxRoleConfig{}, false
	}
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "fast":
		return cfg.Models.Roles.Fast, cfg.Models.Roles.Fast.Model != ""
	case "classifier":
		return cfg.Models.Roles.Classifier, cfg.Models.Roles.Classifier.Model != ""
	case "title":
		if cfg.Models.Roles.Title.Model != "" {
			return cfg.Models.Roles.Title, true
		}
		return cfg.Models.Roles.Fast, cfg.Models.Roles.Fast.Model != ""
	case "memory":
		return cfg.Models.Roles.Memory, cfg.Models.Roles.Memory.Model != ""
	case "embed":
		return cfg.Models.Roles.Embed, cfg.Models.Roles.Embed.Model != ""
	default:
		return AuxRoleConfig{}, false
	}
}

// ResolveSubagentModel computes a subagent's effective model and effort level.
// Business subagents default to inheriting parent model and effort; when cfg.Subagent.ForceInherit
// is true, explicit subagent overrides are intercepted and forced back to the parent settings.
// Auxiliary roles (spec.IsAuxRole == true) remain strictly decoupled from ForceInherit.
func ResolveSubagentModel(cfg *Config, parent SessionModelContext, spec SubagentSpec) ResolvedSubagentModel {
	out := ResolvedSubagentModel{
		Model:     parent.Model,
		Effort:    parent.Effort,
		UltraMode: parent.UltraMode,
	}

	// Auxiliary roles are decoupled from subagent.force_inherit (FUN-131 §2.3).
	if spec.IsAuxRole {
		if aux, ok := ResolveAuxRole(cfg, spec.Role); ok {
			out.Model = aux.Model
			if aux.Effort.Valid() {
				out.Effort = aux.Effort
			}
			out.UltraMode = false
			out.Reason = "aux role decoupled from force_inherit"
			return out
		}
		if spec.Model != "" && !strings.EqualFold(spec.Model, "inherit") {
			out.Model = spec.Model
		} else {
			out.InheritedModel = true
		}
		if spec.Effort != "" && !strings.EqualFold(spec.Effort, "inherit") {
			if lvl, ultra, err := spi.ParseEffort(spec.Effort); err == nil {
				out.Effort = lvl
				out.UltraMode = ultra
			}
		} else {
			out.InheritedEffort = true
		}
		out.Reason = "aux role decoupled from force_inherit"
		return out
	}

	defaultModel := "inherit"
	defaultEffort := "inherit"
	forceInherit := false
	if cfg != nil {
		if strings.TrimSpace(cfg.Subagent.DefaultModel) != "" {
			defaultModel = strings.TrimSpace(cfg.Subagent.DefaultModel)
		}
		if strings.TrimSpace(cfg.Subagent.DefaultEffort) != "" {
			defaultEffort = strings.TrimSpace(cfg.Subagent.DefaultEffort)
		}
		forceInherit = cfg.Subagent.ForceInherit
	}

	wantModel := strings.TrimSpace(spec.Model)
	if wantModel == "" {
		wantModel = defaultModel
	}
	wantEffort := strings.TrimSpace(spec.Effort)
	if wantEffort == "" {
		wantEffort = defaultEffort
	}

	modelRequestsOverride := wantModel != "" && !strings.EqualFold(wantModel, "inherit") && wantModel != parent.Model
	effortRequestsOverride := false
	var parsedEffort spi.EffortLevel
	var parsedUltra bool
	if wantEffort != "" && !strings.EqualFold(wantEffort, "inherit") {
		if lvl, ultra, err := spi.ParseEffort(wantEffort); err == nil {
			parsedEffort = lvl
			parsedUltra = ultra
			if lvl != parent.Effort || ultra != parent.UltraMode {
				effortRequestsOverride = true
			}
		}
	}

	if forceInherit {
		out.Model = parent.Model
		out.Effort = parent.Effort
		out.UltraMode = parent.UltraMode
		out.InheritedModel = true
		out.InheritedEffort = true
		out.ForceInheritApplied = true
		if modelRequestsOverride || effortRequestsOverride {
			out.OverrideBlocked = true
			out.Reason = fmt.Sprintf("subagent %q override blocked by subagent.force_inherit=true", spec.Name)
		}
		return out
	}

	if wantModel == "" || strings.EqualFold(wantModel, "inherit") {
		out.Model = parent.Model
		out.InheritedModel = true
	} else {
		out.Model = wantModel
	}

	if wantEffort == "" || strings.EqualFold(wantEffort, "inherit") {
		out.Effort = parent.Effort
		out.InheritedEffort = true
	} else if parsedEffort.Valid() {
		out.Effort = parsedEffort
		if parsedUltra {
			out.UltraMode = true
		}
	}

	if spec.UltraMode != nil {
		out.UltraMode = *spec.UltraMode
	}

	return out
}
