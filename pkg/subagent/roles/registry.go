package roles

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/peter061112/gag/pkg/spi"
	"gopkg.in/yaml.v3"
)

const (
	// DefaultIdleTTL is the default dormant retention TTL for persistent roles (15m).
	DefaultIdleTTL = 15 * time.Minute
	// MaxRoleFileBytes caps declarative role template file size during discovery (256 KiB).
	MaxRoleFileBytes = 256 * 1024
)

var validRoleNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

// RoleSource identifies the precedence layer from which a RoleSpec was discovered.
type RoleSource string

const (
	RoleSourceBuiltin       RoleSource = "builtin"
	RoleSourceUserCompat    RoleSource = "user-compat"
	RoleSourceUser          RoleSource = "user"
	RoleSourceExtra         RoleSource = "extra"
	RoleSourceProjectCompat RoleSource = "project-compat"
	RoleSourceProject       RoleSource = "project"
)

// IsProjectSourced reports whether the role originated from a repository/project directory.
func (s RoleSource) IsProjectSourced() bool {
	return s == RoleSourceProject || s == RoleSourceProjectCompat
}

// RoleSpec is the unified declarative subagent role schema combining all canonical
// 17+ fields across YAML frontmatter Markdown (.md) and TOML (.toml) declarations.
type RoleSpec struct {
	Name             string                `json:"name"`
	Description      string                `json:"description"`
	Model            string                `json:"model"`
	Effort           string                `json:"effort"`
	Isolation        spi.SubagentIsolation `json:"isolation"`
	IsolationBackend string                `json:"isolation_backend,omitempty"`
	PermissionMode   spi.PermissionMode    `json:"permission_mode,omitempty"`
	NetworkPolicy    spi.NetworkPolicy     `json:"network_policy"`
	AllowedTools     []string              `json:"allowed_tools,omitempty"`
	DeniedTools      []string              `json:"denied_tools,omitempty"`
	WritableDirs     []string              `json:"writable_dirs,omitempty"`
	Capabilities     []string              `json:"capabilities,omitempty"`
	Skills           []string              `json:"skills,omitempty"`
	MaxSteps         int                   `json:"max_steps,omitempty"`
	MaxTurns         int                   `json:"max_turns,omitempty"`
	MaxTokens        int64                 `json:"max_tokens,omitempty"`
	MaxDepth         int                   `json:"max_depth,omitempty"`
	Timeout          time.Duration         `json:"timeout,omitempty"`
	InheritPrefix    bool                  `json:"inherit_prefix"`
	DormantEnabled   bool                  `json:"dormant_enabled"`
	IdleTTL          time.Duration         `json:"idle_ttl,omitempty"`
	HandoffSchema    json.RawMessage       `json:"handoff_schema,omitempty"`
	SystemPrompt     string                `json:"system_prompt,omitempty"`

	// Discovery provenance metadata (never serialized into KV prefixes).
	Source         RoleSource `json:"source,omitempty"`
	FilePath       string     `json:"file_path,omitempty"`
	ReadOnlyCompat bool       `json:"read_only_compat,omitempty"`

	// Tracks whether fields were explicitly specified in the role file (used by
	// monotonic privilege checks to distinguish omitted defaults from escalation attempts).
	hasExplicitPermissionMode bool
	hasExplicitNetworkPolicy  bool
}

// Persistent is a convenience alias matching FUN-136 §2.1 terminology for DormantEnabled.
func (r RoleSpec) Persistent() bool { return r.DormantEnabled }

// DiscoveryDiagnostic captures non-fatal warnings encountered while scanning role files.
type DiscoveryDiagnostic struct {
	File    string `json:"file"`
	Source  RoleSource `json:"source,omitempty"`
	Message string `json:"message"`
}

// DiscoveryOptions controls hierarchical declarative role discovery across builtin,
// user, project, extra, and read-only compatibility directories.
type DiscoveryOptions struct {
	ProjectRoot    string
	HomeDir        string
	XDGConfigHome  string
	ExtraDirs      []string
	CompatClaude   *bool // default true (strictly read-only; never written back)
	CompatCodex    *bool // default true (strictly read-only; never written back)
	IncludeBuiltin *bool // default true
	Metrics        *Metrics
}

// RoleRegistry stores discovered declarative RoleSpecs ordered by strict precedence:
// project native > project compat > extra > user native > user compat > builtin defaults.
type RoleRegistry struct {
	mu          sync.RWMutex
	roles       map[string]RoleSpec
	diagnostics []DiscoveryDiagnostic
}

// NewRoleRegistry creates an empty RoleRegistry optionally seeded with builtin defaults.
func NewRoleRegistry(includeBuiltin bool) *RoleRegistry {
	reg := &RoleRegistry{
		roles: make(map[string]RoleSpec),
	}
	if includeBuiltin {
		for _, spec := range BuiltinRoles() {
			reg.roles[spec.Name] = cloneRoleSpec(spec)
		}
	}
	return reg
}

// BuiltinRoles returns the minimal neutral built-in default role templates (explorer,
// reviewer, implementer) containing zero organization-specific hardcoding.
func BuiltinRoles() []RoleSpec {
	return []RoleSpec{
		{
			Name:             "explorer",
			Description:      "Read-only codebase researcher focused on fast parallel file inspection and evidence gathering.",
			Model:            "inherit",
			Effort:           "inherit",
			Isolation:        spi.IsolationLightweight,
			IsolationBackend: "auto",
			PermissionMode:   spi.PermissionReadOnly,
			NetworkPolicy:    spi.NetworkPolicyNone,
			AllowedTools:     []string{"read_file", "glob", "grep", "rg", "find", "list_dir", "submit_summary"},
			MaxSteps:         12,
			MaxTurns:         12,
			MaxDepth:         1,
			InheritPrefix:    true,
			DormantEnabled:   false,
			SystemPrompt:     "Explore the target codebase using read-only tools only and report concise, verified file paths and line references.",
			Source:           RoleSourceBuiltin,
		},
		{
			Name:             "reviewer",
			Description:      "Independent read-only code and design reviewer checking correctness, security, and edge cases.",
			Model:            "inherit",
			Effort:           "inherit",
			Isolation:        spi.IsolationLightweight,
			IsolationBackend: "auto",
			PermissionMode:   spi.PermissionReadOnly,
			NetworkPolicy:    spi.NetworkPolicyNone,
			AllowedTools:     []string{"read_file", "glob", "grep", "rg", "find", "list_dir", "submit_summary"},
			MaxSteps:         12,
			MaxTurns:         12,
			MaxDepth:         1,
			InheritPrefix:    true,
			DormantEnabled:   true,
			IdleTTL:          DefaultIdleTTL,
			SystemPrompt:     "Review proposed changes critically for logic bugs, race conditions, security regressions, and missing tests without mutating files.",
			Source:           RoleSourceBuiltin,
		},
		{
			Name:             "implementer",
			Description:      "Focused implementation engineer operating strictly within authorized writable directories.",
			Model:            "inherit",
			Effort:           "inherit",
			Isolation:        spi.IsolationLightweight,
			IsolationBackend: "auto",
			PermissionMode:   spi.PermissionWorkspaceWrite,
			NetworkPolicy:    spi.NetworkPolicyNone,
			AllowedTools:     []string{"read_file", "glob", "grep", "rg", "write_file", "edit_file", "submit_summary"},
			MaxSteps:         16,
			MaxTurns:         16,
			MaxDepth:         1,
			InheritPrefix:    true,
			DormantEnabled:   true,
			IdleTTL:          DefaultIdleTTL,
			SystemPrompt:     "Implement the assigned scoped change cleanly, adhere strictly to authorized writable directories, and summarize modified files.",
			Source:           RoleSourceBuiltin,
		},
	}
}

// DiscoverRoles discovers declarative subagent role templates from builtin defaults,
// user directories, optional read-only compatibility directories (.claude/agents/*.md,
// .codex/agents/*.toml|md), extra directories, and project directories.
// Compatibility files are strictly read-only and never modified or written back.
func DiscoverRoles(opts DiscoveryOptions) (*RoleRegistry, error) {
	includeBuiltin := true
	if opts.IncludeBuiltin != nil {
		includeBuiltin = *opts.IncludeBuiltin
	}
	compatClaude := true
	if opts.CompatClaude != nil {
		compatClaude = *opts.CompatClaude
	}
	compatCodex := true
	if opts.CompatCodex != nil {
		compatCodex = *opts.CompatCodex
	}

	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}
	xdgConfig := strings.TrimSpace(opts.XDGConfigHome)
	if xdgConfig == "" && homeDir != "" {
		xdgConfig = filepath.Join(homeDir, ".config")
	}

	projectRoot := strings.TrimSpace(opts.ProjectRoot)
	if projectRoot != "" {
		if abs, err := filepath.Abs(projectRoot); err == nil {
			projectRoot = abs
		}
		if canon, err := filepath.EvalSymlinks(projectRoot); err == nil {
			projectRoot = canon
		}
	}

	type scanDir struct {
		dir         string
		allowedRoot string
		source      RoleSource
		compat      bool
		exts        []string
	}

	// Ordered strictly from lowest to highest precedence so later entries override earlier ones.
	var dirs []scanDir

	// 1. User-level read-only compatibility dirs.
	if homeDir != "" {
		if compatCodex {
			d := filepath.Join(homeDir, ".codex", "agents")
			dirs = append(dirs, scanDir{dir: d, allowedRoot: d, source: RoleSourceUserCompat, compat: true, exts: []string{".toml", ".md"}})
		}
		if compatClaude {
			d := filepath.Join(homeDir, ".claude", "agents")
			dirs = append(dirs, scanDir{dir: d, allowedRoot: d, source: RoleSourceUserCompat, compat: true, exts: []string{".md"}})
		}
	}

	// 2. User-level native dirs (~/.config/gag/agents/*.toml|md and ~/.agents/agents/*.md|toml).
	if xdgConfig != "" {
		d := filepath.Join(xdgConfig, "gag", "agents")
		dirs = append(dirs, scanDir{dir: d, allowedRoot: d, source: RoleSourceUser, exts: []string{".toml", ".md"}})
	}
	if homeDir != "" {
		d := filepath.Join(homeDir, ".agents", "agents")
		dirs = append(dirs, scanDir{dir: d, allowedRoot: d, source: RoleSourceUser, exts: []string{".toml", ".md"}})
	}

	// 3. Explicit extra dirs.
	for _, extra := range opts.ExtraDirs {
		if trimmed := strings.TrimSpace(extra); trimmed != "" {
			dirs = append(dirs, scanDir{dir: trimmed, allowedRoot: trimmed, source: RoleSourceExtra, exts: []string{".toml", ".md"}})
		}
	}

	// 4. Project-level read-only compatibility dirs.
	if projectRoot != "" {
		if compatCodex {
			dirs = append(dirs, scanDir{
				dir:         filepath.Join(projectRoot, ".codex", "agents"),
				allowedRoot: projectRoot,
				source:      RoleSourceProjectCompat,
				compat:      true,
				exts:        []string{".toml", ".md"},
			})
		}
		if compatClaude {
			dirs = append(dirs, scanDir{
				dir:         filepath.Join(projectRoot, ".claude", "agents"),
				allowedRoot: projectRoot,
				source:      RoleSourceProjectCompat,
				compat:      true,
				exts:        []string{".md"},
			})
		}
		// 5. Project-level native dirs (.gag/agents/*.toml|md and .agents/agents/*.md|toml).
		dirs = append(dirs, scanDir{
			dir:         filepath.Join(projectRoot, ".gag", "agents"),
			allowedRoot: projectRoot,
			source:      RoleSourceProject,
			exts:        []string{".toml", ".md"},
		})
		dirs = append(dirs, scanDir{
			dir:         filepath.Join(projectRoot, ".agents", "agents"),
			allowedRoot: projectRoot,
			source:      RoleSourceProject,
			exts:        []string{".toml", ".md"},
		})
	}

	reg := NewRoleRegistry(includeBuiltin)

	for _, sd := range dirs {
		entries, err := os.ReadDir(sd.dir)
		if err != nil {
			continue
		}
		canonAllowed := canonicalOrClean(sd.allowedRoot)

		// Sort deterministically by filename.
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			names = append(names, e.Name())
		}
		slices.Sort(names)

		for _, fname := range names {
			ext := strings.ToLower(filepath.Ext(fname))
			if !slices.Contains(sd.exts, ext) {
				continue
			}
			fullPath := filepath.Join(sd.dir, fname)
			canonPath, err := filepath.EvalSymlinks(fullPath)
			if err != nil {
				reg.diagnostics = append(reg.diagnostics, DiscoveryDiagnostic{
					File:    fullPath,
					Source:  sd.source,
					Message: fmt.Sprintf("skipped unresolvable symlink or file: %v", err),
				})
				continue
			}
			canonPath = filepath.Clean(canonPath)
			if canonAllowed != "" && !isWithinDir(canonAllowed, canonPath) {
				if opts.Metrics != nil {
					opts.Metrics.IncRoleRejection("symlink_escape")
				}
				reg.diagnostics = append(reg.diagnostics, DiscoveryDiagnostic{
					File:    fullPath,
					Source:  sd.source,
					Message: fmt.Sprintf("rejected role file escaping allowed root %q", canonAllowed),
				})
				continue
			}

			fi, statErr := os.Stat(canonPath)
			if statErr != nil || fi.IsDir() || fi.Size() > MaxRoleFileBytes {
				if statErr == nil && fi.Size() > MaxRoleFileBytes {
					if opts.Metrics != nil {
						opts.Metrics.IncRoleRejection("file_too_large")
					}
					reg.diagnostics = append(reg.diagnostics, DiscoveryDiagnostic{
						File:    fullPath,
						Source:  sd.source,
						Message: fmt.Sprintf("role file exceeds %d byte cap (%d bytes)", MaxRoleFileBytes, fi.Size()),
					})
				}
				continue
			}

			// Strictly read-only file access (never write/modify compat files).
			raw, readErr := os.ReadFile(canonPath)
			if readErr != nil {
				reg.diagnostics = append(reg.diagnostics, DiscoveryDiagnostic{
					File:    fullPath,
					Source:  sd.source,
					Message: fmt.Sprintf("read error: %v", readErr),
				})
				continue
			}

			spec, parseErr := ParseRoleBytes(raw, fname, ext)
			if parseErr != nil {
				if opts.Metrics != nil {
					opts.Metrics.IncRoleRejection("invalid_schema")
				}
				reg.diagnostics = append(reg.diagnostics, DiscoveryDiagnostic{
					File:    fullPath,
					Source:  sd.source,
					Message: parseErr.Error(),
				})
				continue
			}
			spec.Source = sd.source
			spec.FilePath = canonPath
			spec.ReadOnlyCompat = sd.compat
			reg.roles[spec.Name] = spec
		}
	}

	return reg, nil
}

// Register programmatically adds or overrides a validated RoleSpec in the registry.
func (r *RoleRegistry) Register(spec RoleSpec) error {
	normalized, err := normalizeAndValidateRole(spec)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roles[normalized.Name] = normalized
	return nil
}

// Get retrieves a defensive copy of the RoleSpec named name.
func (r *RoleRegistry) Get(name string) (RoleSpec, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	spec, ok := r.roles[strings.TrimSpace(name)]
	if !ok {
		return RoleSpec{}, &CodedError{
			Code:    CodeRoleNotFound,
			Message: fmt.Sprintf("role %q not found", name),
		}
	}
	return cloneRoleSpec(spec), nil
}

// List returns all registered roles sorted lexicographically by name.
func (r *RoleRegistry) List() []RoleSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RoleSpec, 0, len(r.roles))
	for _, spec := range r.roles {
		out = append(out, cloneRoleSpec(spec))
	}
	slices.SortFunc(out, func(a, b RoleSpec) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// Diagnostics returns all non-fatal warnings collected during discovery.
func (r *RoleRegistry) Diagnostics() []DiscoveryDiagnostic {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.diagnostics)
}

// rawRoleDoc accepts both canonical FUN-136 field names and prompt/compat aliases
// across YAML frontmatter and TOML files.
type rawRoleDoc struct {
	Name             string   `yaml:"name" toml:"name"`
	Description      string   `yaml:"description" toml:"description"`
	Model            string   `yaml:"model" toml:"model"`
	Effort           string   `yaml:"effort" toml:"effort"`
	Isolation        string   `yaml:"isolation" toml:"isolation"`
	IsolationBackend string   `yaml:"isolation_backend" toml:"isolation_backend"`
	PermissionMode   string   `yaml:"permission_mode" toml:"permission_mode"`
	PermissionCompat string   `yaml:"permissionMode" toml:"permissionMode"`
	NetworkPolicy    string   `yaml:"network_policy" toml:"network_policy"`
	AllowedTools     any      `yaml:"allowed_tools" toml:"allowed_tools"`
	ToolsAllow       any      `yaml:"tools_allow" toml:"tools_allow"`
	ToolsCompat      any      `yaml:"tools" toml:"tools"`
	DeniedTools      any      `yaml:"denied_tools" toml:"denied_tools"`
	ToolsDeny        any      `yaml:"tools_deny" toml:"tools_deny"`
	DisallowedCompat any      `yaml:"disallowedTools" toml:"disallowedTools"`
	WritableDirs     []string `yaml:"writable_dirs" toml:"writable_dirs"`
	Capabilities     []string `yaml:"capabilities" toml:"capabilities"`
	Skills           []string `yaml:"skills" toml:"skills"`
	MaxSteps         int      `yaml:"max_steps" toml:"max_steps"`
	MaxTurns         int      `yaml:"max_turns" toml:"max_turns"`
	MaxTurnsCompat   int      `yaml:"maxTurns" toml:"maxTurns"`
	MaxTokens        int64    `yaml:"max_tokens" toml:"max_tokens"`
	MaxDepth         int      `yaml:"max_depth" toml:"max_depth"`
	Timeout          any      `yaml:"timeout" toml:"timeout"`
	InheritPrefix    *bool    `yaml:"inherit_prefix" toml:"inherit_prefix"`
	DormantEnabled   *bool    `yaml:"dormant_enabled" toml:"dormant_enabled"`
	Persistent       *bool    `yaml:"persistent" toml:"persistent"`
	IdleTTL          any      `yaml:"idle_ttl" toml:"idle_ttl"`
	HandoffSchema    any      `yaml:"handoff_schema" toml:"handoff_schema"`
	SystemPrompt     string   `yaml:"system_prompt" toml:"system_prompt"`
	Instructions     string   `yaml:"instructions" toml:"instructions"`
	PromptCompat     string   `yaml:"prompt" toml:"prompt"`
}

// ParseRoleBytes parses a Markdown (YAML `---` or TOML `+++` frontmatter + body)
// or TOML (`.toml`) declarative role definition into a validated RoleSpec.
func ParseRoleBytes(raw []byte, filename, ext string) (RoleSpec, error) {
	var doc rawRoleDoc
	var body string

	switch strings.ToLower(ext) {
	case ".toml":
		if _, err := toml.Decode(string(raw), &doc); err != nil {
			return RoleSpec{}, &CodedError{
				Code:    CodeRoleInvalid,
				Message: fmt.Sprintf("invalid TOML role file %q", filename),
				Cause:   err,
			}
		}
	case ".md":
		fmKind, fmText, mdBody, hasFM := splitFrontmatter(string(raw))
		if !hasFM {
			return RoleSpec{}, &CodedError{
				Code:    CodeRoleInvalid,
				Message: fmt.Sprintf("markdown role file %q missing YAML (---) or TOML (+++) frontmatter", filename),
			}
		}
		body = strings.TrimSpace(mdBody)
		if fmKind == "toml" {
			if _, err := toml.Decode(fmText, &doc); err != nil {
				return RoleSpec{}, &CodedError{
					Code:    CodeRoleInvalid,
					Message: fmt.Sprintf("invalid TOML frontmatter in %q", filename),
					Cause:   err,
				}
			}
		} else {
			if err := yaml.Unmarshal([]byte(fmText), &doc); err != nil {
				return RoleSpec{}, &CodedError{
					Code:    CodeRoleInvalid,
					Message: fmt.Sprintf("invalid YAML frontmatter in %q", filename),
					Cause:   err,
				}
			}
		}
	default:
		return RoleSpec{}, &CodedError{
			Code:    CodeRoleInvalid,
			Message: fmt.Sprintf("unsupported role file extension %q", ext),
		}
	}

	name := strings.TrimSpace(doc.Name)
	if name == "" && filename != "" {
		base := strings.TrimSuffix(filepath.Base(filename), filepath.Ext(filename))
		name = strings.ToLower(strings.TrimSpace(base))
	}

	// Parse isolation (defaults to lightweight; accepts aliases goroutine/process).
	iso := spi.IsolationLightweight
	if strings.TrimSpace(doc.Isolation) != "" {
		parsed, err := spi.ParseSubagentIsolation(doc.Isolation)
		if err != nil {
			return RoleSpec{}, &CodedError{
				Code:    CodeRoleInvalid,
				Message: fmt.Sprintf("role %q has invalid isolation %q", name, doc.Isolation),
				Cause:   err,
			}
		}
		iso = parsed
	}

	// Parse isolation_backend.
	backend := strings.ToLower(strings.TrimSpace(doc.IsolationBackend))
	if backend == "" {
		backend = "auto"
	}
	if !isValidIsolationBackend(backend) {
		return RoleSpec{}, &CodedError{
			Code:    CodeRoleInvalid,
			Message: fmt.Sprintf("role %q has invalid isolation_backend %q", name, doc.IsolationBackend),
		}
	}

	// Parse permission_mode (optional).
	rawPerm := strings.TrimSpace(doc.PermissionMode)
	if rawPerm == "" {
		rawPerm = strings.TrimSpace(doc.PermissionCompat)
	}
	var permMode spi.PermissionMode
	hasExplicitPerm := false
	if rawPerm != "" {
		pm, err := spi.ParsePermissionMode(rawPerm)
		if err != nil {
			return RoleSpec{}, &CodedError{
				Code:    CodeRoleInvalid,
				Message: fmt.Sprintf("role %q has invalid permission_mode %q", name, rawPerm),
				Cause:   err,
			}
		}
		permMode = pm
		hasExplicitPerm = true
	}

	// Parse network_policy (defaults to none).
	netPol := spi.NetworkPolicyNone
	hasExplicitNet := false
	if rawNet := strings.ToLower(strings.TrimSpace(doc.NetworkPolicy)); rawNet != "" {
		np := spi.NetworkPolicy(rawNet)
		if !np.Valid() {
			return RoleSpec{}, &CodedError{
				Code:    CodeRoleInvalid,
				Message: fmt.Sprintf("role %q has invalid network_policy %q", name, doc.NetworkPolicy),
			}
		}
		netPol = np
		hasExplicitNet = true
	}

	// Parse effort (defaults to "inherit", otherwise must be valid 7-tier effort + optional +ultra).
	effort := strings.TrimSpace(doc.Effort)
	if effort == "" {
		effort = "inherit"
	} else if !strings.EqualFold(effort, "inherit") {
		if _, _, err := spi.ParseEffort(effort); err != nil {
			return RoleSpec{}, &CodedError{
				Code:    CodeRoleInvalid,
				Message: fmt.Sprintf("role %q has invalid effort %q", name, doc.Effort),
				Cause:   err,
			}
		}
	}

	model := strings.TrimSpace(doc.Model)
	if model == "" {
		model = "inherit"
	}

	// Collect allowed / denied tools across canonical and compat keys.
	allowedTools := mergeStringLists(parseStringList(doc.AllowedTools), parseStringList(doc.ToolsAllow), parseStringList(doc.ToolsCompat))
	deniedTools := mergeStringLists(parseStringList(doc.DeniedTools), parseStringList(doc.ToolsDeny), parseStringList(doc.DisallowedCompat))

	maxTurns := doc.MaxTurns
	if maxTurns == 0 && doc.MaxTurnsCompat > 0 {
		maxTurns = doc.MaxTurnsCompat
	}

	timeout, err := parseDurationField(doc.Timeout)
	if err != nil {
		return RoleSpec{}, &CodedError{
			Code:    CodeRoleInvalid,
			Message: fmt.Sprintf("role %q has invalid timeout", name),
			Cause:   err,
		}
	}
	idleTTL, err := parseDurationField(doc.IdleTTL)
	if err != nil {
		return RoleSpec{}, &CodedError{
			Code:    CodeRoleInvalid,
			Message: fmt.Sprintf("role %q has invalid idle_ttl", name),
			Cause:   err,
		}
	}

	inheritPrefix := true
	if doc.InheritPrefix != nil {
		inheritPrefix = *doc.InheritPrefix
	}

	dormantEnabled := false
	if doc.DormantEnabled != nil {
		dormantEnabled = *doc.DormantEnabled
	}
	if doc.Persistent != nil && *doc.Persistent {
		dormantEnabled = true
	}
	if dormantEnabled && idleTTL <= 0 {
		idleTTL = DefaultIdleTTL
	}

	handoffSchema, err := normalizeHandoffSchema(doc.HandoffSchema)
	if err != nil {
		return RoleSpec{}, &CodedError{
			Code:    CodeRoleInvalid,
			Message: fmt.Sprintf("role %q has invalid handoff_schema", name),
			Cause:   err,
		}
	}

	sysPrompt := strings.TrimSpace(doc.SystemPrompt)
	if sysPrompt == "" {
		sysPrompt = strings.TrimSpace(doc.Instructions)
	}
	if sysPrompt == "" {
		sysPrompt = strings.TrimSpace(doc.PromptCompat)
	}
	if body != "" {
		if sysPrompt != "" {
			sysPrompt = sysPrompt + "\n\n" + body
		} else {
			sysPrompt = body
		}
	}

	spec := RoleSpec{
		Name:                      name,
		Description:               strings.TrimSpace(doc.Description),
		Model:                     model,
		Effort:                    effort,
		Isolation:                 iso,
		IsolationBackend:          backend,
		PermissionMode:            permMode,
		NetworkPolicy:             netPol,
		AllowedTools:              allowedTools,
		DeniedTools:               deniedTools,
		WritableDirs:              cleanStringSlice(doc.WritableDirs),
		Capabilities:              cleanStringSlice(doc.Capabilities),
		Skills:                    cleanStringSlice(doc.Skills),
		MaxSteps:                  doc.MaxSteps,
		MaxTurns:                  maxTurns,
		MaxTokens:                 doc.MaxTokens,
		MaxDepth:                  doc.MaxDepth,
		Timeout:                   timeout,
		InheritPrefix:             inheritPrefix,
		DormantEnabled:            dormantEnabled,
		IdleTTL:                   idleTTL,
		HandoffSchema:             handoffSchema,
		SystemPrompt:              sysPrompt,
		hasExplicitPermissionMode: hasExplicitPerm,
		hasExplicitNetworkPolicy:  hasExplicitNet,
	}
	return normalizeAndValidateRole(spec)
}

func normalizeAndValidateRole(spec RoleSpec) (RoleSpec, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if !validRoleNamePattern.MatchString(spec.Name) {
		return RoleSpec{}, &CodedError{
			Code:    CodeRoleInvalid,
			Message: fmt.Sprintf("invalid role name %q (must match ^[a-z0-9][a-z0-9_-]{0,47}$)", spec.Name),
		}
	}
	if spec.Model == "" {
		spec.Model = "inherit"
	}
	if spec.Effort == "" {
		spec.Effort = "inherit"
	}
	if spec.Isolation == "" {
		spec.Isolation = spi.IsolationLightweight
	}
	if !spec.Isolation.Valid() {
		parsed, err := spi.ParseSubagentIsolation(string(spec.Isolation))
		if err != nil {
			return RoleSpec{}, &CodedError{
				Code:    CodeRoleInvalid,
				Message: fmt.Sprintf("role %q has invalid isolation %q", spec.Name, spec.Isolation),
				Cause:   err,
			}
		}
		spec.Isolation = parsed
	}
	if spec.IsolationBackend == "" {
		spec.IsolationBackend = "auto"
	}
	if spec.NetworkPolicy == "" {
		spec.NetworkPolicy = spi.NetworkPolicyNone
	}
	if !spec.NetworkPolicy.Valid() {
		return RoleSpec{}, &CodedError{
			Code:    CodeRoleInvalid,
			Message: fmt.Sprintf("role %q has invalid network_policy %q", spec.Name, spec.NetworkPolicy),
		}
	}
	if spec.PermissionMode != "" {
		if !spec.PermissionMode.Valid() {
			parsed, err := spi.ParsePermissionMode(string(spec.PermissionMode))
			if err != nil {
				return RoleSpec{}, &CodedError{
					Code:    CodeRoleInvalid,
					Message: fmt.Sprintf("role %q has invalid permission_mode %q", spec.Name, spec.PermissionMode),
					Cause:   err,
				}
			}
			spec.PermissionMode = parsed
		}
		spec.hasExplicitPermissionMode = true
	}
	if spec.DormantEnabled && spec.IdleTTL <= 0 {
		spec.IdleTTL = DefaultIdleTTL
	}
	if spec.MaxSteps < 0 || spec.MaxTurns < 0 || spec.MaxTokens < 0 || spec.MaxDepth < 0 || spec.Timeout < 0 || spec.IdleTTL < 0 {
		return RoleSpec{}, &CodedError{
			Code:    CodeRoleInvalid,
			Message: fmt.Sprintf("role %q contains negative numeric limit", spec.Name),
		}
	}
	return cloneRoleSpec(spec), nil
}

func isValidIsolationBackend(b string) bool {
	switch b {
	case "auto", "dtfs", "reflink", "apfs", "overlayfs", "worktree", "copy":
		return true
	default:
		return false
	}
}

func splitFrontmatter(content string) (kind, fm, body string, ok bool) {
	// Normalize CRLF for consistent parsing.
	s := strings.ReplaceAll(content, "\r\n", "\n")
	trimmed := strings.TrimPrefix(s, "\uFEFF")

	var delim string
	switch {
	case strings.HasPrefix(trimmed, "---\n"):
		kind = "yaml"
		delim = "---"
	case strings.HasPrefix(trimmed, "+++\n"):
		kind = "toml"
		delim = "+++"
	default:
		return "", "", content, false
	}

	rest := trimmed[4:]
	lines := strings.Split(rest, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == delim {
			fm = strings.Join(lines[:i], "\n")
			if i+1 < len(lines) {
				body = strings.Join(lines[i+1:], "\n")
			}
			return kind, fm, body, true
		}
	}
	return "", "", content, false
}

func parseStringList(v any) []string {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case string:
		var out []string
		for _, part := range strings.Split(x, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return cleanStringSlice(x)
	case []any:
		var out []string
		for _, item := range x {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		return out
	default:
		return nil
	}
}

func cleanStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func mergeStringLists(lists ...[]string) []string {
	var all []string
	for _, l := range lists {
		all = append(all, l...)
	}
	return cleanStringSlice(all)
}

func parseDurationField(v any) (time.Duration, error) {
	if v == nil {
		return 0, nil
	}
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, nil
		}
		return time.ParseDuration(s)
	case int:
		return time.Duration(x) * time.Second, nil
	case int64:
		return time.Duration(x) * time.Second, nil
	case float64:
		return time.Duration(x * float64(time.Second)), nil
	default:
		return 0, fmt.Errorf("unsupported duration value %T", v)
	}
}

func normalizeHandoffSchema(v any) (json.RawMessage, error) {
	if v == nil {
		return nil, nil
	}
	switch x := v.(type) {
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return nil, nil
		}
		if !json.Valid([]byte(trimmed)) {
			return nil, fmt.Errorf("handoff_schema string is not valid JSON")
		}
		return json.RawMessage(trimmed), nil
	default:
		raw, err := json.Marshal(x)
		if err != nil {
			return nil, err
		}
		if string(bytes.TrimSpace(raw)) == "null" {
			return nil, nil
		}
		return json.RawMessage(raw), nil
	}
}

func cloneRoleSpec(s RoleSpec) RoleSpec {
	cp := s
	cp.AllowedTools = slices.Clone(s.AllowedTools)
	cp.DeniedTools = slices.Clone(s.DeniedTools)
	cp.WritableDirs = slices.Clone(s.WritableDirs)
	cp.Capabilities = slices.Clone(s.Capabilities)
	cp.Skills = slices.Clone(s.Skills)
	if s.HandoffSchema != nil {
		cp.HandoffSchema = json.RawMessage(bytes.Clone(s.HandoffSchema))
	}
	return cp
}

func canonicalOrClean(dir string) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return filepath.Clean(dir)
	}
	if canon, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(canon)
	}
	return filepath.Clean(abs)
}

func isWithinDir(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
