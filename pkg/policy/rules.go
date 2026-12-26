package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// Sentinel errors returned when parsing or validating declarative policy documents.
var (
	ErrInvalidPolicyEffect  = errors.New("policy: invalid rule effect")
	ErrInvalidPolicyRegex   = errors.New("policy: invalid command regex")
	ErrEmptyRuleMatcher     = errors.New("policy: rule must specify at least one matcher dimension")
	ErrCannotWeakenBaseline = errors.New("policy: lower layer cannot weaken higher-authority deny/ask rule")
)

// Layer identifies the authority tier of a policy rule set.
// Ordering: Enterprise (3) > User (2) > Project (1).
type Layer string

const (
	LayerEnterprise Layer = "enterprise"
	LayerUser       Layer = "user"
	LayerProject    Layer = "project"
)

// Authority returns the monotonic precedence rank of Layer.
func (l Layer) Authority() int {
	switch l {
	case LayerEnterprise:
		return 3
	case LayerUser:
		return 2
	case LayerProject:
		return 1
	default:
		return 0
	}
}

// Effect is the tri-state policy verdict with strict precedence deny > ask > allow.
type Effect string

const (
	EffectNone  Effect = ""
	EffectAllow Effect = "allow"
	EffectAsk   Effect = "ask"
	EffectDeny  Effect = "deny"
)

// Severity returns the strict ordering rank: deny(3) > ask(2) > allow(1) > none(0).
func (e Effect) Severity() int {
	switch e {
	case EffectDeny:
		return 3
	case EffectAsk:
		return 2
	case EffectAllow:
		return 1
	default:
		return 0
	}
}

// Valid reports whether e is one of allow, ask, or deny.
func (e Effect) Valid() bool {
	return e == EffectAllow || e == EffectAsk || e == EffectDeny
}

// Strictest returns the stricter of a and b according to deny > ask > allow.
func Strictest(a, b Effect) Effect {
	if b.Severity() > a.Severity() {
		return b
	}
	return a
}

// PolicyDocument is the TOML-serializable declarative security policy (.gag/policy.toml).
type PolicyDocument struct {
	ProtectedPaths []string `toml:"protected_paths" json:"protected_paths,omitempty"`
	SensitivePaths []string `toml:"sensitive_paths" json:"sensitive_paths,omitempty"`
	Rules          []Rule   `toml:"rules" json:"rules,omitempty"`
}

// Rule declares a 4-dimensional policy rule matching tool, path, command, host, and/or MCP tool.
type Rule struct {
	ID             string `toml:"id" json:"id,omitempty"`
	Effect         Effect `toml:"effect" json:"effect"`
	Tool           string `toml:"tool" json:"tool,omitempty"`
	Path           string `toml:"path" json:"path,omitempty"`
	PathGlob       string `toml:"path_glob" json:"path_glob,omitempty"`
	Command        string `toml:"command" json:"command,omitempty"`
	CommandPattern string `toml:"command_pattern" json:"command_pattern,omitempty"`
	CommandPrefix  string `toml:"command_prefix" json:"command_prefix,omitempty"`
	CommandRegex   string `toml:"command_regex" json:"command_regex,omitempty"`
	Host           string `toml:"host" json:"host,omitempty"`
	MCPTool        string `toml:"mcp_tool" json:"mcp_tool,omitempty"`
	Reason         string `toml:"reason" json:"reason,omitempty"`
	AuditTag       string `toml:"audit_tag" json:"audit_tag,omitempty"`
}

// EffectivePathGlob returns the configured path matcher from Path or PathGlob.
func (r Rule) EffectivePathGlob() string {
	if strings.TrimSpace(r.PathGlob) != "" {
		return strings.TrimSpace(r.PathGlob)
	}
	return strings.TrimSpace(r.Path)
}

// CompiledRule is a precompiled immutable rule bound to its authority Layer.
type CompiledRule struct {
	Layer       Layer
	Rule        Rule
	toolGlob    string
	pathGlob    string
	cmdRaw      string
	cmdPrefix   string
	cmdRegex    *regexp.Regexp
	cmdIsGlob   bool
	hostPattern string
	mcpToolGlob string
}

// RuleMatch captures a rule that matched an action evaluation.
type RuleMatch struct {
	Layer    Layer  `json:"layer"`
	RuleID   string `json:"rule_id,omitempty"`
	Effect   Effect `json:"effect"`
	Reason   string `json:"reason,omitempty"`
	AuditTag string `json:"audit_tag,omitempty"`
}

// CompiledPolicy is an immutable, lock-free compiled snapshot of all 3 layers.
type CompiledPolicy struct {
	rules          []CompiledRule
	protectedPaths []string
	sensitivePaths []string
}

// DefaultSelfElevationPaths are always write-protected against agent self-modification.
var DefaultSelfElevationPaths = []string{
	".gag/policy.toml",
	".gag/policy.local.toml",
	".gag/hooks.toml",
	".gag/config.toml",
	"~/.config/gag/**",
	"**/trusted_projects.json",
	"trusted_projects.json",
	".git/hooks/**",
	".git/config",
}

// DefaultSensitiveCredentialPaths are host credential hard redlines enforced even in danger-full-access.
var DefaultSensitiveCredentialPaths = []string{
	"~/.ssh/**",
	"~/.aws/credentials",
	"~/.aws/config",
	"~/.kube/config",
	"~/.gnupg/**",
	"~/.netrc",
	"~/.npmrc",
	"~/.pypirc",
	"~/.docker/config.json",
	"~/.git-credentials",
}

// DecodePolicyTOML parses a TOML policy document and validates every rule.
func DecodePolicyTOML(data []byte) (PolicyDocument, error) {
	var doc PolicyDocument
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return PolicyDocument{}, fmt.Errorf("policy: parse toml: %w", err)
	}
	for i, r := range doc.Rules {
		if _, err := compileRule(LayerProject, r); err != nil {
			return PolicyDocument{}, fmt.Errorf("policy: rule[%d] (%s): %w", i, r.ID, err)
		}
	}
	return doc, nil
}

// LoadPolicyFile reads and parses a TOML policy file from disk.
// If the file does not exist, it returns an empty PolicyDocument and os.ErrNotExist.
func LoadPolicyFile(filePath string) (PolicyDocument, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return PolicyDocument{}, err
	}
	return DecodePolicyTOML(raw)
}

func compileRule(layer Layer, r Rule) (CompiledRule, error) {
	eff := Effect(strings.ToLower(strings.TrimSpace(string(r.Effect))))
	if !eff.Valid() {
		return CompiledRule{}, fmt.Errorf("%w: %q", ErrInvalidPolicyEffect, r.Effect)
	}
	r.Effect = eff

	cr := CompiledRule{
		Layer:       layer,
		Rule:        r,
		toolGlob:    strings.TrimSpace(r.Tool),
		pathGlob:    r.EffectivePathGlob(),
		hostPattern: strings.TrimSpace(r.Host),
		mcpToolGlob: strings.TrimSpace(r.MCPTool),
	}

	// Compile command matcher (supports regex, prefix, or glob).
	switch {
	case strings.TrimSpace(r.CommandRegex) != "":
		re, err := compileAnchoredRE2(strings.TrimSpace(r.CommandRegex))
		if err != nil {
			return CompiledRule{}, fmt.Errorf("%w: %v", ErrInvalidPolicyRegex, err)
		}
		cr.cmdRegex = re
	case strings.TrimSpace(r.CommandPrefix) != "":
		cr.cmdPrefix = strings.TrimSpace(r.CommandPrefix)
	default:
		pat := strings.TrimSpace(r.CommandPattern)
		if pat == "" {
			pat = strings.TrimSpace(r.Command)
		}
		if pat != "" {
			if strings.HasPrefix(pat, "regex:") {
				re, err := compileAnchoredRE2(strings.TrimSpace(strings.TrimPrefix(pat, "regex:")))
				if err != nil {
					return CompiledRule{}, fmt.Errorf("%w: %v", ErrInvalidPolicyRegex, err)
				}
				cr.cmdRegex = re
			} else if strings.HasPrefix(pat, "prefix:") {
				cr.cmdPrefix = strings.TrimSpace(strings.TrimPrefix(pat, "prefix:"))
			} else if strings.ContainsAny(pat, "*?[") {
				cr.cmdRaw = pat
				cr.cmdIsGlob = true
			} else {
				cr.cmdPrefix = pat
			}
		}
	}

	if cr.toolGlob == "" && cr.pathGlob == "" && cr.cmdRaw == "" && cr.cmdPrefix == "" && cr.cmdRegex == nil && cr.hostPattern == "" && cr.mcpToolGlob == "" {
		return CompiledRule{}, ErrEmptyRuleMatcher
	}
	return cr, nil
}

func compileAnchoredRE2(expr string) (*regexp.Regexp, error) {
	if !strings.HasPrefix(expr, "^") && !strings.HasSuffix(expr, "$") {
		expr = "^(?:" + expr + ")$"
	}
	return regexp.Compile(expr)
}

// CompileLayeredPolicy merges Enterprise, User, and Project policy documents into an
// immutable CompiledPolicy enforcing monotonic non-weakening precedence.
func CompileLayeredPolicy(enterprise, user, project PolicyDocument) (*CompiledPolicy, error) {
	cp := &CompiledPolicy{}

	layers := []struct {
		layer Layer
		doc   PolicyDocument
	}{
		{LayerEnterprise, enterprise},
		{LayerUser, user},
		{LayerProject, project},
	}

	for _, entry := range layers {
		for i, r := range entry.doc.Rules {
			cr, err := compileRule(entry.layer, r)
			if err != nil {
				return nil, fmt.Errorf("policy: %s rule[%d]: %w", entry.layer, i, err)
			}
			cp.rules = append(cp.rules, cr)
		}
		for _, p := range entry.doc.ProtectedPaths {
			if trimmed := strings.TrimSpace(p); trimmed != "" && !slices.Contains(cp.protectedPaths, trimmed) {
				cp.protectedPaths = append(cp.protectedPaths, trimmed)
			}
		}
		for _, p := range entry.doc.SensitivePaths {
			if trimmed := strings.TrimSpace(p); trimmed != "" && !slices.Contains(cp.sensitivePaths, trimmed) {
				cp.sensitivePaths = append(cp.sensitivePaths, trimmed)
			}
		}
	}

	// Sort Enterprise -> User -> Project, and deny -> ask -> allow within each layer.
	slices.SortStableFunc(cp.rules, func(a, b CompiledRule) int {
		if a.Layer.Authority() != b.Layer.Authority() {
			return b.Layer.Authority() - a.Layer.Authority()
		}
		return b.Rule.Effect.Severity() - a.Rule.Effect.Severity()
	})
	return cp, nil
}

// matchInput carries normalized dimensions evaluated against compiled rules.
type matchInput struct {
	ToolName    string
	MCPTool     string
	CanonPath   string
	RelPath     string
	HomeDir     string
	Command     string
	Host        string
	AllowProjOK bool // false when repo is untrusted -> project allow rules are ignored
}

// EvaluateRules evaluates all matching rules across the 3 layers and returns the
// strictest effect (deny > ask > allow) alongside the winning RuleMatch and all matches.
//
// Because rules across Enterprise, User, and Project are aggregated via Strictest
// (deny > ask > allow), a lower layer can NEVER weaken a higher layer's deny or ask!
func (cp *CompiledPolicy) EvaluateRules(in matchInput) (Effect, *RuleMatch, []RuleMatch) {
	if cp == nil {
		return EffectNone, nil, nil
	}

	var best Effect
	var winner *RuleMatch
	var all []RuleMatch

	for _, cr := range cp.rules {
		if cr.Layer == LayerProject && cr.Rule.Effect == EffectAllow && !in.AllowProjOK {
			// Untrusted repositories are blocked from granting project-level allows.
			continue
		}
		if !cr.matches(in) {
			continue
		}
		m := RuleMatch{
			Layer:    cr.Layer,
			RuleID:   cr.Rule.ID,
			Effect:   cr.Rule.Effect,
			Reason:   cr.Rule.Reason,
			AuditTag: cr.Rule.AuditTag,
		}
		all = append(all, m)

		if winner == nil ||
			m.Effect.Severity() > best.Severity() ||
			(m.Effect.Severity() == best.Severity() && m.Layer.Authority() > winner.Layer.Authority()) {
			best = m.Effect
			mc := m
			winner = &mc
		}
	}
	return best, winner, all
}

// HasEnterpriseDeny reports whether any Enterprise-layer deny rule matches in.
func (cp *CompiledPolicy) HasEnterpriseDeny(in matchInput) bool {
	if cp == nil {
		return false
	}
	for _, cr := range cp.rules {
		if cr.Layer == LayerEnterprise && cr.Rule.Effect == EffectDeny && cr.matches(in) {
			return true
		}
	}
	return false
}

// MatchesSelfElevationPath reports whether canonicalPath / relPath targets a
// built-in self-elevation configuration or hook path.
func MatchesSelfElevationPath(canonicalPath, relPath, homeDir string) (bool, string) {
	return matchPathList(DefaultSelfElevationPaths, canonicalPath, relPath, homeDir)
}

// MatchesProtectedPath reports whether canonicalPath / relPath targets a policy-declared
// protected_paths entry.
func (cp *CompiledPolicy) MatchesProtectedPath(canonicalPath, relPath, homeDir string) (bool, string) {
	if cp == nil || len(cp.protectedPaths) == 0 {
		return false, ""
	}
	return matchPathList(cp.protectedPaths, canonicalPath, relPath, homeDir)
}

// MatchesSensitiveCredentialPath reports whether canonicalPath / relPath targets a
// host sensitive credential file (hard redline enforced even in danger-full-access).
func (cp *CompiledPolicy) MatchesSensitiveCredentialPath(canonicalPath, relPath, homeDir string) (bool, string) {
	if hit, pat := matchPathList(DefaultSensitiveCredentialPaths, canonicalPath, relPath, homeDir); hit {
		return true, pat
	}
	if cp != nil && len(cp.sensitivePaths) > 0 {
		return matchPathList(cp.sensitivePaths, canonicalPath, relPath, homeDir)
	}
	return false, ""
}

func matchPathList(patterns []string, canonicalPath, relPath, homeDir string) (bool, string) {
	for _, pat := range patterns {
		if matchConfiguredPath(pat, canonicalPath, relPath, homeDir) {
			return true, pat
		}
	}
	return false, ""
}

func matchConfiguredPath(pattern, canonicalPath, relPath, homeDir string) bool {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return false
	}

	// Expand leading "~/" in patterns against homeDir.
	if pat == "~" || strings.HasPrefix(pat, "~/") {
		if homeDir == "" {
			if h, err := os.UserHomeDir(); err == nil {
				homeDir = h
			}
		}
		if homeDir != "" {
			homeCanon := evalPathWithAncestorFallback(homeDir)
			if pat == "~" {
				pat = homeCanon
			} else {
				pat = filepath.ToSlash(filepath.Join(homeCanon, pat[2:]))
			}
		}
	}

	if strings.HasPrefix(pat, "/") {
		return canonicalPath != "" && MatchPathGlob(pat, filepath.ToSlash(canonicalPath))
	}

	// Match workspace-relative path first.
	if relPath != "" && MatchPathGlob(pat, relPath) {
		return true
	}
	// Match against canonical path suffix for patterns starting with "**/" (e.g. "**/trusted_projects.json").
	if strings.HasPrefix(pat, "**/") && canonicalPath != "" {
		if MatchPathGlob(pat, strings.TrimPrefix(filepath.ToSlash(canonicalPath), "/")) {
			return true
		}
	}
	// Match basename for bare filename patterns like "trusted_projects.json".
	if !strings.Contains(pat, "/") && canonicalPath != "" {
		if MatchGlob(pat, filepath.Base(canonicalPath)) {
			return true
		}
	}
	return false
}

func (cr CompiledRule) matches(in matchInput) bool {
	if cr.toolGlob != "" {
		if !MatchGlob(cr.toolGlob, in.ToolName) {
			return false
		}
	}
	if cr.mcpToolGlob != "" {
		target := in.MCPTool
		if target == "" && strings.HasPrefix(in.ToolName, "mcp.") {
			target = in.ToolName
		}
		if target == "" || !MatchGlob(cr.mcpToolGlob, target) {
			return false
		}
	}
	if cr.pathGlob != "" {
		if in.CanonPath == "" && in.RelPath == "" {
			return false
		}
		if !matchConfiguredPath(cr.pathGlob, in.CanonPath, in.RelPath, in.HomeDir) {
			return false
		}
	}
	if cr.cmdRegex != nil {
		if in.Command == "" || !cr.cmdRegex.MatchString(in.Command) {
			return false
		}
	} else if cr.cmdPrefix != "" {
		if in.Command == "" {
			return false
		}
		if in.Command != cr.cmdPrefix && !strings.HasPrefix(in.Command, cr.cmdPrefix+" ") {
			return false
		}
	} else if cr.cmdIsGlob {
		if in.Command == "" || !MatchGlob(cr.cmdRaw, in.Command) {
			return false
		}
	}
	if cr.hostPattern != "" {
		if in.Host == "" || !MatchHost(cr.hostPattern, in.Host) {
			return false
		}
	}
	return true
}
