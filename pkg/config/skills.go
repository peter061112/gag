package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"gopkg.in/yaml.v3"
)

const (
	// MaxTemplateVars is the hard limit on template_vars count per skill invocation.
	MaxTemplateVars = 24
	// MaxTemplateVarBytes is the hard limit in bytes per individual template_vars value.
	MaxTemplateVarBytes = 512
	// MaxSkillDescriptionBytes bounds Zone 2 index entries to keep startup token usage compact (~20-40 tokens).
	MaxSkillDescriptionBytes = 256
	// MaxSkillFileBytes caps SKILL.md file size during discovery and lazy loading.
	MaxSkillFileBytes = 256 * 1024
)

var (
	reSkillName      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reTemplateVar    = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}`)
	reEmptyPairs     = regexp.MustCompile(`（）|【】|《》|「」|『』|\(\)`)
	reAfterOpenPunc  = regexp.MustCompile(`([（【《「『：:])[、，；]+`)
	reBeforeClosePnc = regexp.MustCompile(`[、，；]+([）】》」』。！？])`)
)

// SkillScope identifies where a discovered skill originated.
type SkillScope string

const (
	SkillScopeLegacyUser    SkillScope = "legacy-user"
	SkillScopeUser          SkillScope = "user"
	SkillScopeExtra         SkillScope = "extra"
	SkillScopeLegacyProject SkillScope = "legacy-project"
	SkillScopeProject       SkillScope = "project"
)

// SkillSummary holds compact startup metadata indexed in Zone 2 (never full SKILL.md body).
type SkillSummary struct {
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	Scope         SkillScope        `json:"scope"`
	FilePath      string            `json:"file_path"`
	AllowedRoot   string            `json:"-"`
	Aliases       []string          `json:"aliases,omitempty"`
	LegacyAliases map[string]string `json:"legacy_aliases,omitempty"`
	AdminOverride bool              `json:"admin_override,omitempty"`
}

type skillFrontmatter struct {
	Name          string            `yaml:"name"`
	Description   string            `yaml:"description"`
	Aliases       []string          `yaml:"aliases"`
	LegacyAliases map[string]string `yaml:"legacy_aliases"`
	VarAliases    map[string]string `yaml:"var_aliases"`
	AdminOverride bool              `yaml:"admin_override"`
}

// SkillDiscoveryOptions controls progressive skill discovery across project, user, and legacy roots.
type SkillDiscoveryOptions struct {
	RepoRoot     string
	WorkDir      string
	HomeDir      string
	ExtraRoots   []string
	LegacyCompat *bool // defaults to true
}

// SkillCatalog stores discovered skills sorted deterministically by name,
// exposing only name + description at startup and lazily loading full SKILL.md bodies.
type SkillCatalog struct {
	skills       map[string]SkillSummary
	orderedNames []string
	skillAliases map[string]string // lowercased alias -> canonical skill name
	diagnostics  []Diagnostic
}

// DiscoverSkills discovers SKILL.md files from user, legacy, extra, and project roots
// (project overrides user on name collision) with symlink cycle and root-escape protection.
func DiscoverSkills(opts SkillDiscoveryOptions) (*SkillCatalog, error) {
	repoRoot := opts.RepoRoot
	if repoRoot == "" {
		wd := opts.WorkDir
		if wd == "" {
			wd, _ = os.Getwd()
		}
		if wd != "" {
			if found, ok := findGitRepoRoot(wd); ok {
				repoRoot = found
			} else {
				repoRoot = wd
			}
		}
	}
	if repoRoot != "" {
		if abs, err := filepath.Abs(repoRoot); err == nil {
			repoRoot = abs
		}
		if canon, err := filepath.EvalSymlinks(repoRoot); err == nil {
			repoRoot = canon
		}
	}

	homeDir := opts.HomeDir
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}

	legacyCompat := true
	if opts.LegacyCompat != nil {
		legacyCompat = *opts.LegacyCompat
	}

	type rootSpec struct {
		scope       SkillScope
		skillsDir   string
		allowedRoot string
	}

	var roots []rootSpec
	if homeDir != "" {
		if legacyCompat {
			legacyUser := filepath.Join(homeDir, ".claude", "skills")
			roots = append(roots, rootSpec{scope: SkillScopeLegacyUser, skillsDir: legacyUser, allowedRoot: legacyUser})
		}
		userSkills := filepath.Join(homeDir, ".agents", "skills")
		roots = append(roots, rootSpec{scope: SkillScopeUser, skillsDir: userSkills, allowedRoot: userSkills})
	}
	for _, extra := range opts.ExtraRoots {
		if strings.TrimSpace(extra) != "" {
			roots = append(roots, rootSpec{scope: SkillScopeExtra, skillsDir: extra, allowedRoot: extra})
		}
	}
	if repoRoot != "" {
		if legacyCompat {
			roots = append(roots, rootSpec{
				scope:       SkillScopeLegacyProject,
				skillsDir:   filepath.Join(repoRoot, ".claude", "skills"),
				allowedRoot: repoRoot,
			})
		}
		roots = append(roots, rootSpec{
			scope:       SkillScopeProject,
			skillsDir:   filepath.Join(repoRoot, ".agents", "skills"),
			allowedRoot: repoRoot,
		})
	}

	cat := &SkillCatalog{
		skills:       make(map[string]SkillSummary),
		skillAliases: make(map[string]string),
	}

	for _, rs := range roots {
		if _, err := os.Lstat(rs.skillsDir); err != nil {
			continue
		}
		walker, err := newSafeBoundaryWalker(rs.allowedRoot)
		if err != nil {
			continue
		}
		_ = walker.walkDir(rs.skillsDir, func(_, canonicalPath string) error {
			if filepath.Base(canonicalPath) != "SKILL.md" {
				return nil
			}
			fi, statErr := os.Stat(canonicalPath)
			if statErr != nil || fi.Size() > MaxSkillFileBytes {
				if statErr == nil && fi.Size() > MaxSkillFileBytes {
					walker.diagnostics = append(walker.diagnostics, Diagnostic{
						Kind:     DiagnosticInvalidValue,
						Severity: SeverityWarning,
						File:     canonicalPath,
						Message:  fmt.Sprintf("SKILL.md exceeds %d-byte cap (%d bytes); skipped", MaxSkillFileBytes, fi.Size()),
					})
				}
				return nil
			}
			raw, readErr := os.ReadFile(canonicalPath)
			if readErr != nil {
				return nil
			}
			summary, diag, ok := parseSkillSummary(string(raw), canonicalPath, walker.allowedRoot, rs.scope)
			if !ok {
				if diag != nil {
					walker.diagnostics = append(walker.diagnostics, *diag)
				}
				return nil
			}
			// Higher-precedence roots (e.g. project over user) override earlier entries by name.
			cat.skills[summary.Name] = summary
			return nil
		})
		cat.diagnostics = append(cat.diagnostics, walker.diagnostics...)
	}

	cat.rebuildIndexes()
	return cat, nil
}

func parseSkillSummary(content, canonPath, allowedRoot string, scope SkillScope) (SkillSummary, *Diagnostic, bool) {
	fmText, _, hasFM := splitYAMLFrontmatter(content)
	if !hasFM {
		return SkillSummary{}, &Diagnostic{
			Kind:     DiagnosticParseError,
			Severity: SeverityWarning,
			File:     canonPath,
			Message:  "SKILL.md missing YAML frontmatter",
		}, false
	}
	var fm skillFrontmatter
	if err := yaml.Unmarshal([]byte(fmText), &fm); err != nil {
		return SkillSummary{}, &Diagnostic{
			Kind:     DiagnosticParseError,
			Severity: SeverityWarning,
			File:     canonPath,
			Message:  fmt.Sprintf("invalid SKILL.md YAML frontmatter: %v", err),
		}, false
	}

	name := strings.TrimSpace(fm.Name)
	desc := strings.TrimSpace(fm.Description)
	if !reSkillName.MatchString(name) {
		return SkillSummary{}, &Diagnostic{
			Kind:     DiagnosticInvalidValue,
			Severity: SeverityWarning,
			File:     canonPath,
			Message:  fmt.Sprintf("invalid skill name %q", name),
		}, false
	}
	if desc == "" {
		return SkillSummary{}, &Diagnostic{
			Kind:     DiagnosticInvalidValue,
			Severity: SeverityWarning,
			File:     canonPath,
			Message:  fmt.Sprintf("skill %q missing required description", name),
		}, false
	}
	if len(desc) > MaxSkillDescriptionBytes {
		desc = truncateUTF8Bytes(desc, MaxSkillDescriptionBytes)
	}

	varAliases := make(map[string]string)
	for k, v := range fm.VarAliases {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			varAliases[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	for k, v := range fm.LegacyAliases {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			varAliases[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	return SkillSummary{
		Name:          name,
		Description:   desc,
		Scope:         scope,
		FilePath:      canonPath,
		AllowedRoot:   allowedRoot,
		Aliases:       slices.Clone(fm.Aliases),
		LegacyAliases: varAliases,
		AdminOverride: fm.AdminOverride,
	}, nil, true
}

func (c *SkillCatalog) rebuildIndexes() {
	names := make([]string, 0, len(c.skills))
	for name := range c.skills {
		names = append(names, name)
	}
	slices.Sort(names)
	c.orderedNames = names
	c.skillAliases = make(map[string]string)
	for _, name := range names {
		sk := c.skills[name]
		for _, alias := range sk.Aliases {
			norm := strings.ToLower(strings.TrimSpace(alias))
			if norm != "" && norm != strings.ToLower(name) {
				c.skillAliases[norm] = name
			}
		}
	}
}

// Diagnostics returns all warnings recorded during skill discovery.
func (c *SkillCatalog) Diagnostics() []Diagnostic {
	return slices.Clone(c.diagnostics)
}

// IndexEntries returns all discovered skills sorted strictly lexicographically by name.
// Contains only compact metadata (never SKILL.md bodies).
func (c *SkillCatalog) IndexEntries() []SkillSummary {
	out := make([]SkillSummary, 0, len(c.orderedNames))
	for _, name := range c.orderedNames {
		s := c.skills[name]
		s.Aliases = slices.Clone(s.Aliases)
		if s.LegacyAliases != nil {
			cp := make(map[string]string, len(s.LegacyAliases))
			for k, v := range s.LegacyAliases {
				cp[k] = v
			}
			s.LegacyAliases = cp
		}
		out = append(out, s)
	}
	return out
}

// RenderZone2Index renders the deterministic lexicographical name + description index
// suitable for Zone 2 injection (strictly excluding full SKILL.md bodies).
func (c *SkillCatalog) RenderZone2Index() string {
	if len(c.orderedNames) == 0 {
		return ""
	}
	var b strings.Builder
	for _, name := range c.orderedNames {
		sk := c.skills[name]
		fmt.Fprintf(&b, "- %s: %s\n", sk.Name, sk.Description)
	}
	return b.String()
}

// Lookup resolves a canonical skill name or legacy skill alias.
func (c *SkillCatalog) Lookup(nameOrAlias string) (SkillSummary, bool) {
	trimmed := strings.TrimSpace(nameOrAlias)
	if trimmed == "" {
		return SkillSummary{}, false
	}
	if sk, ok := c.skills[trimmed]; ok {
		return sk, true
	}
	if canonical, ok := c.skillAliases[strings.ToLower(trimmed)]; ok {
		return c.skills[canonical], true
	}
	return SkillSummary{}, false
}

// LoadBody lazily reads the full SKILL.md body (without frontmatter) on demand,
// re-verifying the canonical symlink root boundary.
func (c *SkillCatalog) LoadBody(nameOrAlias string) (string, error) {
	sk, ok := c.Lookup(nameOrAlias)
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrSkillNotFound, nameOrAlias)
	}
	canon, err := filepath.EvalSymlinks(sk.FilePath)
	if err != nil {
		return "", fmt.Errorf("resolve skill file %q: %w", sk.Name, err)
	}
	if sk.AllowedRoot != "" && !isWithinRoot(sk.AllowedRoot, filepath.Clean(canon)) {
		return "", fmt.Errorf("%w: skill %q escaped allowed root", ErrSymlinkEscape, sk.Name)
	}
	raw, err := os.ReadFile(canon)
	if err != nil {
		return "", fmt.Errorf("read skill %q: %w", sk.Name, err)
	}
	if len(raw) > MaxSkillFileBytes {
		return "", fmt.Errorf("%w: skill %q exceeds %d bytes", ErrInvalidSkill, sk.Name, MaxSkillFileBytes)
	}
	_, body, _ := splitYAMLFrontmatter(string(raw))
	return strings.TrimSpace(body), nil
}

// RenderedSkill contains the lazily loaded and template-rendered skill body plus diagnostics.
type RenderedSkill struct {
	Name         string       `json:"name"`
	Body         string       `json:"body"`
	ResolvedVars map[string]string `json:"resolved_vars,omitempty"`
	Diagnostics  []Diagnostic `json:"diagnostics,omitempty"`
}

// Render lazily loads the skill body and renders parameterized template_vars with all
// four FUN-103 guardrails: 24x512B capacity bounds, credential scan via redactor,
// legacy alias normalization, and empty-value Chinese dangling punctuation cleanup.
func (c *SkillCatalog) Render(nameOrAlias string, vars map[string]string, red *redactor.Redactor) (*RenderedSkill, error) {
	sk, ok := c.Lookup(nameOrAlias)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrSkillNotFound, nameOrAlias)
	}
	body, err := c.LoadBody(sk.Name)
	if err != nil {
		return nil, err
	}
	rendered, err := RenderSkillTemplate(body, vars, sk.LegacyAliases, red)
	if err != nil {
		return nil, err
	}
	rendered.Name = sk.Name
	return rendered, nil
}

// RenderSkillTemplate renders {{var}} placeholders in body enforcing:
//  1. Hard cap: at most 24 template_vars, each <= 512 bytes.
//  2. Credential pattern scan via pkg/security/redactor (rejects plaintext secrets).
//  3. Legacy variable alias normalization (canonical wins on collision with diagnostic).
//  4. Empty-value Chinese dangling punctuation cleanup on affected lines.
func RenderSkillTemplate(body string, vars map[string]string, legacyAliases map[string]string, red *redactor.Redactor) (*RenderedSkill, error) {
	if len(vars) > MaxTemplateVars {
		return nil, fmt.Errorf("%w: got %d", ErrTooManyTemplateVars, len(vars))
	}
	if red == nil {
		red = redactor.New()
	}

	var diags []Diagnostic
	normalized := make(map[string]string, len(vars))

	// Sort keys for deterministic conflict handling and diagnostics.
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	// Validate byte cap and credentials on every input value first.
	for _, k := range keys {
		v := vars[k]
		if len(v) > MaxTemplateVarBytes {
			return nil, fmt.Errorf("%w: variable %q is %d bytes", ErrTemplateVarTooLarge, k, len(v))
		}
		if v != "" {
			if _, hits := red.RedactString(v); hits > 0 {
				return nil, fmt.Errorf("%w: variable %q rejected", ErrTemplateVarSecret, k)
			}
			// Also check key=value context for high-entropy secrets passed under sensitive var names.
			if IsSecretKey(k) {
				if _, hits := red.RedactString(k + "=" + v); hits > 0 {
					return nil, fmt.Errorf("%w: variable %q rejected", ErrTemplateVarSecret, k)
				}
			}
		}
	}

	// Pass 1: copy canonical variables directly.
	for _, k := range keys {
		if _, isLegacy := legacyAliases[k]; !isLegacy {
			normalized[k] = vars[k]
		}
	}
	// Pass 2: map legacy aliases (canonical wins if both supplied).
	for _, k := range keys {
		canonical, isLegacy := legacyAliases[k]
		if !isLegacy {
			continue
		}
		if _, exists := normalized[canonical]; exists {
			diags = append(diags, Diagnostic{
				Kind:       DiagnosticLegacyAlias,
				Severity:   SeverityWarning,
				Key:        k,
				Message:    fmt.Sprintf("both legacy alias %q and canonical variable %q provided; using canonical value", k, canonical),
				Suggestion: fmt.Sprintf("migrate template_vars key %q to %q", k, canonical),
			})
			continue
		}
		normalized[canonical] = vars[k]
		diags = append(diags, Diagnostic{
			Kind:       DiagnosticLegacyAlias,
			Severity:   SeverityWarning,
			Key:        k,
			Message:    fmt.Sprintf("legacy variable alias %q mapped to %q", k, canonical),
			Suggestion: fmt.Sprintf("use canonical variable name %q", canonical),
		})
	}

	// Render line-by-line so Chinese dangling punctuation cleanup only touches lines
	// where at least one placeholder evaluated to an empty string.
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		hadEmpty := false
		replaced := reTemplateVar.ReplaceAllStringFunc(line, func(match string) string {
			sub := reTemplateVar.FindStringSubmatch(match)
			if len(sub) < 2 {
				return match
			}
			varName := sub[1]
			val, ok := normalized[varName]
			if !ok || strings.TrimSpace(val) == "" {
				hadEmpty = true
				return ""
			}
			return val
		})
		if hadEmpty {
			replaced = cleanupDanglingChinesePunctuation(replaced)
		}
		lines[i] = replaced
	}

	return &RenderedSkill{
		Body:         strings.Join(lines, "\n"),
		ResolvedVars: normalized,
		Diagnostics:  diags,
	}, nil
}

func cleanupDanglingChinesePunctuation(line string) string {
	cur := line
	for range 8 {
		prev := cur
		// Remove empty bracket pairs caused by omitted optional variables.
		cur = reEmptyPairs.ReplaceAllString(cur, "")
		// Collapse duplicated Chinese separators.
		for _, dup := range [][2]string{
			{"、、", "、"},
			{"，，", "，"},
			{"；；", "；"},
			{"：：", "："},
		} {
			cur = strings.ReplaceAll(cur, dup[0], dup[1])
		}
		// Remove dangling separators right after opening brackets or colons.
		cur = reAfterOpenPunc.ReplaceAllString(cur, "$1")
		// Remove dangling separators right before closing brackets or terminal punctuation.
		cur = reBeforeClosePnc.ReplaceAllString(cur, "$1")
		// Trim trailing dangling separators/colons left at end of line after empty substitution.
		cur = strings.TrimRight(cur, " \t")
		cur = strings.TrimRight(cur, "、，；：")
		// Trim leading dangling list separators left at start of line.
		trimmedLeft := strings.TrimLeft(cur, " \t")
		if strings.HasPrefix(trimmedLeft, "、") || strings.HasPrefix(trimmedLeft, "，") || strings.HasPrefix(trimmedLeft, "；") {
			indent := cur[:len(cur)-len(trimmedLeft)]
			cur = indent + strings.TrimLeft(trimmedLeft, "、，；")
		}
		if cur == prev {
			break
		}
	}
	return cur
}

// RemoteSkill is a skill artifact returned by an optional external HTTPS Skills Hub.
type RemoteSkill struct {
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	Content       string            `json:"content"`
	Version       string            `json:"version,omitempty"`
	SHA256        string            `json:"sha256,omitempty"`
	LegacyAliases map[string]string `json:"legacy_aliases,omitempty"`
}

// SkillHubClient fetches shared skills from a configured remote Skills Hub.
type SkillHubClient interface {
	FetchSkills(ctx context.Context) ([]RemoteSkill, error)
}

// HTTPSkillHubClient implements SkillHubClient over HTTPS with netguard SSRF protection.
type HTTPSkillHubClient struct {
	BaseURL string
	Client  *http.Client
	Policy  netguard.Policy
}

// NewHTTPSkillHubClient creates a fail-safe HTTPS Skills Hub client.
// When policy is nil, defaults to strict HTTPS-only netguard policy.
func NewHTTPSkillHubClient(baseURL string, timeout time.Duration, policy *netguard.Policy) *HTTPSkillHubClient {
	pol := netguard.Policy{
		Consumer:     "skills_hub",
		RequireHTTPS: true,
	}
	if policy != nil {
		pol = *policy
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &HTTPSkillHubClient{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Client:  netguard.NewHTTPClient(pol, timeout),
		Policy:  pol,
	}
}

// FetchSkills retrieves the remote skills index JSON from <BaseURL>/skills.json (or BaseURL directly).
func (c *HTTPSkillHubClient) FetchSkills(ctx context.Context) ([]RemoteSkill, error) {
	if c == nil || c.BaseURL == "" {
		return nil, errors.New("skills hub URL is empty")
	}
	target := c.BaseURL
	if !strings.HasSuffix(target, ".json") && !strings.HasSuffix(target, "/skills") {
		target += "/skills"
	}
	if err := c.Policy.ValidateURL(target); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("skills hub returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	var wrapped struct {
		Skills []RemoteSkill `json:"skills"`
	}
	if err := json.Unmarshal(body, &wrapped); err == nil && wrapped.Skills != nil {
		return wrapped.Skills, nil
	}
	var list []RemoteSkill
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode skills hub payload: %w", err)
	}
	return list, nil
}

// HubSyncResult reports the outcome of a Fail-Open remote Skills Hub sync.
type HubSyncResult struct {
	Synced               []string     `json:"synced,omitempty"`
	SkippedAdminOverride []string     `json:"skipped_admin_override,omitempty"`
	Degraded             bool         `json:"degraded"`
	Error                string       `json:"error,omitempty"`
	Diagnostics          []Diagnostic `json:"diagnostics,omitempty"`
}

// SyncFromHub performs a strictly Fail-Open remote Skills Hub synchronization into cacheDir.
// Network errors, timeouts, or 5xx responses never return a fatal error; they mark Degraded=true
// with a diagnostic so local skills remain uninterrupted.
// Any local skill marked admin_override=true is strictly protected from being overwritten.
func SyncFromHub(ctx context.Context, hub SkillHubClient, cacheDir string, localCatalog *SkillCatalog) *HubSyncResult {
	res := &HubSyncResult{}
	if hub == nil {
		return res
	}
	remoteSkills, err := hub.FetchSkills(ctx)
	if err != nil {
		res.Degraded = true
		res.Error = err.Error()
		res.Diagnostics = append(res.Diagnostics, Diagnostic{
			Kind:     DiagnosticHubDegraded,
			Severity: SeverityWarning,
			Message:  fmt.Sprintf("remote skills hub unavailable (fail-open, continuing with local skills): %v", err),
		})
		return res
	}

	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		res.Degraded = true
		res.Error = err.Error()
		res.Diagnostics = append(res.Diagnostics, Diagnostic{
			Kind:     DiagnosticHubDegraded,
			Severity: SeverityWarning,
			Message:  fmt.Sprintf("unable to create skills hub cache dir (fail-open): %v", err),
		})
		return res
	}

	for _, rs := range remoteSkills {
		name := strings.TrimSpace(rs.Name)
		if !reSkillName.MatchString(name) || strings.ContainsAny(name, `/\`) {
			continue
		}
		// Protect local admin_override skills in localCatalog.
		if localCatalog != nil {
			if existing, ok := localCatalog.Lookup(name); ok && existing.AdminOverride {
				res.SkippedAdminOverride = append(res.SkippedAdminOverride, name)
				res.Diagnostics = append(res.Diagnostics, Diagnostic{
					Kind:     DiagnosticAdminOverride,
					Severity: SeverityWarning,
					Key:      name,
					Message:  fmt.Sprintf("skipped remote hub overwrite for admin_override skill %q", name),
				})
				continue
			}
		}

		skillDir := filepath.Join(cacheDir, name)
		skillPath := filepath.Join(skillDir, "SKILL.md")
		// Also inspect any existing file directly inside cacheDir for admin_override: true.
		if existingRaw, readErr := os.ReadFile(skillPath); readErr == nil {
			if existingSum, _, ok := parseSkillSummary(string(existingRaw), skillPath, cacheDir, SkillScopeExtra); ok && existingSum.AdminOverride {
				res.SkippedAdminOverride = append(res.SkippedAdminOverride, name)
				res.Diagnostics = append(res.Diagnostics, Diagnostic{
					Kind:     DiagnosticAdminOverride,
					Severity: SeverityWarning,
					Key:      name,
					File:     skillPath,
					Message:  fmt.Sprintf("skipped remote hub overwrite for cached admin_override skill %q", name),
				})
				continue
			}
		}

		content := rs.Content
		if strings.TrimSpace(content) == "" {
			content = fmt.Sprintf("---\nname: %s\ndescription: %q\n---\n", name, rs.Description)
		}
		if len(content) > MaxSkillFileBytes {
			continue
		}
		if err := os.MkdirAll(skillDir, 0o700); err != nil {
			res.Degraded = true
			res.Error = err.Error()
			continue
		}
		if err := atomicWriteFile(skillPath, []byte(content), 0o600); err != nil {
			res.Degraded = true
			res.Error = err.Error()
			continue
		}
		res.Synced = append(res.Synced, name)
	}

	slices.Sort(res.Synced)
	slices.Sort(res.SkippedAdminOverride)
	return res
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}
