package config

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// RuleDiscoveryOptions configures discovery of .agents/rules/**/*.md files.
type RuleDiscoveryOptions struct {
	RepoRoot string
	WorkDir  string
	RulesDir string // optional override (defaults to <RepoRoot>/.agents/rules)
}

// RuleMeta holds YAML frontmatter metadata for a path-gated rule.
// Rule bodies are NEVER included at startup (0 startup tokens in Zone 2).
type RuleMeta struct {
	ID          string   `json:"id"`
	RelPath     string   `json:"rel_path"`
	FilePath    string   `json:"file_path"`
	Description string   `json:"description,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	AlwaysApply bool     `json:"always_apply,omitempty"`
}

type ruleFrontmatter struct {
	Description   string   `yaml:"description"`
	Paths         []string `yaml:"paths"`
	Globs         []string `yaml:"globs"`
	AlwaysApply   bool     `yaml:"alwaysApply"`
	AlwaysApplySn bool     `yaml:"always_apply"`
}

// InjectionScope scopes rule deduplication to a specific compaction epoch and DAG branch head.
// Changing either CompactionEpoch (e.g. Stage 2 surface_op="replace") or BranchHeadID
// (e.g. /fork or /tree branch switch) starts a clean deduplication set so matching rules
// are accurately re-injected into Zone 4.
type InjectionScope struct {
	CompactionEpoch uint64
	BranchHeadID    string
}

// InjectedRule represents a rule lazily loaded for Zone 4 injection upon path match.
type InjectedRule struct {
	Meta         RuleMeta `json:"meta"`
	Body         string   `json:"body"`
	MatchedPaths []string `json:"matched_paths,omitempty"`
}

// RuleRegistry indexes path-gated rules at startup with strictly 0 startup Zone 2 tokens
// and performs thread-safe lazy Zone 4 injection deduplicated per (CompactionEpoch, BranchHeadID).
type RuleRegistry struct {
	mu          sync.Mutex
	repoRoot    string
	rules       []RuleMeta
	diagnostics []Diagnostic
	injected    map[InjectionScope]map[string]struct{}
}

// DiscoverRules walks <RepoRoot>/.agents/rules/**/*.md using symlink-cycle and root-escape
// guards, parsing only YAML frontmatter metadata at startup (0 startup tokens).
func DiscoverRules(opts RuleDiscoveryOptions) (*RuleRegistry, error) {
	repoRoot := opts.RepoRoot
	if repoRoot == "" {
		wd := opts.WorkDir
		if wd == "" {
			var err error
			wd, err = os.Getwd()
			if err != nil {
				return nil, fmt.Errorf("resolve workdir: %w", err)
			}
		}
		if found, ok := findGitRepoRoot(wd); ok {
			repoRoot = found
		} else {
			repoRoot = wd
		}
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	if canonRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = canonRoot
	}

	rulesDir := opts.RulesDir
	if rulesDir == "" {
		rulesDir = filepath.Join(absRoot, ".agents", "rules")
	}

	reg := &RuleRegistry{
		repoRoot: absRoot,
		injected: make(map[InjectionScope]map[string]struct{}),
	}

	if _, err := os.Lstat(rulesDir); err != nil {
		if os.IsNotExist(err) {
			return reg, nil
		}
		return nil, err
	}

	walker, err := newSafeBoundaryWalker(absRoot)
	if err != nil {
		return nil, err
	}

	err = walker.walkDir(rulesDir, func(logicalPath, canonicalPath string) error {
		if !strings.HasSuffix(strings.ToLower(canonicalPath), ".md") {
			return nil
		}
		raw, readErr := os.ReadFile(canonicalPath)
		if readErr != nil {
			return nil
		}
		fmText, _, hasFM := splitYAMLFrontmatter(string(raw))
		var fm ruleFrontmatter
		if hasFM {
			if yErr := yaml.Unmarshal([]byte(fmText), &fm); yErr != nil {
				walker.diagnostics = append(walker.diagnostics, Diagnostic{
					Kind:     DiagnosticParseError,
					Severity: SeverityWarning,
					File:     canonicalPath,
					Message:  fmt.Sprintf("invalid rule YAML frontmatter: %v", yErr),
				})
				return nil
			}
		}

		patterns := make([]string, 0, len(fm.Paths)+len(fm.Globs))
		seenPat := make(map[string]struct{})
		for _, p := range append(fm.Paths, fm.Globs...) {
			norm := strings.TrimSpace(p)
			if norm == "" {
				continue
			}
			if _, dup := seenPat[norm]; !dup {
				seenPat[norm] = struct{}{}
				patterns = append(patterns, norm)
			}
		}

		rel, relErr := filepath.Rel(absRoot, canonicalPath)
		if relErr != nil {
			rel = filepath.Base(canonicalPath)
		}
		rel = filepath.ToSlash(rel)

		reg.rules = append(reg.rules, RuleMeta{
			ID:          rel,
			RelPath:     rel,
			FilePath:    canonicalPath,
			Description: strings.TrimSpace(fm.Description),
			Paths:       patterns,
			AlwaysApply: fm.AlwaysApply || fm.AlwaysApplySn,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	slices.SortFunc(reg.rules, func(a, b RuleMeta) int {
		return strings.Compare(a.ID, b.ID)
	})
	reg.diagnostics = walker.diagnostics
	return reg, nil
}

// StartupZone2Prompt returns an empty string: path-gated rules strictly consume 0 startup tokens in Zone 2.
func (r *RuleRegistry) StartupZone2Prompt() string {
	return ""
}

// StartupZone2Bytes returns 0 to enforce the 0 startup token budget invariant.
func (r *RuleRegistry) StartupZone2Bytes() int {
	return 0
}

// Rules returns a defensive copy of all discovered rule metadata entries.
func (r *RuleRegistry) Rules() []RuleMeta {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RuleMeta, len(r.rules))
	for i, rm := range r.rules {
		cp := rm
		cp.Paths = slices.Clone(rm.Paths)
		out[i] = cp
	}
	return out
}

// Diagnostics returns discovery diagnostics (e.g., symlink cycle/escape warnings).
func (r *RuleRegistry) Diagnostics() []Diagnostic {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.diagnostics)
}

// MatchAndInject evaluates activePaths against indexed rules, lazily reading and
// returning bodies for newly matched rules not yet injected in scope.
// Deduplication is strictly scoped to (scope.CompactionEpoch, scope.BranchHeadID).
func (r *RuleRegistry) MatchAndInject(scope InjectionScope, activePaths ...string) ([]InjectedRule, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.injected == nil {
		r.injected = make(map[InjectionScope]map[string]struct{})
	}
	seen, ok := r.injected[scope]
	if !ok {
		seen = make(map[string]struct{})
		r.injected[scope] = seen
	}

	normPaths := make([]string, 0, len(activePaths))
	for _, p := range activePaths {
		np := r.normalizeCandidatePath(p)
		if np != "" {
			normPaths = append(normPaths, np)
		}
	}

	var result []InjectedRule
	for _, rule := range r.rules {
		if _, already := seen[rule.ID]; already {
			continue
		}
		var matched []string
		if rule.AlwaysApply && len(rule.Paths) == 0 {
			matched = append(matched, "*")
		} else {
			for _, ap := range normPaths {
				if ruleMatchesPath(rule.Paths, ap) {
					matched = append(matched, ap)
				}
			}
		}
		if len(matched) == 0 {
			continue
		}

		// Re-verify canonical boundary before lazy body read.
		canon, err := filepath.EvalSymlinks(rule.FilePath)
		if err != nil || !isWithinRoot(r.repoRoot, filepath.Clean(canon)) {
			r.diagnostics = append(r.diagnostics, Diagnostic{
				Kind:     DiagnosticSymlinkEscape,
				Severity: SeverityWarning,
				File:     rule.FilePath,
				Message:  "rule file escaped allowed root during lazy read",
			})
			continue
		}
		raw, err := os.ReadFile(canon)
		if err != nil {
			return result, fmt.Errorf("lazy read rule %q: %w", rule.RelPath, err)
		}
		_, body, _ := splitYAMLFrontmatter(string(raw))
		seen[rule.ID] = struct{}{}

		metaCopy := rule
		metaCopy.Paths = slices.Clone(rule.Paths)
		result = append(result, InjectedRule{
			Meta:         metaCopy,
			Body:         strings.TrimSpace(body),
			MatchedPaths: matched,
		})
	}
	return result, nil
}

// InjectedCount returns the number of distinct rules already injected in scope.
func (r *RuleRegistry) InjectedCount(scope InjectionScope) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.injected[scope])
}

func (r *RuleRegistry) normalizeCandidatePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	if filepath.IsAbs(trimmed) && r.repoRoot != "" {
		if rel, err := filepath.Rel(r.repoRoot, trimmed); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			trimmed = rel
		}
	}
	trimmed = filepath.ToSlash(trimmed)
	trimmed = strings.TrimPrefix(trimmed, "./")
	return trimmed
}

func ruleMatchesPath(patterns []string, relPath string) bool {
	for _, pat := range patterns {
		if MatchGlob(pat, relPath) {
			return true
		}
	}
	return false
}

// MatchGlob evaluates glob patterns supporting "**" recursive directory wildcards,
// "*", "?", and "[...]" character classes against POSIX-normalized relative paths.
func MatchGlob(pattern, target string) bool {
	pat := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pattern)), "./")
	tgt := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(target)), "./")
	if pat == "" || tgt == "" {
		return false
	}
	if pat == "**" || pat == "*" {
		return true
	}
	// If pattern has no slash (e.g. "*.go" or "Makefile"), match either full path or basename.
	if !strings.Contains(pat, "/") {
		if ok, _ := path.Match(pat, tgt); ok {
			return true
		}
		if ok, _ := path.Match(pat, path.Base(tgt)); ok {
			return true
		}
		return false
	}
	patSegs := splitCleanSegments(pat)
	tgtSegs := splitCleanSegments(tgt)
	return matchSegments(patSegs, tgtSegs)
}

func splitCleanSegments(p string) []string {
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s == "" || s == "." {
			continue
		}
		out = append(out, s)
	}
	return out
}

func matchSegments(pat, tgt []string) bool {
	// Iterative DP matching for O(len(pat)*len(tgt)) worst-case time (zero ReDoS/backtracking blowup).
	m, n := len(pat), len(tgt)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[0][0] = true
	for i := 1; i <= m; i++ {
		if pat[i-1] == "**" {
			dp[i][0] = dp[i-1][0]
		}
	}
	for i := 1; i <= m; i++ {
		for j := 1; j <= n; j++ {
			if pat[i-1] == "**" {
				// "**" matches 0 segments (dp[i-1][j]) or 1+ segments (dp[i][j-1]).
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if ok, _ := path.Match(pat[i-1], tgt[j-1]); ok {
				dp[i][j] = dp[i-1][j-1]
			}
		}
	}
	return dp[m][n]
}

// splitYAMLFrontmatter splits a Markdown file with leading "---\n...\n---" frontmatter
// into (frontmatterYAML, bodyMarkdown, hasFrontmatter).
func splitYAMLFrontmatter(content string) (string, string, bool) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(normalized, "---\n") && normalized != "---" {
		return "", content, false
	}
	rest := normalized[len("---\n"):]
	lines := strings.Split(rest, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "---" || trimmed == "..." {
			fm := strings.Join(lines[:i], "\n")
			body := strings.Join(lines[i+1:], "\n")
			return fm, body, true
		}
	}
	return "", content, false
}
