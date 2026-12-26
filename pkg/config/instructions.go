package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const truncationMarkerPrefix = "\n...[TRUNCATED: instructions exceeded "
const truncationMarkerSuffix = " bytes cap]"

// InstructionOptions controls project instruction cascade discovery.
type InstructionOptions struct {
	WorkDir        string
	RepoRoot       string
	CompatClaudeMD *bool // defaults to true
	MaxBytes       int   // defaults to DefaultMaxInstructionsBytes (32 KiB)
}

// InstructionFile records a single discovered instruction file in cascade order.
type InstructionFile struct {
	Path      string `json:"path"`
	RelPath   string `json:"rel_path"`
	FileName  string `json:"file_name"`
	ByteCount int    `json:"byte_count"`
}

// InstructionBundle holds the merged top-down project instructions for Zone 2.
type InstructionBundle struct {
	RepoRoot    string            `json:"repo_root"`
	WorkDir     string            `json:"work_dir"`
	Files       []InstructionFile `json:"files,omitempty"`
	Content     string            `json:"content"`
	TotalBytes  int               `json:"total_bytes"`
	MaxBytes    int               `json:"max_bytes"`
	Truncated   bool              `json:"truncated"`
	Diagnostics []Diagnostic      `json:"diagnostics,omitempty"`
}

// DiscoverInstructions scans top-down from the Git repository root to WorkDir,
// applying per-directory precedence AGENTS.override.md > AGENTS.md > CLAUDE.md,
// enforcing symlink cycle & root-escape guards and the 32 KiB hard byte cap.
func DiscoverInstructions(opts InstructionOptions) (*InstructionBundle, error) {
	workDir := opts.WorkDir
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("resolve workdir: %w", err)
		}
	}
	absWork, err := filepath.Abs(workDir)
	if err != nil {
		return nil, fmt.Errorf("abs workdir: %w", err)
	}
	if canonWork, err := filepath.EvalSymlinks(absWork); err == nil {
		absWork = canonWork
	}

	repoRoot := opts.RepoRoot
	if repoRoot == "" {
		if found, ok := findGitRepoRoot(absWork); ok {
			repoRoot = found
		} else {
			repoRoot = absWork
		}
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("abs repo root: %w", err)
	}
	if canonRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = canonRoot
	}

	compatClaude := true
	if opts.CompatClaudeMD != nil {
		compatClaude = *opts.CompatClaudeMD
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInstructionsBytes
	}

	walker, err := newSafeBoundaryWalker(absRoot)
	if err != nil {
		return nil, err
	}

	dirs := cascadeDirs(absRoot, absWork)
	candidates := []string{"AGENTS.override.md", "AGENTS.md"}
	if compatClaude {
		candidates = append(candidates, "CLAUDE.md")
	}

	bundle := &InstructionBundle{
		RepoRoot: absRoot,
		WorkDir:  absWork,
		MaxBytes: maxBytes,
	}

	var sections []string
	seenFiles := make(map[string]struct{})

	for _, dir := range dirs {
		// Verify directory stays inside allowed root and track cycles.
		canonDir, isDir, ok := walker.checkPath(dir)
		if !ok || !isDir {
			continue
		}
		if di, ok := statDevIno(canonDir); ok {
			if _, seen := walker.visitedDirs[di]; seen {
				walker.diagnostics = append(walker.diagnostics, Diagnostic{
					Kind:     DiagnosticSymlinkCycle,
					Severity: SeverityWarning,
					File:     dir,
					Message:  "symlink directory cycle skipped during instruction discovery",
				})
				continue
			}
			walker.visitedDirs[di] = struct{}{}
		}

		for _, name := range candidates {
			candPath := filepath.Join(dir, name)
			if _, err := os.Lstat(candPath); err != nil {
				continue
			}
			canonFile, fIsDir, allowed := walker.checkPath(candPath)
			if !allowed || fIsDir {
				// Escaping symlink was rejected and diagnosed; do not read it.
				continue
			}
			if _, dup := seenFiles[canonFile]; dup {
				break
			}
			raw, err := os.ReadFile(canonFile)
			if err != nil {
				continue
			}
			seenFiles[canonFile] = struct{}{}

			rel, err := filepath.Rel(absRoot, canonFile)
			if err != nil {
				rel = name
			}
			rel = filepath.ToSlash(rel)

			text := strings.TrimSpace(string(raw))
			bundle.Files = append(bundle.Files, InstructionFile{
				Path:      canonFile,
				RelPath:   rel,
				FileName:  name,
				ByteCount: len(raw),
			})
			if text != "" {
				sections = append(sections, fmt.Sprintf("<!-- source: %s -->\n%s", rel, text))
			}
			// Only the highest-priority valid file in each directory is selected.
			break
		}
	}

	merged := strings.Join(sections, "\n\n")
	bundle.TotalBytes = len(merged)

	if len(merged) > maxBytes {
		marker := fmt.Sprintf("%s%d%s", truncationMarkerPrefix, maxBytes, truncationMarkerSuffix)
		budget := maxBytes - len(marker)
		if budget < 0 {
			bundle.Content = truncateUTF8Bytes(marker, maxBytes)
		} else {
			bundle.Content = truncateUTF8Bytes(merged, budget) + marker
		}
		bundle.Truncated = true
		walker.diagnostics = append(walker.diagnostics, Diagnostic{
			Kind:       DiagnosticTruncated,
			Severity:   SeverityWarning,
			Message:    fmt.Sprintf("cascaded instructions (%d bytes) exceeded %d-byte cap and were deterministically truncated", len(merged), maxBytes),
			Suggestion: "move path-specific guidance to .agents/rules/*.md or on-demand .agents/skills/*",
		})
	} else {
		bundle.Content = merged
	}

	bundle.Diagnostics = walker.diagnostics
	return bundle, nil
}

// cascadeDirs builds the ordered list of directories from repoRoot down to workDir.
// If workDir is outside repoRoot, returns only [workDir].
func cascadeDirs(repoRoot, workDir string) []string {
	rel, err := filepath.Rel(repoRoot, workDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return []string{workDir}
	}
	dirs := []string{repoRoot}
	if rel == "." {
		return dirs
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := repoRoot
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		cur = filepath.Join(cur, p)
		dirs = append(dirs, cur)
	}
	return dirs
}

// truncateUTF8Bytes returns the longest prefix of s whose byte length is <= maxBytes
// without splitting a multi-byte UTF-8 rune.
func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
