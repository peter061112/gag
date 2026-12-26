package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const defaultMaxWalkSteps = 10000

type devIno struct {
	dev uint64
	ino uint64
}

// safeBoundaryWalker walks directory trees within an allowed canonical root,
// rejecting symlink cycles (by device+inode and canonical path) and symlink targets
// escaping outside the allowed root boundary.
type safeBoundaryWalker struct {
	allowedRoot string
	maxSteps    int
	steps       int
	visitedDirs map[devIno]struct{}
	visitedPath map[string]struct{}
	diagnostics []Diagnostic
}

func newSafeBoundaryWalker(allowedRoot string) (*safeBoundaryWalker, error) {
	absRoot, err := filepath.Abs(allowedRoot)
	if err != nil {
		return nil, err
	}
	canonRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		// If root does not exist yet, fall back to cleaned absolute path.
		canonRoot = filepath.Clean(absRoot)
	}
	return &safeBoundaryWalker{
		allowedRoot: canonRoot,
		maxSteps:    defaultMaxWalkSteps,
		visitedDirs: make(map[devIno]struct{}),
		visitedPath: make(map[string]struct{}),
	}, nil
}

func isWithinRoot(canonicalRoot, canonicalTarget string) bool {
	rel, err := filepath.Rel(canonicalRoot, canonicalTarget)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// checkPath verifies whether candidate (file or directory) resolves within allowedRoot.
// Returns (canonicalPath, isDir, allowed).
func (w *safeBoundaryWalker) checkPath(candidate string) (string, bool, bool) {
	lfi, err := os.Lstat(candidate)
	if err != nil {
		return "", false, false
	}
	isSymlink := lfi.Mode()&os.ModeSymlink != 0

	canon, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		if isSymlink {
			w.diagnostics = append(w.diagnostics, Diagnostic{
				Kind:     DiagnosticSymlinkEscape,
				Severity: SeverityWarning,
				File:     candidate,
				Message:  fmt.Sprintf("broken or unresolvable symlink rejected: %v", err),
			})
		}
		return "", false, false
	}
	canon = filepath.Clean(canon)
	if !isWithinRoot(w.allowedRoot, canon) {
		w.diagnostics = append(w.diagnostics, Diagnostic{
			Kind:       DiagnosticSymlinkEscape,
			Severity:   SeverityWarning,
			File:       candidate,
			Message:    fmt.Sprintf("symlink target escapes allowed root %q", w.allowedRoot),
			Suggestion: "keep all instruction, rule, and skill targets inside the allowed root directory",
		})
		return "", false, false
	}

	fi, err := os.Stat(canon)
	if err != nil {
		return "", false, false
	}
	return canon, fi.IsDir(), true
}

// walkDir recursively visits directories under startDir in lexicographical order,
// invoking fn for every regular file whose canonical path stays inside allowedRoot.
func (w *safeBoundaryWalker) walkDir(startDir string, fn func(logicalPath, canonicalPath string) error) error {
	canon, isDir, ok := w.checkPath(startDir)
	if !ok || !isDir {
		return nil
	}
	return w.walkDirRecursive(startDir, canon, fn)
}

func (w *safeBoundaryWalker) walkDirRecursive(logicalDir, canonDir string, fn func(logicalPath, canonicalPath string) error) error {
	w.steps++
	if w.steps > w.maxSteps {
		w.diagnostics = append(w.diagnostics, Diagnostic{
			Kind:     DiagnosticSymlinkCycle,
			Severity: SeverityWarning,
			File:     logicalDir,
			Message:  fmt.Sprintf("directory traversal halted after %d steps", w.maxSteps),
		})
		return nil
	}

	if di, ok := statDevIno(canonDir); ok {
		if _, seen := w.visitedDirs[di]; seen {
			w.diagnostics = append(w.diagnostics, Diagnostic{
				Kind:     DiagnosticSymlinkCycle,
				Severity: SeverityWarning,
				File:     logicalDir,
				Message:  fmt.Sprintf("symlink cycle detected at %q; skipping", logicalDir),
			})
			return nil
		}
		w.visitedDirs[di] = struct{}{}
	} else if _, seen := w.visitedPath[canonDir]; seen {
		w.diagnostics = append(w.diagnostics, Diagnostic{
			Kind:     DiagnosticSymlinkCycle,
			Severity: SeverityWarning,
			File:     logicalDir,
			Message:  fmt.Sprintf("directory cycle detected at %q; skipping", logicalDir),
		})
		return nil
	} else {
		w.visitedPath[canonDir] = struct{}{}
	}

	entries, err := os.ReadDir(canonDir)
	if err != nil {
		return nil
	}
	// os.ReadDir already returns entries sorted by filename.
	for _, entry := range entries {
		childLogical := filepath.Join(logicalDir, entry.Name())
		childCanon, isDir, allowed := w.checkPath(childLogical)
		if !allowed {
			continue
		}
		if isDir {
			if err := w.walkDirRecursive(childLogical, childCanon, fn); err != nil {
				return err
			}
			continue
		}
		if err := fn(childLogical, childCanon); err != nil {
			return err
		}
	}
	return nil
}

// findGitRepoRoot walks upward from workDir looking for a .git directory or file.
// Returns ("", false) when workDir is not inside a Git repository.
func findGitRepoRoot(workDir string) (string, bool) {
	dir, err := filepath.Abs(workDir)
	if err != nil {
		return "", false
	}
	for {
		gitPath := filepath.Join(dir, ".git")
		if _, err := os.Lstat(gitPath); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}
