package local

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

const (
	dirPerm  = 0o700
	filePerm = 0o600
)

var (
	reValidTopicName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*\.md$`)
	scopeMuRegistry  sync.Map // map[string]*sync.Mutex keyed by cleaned dir path
)

func getProcessScopeMutex(dir string) *sync.Mutex {
	cleaned := filepath.Clean(dir)
	if v, ok := scopeMuRegistry.Load(cleaned); ok {
		return v.(*sync.Mutex)
	}
	mu := &sync.Mutex{}
	actual, _ := scopeMuRegistry.LoadOrStore(cleaned, mu)
	return actual.(*sync.Mutex)
}

// CanonicalRepoRoot resolves repoRoot to a canonical absolute path, walking up to
// the enclosing Git repository root (directory containing .git) when present.
func CanonicalRepoRoot(repoRoot string) (string, error) {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" {
		return "", nil
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve abs repo root: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	// Walk upward to locate the enclosing git root if one exists.
	cur := abs
	for {
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return filepath.Clean(cur), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return filepath.Clean(abs), nil
}

// ProjectHash computes the deterministic 16-char lowercase hex SHA-256 prefix of
// the canonicalized repository root path.
func ProjectHash(repoRoot string) (string, error) {
	canon, err := CanonicalRepoRoot(repoRoot)
	if err != nil {
		return "", err
	}
	if canon == "" {
		return "", fmt.Errorf("%w: empty repo root", spi.ErrInvalidArgument)
	}
	sum := sha256.Sum256([]byte(canon))
	return hex.EncodeToString(sum[:8]), nil
}

func resolveConfigHome(configured string) (string, error) {
	if strings.TrimSpace(configured) != "" {
		return filepath.Abs(strings.TrimSpace(configured))
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "gag"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "gag"), nil
}

// isRepoGitignored verifies that <repoRoot>/.gitignore covers .gag/memory/.
func isRepoGitignored(repoRoot string) bool {
	data, err := os.ReadFile(filepath.Join(repoRoot, ".gitignore"))
	if err != nil {
		return false
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		norm := strings.TrimPrefix(line, "/")
		norm = strings.TrimSuffix(norm, "/")
		switch norm {
		case ".gag", ".gag/*", ".gag/memory", ".gag/memory/*", ".gag/**":
			return true
		}
	}
	return false
}

// ValidCategory reports whether cat is one of the 4 canonical memory categories.
func ValidCategory(cat Category) bool {
	switch cat {
	case CategoryUser, CategoryFeedback, CategoryProject, CategoryReference:
		return true
	default:
		return false
	}
}

// CategoryFromFilename infers a topic's Category from its standard filename prefix.
func CategoryFromFilename(name string) Category {
	switch {
	case strings.HasPrefix(name, "user_"):
		return CategoryUser
	case strings.HasPrefix(name, "feedback_"):
		return CategoryFeedback
	case strings.HasPrefix(name, "project_"):
		return CategoryProject
	case strings.HasPrefix(name, "reference_"):
		return CategoryReference
	default:
		return CategoryProject
	}
}

// NormalizeAndValidateTopicName validates a topic filename against traversal,
// disallowed characters, and reserved names, optionally normalizing category prefix
// and ".md" suffix when category is provided.
func NormalizeAndValidateTopicName(rawName string, category Category) (string, error) {
	name := strings.TrimSpace(rawName)
	if name == "" {
		return "", fmt.Errorf("%w: empty topic name", ErrSecurityBlocked)
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") || strings.ContainsRune(name, '\x00') {
		return "", fmt.Errorf("%w: path separator or traversal in %q", ErrSecurityBlocked, rawName)
	}
	if strings.HasPrefix(name, ".") {
		return "", fmt.Errorf("%w: hidden filename not permitted: %q", ErrSecurityBlocked, rawName)
	}
	if strings.EqualFold(name, IndexFileName) || strings.EqualFold(name, "memory") {
		return "", fmt.Errorf("%w: reserved index filename %q", ErrSecurityBlocked, rawName)
	}
	if !strings.HasSuffix(name, ".md") {
		name += ".md"
	}
	if category != "" {
		if !ValidCategory(category) {
			return "", fmt.Errorf("%w: unknown category %q", spi.ErrInvalidArgument, category)
		}
		prefix := string(category) + "_"
		if !strings.HasPrefix(name, prefix) {
			// Reject mismatched category prefixes explicitly so categories stay consistent.
			for _, other := range []Category{CategoryUser, CategoryFeedback, CategoryProject, CategoryReference} {
				if other != category && strings.HasPrefix(name, string(other)+"_") {
					return "", fmt.Errorf("%w: filename %q conflicts with category %q", spi.ErrInvalidArgument, rawName, category)
				}
			}
			name = prefix + name
		}
	}
	if !reValidTopicName.MatchString(name) {
		return "", fmt.Errorf("%w: filename %q must match [a-z0-9._-]+.md", ErrSecurityBlocked, rawName)
	}
	return name, nil
}

func ensureSecureDir(dir string) error {
	// Ensure parent directories exist, then harden every created segment under dir.
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("lstat %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %w: scope directory is a symlink", ErrSecurityBlocked, spi.ErrSymlinkEscape)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: scope path is not a directory", ErrSecurityBlocked)
	}
	if err := os.Chmod(dir, dirPerm); err != nil {
		return fmt.Errorf("chmod 0700 %s: %w", dir, err)
	}
	return nil
}

func checkNoSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %w: %s", ErrSecurityBlocked, spi.ErrSymlinkEscape, filepath.Base(path))
	}
	return nil
}

// withScopeLock acquires an in-process mutex paired with a POSIX flock on
// <dir>/.memory.lock to guarantee both goroutine race-safety and cross-process
// mutual exclusion.
func withScopeLock(dir string, exclusive bool, createDir bool, fn func() error) error {
	if createDir {
		if err := ensureSecureDir(dir); err != nil {
			return err
		}
	} else {
		info, err := os.Lstat(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fn()
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %w: scope directory is a symlink", ErrSecurityBlocked, spi.ErrSymlinkEscape)
		}
	}

	mu := getProcessScopeMutex(dir)
	mu.Lock()
	defer mu.Unlock()

	lockPath := filepath.Join(dir, LockFileName)
	if err := checkNoSymlink(lockPath); err != nil {
		return err
	}
	flags := os.O_RDWR | os.O_CREATE
	if !createDir && !exclusive {
		// On read-only paths when lock file doesn't exist yet, fall back cleanly
		// without creating files on disk if lock file is absent.
		if _, err := os.Lstat(lockPath); errors.Is(err, os.ErrNotExist) {
			return fn()
		}
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(lockPath, flags, filePerm)
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	defer f.Close()
	if flags&os.O_CREATE != 0 {
		_ = f.Chmod(filePerm)
	}

	if err := flockFile(f, exclusive); err != nil {
		return fmt.Errorf("flock %s: %w", lockPath, err)
	}
	defer func() {
		_ = unflockFile(f)
	}()

	return fn()
}

// atomicWriteFile writes data to a same-directory temp file with mode 0600,
// fsyncs it, and atomically renames it into targetPath.
func atomicWriteFile(targetPath string, data []byte) error {
	if err := checkNoSymlink(targetPath); err != nil {
		return err
	}
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".tmp-mem-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanedUp := false
	cleanup := func() {
		if !cleanedUp {
			cleanedUp = true
			_ = os.Remove(tmpPath)
		}
	}
	defer cleanup()

	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("atomic rename: %w", err)
	}
	cleanedUp = true
	syncDirBestEffort(dir)
	return nil
}

func syncDirBestEffort(dir string) {
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
}

// formatTopicFile serializes an Entry into deterministic YAML-frontmatter Markdown.
func formatTopicFile(e Entry) []byte {
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("title: ")
	b.WriteString(singleLine(e.Title))
	b.WriteByte('\n')
	b.WriteString("category: ")
	b.WriteString(string(e.Category))
	b.WriteByte('\n')
	b.WriteString("updated_at: ")
	b.WriteString(e.UpdatedAt.UTC().Format(time.RFC3339Nano))
	b.WriteByte('\n')
	b.WriteString("summary: ")
	b.WriteString(singleLine(e.Summary))
	b.WriteByte('\n')
	b.WriteString("---\n\n")
	b.WriteString(strings.TrimRight(e.Content, "\n"))
	b.WriteByte('\n')
	return []byte(b.String())
}

// parseTopicFile parses a topic file back into an Entry (gracefully handling files
// without frontmatter).
func parseTopicFile(scope Scope, name string, raw []byte, modTime time.Time) Entry {
	text := string(raw)
	e := Entry{
		Scope:     scope,
		Category:  CategoryFromFilename(name),
		Name:      name,
		UpdatedAt: modTime.UTC(),
		SizeBytes: len(raw),
		SourceTag: SourceTagLocal,
	}

	body := text
	if strings.HasPrefix(text, "---\n") {
		if end := strings.Index(text[4:], "\n---"); end >= 0 {
			header := text[4 : 4+end]
			rest := text[4+end+4:]
			body = strings.TrimPrefix(rest, "\n")
			body = strings.TrimPrefix(body, "\n")
			for _, line := range strings.Split(header, "\n") {
				k, v, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				switch k {
				case "title":
					e.Title = v
				case "category":
					if ValidCategory(Category(v)) {
						e.Category = Category(v)
					}
				case "updated_at":
					if ts, err := time.Parse(time.RFC3339Nano, v); err == nil {
						e.UpdatedAt = ts.UTC()
					} else if ts, err := time.Parse(time.RFC3339, v); err == nil {
						e.UpdatedAt = ts.UTC()
					}
				case "summary":
					e.Summary = v
				}
			}
		}
	}

	e.Content = strings.TrimRight(body, "\n")
	if e.Title == "" {
		e.Title = deriveTitle(name, e.Content)
	}
	if e.Summary == "" {
		e.Summary = deriveSummary(e.Content, e.Title)
	}
	return e
}

func deriveTitle(name, content string) string {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "# ") {
			return strings.TrimSpace(strings.TrimPrefix(t, "# "))
		}
	}
	return strings.TrimSuffix(name, ".md")
}

func deriveSummary(content, fallback string) string {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		return truncateUTF8(singleLine(t), 120)
	}
	return truncateUTF8(singleLine(fallback), 120)
}

func singleLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.TrimSpace(strings.Join(strings.Fields(s), " "))
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 3 {
		return s[:maxBytes]
	}
	limit := maxBytes - 3
	// Walk backward to valid UTF-8 rune boundary.
	for limit > 0 && (s[limit]&0xc0) == 0x80 {
		limit--
	}
	return s[:limit] + "..."
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	trimmed := strings.TrimSuffix(s, "\n")
	if trimmed == "" {
		return 1
	}
	return strings.Count(trimmed, "\n") + 1
}

// buildIndexContent renders entries (deterministically sorted by filename) into
// MEMORY.md strictly respecting maxLines (<= 200) and maxBytes (<= 4096).
func buildIndexContent(entries []Entry, maxLines, maxBytes int) (content string, lineCount int, truncated bool) {
	if maxLines <= 0 || maxLines > HardIndexMaxLines {
		maxLines = HardIndexMaxLines
	}
	if maxBytes <= 0 || maxBytes > HardIndexMaxBytes {
		maxBytes = HardIndexMaxBytes
	}

	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b Entry) int {
		return strings.Compare(a.Name, b.Name)
	})

	if len(sorted) == 0 {
		return "", 0, false
	}

	const overflowNotice = "<!-- truncated: run 'g memory prune' -->\n"

	var lines []string
	usedBytes := 0
	for i, e := range sorted {
		summary := singleLine(e.Summary)
		if summary == "" {
			summary = deriveSummary(e.Content, e.Title)
		}
		prefix := fmt.Sprintf("- %s | %s | %s: ", e.Name, e.Category, singleLine(e.Title))
		line := prefix + truncateUTF8(summary, 140) + "\n"

		remainingEntries := len(sorted) - i - 1
		reserveLines := 0
		reserveBytes := 0
		if remainingEntries > 0 {
			// Reserve space for overflow notice in case subsequent entries don't fit.
			reserveLines = 1
			reserveBytes = len(overflowNotice)
		}

		// Try shrinking summary if line is too long for remaining byte budget.
		availForLine := maxBytes - usedBytes - reserveBytes
		if len(line) > availForLine && availForLine > len(prefix)+8 {
			line = prefix + truncateUTF8(summary, availForLine-len(prefix)-1) + "\n"
		}

		if len(lines)+1+reserveLines > maxLines || usedBytes+len(line)+reserveBytes > maxBytes {
			// Check if this is the LAST entry and fits without notice.
			if remainingEntries == 0 && len(lines)+1 <= maxLines && usedBytes+len(line) <= maxBytes {
				lines = append(lines, line)
				usedBytes += len(line)
				continue
			}
			truncated = true
			if len(lines)+1 <= maxLines && usedBytes+len(overflowNotice) <= maxBytes {
				lines = append(lines, overflowNotice)
				usedBytes += len(overflowNotice)
			}
			break
		}

		lines = append(lines, line)
		usedBytes += len(line)
	}

	out := strings.Join(lines, "")
	return out, countLines(out), truncated
}

// enforceIndexCap enforces the hard maxLines/maxBytes cap when reading an
// existing (possibly hand-edited) MEMORY.md file from disk.
func enforceIndexCap(raw string, maxLines, maxBytes int) (content string, lineCount int, truncated bool, hint string) {
	if maxLines <= 0 || maxLines > HardIndexMaxLines {
		maxLines = HardIndexMaxLines
	}
	if maxBytes <= 0 || maxBytes > HardIndexMaxBytes {
		maxBytes = HardIndexMaxBytes
	}

	origLines := countLines(raw)
	if origLines <= maxLines && len(raw) <= maxBytes {
		return raw, origLines, false, ""
	}

	const marker = "<!-- truncated: run 'g memory prune' -->\n"
	hint = fmt.Sprintf("MEMORY.md exceeded cap (%d lines / %d bytes); run 'g memory prune'", origLines, len(raw))

	budgetLines := maxLines - 1
	budgetBytes := maxBytes - len(marker)
	if budgetLines < 0 {
		budgetLines = 0
	}
	if budgetBytes < 0 {
		// Degenerate tiny cap; truncate marker itself.
		out := truncateUTF8(raw, maxBytes)
		return out, countLines(out), true, hint
	}

	trimmed := strings.TrimSuffix(raw, "\n")
	rawLines := strings.Split(trimmed, "\n")

	var b strings.Builder
	linesKept := 0
	for _, ln := range rawLines {
		if linesKept >= budgetLines {
			break
		}
		seg := ln + "\n"
		if b.Len()+len(seg) > budgetBytes {
			// If nothing kept yet, take a UTF-8 prefix of the first line.
			if linesKept == 0 && budgetBytes > 4 {
				b.WriteString(truncateUTF8(ln, budgetBytes-1))
				b.WriteByte('\n')
				linesKept++
			}
			break
		}
		b.WriteString(seg)
		linesKept++
	}
	b.WriteString(marker)
	out := b.String()
	return out, countLines(out), true, hint
}

func readFileLimited(path string, maxBytes int) ([]byte, bool, error) {
	if err := checkNoSymlink(path); err != nil {
		return nil, false, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	if maxBytes <= 0 {
		data, err := io.ReadAll(f)
		return data, false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}
