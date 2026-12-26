package ingest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Default limits for @-reference resolution (FUN-135 §2.4).
const (
	DefaultAtRefMaxTurnBytes = 64 * 1024 // 64 KiB single-turn Zone-4 budget
	DefaultAtRefFuzzyLimit   = 20
	DefaultAtRefMaxFileBytes = 512 * 1024
	DefaultAtRefMaxDirItems  = 500
	DefaultAtRefSymbolHits   = 20
)

// AtRefKind classifies the 5 supported @-reference categories.
type AtRefKind string

const (
	AtRefFile   AtRefKind = "file"
	AtRefDir    AtRefKind = "dir"
	AtRefGit    AtRefKind = "git"
	AtRefURL    AtRefKind = "url"
	AtRefSymbol AtRefKind = "symbol"
)

// AtRef represents a parsed @ context reference token.
type AtRef struct {
	Raw       string    `json:"raw"`
	Kind      AtRefKind `json:"kind"`
	Target    string    `json:"target"`
	StartLine int       `json:"start_line,omitempty"` // 1-based inclusive
	EndLine   int       `json:"end_line,omitempty"`   // 1-based inclusive
	GitMode   string    `json:"git_mode,omitempty"`   // "diff", "staged", "commit"
	GitSHA    string    `json:"git_sha,omitempty"`
}

// ResolvedAtRef holds the resolved Zone-4 payload for a single @-reference.
type ResolvedAtRef struct {
	Ref       AtRef  `json:"ref"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated,omitempty"`
	Zone      int    `json:"zone"` // always 4
}

// AtRefBatchResult holds all resolved @-references for a single turn under MaxTurnBytes.
type AtRefBatchResult struct {
	Zone       int             `json:"zone"` // strictly 4 (never touches Zones 1-3)
	Items      []ResolvedAtRef `json:"items"`
	Zone4Block string          `json:"zone4_block"`
	TotalBytes int             `json:"total_bytes"`
	Truncated  bool            `json:"truncated,omitempty"`
	SpillPath  string          `json:"spill_path,omitempty"`
}

var (
	reLineHashRange = regexp.MustCompile(`^(.*)#L(\d+)(?:-L?(\d+))?$`)
	reLineColon     = regexp.MustCompile(`^(.*):(\d+)(?:-(\d+))?$`)
	reValidGitSHA   = regexp.MustCompile(`^[0-9a-fA-F]{4,40}$`)
	reValidSymbol   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)
)

// ParseAtRef parses all 5 @-reference categories (both explicit prefixed forms
// like @file:<path>:10-20, @dir:<path>, @git:diff|staged|commit:<sha>,
// @url:<https://...>, @symbol:<name> and concise shorthand forms like
// @path/to/file#L10-L50 and @dir/).
func ParseAtRef(raw string) (AtRef, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "@") || len(trimmed) < 2 {
		return AtRef{}, fmt.Errorf("%w: must start with '@': %q", ErrInvalidAtRef, raw)
	}
	body := trimmed[1:]

	switch {
	case strings.HasPrefix(body, "url:"):
		target := strings.TrimSpace(strings.TrimPrefix(body, "url:"))
		if target == "" {
			return AtRef{}, fmt.Errorf("%w: empty @url target", ErrInvalidAtRef)
		}
		return AtRef{Raw: trimmed, Kind: AtRefURL, Target: target}, nil

	case strings.HasPrefix(body, "git:"):
		rest := strings.TrimSpace(strings.TrimPrefix(body, "git:"))
		switch {
		case rest == "diff":
			return AtRef{Raw: trimmed, Kind: AtRefGit, Target: "diff", GitMode: "diff"}, nil
		case rest == "staged":
			return AtRef{Raw: trimmed, Kind: AtRefGit, Target: "staged", GitMode: "staged"}, nil
		case strings.HasPrefix(rest, "commit:"):
			sha := strings.TrimSpace(strings.TrimPrefix(rest, "commit:"))
			if !reValidGitSHA.MatchString(sha) {
				return AtRef{}, fmt.Errorf("%w: invalid git commit sha %q", ErrSecurityBlocked, sha)
			}
			return AtRef{Raw: trimmed, Kind: AtRefGit, Target: sha, GitMode: "commit", GitSHA: sha}, nil
		default:
			return AtRef{}, fmt.Errorf("%w: unsupported @git mode %q", ErrInvalidAtRef, rest)
		}

	case strings.HasPrefix(body, "symbol:"):
		sym := strings.TrimSpace(strings.TrimPrefix(body, "symbol:"))
		if !reValidSymbol.MatchString(sym) {
			return AtRef{}, fmt.Errorf("%w: invalid symbol identifier %q", ErrInvalidAtRef, sym)
		}
		return AtRef{Raw: trimmed, Kind: AtRefSymbol, Target: sym}, nil

	case strings.HasPrefix(body, "dir:"):
		target := strings.TrimSpace(strings.TrimPrefix(body, "dir:"))
		if target == "" {
			target = "."
		}
		return AtRef{Raw: trimmed, Kind: AtRefDir, Target: target}, nil

	case strings.HasPrefix(body, "file:"):
		spec := strings.TrimSpace(strings.TrimPrefix(body, "file:"))
		return parseFileAtRef(trimmed, spec)

	default:
		if strings.HasSuffix(body, "/") {
			target := strings.TrimSuffix(body, "/")
			if target == "" {
				target = "."
			}
			return AtRef{Raw: trimmed, Kind: AtRefDir, Target: target}, nil
		}
		return parseFileAtRef(trimmed, body)
	}
}

func parseFileAtRef(raw, spec string) (AtRef, error) {
	if spec == "" {
		return AtRef{}, fmt.Errorf("%w: empty file path", ErrInvalidAtRef)
	}
	target := spec
	startLine := 0
	endLine := 0

	if m := reLineHashRange.FindStringSubmatch(spec); m != nil {
		target = m[1]
		s, err1 := strconv.Atoi(m[2])
		if err1 != nil || s <= 0 {
			return AtRef{}, fmt.Errorf("%w: invalid line number in %q", ErrInvalidAtRef, raw)
		}
		startLine = s
		if m[3] != "" {
			e, err2 := strconv.Atoi(m[3])
			if err2 != nil || e < s {
				return AtRef{}, fmt.Errorf("%w: invalid line range in %q", ErrInvalidAtRef, raw)
			}
			endLine = e
		} else {
			endLine = s
		}
	} else if m := reLineColon.FindStringSubmatch(spec); m != nil {
		target = m[1]
		s, err1 := strconv.Atoi(m[2])
		if err1 != nil || s <= 0 {
			return AtRef{}, fmt.Errorf("%w: invalid line number in %q", ErrInvalidAtRef, raw)
		}
		startLine = s
		if m[3] != "" {
			e, err2 := strconv.Atoi(m[3])
			if err2 != nil || e < s {
				return AtRef{}, fmt.Errorf("%w: invalid line range in %q", ErrInvalidAtRef, raw)
			}
			endLine = e
		} else {
			endLine = s
		}
	}

	if target == "" {
		return AtRef{}, fmt.Errorf("%w: empty file path in %q", ErrInvalidAtRef, raw)
	}
	return AtRef{
		Raw:       raw,
		Kind:      AtRefFile,
		Target:    target,
		StartLine: startLine,
		EndLine:   endLine,
	}, nil
}

// IsSensitivePath returns true for sensitive credential, key, environment, or
// VCS config files that MUST NEVER be exposed via @-references or fuzzy index.
func IsSensitivePath(p string) bool {
	norm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(p)))
	norm = strings.TrimPrefix(norm, "./")
	if norm == "" {
		return false
	}
	base := path.Base(norm)

	// .env, .env.*, *.env
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return true
	}
	// Private keys & certificates.
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	// SSH keys and directories.
	switch base {
	case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "authorized_keys", "known_hosts",
		".netrc", ".npmrc", ".pypirc", "credentials.json", "secrets.yaml", "secrets.yml":
		return true
	}
	if strings.Contains(norm, "kubeconfig") || strings.HasSuffix(norm, ".kube/config") {
		return true
	}
	if norm == ".git/config" || norm == ".git/credentials" || strings.HasSuffix(norm, "/.git/config") || strings.HasSuffix(norm, "/.git/credentials") {
		return true
	}
	parts := strings.Split(norm, "/")
	for _, seg := range parts {
		if seg == ".ssh" || seg == ".aws" || seg == ".gnupg" {
			return true
		}
	}
	return false
}

// validateWorkspaceRelPath rejects traversal, home paths, absolute paths, NULs,
// and sensitive files before opening anything inside workspaceRoot.
func validateWorkspaceRelPath(target string) (string, error) {
	if target == "" {
		return "", fmt.Errorf("%w: empty path", ErrSecurityBlocked)
	}
	if strings.ContainsRune(target, '\x00') {
		return "", fmt.Errorf("%w: NUL byte in path", ErrSecurityBlocked)
	}
	if strings.HasPrefix(target, "~") || strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) {
		return "", fmt.Errorf("%w: absolute or home path denied: %q", ErrSecurityBlocked, target)
	}
	if filepath.IsAbs(target) {
		return "", fmt.Errorf("%w: absolute path denied: %q", ErrSecurityBlocked, target)
	}

	slashed := filepath.ToSlash(target)
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal denied: %q", ErrSecurityBlocked, target)
		}
	}

	cleaned := path.Clean(slashed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: path escapes workspace root: %q", ErrSecurityBlocked, target)
	}
	if IsSensitivePath(cleaned) {
		return "", fmt.Errorf("%w: sensitive file blocked: %q", ErrSecurityBlocked, target)
	}
	return cleaned, nil
}

// AtRefConfig configures AtRefResolver.
type AtRefConfig struct {
	WorkspaceRoot string
	MaxTurnBytes  int
	MaxFileBytes  int
	SpillDir      string
	Fetcher       *WebFetcher
	Index         *FuzzyIndex
	Metrics       *Metrics
}

// AtRefResolver resolves 5 categories of @ context references within strict
// os.Root workspace boundaries, sensitive file blacklists, and Zone-4 budgets.
type AtRefResolver struct {
	workspaceRoot string
	canonicalRoot string
	maxTurnBytes  int
	maxFileBytes  int
	spillDir      string
	fetcher       *WebFetcher
	index         *FuzzyIndex
	metrics       *Metrics
	spillSeq      atomic.Uint64
}

// NewAtRefResolver creates an AtRefResolver rooted at cfg.WorkspaceRoot.
func NewAtRefResolver(cfg AtRefConfig) (*AtRefResolver, error) {
	if strings.TrimSpace(cfg.WorkspaceRoot) == "" {
		return nil, fmt.Errorf("%w: workspace root is required", ErrInvalidAtRef)
	}
	absRoot, err := filepath.Abs(cfg.WorkspaceRoot)
	if err != nil {
		return nil, err
	}
	canon := absRoot
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		canon = resolved
	}
	maxTurn := cfg.MaxTurnBytes
	if maxTurn <= 0 {
		maxTurn = DefaultAtRefMaxTurnBytes
	}
	maxFile := cfg.MaxFileBytes
	if maxFile <= 0 {
		maxFile = DefaultAtRefMaxFileBytes
	}
	fetcher := cfg.Fetcher
	if fetcher == nil {
		fetcher = NewWebFetcher(WebFetchConfig{Metrics: cfg.Metrics})
	}
	spillDir := strings.TrimSpace(cfg.SpillDir)
	if spillDir == "" {
		spillDir = filepath.Join(os.TempDir(), "gag-atref-spill")
	}

	return &AtRefResolver{
		workspaceRoot: absRoot,
		canonicalRoot: canon,
		maxTurnBytes:  maxTurn,
		maxFileBytes:  maxFile,
		spillDir:      spillDir,
		fetcher:       fetcher,
		index:         cfg.Index,
		metrics:       cfg.Metrics,
	}, nil
}

// Resolve parses and resolves a single @-reference strictly for Zone 4.
func (r *AtRefResolver) Resolve(ctx context.Context, raw string) (ResolvedAtRef, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	defer func() {
		if r.metrics != nil && r.metrics.AtRefResolveDurationSeconds != nil {
			r.metrics.AtRefResolveDurationSeconds.Observe(time.Since(start).Seconds())
		}
	}()

	ref, err := ParseAtRef(raw)
	if err != nil {
		return ResolvedAtRef{}, err
	}

	var content string
	var truncated bool
	switch ref.Kind {
	case AtRefFile:
		content, truncated, err = r.resolveFile(ref)
	case AtRefDir:
		content, truncated, err = r.resolveDir(ref)
	case AtRefGit:
		content, err = r.resolveGit(ctx, ref)
	case AtRefURL:
		res, fetchErr := r.fetcher.Fetch(ctx, ref.Target)
		if fetchErr != nil {
			return ResolvedAtRef{}, fetchErr
		}
		content = res.FencedContent
		truncated = res.Truncated || res.Spilled
	case AtRefSymbol:
		content, err = r.resolveSymbol(ctx, ref)
	default:
		return ResolvedAtRef{}, ErrInvalidAtRef
	}
	if err != nil {
		return ResolvedAtRef{}, err
	}

	return ResolvedAtRef{
		Ref:       ref,
		Content:   content,
		Truncated: truncated,
		Zone:      4,
	}, nil
}

// ResolveBatch resolves multiple @-references within the single-turn MaxTurnBytes
// budget (default 64 KiB), deterministically truncating/spilling overflow and
// returning a Zone-4-only block that never modifies Zones 1-3.
func (r *AtRefResolver) ResolveBatch(ctx context.Context, raws []string) (AtRefBatchResult, error) {
	res := AtRefBatchResult{
		Zone:  4,
		Items: make([]ResolvedAtRef, 0, len(raws)),
	}
	var fullBuf strings.Builder
	for _, raw := range raws {
		item, err := r.Resolve(ctx, raw)
		if err != nil {
			return AtRefBatchResult{}, err
		}
		res.Items = append(res.Items, item)
		if fullBuf.Len() > 0 {
			fullBuf.WriteString("\n\n")
		}
		fullBuf.WriteString(fmt.Sprintf(`<at_ref raw="%s" kind="%s">`, item.Ref.Raw, item.Ref.Kind))
		fullBuf.WriteByte('\n')
		fullBuf.WriteString(item.Content)
		fullBuf.WriteString("\n</at_ref>")
	}

	fullText := fullBuf.String()
	if len(fullText) <= r.maxTurnBytes {
		res.Zone4Block = fullText
		res.TotalBytes = len(fullText)
		return res, nil
	}

	// Budget exceeded: spill full payload to disk and produce deterministic UTF-8 preview within budget.
	res.Truncated = true
	if spillPath, err := r.writeSpill(fullText); err == nil {
		res.SpillPath = spillPath
		res.Zone4Block = headTailUTF8Preview(fullText, r.maxTurnBytes, spillPath)
	} else {
		res.Zone4Block = utf8Prefix(fullText, r.maxTurnBytes)
	}
	res.TotalBytes = len(res.Zone4Block)
	return res, nil
}

func (r *AtRefResolver) writeSpill(content string) (string, error) {
	if err := os.MkdirAll(r.spillDir, 0o700); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(content))
	seq := r.spillSeq.Add(1)
	path := filepath.Join(r.spillDir, fmt.Sprintf("atref_%s_%d.txt", hex.EncodeToString(sum[:6]), seq))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func (r *AtRefResolver) resolveFile(ref AtRef) (string, bool, error) {
	rel, err := validateWorkspaceRelPath(ref.Target)
	if err != nil {
		return "", false, err
	}

	// Verify symlink target does not point to a sensitive file or escape workspace.
	joined := filepath.Join(r.canonicalRoot, filepath.FromSlash(rel))
	if resolved, evalErr := filepath.EvalSymlinks(joined); evalErr == nil {
		relResolved, relErr := filepath.Rel(r.canonicalRoot, resolved)
		if relErr != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
			return "", false, fmt.Errorf("%w: symlink escapes workspace root: %q", ErrSecurityBlocked, ref.Target)
		}
		if IsSensitivePath(relResolved) {
			return "", false, fmt.Errorf("%w: symlink targets sensitive file: %q", ErrSecurityBlocked, ref.Target)
		}
	}

	root, err := os.OpenRoot(r.canonicalRoot)
	if err != nil {
		return "", false, err
	}
	defer root.Close()

	f, err := root.Open(rel)
	if err != nil {
		if isRootEscapeError(err) {
			return "", false, fmt.Errorf("%w: %v", ErrSecurityBlocked, err)
		}
		return "", false, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	if info.IsDir() {
		return "", false, fmt.Errorf("%w: %q is a directory (use @dir: or trailing /)", ErrInvalidAtRef, ref.Target)
	}

	raw, err := io.ReadAll(io.LimitReader(f, int64(r.maxFileBytes)+1))
	if err != nil {
		return "", false, err
	}
	truncated := false
	if len(raw) > r.maxFileBytes {
		raw = raw[:r.maxFileBytes]
		truncated = true
	}

	text := string(raw)
	if ref.StartLine > 0 {
		lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
		if ref.StartLine > len(lines) {
			return "", false, fmt.Errorf("%w: start line %d exceeds file length %d", ErrInvalidAtRef, ref.StartLine, len(lines))
		}
		endLine := ref.EndLine
		if endLine <= 0 || endLine > len(lines) {
			endLine = len(lines)
		}
		var b strings.Builder
		for ln := ref.StartLine; ln <= endLine; ln++ {
			b.WriteString(fmt.Sprintf("%d: %s\n", ln, lines[ln-1]))
		}
		return strings.TrimRight(b.String(), "\n"), truncated, nil
	}

	return text, truncated, nil
}

func isRootEscapeError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "escapes from parent") ||
		strings.Contains(msg, "path escapes") ||
		errors.Is(err, os.ErrPermission)
}

func (r *AtRefResolver) resolveDir(ref AtRef) (string, bool, error) {
	rel := "."
	if ref.Target != "" && ref.Target != "." {
		var err error
		rel, err = validateWorkspaceRelPath(ref.Target)
		if err != nil {
			return "", false, err
		}
	}

	// Validate containment using os.OpenRoot before listing.
	root, err := os.OpenRoot(r.canonicalRoot)
	if err != nil {
		return "", false, err
	}
	defer root.Close()
	if rel != "." {
		if _, statErr := root.Stat(rel); statErr != nil {
			if isRootEscapeError(statErr) {
				return "", false, fmt.Errorf("%w: %v", ErrSecurityBlocked, statErr)
			}
			return "", false, statErr
		}
	}

	targetDir := r.canonicalRoot
	if rel != "." {
		targetDir = filepath.Join(r.canonicalRoot, filepath.FromSlash(rel))
	}
	if resolved, evalErr := filepath.EvalSymlinks(targetDir); evalErr == nil {
		relResolved, relErr := filepath.Rel(r.canonicalRoot, resolved)
		if relErr != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
			return "", false, fmt.Errorf("%w: symlink directory escapes workspace", ErrSecurityBlocked)
		}
	}

	matcher := loadGitignoreMatcher(r.canonicalRoot)
	var entries []string
	truncated := false
	err = filepath.WalkDir(targetDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if p == targetDir {
			return nil
		}
		relFromRoot, relErr := filepath.Rel(r.canonicalRoot, p)
		if relErr != nil {
			return nil
		}
		slashRel := filepath.ToSlash(relFromRoot)
		if d.IsDir() {
			if d.Name() == ".git" || matcher.IsIgnored(slashRel, true) {
				return filepath.SkipDir
			}
		} else {
			if matcher.IsIgnored(slashRel, false) || IsSensitivePath(slashRel) {
				return nil
			}
		}
		if len(entries) >= DefaultAtRefMaxDirItems {
			truncated = true
			return fs.SkipAll
		}
		display := slashRel
		if d.IsDir() {
			display += "/"
		}
		entries = append(entries, display)
		return nil
	})
	if err != nil {
		return "", false, err
	}
	slices.Sort(entries)

	var b strings.Builder
	b.WriteString(fmt.Sprintf("directory: %s (%d entries)\n", rel, len(entries)))
	for _, e := range entries {
		b.WriteString(e)
		b.WriteByte('\n')
	}
	if truncated {
		b.WriteString("... (truncated)\n")
	}
	return strings.TrimSpace(b.String()), truncated, nil
}

func (r *AtRefResolver) resolveGit(ctx context.Context, ref AtRef) (string, error) {
	var args []string
	switch ref.GitMode {
	case "diff":
		args = []string{"-C", r.canonicalRoot, "diff"}
	case "staged":
		args = []string{"-C", r.canonicalRoot, "diff", "--cached"}
	case "commit":
		args = []string{"-C", r.canonicalRoot, "show", "--stat", "--patch", ref.GitSHA}
	default:
		return "", fmt.Errorf("%w: unknown git mode %q", ErrInvalidAtRef, ref.GitMode)
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s failed: %w (%s)", ref.GitMode, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimRight(string(out), "\n"), nil
}

func (r *AtRefResolver) resolveSymbol(ctx context.Context, ref AtRef) (string, error) {
	idx := r.index
	if idx == nil {
		var err error
		idx, err = NewFuzzyIndex(r.canonicalRoot)
		if err != nil {
			return "", err
		}
	}

	sym := ref.Target
	symPattern := regexp.MustCompile(`\b(?:func|type|const|var|class|def|interface|struct|fn|enum|trait|let)\b[^;\n]*\b` + regexp.QuoteMeta(sym) + `\b`)

	files := idx.Files()
	var hits []string
	for _, rel := range files {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if IsSensitivePath(rel) {
			continue
		}
		fullPath := filepath.Join(r.canonicalRoot, filepath.FromSlash(rel))
		f, err := os.Open(fullPath)
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(f, 256*1024))
		_ = f.Close()
		if err != nil || bytes.ContainsRune(raw[:min(len(raw), 4096)], 0) {
			continue
		}
		if !bytes.Contains(raw, []byte(sym)) {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for lineNo, line := range lines {
			if symPattern.MatchString(line) {
				hits = append(hits, fmt.Sprintf("%s:%d: %s", rel, lineNo+1, strings.TrimSpace(line)))
				if len(hits) >= DefaultAtRefSymbolHits {
					break
				}
			}
		}
		if len(hits) >= DefaultAtRefSymbolHits {
			break
		}
	}
	if len(hits) == 0 {
		return fmt.Sprintf("symbol %q: no definitions found in workspace", sym), nil
	}
	return strings.Join(hits, "\n"), nil
}

// --- .gitignore-Aware High-Speed FuzzyIndex (< 100ms p99 on 10,000 files) ---

type indexedFile struct {
	rel       string
	lower     string
	baseLower string
	baseStart int
	mask      uint64
}

// FuzzyMatch is a single scored fuzzy file completion candidate.
type FuzzyMatch struct {
	Path  string `json:"path"`
	Score int    `json:"score"`
}

// FuzzyIndex maintains a thread-safe, .gitignore-aware workspace file index
// accelerated with per-path 64-bit character bitmasks for sub-100ms p99 queries
// across 10,000+ files.
type FuzzyIndex struct {
	root string

	mu      sync.RWMutex
	entries []indexedFile
}

// NewFuzzyIndex builds a .gitignore-aware FuzzyIndex rooted at workspaceRoot.
func NewFuzzyIndex(workspaceRoot string) (*FuzzyIndex, error) {
	absRoot, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}
	idx := &FuzzyIndex{root: absRoot}
	if err := idx.Refresh(); err != nil {
		return nil, err
	}
	return idx, nil
}

// Refresh re-walks the workspace respecting .gitignore rules and sensitive file filters.
func (f *FuzzyIndex) Refresh() error {
	matcher := loadGitignoreMatcher(f.root)
	var entries []indexedFile

	err := filepath.WalkDir(f.root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if p == f.root {
			return nil
		}
		rel, relErr := filepath.Rel(f.root, p)
		if relErr != nil {
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == ".git" || matcher.IsIgnored(slashRel, true) {
				return filepath.SkipDir
			}
			// Load nested .gitignore if present.
			nestedIgnore := filepath.Join(p, ".gitignore")
			if _, statErr := os.Stat(nestedIgnore); statErr == nil {
				matcher.addFile(nestedIgnore, slashRel)
			}
			return nil
		}
		if matcher.IsIgnored(slashRel, false) || IsSensitivePath(slashRel) {
			return nil
		}

		lower := strings.ToLower(slashRel)
		baseStart := strings.LastIndexByte(lower, '/') + 1
		entries = append(entries, indexedFile{
			rel:       slashRel,
			lower:     lower,
			baseLower: lower[baseStart:],
			baseStart: baseStart,
			mask:      charBitmask(lower),
		})
		return nil
	})
	if err != nil {
		return err
	}

	slices.SortFunc(entries, func(a, b indexedFile) int {
		return strings.Compare(a.rel, b.rel)
	})

	f.mu.Lock()
	f.entries = entries
	f.mu.Unlock()
	return nil
}

// Len returns the number of indexed non-ignored workspace files.
func (f *FuzzyIndex) Len() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.entries)
}

// Files returns a snapshot of all indexed relative file paths.
func (f *FuzzyIndex) Files() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, len(f.entries))
	for i, e := range f.entries {
		out[i] = e.rel
	}
	return out
}

// Query performs fast fuzzy subsequence completion against indexed workspace files.
func (f *FuzzyIndex) Query(pattern string, limit int) []FuzzyMatch {
	if limit <= 0 {
		limit = DefaultAtRefFuzzyLimit
	}
	f.mu.RLock()
	entries := f.entries
	f.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(pattern))
	if q == "" {
		n := min(limit, len(entries))
		out := make([]FuzzyMatch, n)
		for i := 0; i < n; i++ {
			out[i] = FuzzyMatch{Path: entries[i].rel, Score: 1}
		}
		return out
	}

	qMask := charBitmask(q)
	matches := make([]FuzzyMatch, 0, min(limit*2, 128))
	for i := range entries {
		e := &entries[i]
		if (e.mask & qMask) != qMask {
			continue
		}
		score, ok := fuzzyScore(e, q)
		if !ok {
			continue
		}
		matches = append(matches, FuzzyMatch{Path: e.rel, Score: score})
	}

	slices.SortFunc(matches, func(a, b FuzzyMatch) int {
		if a.Score != b.Score {
			return b.Score - a.Score
		}
		if len(a.Path) != len(b.Path) {
			return len(a.Path) - len(b.Path)
		}
		return strings.Compare(a.Path, b.Path)
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	return matches
}

func charBitmask(lower string) uint64 {
	var m uint64
	for i := 0; i < len(lower); i++ {
		b := lower[i]
		switch {
		case b >= 'a' && b <= 'z':
			m |= 1 << uint(b-'a')
		case b >= '0' && b <= '9':
			m |= 1 << uint(26+b-'0')
		case b == '/':
			m |= 1 << 36
		case b == '.':
			m |= 1 << 37
		case b == '_':
			m |= 1 << 38
		case b == '-':
			m |= 1 << 39
		}
	}
	return m
}

func fuzzyScore(e *indexedFile, q string) (int, bool) {
	// Fast exact/substring boost on basename first.
	if idx := strings.Index(e.baseLower, q); idx >= 0 {
		score := 120 + len(q)*8 - idx*2 - len(e.rel)/8
		if idx == 0 {
			score += 40
		}
		if e.baseLower == q {
			score += 60
		}
		return score, true
	}

	// Subsequence match across full lower path.
	p := e.lower
	qi := 0
	score := 0
	consecutive := 0
	for pi := 0; pi < len(p) && qi < len(q); pi++ {
		if p[pi] == q[qi] {
			score += 10
			if consecutive > 0 {
				score += 8 * consecutive
			}
			if pi == 0 || p[pi-1] == '/' || p[pi-1] == '_' || p[pi-1] == '-' || p[pi-1] == '.' {
				score += 12
			}
			if pi >= e.baseStart {
				score += 6
			}
			consecutive++
			qi++
		} else {
			consecutive = 0
		}
	}
	if qi < len(q) {
		return 0, false
	}
	score -= len(p) / 4
	return score, true
}

// --- Pure-Go .gitignore Matcher ---

type gitignoreRule struct {
	baseDir  string // relative slash dir where .gitignore lives ("" for root)
	pattern  string
	negated  bool
	dirOnly  bool
	anchored bool
	hasSlash bool
}

type gitignoreMatcher struct {
	rules []gitignoreRule
}

func loadGitignoreMatcher(root string) *gitignoreMatcher {
	m := &gitignoreMatcher{}
	m.addFile(filepath.Join(root, ".gitignore"), "")
	return m
}

func (m *gitignoreMatcher) addFile(filePath, baseDir string) {
	f, err := os.Open(filePath)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		rule := gitignoreRule{baseDir: baseDir}
		pat := trimmed
		if strings.HasPrefix(pat, "!") {
			rule.negated = true
			pat = pat[1:]
		}
		if strings.HasSuffix(pat, "/") {
			rule.dirOnly = true
			pat = strings.TrimSuffix(pat, "/")
		}
		if strings.HasPrefix(pat, "/") {
			rule.anchored = true
			pat = strings.TrimPrefix(pat, "/")
		}
		if pat == "" {
			continue
		}
		rule.hasSlash = strings.Contains(pat, "/")
		rule.pattern = pat
		m.rules = append(m.rules, rule)
	}
}

func (m *gitignoreMatcher) IsIgnored(slashRel string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	ignored := false
	for _, r := range m.rules {
		if r.dirOnly && !isDir {
			// Check if any ancestor directory matched this dir-only rule.
			if !matchesAncestorDir(r, slashRel) {
				continue
			}
			ignored = !r.negated
			continue
		}
		if matchGitignoreRule(r, slashRel) {
			ignored = !r.negated
		}
	}
	return ignored
}

func matchesAncestorDir(r gitignoreRule, slashRel string) bool {
	dir := path.Dir(slashRel)
	for dir != "." && dir != "/" && dir != "" {
		if matchGitignoreRule(r, dir) {
			return true
		}
		next := path.Dir(dir)
		if next == dir {
			break
		}
		dir = next
	}
	return false
}

func matchGitignoreRule(r gitignoreRule, slashRel string) bool {
	target := slashRel
	if r.baseDir != "" {
		prefix := r.baseDir + "/"
		if !strings.HasPrefix(slashRel, prefix) {
			return false
		}
		target = strings.TrimPrefix(slashRel, prefix)
	}
	if r.anchored || r.hasSlash {
		return globMatch(r.pattern, target)
	}
	// Unanchored pattern without slash matches basename or any path segment.
	return globMatch(r.pattern, path.Base(target))
}

func globMatch(pattern, name string) bool {
	if !strings.Contains(pattern, "**") {
		ok, err := path.Match(pattern, name)
		return err == nil && ok
	}
	// Handle ** recursive glob segments cleanly.
	parts := strings.Split(pattern, "**")
	if len(parts) == 2 {
		left := strings.TrimSuffix(parts[0], "/")
		right := strings.TrimPrefix(parts[1], "/")
		if left != "" && !strings.HasPrefix(name, left+"/") && name != left {
			return false
		}
		if right == "" {
			return true
		}
		if ok, _ := path.Match(right, path.Base(name)); ok {
			return true
		}
		// Try matching suffix slices.
		segs := strings.Split(name, "/")
		for i := range segs {
			sub := strings.Join(segs[i:], "/")
			if ok, _ := path.Match(right, sub); ok {
				return true
			}
		}
		return false
	}
	return false
}
