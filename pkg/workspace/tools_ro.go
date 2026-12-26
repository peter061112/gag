package workspace

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/peter061112/gag/pkg/security/netguard"
)

// ReadFileParams configures read_file pagination.
type ReadFileParams struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line,omitempty"` // 1-based; defaults to 1
	Offset    int    `json:"offset,omitempty"`     // optional alias for StartLine
	Limit     int    `json:"limit,omitempty"`      // defaults to cfg.MaxReadLines (300)
}

// ReadFileResult contains numbered file contents, pagination metadata, and concurrency stamp.
type ReadFileResult struct {
	Path         string     `json:"path"`
	Content      string     `json:"content"`
	StartLine    int        `json:"start_line"`
	EndLine      int        `json:"end_line"`
	TotalLines   int        `json:"total_lines"`
	HasMore      bool       `json:"has_more"`
	NextOffset   int        `json:"next_offset,omitempty"`
	Stamp        FileStamp  `json:"stamp"`
	LineEnding   LineEnding `json:"line_ending"`
	Truncated    bool       `json:"truncated,omitempty"`
	OmittedBytes int        `json:"omitted_bytes,omitempty"`
}

// ReadFile reads a text file with 1-based line numbers, binary detection, sensitive
// denylist enforcement, redaction, head/tail truncation, and optimistic stamp recording.
func (w *Workspace) ReadFile(ctx context.Context, params ReadFileParams) (*ReadFileResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(params.Path) == "" {
		w.recordToolCall("read_file", "error")
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "path is required", nil)
	}
	tfs, rel, isSpill, err := w.resolveTargetFS(params.Path, false)
	if err != nil {
		w.recordToolCall("read_file", "blocked")
		return nil, err
	}
	if !isSpill {
		if err := w.checkSensitive(rel); err != nil {
			w.recordToolCall("read_file", "blocked")
			return nil, err
		}
	}

	info, err := tfs.Stat(rel)
	if err != nil {
		if errors.Is(err, ErrSecurityBlocked) {
			w.recordSecurityBlock("os_root_escape")
			w.recordToolCall("read_file", "blocked")
		} else {
			w.recordToolCall("read_file", "error")
		}
		return nil, err
	}
	if info.IsDir() {
		w.recordToolCall("read_file", "error")
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, rel, "path is a directory", nil)
	}

	raw, err := tfs.ReadFile(rel)
	if err != nil {
		if errors.Is(err, ErrSecurityBlocked) {
			w.recordSecurityBlock("os_root_escape")
			w.recordToolCall("read_file", "blocked")
		} else {
			w.recordToolCall("read_file", "error")
		}
		return nil, err
	}
	if IsBinary(raw) {
		w.recordToolCall("read_file", "skipped_binary")
		return nil, newCodeErr(CodeBinaryFileSkipped, ErrBinaryFileSkipped, rel, "binary file detected (NUL byte in first 8 KiB)", nil)
	}

	stamp := ComputeFileStamp(info, raw)
	if !isSpill {
		w.stamps.Record(rel, stamp)
	}
	le := DetectLineEnding(raw)

	lines := splitLinesPreserveCount(string(raw))
	totalLines := len(lines)

	startLine := params.StartLine
	if startLine <= 0 && params.Offset > 0 {
		startLine = params.Offset
	}
	if startLine <= 0 {
		startLine = 1
	}
	limit := params.Limit
	if limit <= 0 || limit > w.cfg.MaxReadLines {
		limit = w.cfg.MaxReadLines
	}

	var b strings.Builder
	endLine := 0
	if totalLines > 0 && startLine <= totalLines {
		endLine = startLine + limit - 1
		if endLine > totalLines {
			endLine = totalLines
		}
		for ln := startLine; ln <= endLine; ln++ {
			if ln > startLine {
				b.WriteByte('\n')
			}
			b.WriteString(strconv.Itoa(ln))
			b.WriteString(": ")
			b.WriteString(lines[ln-1])
		}
	}

	content, truncated, omitted := SanitizeAndTruncate(b.String(), w.cfg.MaxOutputBytes, w.redactor)
	hasMore := endLine > 0 && endLine < totalLines
	nextOffset := 0
	if hasMore {
		nextOffset = endLine + 1
	}

	w.recordToolCall("read_file", "ok")
	return &ReadFileResult{
		Path:         params.Path,
		Content:      content,
		StartLine:    startLine,
		EndLine:      endLine,
		TotalLines:   totalLines,
		HasMore:      hasMore,
		NextOffset:   nextOffset,
		Stamp:        stamp,
		LineEnding:   le,
		Truncated:    truncated,
		OmittedBytes: omitted,
	}, nil
}

func splitLinesPreserveCount(s string) []string {
	if s == "" {
		return nil
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	if strings.HasSuffix(norm, "\n") {
		norm = norm[:len(norm)-1]
	}
	return strings.Split(norm, "\n")
}

// FindParams configures find / glob / find_files directory tree traversal.
type FindParams struct {
	Path          string    `json:"path,omitempty"`
	Pattern       string    `json:"pattern,omitempty"`
	Extensions    []string  `json:"extensions,omitempty"`
	Type          string    `json:"type,omitempty"` // "file", "dir", "any" (default "file")
	MaxDepth      int       `json:"max_depth,omitempty"`
	ModifiedAfter time.Time `json:"modified_after,omitempty"`
	MaxResults    int       `json:"max_results,omitempty"`
}

// FindEntry represents a single matched file or directory.
type FindEntry struct {
	Path  string `json:"path"`
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size,omitempty"`
}

// FindResult holds lexicographically sorted find results and traversal warnings.
type FindResult struct {
	Entries   []FindEntry `json:"entries"`
	Truncated bool        `json:"truncated,omitempty"`
	Warnings  []string    `json:"warnings,omitempty"`
}

// Find walks the workspace respecting nested .gitignore/.gagignore, sensitive
// denylist, and symlink loop protection, returning lexicographically sorted matches.
func (w *Workspace) Find(ctx context.Context, params FindParams) (*FindResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	startPath := params.Path
	if startPath == "" {
		startPath = "."
	}
	tfs, relRoot, isSpill, err := w.resolveTargetFS(startPath, false)
	if err != nil {
		w.recordToolCall("find", "blocked")
		return nil, err
	}
	if !isSpill && relRoot != "." {
		if err := w.checkSensitive(relRoot); err != nil {
			w.recordToolCall("find", "blocked")
			return nil, err
		}
	}

	wantType := strings.ToLower(strings.TrimSpace(params.Type))
	if wantType == "" {
		wantType = "file"
	}
	extSet := make(map[string]struct{}, len(params.Extensions))
	for _, e := range params.Extensions {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		extSet[e] = struct{}{}
	}
	maxResults := params.MaxResults
	if maxResults <= 0 {
		maxResults = 1000
	}

	res := &FindResult{Entries: make([]FindEntry, 0)}
	visited := make(map[dirKey]struct{})
	if info, serr := tfs.Stat(relRoot); serr != nil {
		if errors.Is(serr, ErrSecurityBlocked) {
			w.recordSecurityBlock("os_root_escape")
			w.recordToolCall("find", "blocked")
		} else {
			w.recordToolCall("find", "error")
		}
		return nil, serr
	} else if k, ok := fileDirKey(info); ok {
		visited[k] = struct{}{}
	}

	baseIgnore := NewIgnoreMatcher()
	if !isSpill {
		loadAncestorIgnores(tfs, relRoot, baseIgnore)
	}

	err = w.walkDir(ctx, tfs, relRoot, isSpill, 0, params.MaxDepth, 0, baseIgnore, visited, func(entryRel string, isDir bool, info fs.FileInfo) bool {
		if len(res.Entries) >= maxResults {
			res.Truncated = true
			return false
		}
		if wantType == "file" && isDir {
			return true
		}
		if wantType == "dir" && !isDir {
			return true
		}
		if len(extSet) > 0 && !isDir {
			ext := strings.ToLower(path.Ext(entryRel))
			if _, ok := extSet[ext]; !ok {
				return true
			}
		}
		if !params.ModifiedAfter.IsZero() && info != nil && info.ModTime().Before(params.ModifiedAfter) {
			return true
		}
		if params.Pattern != "" && !MatchDoubleStarGlob(params.Pattern, entryRel) {
			return true
		}
		var sz int64
		if info != nil && !isDir {
			sz = info.Size()
		}
		res.Entries = append(res.Entries, FindEntry{
			Path:  entryRel,
			IsDir: isDir,
			Size:  sz,
		})
		return true
	}, &res.Warnings)
	if err != nil {
		w.recordToolCall("find", "error")
		return nil, err
	}

	slices.SortFunc(res.Entries, func(a, b FindEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	w.recordToolCall("find", "ok")
	return res, nil
}

// ListDir lists immediate non-ignored, non-sensitive entries of dirPath sorted lexicographically.
func (w *Workspace) ListDir(ctx context.Context, dirPath string) (*FindResult, error) {
	return w.Find(ctx, FindParams{
		Path:     dirPath,
		Type:     "any",
		MaxDepth: 1,
	})
}

func loadAncestorIgnores(tfs WorkspaceFS, relRoot string, matcher *IgnoreMatcher) {
	loadDirIgnoreFiles(tfs, ".", matcher)
	if relRoot == "." {
		return
	}
	cur := ""
	for _, seg := range strings.Split(relRoot, "/") {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		loadDirIgnoreFiles(tfs, cur, matcher)
	}
}

func loadDirIgnoreFiles(tfs WorkspaceFS, dirRel string, matcher *IgnoreMatcher) {
	for _, name := range []string{".gitignore", ".gagignore"} {
		ignorePath := name
		if dirRel != "." && dirRel != "" {
			ignorePath = dirRel + "/" + name
		}
		if data, err := tfs.ReadFile(ignorePath); err == nil {
			matcher.LoadFile(dirRel, data)
		}
	}
}

const maxSymlinkDepth = 8

func (w *Workspace) walkDir(
	ctx context.Context,
	tfs WorkspaceFS,
	dirRel string,
	isSpill bool,
	depth int,
	maxDepth int,
	symlinkDepth int,
	parentIgnore *IgnoreMatcher,
	ancestors map[dirKey]struct{},
	visit func(rel string, isDir bool, info fs.FileInfo) bool,
	warnings *[]string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	entries, err := tfs.ReadDir(dirRel)
	if err != nil {
		if errors.Is(err, ErrSecurityBlocked) {
			*warnings = append(*warnings, fmt.Sprintf("skipped blocked dir %s", dirRel))
			return nil
		}
		return err
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})

	dirIgnore := parentIgnore
	if !isSpill && depth > 0 {
		dirIgnore = parentIgnore.Clone()
		loadDirIgnoreFiles(tfs, dirRel, dirIgnore)
	}

	for _, de := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := de.Name()
		childRel := name
		if dirRel != "." {
			childRel = dirRel + "/" + name
		}
		if !isSpill {
			if blocked, _ := w.sensitive.IsBlocked(childRel); blocked {
				continue
			}
		}

		isSymlink := de.Type()&fs.ModeSymlink != 0
		isDir := de.IsDir()
		var info fs.FileInfo
		if isSymlink {
			if symlinkDepth >= maxSymlinkDepth {
				*warnings = append(*warnings, fmt.Sprintf("symlink depth limit reached at %s", childRel))
				continue
			}
			sinfo, serr := tfs.Stat(childRel)
			if serr != nil {
				// Escapes os.Root or dangling symlink: safely skip and warn.
				*warnings = append(*warnings, fmt.Sprintf("skipped unsafe or broken symlink %s", childRel))
				continue
			}
			info = sinfo
			isDir = sinfo.IsDir()
		} else {
			info, _ = de.Info()
		}

		if !isSpill && dirIgnore.Match(childRel, isDir) {
			continue
		}

		if !visit(childRel, isDir, info) {
			return nil
		}

		if isDir {
			if maxDepth > 0 && depth+1 >= maxDepth {
				continue
			}
			var pushedKey *dirKey
			if k, ok := fileDirKey(info); ok {
				if _, seen := ancestors[k]; seen {
					*warnings = append(*warnings, fmt.Sprintf("symlink loop detected and skipped at %s", childRel))
					continue
				}
				ancestors[k] = struct{}{}
				pushedKey = &k
			}
			nextSymDepth := symlinkDepth
			if isSymlink {
				nextSymDepth++
			}
			err := w.walkDir(ctx, tfs, childRel, isSpill, depth+1, maxDepth, nextSymDepth, dirIgnore, ancestors, visit, warnings)
			if pushedKey != nil {
				delete(ancestors, *pushedKey)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// GrepParams configures pure-Go smart-case regex/literal search (rg / grep).
type GrepParams struct {
	Query         string `json:"query"`
	Path          string `json:"path,omitempty"`
	Glob          string `json:"glob,omitempty"`
	CaseSensitive *bool  `json:"case_sensitive,omitempty"`
	Literal       bool   `json:"literal,omitempty"`
	ContextLines  int    `json:"context_lines,omitempty"` // clamped to [0, 3]
	FilesOnly     bool   `json:"files_only,omitempty"`
	MaxResults    int    `json:"max_results,omitempty"`
}

// GrepMatch represents a single line hit with optional context lines and source URL.
type GrepMatch struct {
	Path      string   `json:"path"`
	Line      int      `json:"line"`
	Text      string   `json:"text"`
	Before    []string `json:"before,omitempty"`
	After     []string `json:"after,omitempty"`
	SourceURL string   `json:"source_url,omitempty"`
}

// GrepResult contains structured matches, files-only list, and diagnostics metadata.
type GrepResult struct {
	Matches          []GrepMatch `json:"matches,omitempty"`
	Files            []string    `json:"files,omitempty"`
	RegexFallback    bool        `json:"regex_fallback,omitempty"`
	SkippedBinary    int         `json:"skipped_binary,omitempty"`
	SkippedLongLines int         `json:"skipped_long_lines,omitempty"`
	Truncated        bool        `json:"truncated,omitempty"`
	Warnings         []string    `json:"warnings,omitempty"`
}

// Grep executes pure-Go smart-case text/regex search over OS or virtual fs.FS backends.
func (w *Workspace) Grep(ctx context.Context, params GrepParams) (*GrepResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if params.Query == "" {
		w.recordToolCall("rg", "error")
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "query is required", nil)
	}

	startPath := params.Path
	if startPath == "" {
		startPath = "."
	}
	tfs, relRoot, isSpill, err := w.resolveTargetFS(startPath, false)
	if err != nil {
		w.recordToolCall("rg", "blocked")
		return nil, err
	}
	if !isSpill && relRoot != "." {
		if err := w.checkSensitive(relRoot); err != nil {
			w.recordToolCall("rg", "blocked")
			return nil, err
		}
	}

	// Smart-Case: case-insensitive when query has no uppercase runes unless overridden.
	caseSensitive := hasUpperRune(params.Query)
	if params.CaseSensitive != nil {
		caseSensitive = *params.CaseSensitive
	}

	re, regexFallback := compileSearchRegex(params.Query, caseSensitive, params.Literal)

	ctxLines := params.ContextLines
	if ctxLines < 0 {
		ctxLines = 0
	}
	if ctxLines > 3 {
		ctxLines = 3
	}
	maxResults := params.MaxResults
	if maxResults <= 0 {
		maxResults = 200
	}

	res := &GrepResult{
		RegexFallback: regexFallback,
	}

	info, err := tfs.Stat(relRoot)
	if err != nil {
		if errors.Is(err, ErrSecurityBlocked) {
			w.recordSecurityBlock("os_root_escape")
			w.recordToolCall("rg", "blocked")
		} else {
			w.recordToolCall("rg", "error")
		}
		return nil, err
	}

	var candidateFiles []string
	if !info.IsDir() {
		candidateFiles = []string{relRoot}
	} else {
		visited := make(map[dirKey]struct{})
		if k, ok := fileDirKey(info); ok {
			visited[k] = struct{}{}
		}
		baseIgnore := NewIgnoreMatcher()
		if !isSpill {
			loadAncestorIgnores(tfs, relRoot, baseIgnore)
		}
		err = w.walkDir(ctx, tfs, relRoot, isSpill, 0, 0, 0, baseIgnore, visited, func(entryRel string, isDir bool, _ fs.FileInfo) bool {
			if isDir {
				return true
			}
			if params.Glob != "" && !MatchDoubleStarGlob(params.Glob, entryRel) {
				return true
			}
			candidateFiles = append(candidateFiles, entryRel)
			return true
		}, &res.Warnings)
		if err != nil {
			w.recordToolCall("rg", "error")
			return nil, err
		}
		slices.Sort(candidateFiles)
	}

	seenFiles := make(map[string]struct{})
	for _, relFile := range candidateFiles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if (!params.FilesOnly && len(res.Matches) >= maxResults) || (params.FilesOnly && len(res.Files) >= maxResults) {
			res.Truncated = true
			break
		}
		fileMatches, binSkipped, longSkipped, ferr := w.searchSingleFile(tfs, relFile, re, ctxLines, maxResults-len(res.Matches), params.FilesOnly)
		if ferr != nil {
			continue
		}
		if binSkipped {
			res.SkippedBinary++
			continue
		}
		if longSkipped > 0 {
			res.SkippedLongLines += longSkipped
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped %d oversized line(s) > %d bytes in %s", longSkipped, w.cfg.MaxScanLineBytes, relFile))
		}
		if len(fileMatches) > 0 {
			if _, ok := seenFiles[relFile]; !ok {
				seenFiles[relFile] = struct{}{}
				res.Files = append(res.Files, relFile)
			}
			if !params.FilesOnly {
				res.Matches = append(res.Matches, fileMatches...)
			}
		}
	}

	w.recordToolCall("rg", "ok")
	return res, nil
}

func (w *Workspace) searchSingleFile(
	tfs WorkspaceFS,
	relFile string,
	re *regexp.Regexp,
	ctxLines int,
	remaining int,
	filesOnly bool,
) ([]GrepMatch, bool, int, error) {
	f, err := tfs.Open(relFile)
	if err != nil {
		return nil, false, 0, err
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 64*1024)
	probe, err := br.Peek(BinaryProbeBytes)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return nil, false, 0, err
	}
	if IsBinary(probe) {
		return nil, true, 0, nil
	}

	// Stream lines bounded by MaxScanLineBytes to prevent minified-file OOM/ReDoS.
	maxLine := w.cfg.MaxScanLineBytes
	var (
		lines       []string
		longSkipped int
		eof         bool
	)
	for !eof {
		lineBytes, skipped, isEOF, rerr := readBoundedLine(br, maxLine)
		if rerr != nil {
			return nil, false, longSkipped, rerr
		}
		eof = isEOF
		if skipped {
			longSkipped++
			lines = append(lines, "") // preserve accurate 1-based line numbers
			continue
		}
		if isEOF && len(lineBytes) == 0 {
			break
		}
		lineStr := strings.TrimSuffix(strings.TrimSuffix(string(lineBytes), "\n"), "\r")
		lines = append(lines, lineStr)
	}

	var matches []GrepMatch
	for idx, line := range lines {
		if line == "" {
			continue
		}
		if !re.MatchString(line) {
			continue
		}
		lineNo := idx + 1
		if filesOnly {
			return []GrepMatch{{Path: relFile, Line: lineNo}}, false, longSkipped, nil
		}
		redactedLine, _ := w.redactor.RedactString(line)
		m := GrepMatch{
			Path:      relFile,
			Line:      lineNo,
			Text:      redactedLine,
			SourceURL: formatSourceURL(w.cfg.SourceURLTemplate, relFile, lineNo),
		}
		if ctxLines > 0 {
			start := idx - ctxLines
			if start < 0 {
				start = 0
			}
			for j := start; j < idx; j++ {
				red, _ := w.redactor.RedactString(lines[j])
				m.Before = append(m.Before, red)
			}
			end := idx + ctxLines
			if end >= len(lines) {
				end = len(lines) - 1
			}
			for j := idx + 1; j <= end; j++ {
				red, _ := w.redactor.RedactString(lines[j])
				m.After = append(m.After, red)
			}
		}
		matches = append(matches, m)
		if remaining > 0 && len(matches) >= remaining {
			break
		}
	}
	return matches, false, longSkipped, nil
}

// readBoundedLine reads one line up to maxLine bytes. If a single line exceeds maxLine
// bytes, it discards the rest of that line until '\n' or EOF and returns skipped=true.
func readBoundedLine(br *bufio.Reader, maxLine int) ([]byte, bool, bool, error) {
	var buf []byte
	discarding := false
	for {
		frag, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !discarding {
				if len(buf)+len(frag) > maxLine {
					discarding = true
					buf = nil
				} else {
					buf = append(buf, frag...)
				}
			}
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, false, false, err
		}
		isEOF := errors.Is(err, io.EOF)
		if discarding {
			return nil, true, isEOF, nil
		}
		if len(buf)+len(frag) > maxLine {
			return nil, true, isEOF, nil
		}
		buf = append(buf, frag...)
		return buf, false, isEOF, nil
	}
}

func hasUpperRune(s string) bool {
	for _, r := range s {
		if unicode.IsUpper(r) {
			return true
		}
	}
	return false
}

func compileSearchRegex(query string, caseSensitive, literal bool) (*regexp.Regexp, bool) {
	prefix := ""
	if !caseSensitive {
		prefix = "(?i)"
	}
	if literal {
		return regexp.MustCompile(prefix + regexp.QuoteMeta(query)), false
	}
	re, err := regexp.Compile(prefix + query)
	if err != nil {
		// Auto-fallback invalid regex to literal match.
		return regexp.MustCompile(prefix + regexp.QuoteMeta(query)), true
	}
	return re, false
}

func formatSourceURL(tmpl, relPath string, line int) string {
	if strings.TrimSpace(tmpl) == "" {
		return ""
	}
	lineStr := strconv.Itoa(line)
	if strings.Contains(tmpl, "{{path}}") || strings.Contains(tmpl, "{{line}}") {
		out := strings.ReplaceAll(tmpl, "{{path}}", relPath)
		if strings.Contains(out, "{{line}}") {
			out = strings.ReplaceAll(out, "{{line}}", lineStr)
		} else {
			out += "#L" + lineStr
		}
		return out
	}
	return strings.TrimRight(tmpl, "/") + "/" + strings.TrimLeft(relPath, "/") + "#L" + lineStr
}

// SyncRepoParams configures sync_repo archive/snapshot loading with netguard SSRF validation.
type SyncRepoParams struct {
	URL            string `json:"url"`
	Ref            string `json:"ref,omitempty"`
	MaxArchiveSize int64  `json:"max_archive_size,omitempty"`
}

// SyncRepoResult describes the synced read-only snapshot loaded into the workspace.
type SyncRepoResult struct {
	URL       string `json:"url"`
	Ref       string `json:"ref,omitempty"`
	Backend   string `json:"backend"`
	FileCount int    `json:"file_count"`
}

// SyncRepo validates URL via pkg/security/netguard (blocking file://, loopback,
// link-local metadata 169.254.169.254, and unauthorized RFC1918 networks), fetches
// a tar.gz or zip archive purely in Go (zero external CLI binaries required), and
// mounts it as the active read-only VirtualFS snapshot.
func (w *Workspace) SyncRepo(ctx context.Context, params SyncRepoParams) (*SyncRepoResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(params.URL) == "" {
		w.recordToolCall("sync_repo", "error")
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "url is required", nil)
	}

	if err := w.netPolicy.ValidateURL(params.URL); err != nil {
		reason := "ssrf_blocked"
		var bErr *netguard.BlockedError
		if errors.As(err, &bErr) && bErr.Reason != "" {
			reason = "ssrf_" + bErr.Reason
		}
		w.recordSecurityBlock(reason)
		w.recordToolCall("sync_repo", "blocked")
		return nil, securityBlockedErr(reason, params.URL, "sync_repo URL blocked by netguard: "+err.Error(), err)
	}

	maxBytes := params.MaxArchiveSize
	if maxBytes <= 0 {
		maxBytes = 32 * 1024 * 1024
	}

	client := netguard.NewHTTPClient(w.netPolicy, 30*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, params.URL, nil)
	if err != nil {
		w.recordToolCall("sync_repo", "error")
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrSSRFBlocked) {
			reason := "ssrf_blocked"
			var bErr *netguard.BlockedError
			if errors.As(err, &bErr) && bErr.Reason != "" {
				reason = "ssrf_" + bErr.Reason
			}
			w.recordSecurityBlock(reason)
			w.recordToolCall("sync_repo", "blocked")
			return nil, securityBlockedErr(reason, params.URL, "sync_repo dial blocked by netguard: "+err.Error(), err)
		}
		w.recordToolCall("sync_repo", "error")
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		w.recordToolCall("sync_repo", "error")
		return nil, fmt.Errorf("sync_repo: unexpected HTTP status %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		w.recordToolCall("sync_repo", "error")
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		w.recordToolCall("sync_repo", "error")
		return nil, fmt.Errorf("sync_repo: archive exceeds limit of %d bytes", maxBytes)
	}

	var vfs *VirtualFS
	switch {
	case len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b:
		vfs, err = NewVirtualFSFromTarGz(bytes.NewReader(raw), maxBytes)
	case len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 0x03 && raw[3] == 0x04:
		vfs, err = NewVirtualFSFromZip(raw, maxBytes)
	default:
		w.recordToolCall("sync_repo", "error")
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, params.URL, "unsupported repository archive format (expected tar.gz or zip)", nil)
	}
	if err != nil {
		w.recordToolCall("sync_repo", "error")
		return nil, err
	}

	w.mu.Lock()
	oldFS := w.fs
	oldOwns := w.ownsFS
	w.fs = vfs
	w.ownsFS = false
	w.mu.Unlock()
	if oldOwns && oldFS != nil {
		_ = oldFS.Close()
	}

	// Count synced files cleanly via Find.
	found, err := w.Find(ctx, FindParams{Type: "file", MaxResults: 100000})
	count := 0
	if err == nil && found != nil {
		count = len(found.Entries)
	}
	w.recordToolCall("sync_repo", "ok")
	return &SyncRepoResult{
		URL:       params.URL,
		Ref:       params.Ref,
		Backend:   BackendVirtual,
		FileCount: count,
	}, nil
}

// osStatInfo helper retained for cross-platform safety checks.
var _ fs.FileInfo = (os.FileInfo)(nil)
