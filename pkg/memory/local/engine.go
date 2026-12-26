package local

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// Engine is the zero-dependency dual-scope local persistent auto-memory engine.
type Engine struct {
	cfg            Config
	configHome     string
	canonicalRepo  string
	projectHash    string
	userDir        string
	projectDir     string
	redactor       *redactor.Redactor
	clock          func() time.Time
	indexMaxLines  int
	indexMaxBytes  int
	maxReadBytes   int
	extractTimeout time.Duration

	mu          sync.RWMutex
	writeMuted  bool
	distillWG   sync.WaitGroup
	closed      bool
	cancelFuncs []context.CancelFunc
}

// NewEngine constructs a local persistent memory Engine without performing
// any disk I/O at construction time (zero I/O in --no-memory / --ephemeral modes).
func NewEngine(cfg Config) (*Engine, error) {
	configHome, err := resolveConfigHome(cfg.ConfigHome)
	if err != nil {
		return nil, err
	}
	if cfg.ProjectStorage == "" {
		cfg.ProjectStorage = ProjectStorageXDGHash
	}
	if cfg.ProjectStorage != ProjectStorageXDGHash && cfg.ProjectStorage != ProjectStorageRepoGitignored {
		return nil, fmt.Errorf("%w: unsupported project storage mode %q", spi.ErrInvalidArgument, cfg.ProjectStorage)
	}

	maxLines := cfg.IndexMaxLines
	if maxLines <= 0 || maxLines > HardIndexMaxLines {
		maxLines = HardIndexMaxLines
	}
	maxBytes := cfg.IndexMaxBytes
	if maxBytes <= 0 || maxBytes > HardIndexMaxBytes {
		maxBytes = HardIndexMaxBytes
	}
	maxRead := cfg.MaxReadBytes
	if maxRead <= 0 {
		maxRead = DefaultMaxReadBytes
	}
	extractTimeout := cfg.ExtractTimeout
	if extractTimeout <= 0 {
		extractTimeout = DefaultExtractTimeout
	}

	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}

	userDir := filepath.Join(configHome, "memory")
	var canonRepo, projHash, projDir string
	if strings.TrimSpace(cfg.RepoRoot) != "" {
		canonRepo, err = CanonicalRepoRoot(cfg.RepoRoot)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256([]byte(canonRepo))
		projHash = hex.EncodeToString(sum[:8])
		if cfg.ProjectStorage == ProjectStorageRepoGitignored {
			projDir = filepath.Join(canonRepo, ".gag", "memory")
		} else {
			projDir = filepath.Join(configHome, "projects", projHash, "memory")
		}
	}

	return &Engine{
		cfg:            cfg,
		configHome:     configHome,
		canonicalRepo:  canonRepo,
		projectHash:    projHash,
		userDir:        userDir,
		projectDir:     projDir,
		redactor:       red,
		clock:          clk,
		indexMaxLines:  maxLines,
		indexMaxBytes:  maxBytes,
		maxReadBytes:   maxRead,
		extractTimeout: extractTimeout,
	}, nil
}

// ScopeDir returns the resolved filesystem directory for the given scope.
func (e *Engine) ScopeDir(scope Scope) (string, error) {
	switch scope {
	case ScopeUser:
		return e.userDir, nil
	case ScopeProject:
		if e.projectDir == "" {
			return "", fmt.Errorf("%w: repo root not configured for project scope", spi.ErrInvalidArgument)
		}
		return e.projectDir, nil
	default:
		return "", fmt.Errorf("%w: invalid scope %q", spi.ErrInvalidArgument, scope)
	}
}

// ProjectHash returns the 16-char SHA-256 project scope identifier.
func (e *Engine) ProjectHash() string {
	return e.projectHash
}

// SetSessionWriteMuted toggles temporary session-scoped write muting (e.g. via /memory mute).
func (e *Engine) SetSessionWriteMuted(muted bool) {
	e.mu.Lock()
	e.writeMuted = muted
	e.mu.Unlock()
}

// IsWriteMuted reports whether session write muting is currently active.
func (e *Engine) IsWriteMuted() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.writeMuted
}

// Close cancels any in-flight background distillation goroutines and waits for them to exit.
func (e *Engine) Close() {
	e.mu.Lock()
	e.closed = true
	cancels := e.cancelFuncs
	e.cancelFuncs = nil
	e.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	e.distillWG.Wait()
}

func (e *Engine) recordOp(op string, scope Scope, status string) {
	if e.cfg.Metrics != nil && e.cfg.Metrics.OpsTotal != nil {
		e.cfg.Metrics.OpsTotal.Inc(op, string(scope), status)
	}
}

func (e *Engine) recordIndexBytes(scope Scope, n int) {
	if e.cfg.Metrics != nil && e.cfg.Metrics.IndexBytes != nil {
		e.cfg.Metrics.IndexBytes.Set(float64(n), string(scope))
	}
}

func (e *Engine) recordSecretBlock() {
	if e.cfg.Metrics != nil && e.cfg.Metrics.SecretBlocksTotal != nil {
		e.cfg.Metrics.SecretBlocksTotal.Inc()
	}
}

func (e *Engine) canRead() bool {
	if e.cfg.Disabled {
		return false
	}
	if e.cfg.Ephemeral && !e.cfg.EphemeralAllowRead {
		return false
	}
	return true
}

func (e *Engine) checkWriteAllowed(scope Scope) error {
	if e.cfg.Disabled {
		return ErrMemoryDisabled
	}
	if e.cfg.Ephemeral {
		return ErrEphemeralReadOnly
	}
	if e.IsWriteMuted() {
		return ErrMemoryDisabled
	}
	if scope == ScopeProject && e.cfg.ProjectStorage == ProjectStorageRepoGitignored {
		if !isRepoGitignored(e.canonicalRepo) {
			return ErrGitignoreRequired
		}
	}
	return nil
}

// FreezeSessionSnapshot reads user and project MEMORY.md indices in deterministic
// order (user -> project) and freezes them into an immutable Zone-2 snapshot.
// Subsequent mid-session writes never mutate this snapshot.
func (e *Engine) FreezeSessionSnapshot(ctx context.Context) (*FrozenSnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	snap := &FrozenSnapshot{
		User:     IndexSnapshot{Scope: ScopeUser},
		Project:  IndexSnapshot{Scope: ScopeProject},
		FrozenAt: e.clock(),
	}
	if !e.canRead() {
		sum := sha256.Sum256(nil)
		snap.PrefixSHA256 = hex.EncodeToString(sum[:])
		return snap, nil
	}

	userIdx, err := e.loadIndexSnapshot(ScopeUser)
	if err != nil {
		return nil, err
	}
	snap.User = userIdx
	if userIdx.PruneHint != "" {
		snap.PruneHints = append(snap.PruneHints, "user: "+userIdx.PruneHint)
	}

	if e.projectDir != "" {
		projIdx, err := e.loadIndexSnapshot(ScopeProject)
		if err != nil {
			return nil, err
		}
		snap.Project = projIdx
		if projIdx.PruneHint != "" {
			snap.PruneHints = append(snap.PruneHints, "project: "+projIdx.PruneHint)
		}
	}

	var b strings.Builder
	if userIdx.Content != "" || snap.Project.Content != "" {
		b.WriteString("<local_memory_index>\n")
		if userIdx.Content != "" {
			b.WriteString("## User Memory (")
			b.WriteString(SourceTagLocal)
			b.WriteString(")\n")
			b.WriteString(strings.TrimRight(userIdx.Content, "\n"))
			b.WriteByte('\n')
		}
		if snap.Project.Content != "" {
			if userIdx.Content != "" {
				b.WriteByte('\n')
			}
			b.WriteString("## Project Memory (")
			b.WriteString(SourceTagLocal)
			b.WriteString(")\n")
			b.WriteString(strings.TrimRight(snap.Project.Content, "\n"))
			b.WriteByte('\n')
		}
		b.WriteString("</local_memory_index>")
	}

	snap.Zone2Block = b.String()
	sum := sha256.Sum256([]byte(snap.Zone2Block))
	snap.PrefixSHA256 = hex.EncodeToString(sum[:])
	// Conservative token estimate (~4 bytes per token, rounded up).
	if len(snap.Zone2Block) > 0 {
		snap.EstimatedTokens = (len(snap.Zone2Block) + 3) / 4
	}
	e.recordOp("freeze", ScopeAll, "ok")
	return snap, nil
}

func (e *Engine) loadIndexSnapshot(scope Scope) (IndexSnapshot, error) {
	dir, err := e.ScopeDir(scope)
	if err != nil {
		return IndexSnapshot{Scope: scope}, err
	}

	snap := IndexSnapshot{Scope: scope}
	err = withScopeLock(dir, false, false, func() error {
		indexPath := filepath.Join(dir, IndexFileName)
		if err := checkNoSymlink(indexPath); err != nil {
			return err
		}
		raw, err := os.ReadFile(indexPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		capped, lines, truncated, hint := enforceIndexCap(string(raw), e.indexMaxLines, e.indexMaxBytes)
		snap.Content = capped
		snap.LineCount = lines
		snap.ByteCount = len(capped)
		snap.Truncated = truncated
		snap.PruneHint = hint
		snap.EntryCount = countIndexEntries(capped)
		e.recordIndexBytes(scope, len(capped))
		return nil
	})
	return snap, err
}

func countIndexEntries(indexContent string) int {
	n := 0
	for _, line := range strings.Split(indexContent, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "- ") {
			n++
		}
	}
	return n
}

// Write creates or updates a topic file under scope, enforces hard secret rejection
// BEFORE touching disk, atomically persists the topic file and rebuilt MEMORY.md
// under POSIX flock, and returns a compact Zone-4 delta notification.
func (e *Engine) Write(ctx context.Context, req WriteRequest) (WriteResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return WriteResult{}, ctx.Err()
	}
	scope := req.Scope
	if scope == "" {
		scope = ScopeProject
	}
	if err := e.checkWriteAllowed(scope); err != nil {
		e.recordOp("write", scope, "denied")
		return WriteResult{}, err
	}

	dir, err := e.ScopeDir(scope)
	if err != nil {
		e.recordOp("write", scope, "invalid_scope")
		return WriteResult{}, err
	}

	cat := req.Category
	if cat == "" {
		cat = CategoryFromFilename(req.Name)
	}
	normName, err := NormalizeAndValidateTopicName(req.Name, cat)
	if err != nil {
		e.recordOp("write", scope, "security_blocked")
		return WriteResult{}, err
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = deriveTitle(normName, req.Content)
	}
	summary := strings.TrimSpace(req.Summary)
	if summary == "" {
		summary = deriveSummary(req.Content, title)
	}

	// HARD SECRET REJECTION: scan EVERY persisted field BEFORE any disk I/O.
	if hits := e.scanForSecrets(normName, title, summary, req.Content); hits > 0 {
		e.recordSecretBlock()
		e.recordOp("write", scope, "secret_rejected")
		return WriteResult{}, fmt.Errorf("%w (hits=%d)", ErrSecretInMemoryRejected, hits)
	}

	entry := Entry{
		Scope:     scope,
		Category:  cat,
		Name:      normName,
		Title:     singleLine(title),
		Summary:   singleLine(summary),
		Content:   req.Content,
		UpdatedAt: e.clock(),
		SourceTag: SourceTagLocal,
	}
	payload := formatTopicFile(entry)
	entry.SizeBytes = len(payload)

	var idxBytes, idxLines int
	err = withScopeLock(dir, true, true, func() error {
		topicPath := filepath.Join(dir, normName)
		if err := atomicWriteFile(topicPath, payload); err != nil {
			return err
		}
		var rebuildErr error
		idxBytes, idxLines, rebuildErr = e.rebuildIndexLocked(scope, dir)
		return rebuildErr
	})
	if err != nil {
		e.recordOp("write", scope, "error")
		return WriteResult{}, err
	}

	e.recordOp("write", scope, "ok")
	e.recordIndexBytes(scope, idxBytes)
	return WriteResult{
		Entry:      entry,
		Zone4Delta: formatZone4Delta("write", scope, normName),
		IndexBytes: idxBytes,
		IndexLines: idxLines,
	}, nil
}

func (e *Engine) scanForSecrets(fields ...string) int {
	total := 0
	for _, f := range fields {
		if f == "" {
			continue
		}
		_, hits := e.redactor.RedactString(f)
		total += hits
	}
	return total
}

func formatZone4Delta(op string, scope Scope, file string) string {
	return fmt.Sprintf(`<local_memory_updated op="%s" scope="%s" file="%s"/>`, op, scope, file)
}

func (e *Engine) listTopicsLocked(scope Scope, dir string) ([]Entry, error) {
	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries := make([]Entry, 0, len(dirEntries))
	for _, de := range dirEntries {
		name := de.Name()
		if de.IsDir() || name == IndexFileName || name == LockFileName || strings.HasPrefix(name, ".") {
			continue
		}
		if !reValidTopicName.MatchString(name) {
			continue
		}
		fullPath := filepath.Join(dir, name)
		info, err := os.Lstat(fullPath)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		entries = append(entries, parseTopicFile(scope, name, raw, info.ModTime()))
	}
	slices.SortFunc(entries, func(a, b Entry) int {
		return strings.Compare(a.Name, b.Name)
	})
	return entries, nil
}

func (e *Engine) rebuildIndexLocked(scope Scope, dir string) (int, int, error) {
	entries, err := e.listTopicsLocked(scope, dir)
	if err != nil {
		return 0, 0, err
	}
	idxContent, lines, _ := buildIndexContent(entries, e.indexMaxLines, e.indexMaxBytes)
	indexPath := filepath.Join(dir, IndexFileName)
	if err := atomicWriteFile(indexPath, []byte(idxContent)); err != nil {
		return 0, 0, err
	}
	return len(idxContent), lines, nil
}

// Read lazily loads the full content of a topic file for Zone 4 consumption.
func (e *Engine) Read(ctx context.Context, req ReadRequest) (ReadResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return ReadResult{}, ctx.Err()
	}
	if !e.canRead() {
		e.recordOp("read", req.Scope, "disabled")
		return ReadResult{}, ErrMemoryDisabled
	}

	normName, err := NormalizeAndValidateTopicName(req.Name, "")
	if err != nil {
		e.recordOp("read", req.Scope, "security_blocked")
		return ReadResult{}, err
	}

	scopes := e.resolveReadScopes(req.Scope)
	for _, sc := range scopes {
		dir, err := e.ScopeDir(sc)
		if err != nil {
			continue
		}
		var found bool
		var entry Entry
		var truncated bool
		err = withScopeLock(dir, false, false, func() error {
			topicPath := filepath.Join(dir, normName)
			info, statErr := os.Lstat(topicPath)
			if statErr != nil {
				if errors.Is(statErr, os.ErrNotExist) {
					return nil
				}
				return statErr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %w: %s", ErrSecurityBlocked, spi.ErrSymlinkEscape, normName)
			}
			raw, trunc, readErr := readFileLimited(topicPath, e.maxReadBytes)
			if readErr != nil {
				return readErr
			}
			entry = parseTopicFile(sc, normName, raw, info.ModTime())
			truncated = trunc
			found = true
			return nil
		})
		if err != nil {
			e.recordOp("read", sc, "error")
			return ReadResult{}, err
		}
		if found {
			// Defensive redaction on read (e.g. if a file was manually modified on disk).
			safeContent, hits := e.redactor.RedactString(entry.Content)
			entry.Content = safeContent
			zone4 := fmt.Sprintf("%s [%s/%s] %s\n\n%s",
				SourceTagLocal, entry.Scope, entry.Name, entry.Title, entry.Content)
			e.recordOp("read", sc, "ok")
			return ReadResult{
				Entry:       entry,
				Zone4Block:  zone4,
				Truncated:   truncated,
				RedactedHit: hits,
			}, nil
		}
	}

	e.recordOp("read", req.Scope, "not_found")
	return ReadResult{}, fmt.Errorf("%w: %s", ErrNotFound, normName)
}

// Show is a CLI convenience alias for Read.
func (e *Engine) Show(ctx context.Context, scope Scope, name string) (ReadResult, error) {
	return e.Read(ctx, ReadRequest{Scope: scope, Name: name})
}

// Delete removes a topic file and atomically rebuilds the scope's MEMORY.md index.
func (e *Engine) Delete(ctx context.Context, req DeleteRequest) (DeleteResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return DeleteResult{}, ctx.Err()
	}
	scope := req.Scope
	if scope == "" {
		scope = ScopeProject
	}
	if err := e.checkWriteAllowed(scope); err != nil {
		e.recordOp("delete", scope, "denied")
		return DeleteResult{}, err
	}
	dir, err := e.ScopeDir(scope)
	if err != nil {
		e.recordOp("delete", scope, "invalid_scope")
		return DeleteResult{}, err
	}
	normName, err := NormalizeAndValidateTopicName(req.Name, "")
	if err != nil {
		e.recordOp("delete", scope, "security_blocked")
		return DeleteResult{}, err
	}

	var idxBytes int
	err = withScopeLock(dir, true, false, func() error {
		topicPath := filepath.Join(dir, normName)
		if err := checkNoSymlink(topicPath); err != nil {
			return err
		}
		if err := os.Remove(topicPath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w: %s", ErrNotFound, normName)
			}
			return err
		}
		var rebuildErr error
		idxBytes, _, rebuildErr = e.rebuildIndexLocked(scope, dir)
		return rebuildErr
	})
	if err != nil {
		e.recordOp("delete", scope, "error")
		return DeleteResult{}, err
	}

	e.recordOp("delete", scope, "ok")
	e.recordIndexBytes(scope, idxBytes)
	return DeleteResult{
		Scope:      scope,
		Name:       normName,
		Zone4Delta: formatZone4Delta("delete", scope, normName),
	}, nil
}

// List enumerates topic entries across the requested scope(s) in deterministic order.
func (e *Engine) List(ctx context.Context, req ListRequest) ([]Entry, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !e.canRead() {
		return nil, nil
	}

	scopes := e.resolveReadScopes(req.Scope)
	var out []Entry
	for _, sc := range scopes {
		dir, err := e.ScopeDir(sc)
		if err != nil {
			continue
		}
		err = withScopeLock(dir, false, false, func() error {
			entries, listErr := e.listTopicsLocked(sc, dir)
			if listErr != nil {
				return listErr
			}
			for _, ent := range entries {
				if req.Category != "" && ent.Category != req.Category {
					continue
				}
				// Keep List lightweight without returning full bodies.
				ent.Content = ""
				out = append(out, ent)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	e.recordOp("list", req.Scope, "ok")
	return out, nil
}

// Search performs pure-Go keyword/token search across MEMORY.md metadata and topic bodies.
func (e *Engine) Search(ctx context.Context, req SearchRequest) ([]SearchHit, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !e.canRead() {
		return nil, nil
	}

	tokens := tokenizeQuery(req.Query)
	if len(tokens) == 0 {
		return nil, nil
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 10
	}

	scopes := e.resolveReadScopes(req.Scope)
	var hits []SearchHit
	for _, sc := range scopes {
		dir, err := e.ScopeDir(sc)
		if err != nil {
			continue
		}
		err = withScopeLock(dir, false, false, func() error {
			entries, listErr := e.listTopicsLocked(sc, dir)
			if listErr != nil {
				return listErr
			}
			for _, ent := range entries {
				if req.Category != "" && ent.Category != req.Category {
					continue
				}
				score, snippet := scoreEntry(ent, tokens)
				if score <= 0 {
					continue
				}
				safeSnippet, _ := e.redactor.RedactString(snippet)
				hits = append(hits, SearchHit{
					Scope:     sc,
					Category:  ent.Category,
					Name:      ent.Name,
					Title:     ent.Title,
					Snippet:   safeSnippet,
					Score:     score,
					SourceTag: SourceTagLocal,
				})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	slices.SortFunc(hits, func(a, b SearchHit) int {
		if a.Score > b.Score {
			return -1
		}
		if a.Score < b.Score {
			return 1
		}
		if a.Scope != b.Scope {
			return strings.Compare(string(a.Scope), string(b.Scope))
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	e.recordOp("search", req.Scope, "ok")
	return hits, nil
}

// CombinedSearch runs local search and optional remote AGMem search, explicitly
// labeling every hit with [local-memory] or [agmem] so L2 and L3 never blur.
func (e *Engine) CombinedSearch(ctx context.Context, req SearchRequest, remote RemoteSearcher) ([]SearchHit, error) {
	localHits, err := e.Search(ctx, req)
	if err != nil {
		return nil, err
	}
	combined := append([]SearchHit(nil), localHits...)
	if remote != nil && strings.TrimSpace(req.Query) != "" {
		limit := req.Limit
		if limit <= 0 {
			limit = 10
		}
		rHits, err := remote.SearchRemote(ctx, req.Query, limit)
		if err != nil {
			return combined, err
		}
		for _, rh := range rHits {
			combined = append(combined, SearchHit{
				Name:      rh.Name,
				Title:     rh.Title,
				Snippet:   rh.Snippet,
				Score:     rh.Score,
				SourceTag: SourceTagAGMem,
			})
		}
	}
	slices.SortFunc(combined, func(a, b SearchHit) int {
		if a.Score > b.Score {
			return -1
		}
		if a.Score < b.Score {
			return 1
		}
		if a.SourceTag != b.SourceTag {
			return strings.Compare(a.SourceTag, b.SourceTag)
		}
		return strings.Compare(a.Name, b.Name)
	})
	if req.Limit > 0 && len(combined) > req.Limit {
		combined = combined[:req.Limit]
	}
	return combined, nil
}

// Prune compacts MEMORY.md back within the hard 200-line / 4 KiB cap and removes
// stale index references while keeping all disk topic files completely intact.
func (e *Engine) Prune(ctx context.Context, opts PruneOptions) (PruneResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return PruneResult{}, ctx.Err()
	}
	if e.cfg.Disabled {
		return PruneResult{}, ErrMemoryDisabled
	}
	if !opts.DryRun && e.cfg.Ephemeral {
		return PruneResult{}, ErrEphemeralReadOnly
	}

	scopes := e.resolveReadScopes(opts.Scope)
	res := PruneResult{Reports: make([]ScopePruneReport, 0, len(scopes))}
	for _, sc := range scopes {
		dir, err := e.ScopeDir(sc)
		if err != nil {
			continue
		}
		var rep ScopePruneReport
		err = withScopeLock(dir, !opts.DryRun, false, func() error {
			indexPath := filepath.Join(dir, IndexFileName)
			var beforeRaw []byte
			if raw, readErr := os.ReadFile(indexPath); readErr == nil {
				beforeRaw = raw
			}
			entries, listErr := e.listTopicsLocked(sc, dir)
			if listErr != nil {
				return listErr
			}

			// Prioritize most recently updated entries when selecting those that fit
			// within the hard cap, then render retained entries in deterministic filename order.
			selected := selectEntriesWithinCap(entries, e.indexMaxLines, e.indexMaxBytes)
			newContent, afterLines, _ := buildIndexContent(selected, e.indexMaxLines, e.indexMaxBytes)

			rep = ScopePruneReport{
				Scope:           sc,
				BeforeLines:     countLines(string(beforeRaw)),
				BeforeBytes:     len(beforeRaw),
				AfterLines:      afterLines,
				AfterBytes:      len(newContent),
				RetainedEntries: len(selected),
				Compacted:       string(beforeRaw) != newContent,
				DryRun:          opts.DryRun,
			}

			if !opts.DryRun && rep.Compacted {
				if err := ensureSecureDir(dir); err != nil {
					return err
				}
				if err := atomicWriteFile(indexPath, []byte(newContent)); err != nil {
					return err
				}
				e.recordIndexBytes(sc, len(newContent))
			}
			return nil
		})
		if err != nil {
			return PruneResult{}, err
		}
		res.Reports = append(res.Reports, rep)
	}
	e.recordOp("prune", opts.Scope, "ok")
	return res, nil
}

func selectEntriesWithinCap(entries []Entry, maxLines, maxBytes int) []Entry {
	if len(entries) == 0 {
		return nil
	}
	// Fast path: all entries fit as-is.
	if _, _, trunc := buildIndexContent(entries, maxLines, maxBytes); !trunc {
		return entries
	}
	// Rank newest first, breaking ties deterministically by filename.
	ranked := slices.Clone(entries)
	slices.SortFunc(ranked, func(a, b Entry) int {
		if a.UpdatedAt.After(b.UpdatedAt) {
			return -1
		}
		if a.UpdatedAt.Before(b.UpdatedAt) {
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})

	kept := make([]Entry, 0, len(ranked))
	for _, cand := range ranked {
		trial := append(slices.Clone(kept), cand)
		if _, _, trunc := buildIndexContent(trial, maxLines, maxBytes); !trunc {
			kept = trial
		}
	}
	slices.SortFunc(kept, func(a, b Entry) int {
		return strings.Compare(a.Name, b.Name)
	})
	return kept
}

// Clear removes all topic files and resets MEMORY.md for scope when confirmed == true.
func (e *Engine) Clear(ctx context.Context, scope Scope, confirmed bool) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if !confirmed {
		return ErrConfirmationRequired
	}
	if err := e.checkWriteAllowed(scope); err != nil {
		return err
	}
	dir, err := e.ScopeDir(scope)
	if err != nil {
		return err
	}
	err = withScopeLock(dir, true, false, func() error {
		entries, listErr := e.listTopicsLocked(scope, dir)
		if listErr != nil {
			return listErr
		}
		for _, ent := range entries {
			if rmErr := os.Remove(filepath.Join(dir, ent.Name)); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return rmErr
			}
		}
		indexPath := filepath.Join(dir, IndexFileName)
		if _, statErr := os.Lstat(indexPath); statErr == nil {
			if err := atomicWriteFile(indexPath, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		e.recordOp("clear", scope, "error")
		return err
	}
	e.recordOp("clear", scope, "ok")
	e.recordIndexBytes(scope, 0)
	return nil
}

// TriggerAsyncDistill schedules non-blocking background memory extraction via the
// configured Distiller (wired to models.roles.memory). Main turns NEVER block on
// distillation, and errors/timeouts degrade gracefully without failing the turn.
// Local memory is STRICTLY NEVER auto-uploaded to AGMem.
func (e *Engine) TriggerAsyncDistill(parentCtx context.Context, input DistillInput) <-chan DistillOutcome {
	ch := make(chan DistillOutcome, 1)

	if e.cfg.Disabled || e.cfg.Ephemeral || !e.cfg.AutoExtract || e.cfg.Distiller == nil || e.IsWriteMuted() {
		ch <- DistillOutcome{Skipped: true}
		close(ch)
		return ch
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		ch <- DistillOutcome{Skipped: true}
		close(ch)
		return ch
	}
	baseCtx := parentCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	dCtx, cancel := context.WithTimeout(baseCtx, e.extractTimeout)
	e.cancelFuncs = append(e.cancelFuncs, cancel)
	e.distillWG.Add(1)
	e.mu.Unlock()

	go func() {
		start := e.clock()
		defer func() {
			cancel()
			e.distillWG.Done()
			close(ch)
		}()

		candidates, err := e.cfg.Distiller.Distill(dCtx, input)
		outcome := DistillOutcome{
			Err:      err,
			Duration: time.Since(start),
		}
		if e.cfg.Metrics != nil && e.cfg.Metrics.ExtractDurationSeconds != nil {
			e.cfg.Metrics.ExtractDurationSeconds.Observe(outcome.Duration.Seconds())
		}
		if err != nil {
			e.recordOp("distill", ScopeAll, "degraded")
			ch <- outcome
			return
		}

		for _, cand := range candidates {
			if dCtx.Err() != nil {
				outcome.Err = dCtx.Err()
				break
			}
			sc := cand.Scope
			if sc == "" {
				sc = ScopeProject
			}
			res, wErr := e.Write(dCtx, WriteRequest{
				Scope:    sc,
				Category: cand.Category,
				Name:     cand.Name,
				Title:    cand.Title,
				Summary:  cand.Summary,
				Content:  cand.Content,
			})
			if wErr != nil {
				outcome.RejectedCount++
				continue
			}
			outcome.Written = append(outcome.Written, res.Entry.Name)
		}
		e.recordOp("distill", ScopeAll, "ok")
		ch <- outcome
	}()

	return ch
}

// Promote explicitly pushes a single chosen local memory entry to a remote team
// knowledge base (AGMem) ONLY when req.Confirmed == true, re-scanning for secrets
// before transmission so credentials never leave the machine.
func (e *Engine) Promote(ctx context.Context, req PromoteRequest) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if !req.Confirmed {
		return ErrConfirmationRequired
	}
	if e.cfg.Promoter == nil {
		return fmt.Errorf("%w: remote promoter not configured", spi.ErrInvalidArgument)
	}
	if strings.TrimSpace(req.KnowledgeBase) == "" {
		return fmt.Errorf("%w: knowledge_base is required", spi.ErrInvalidArgument)
	}

	// Read raw topic file directly (without masking) so secret re-scan catches any
	// credentials introduced by out-of-band disk edits before promotion.
	dir, err := e.ScopeDir(req.Scope)
	if err != nil {
		return err
	}
	normName, err := NormalizeAndValidateTopicName(req.Name, "")
	if err != nil {
		return err
	}
	var entry Entry
	err = withScopeLock(dir, false, false, func() error {
		topicPath := filepath.Join(dir, normName)
		info, statErr := os.Lstat(topicPath)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return fmt.Errorf("%w: %s", ErrNotFound, normName)
			}
			return statErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %w: %s", ErrSecurityBlocked, spi.ErrSymlinkEscape, normName)
		}
		raw, readErr := os.ReadFile(topicPath)
		if readErr != nil {
			return readErr
		}
		entry = parseTopicFile(req.Scope, normName, raw, info.ModTime())
		return nil
	})
	if err != nil {
		return err
	}

	if hits := e.scanForSecrets(entry.Name, entry.Title, entry.Summary, entry.Content); hits > 0 {
		e.recordSecretBlock()
		e.recordOp("promote", req.Scope, "secret_rejected")
		return fmt.Errorf("%w (hits=%d)", ErrSecretInMemoryRejected, hits)
	}

	if err := e.cfg.Promoter.Promote(ctx, req.KnowledgeBase, entry); err != nil {
		e.recordOp("promote", req.Scope, "error")
		return err
	}
	e.recordOp("promote", req.Scope, "ok")
	return nil
}

// FormatSlashMemory renders the interactive /memory TUI command output for
// viewing the frozen index, filtering by scope, or toggling session write mute.
func (e *Engine) FormatSlashMemory(ctx context.Context, snap *FrozenSnapshot, args string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(args))
	if len(fields) > 0 {
		switch strings.ToLower(fields[0]) {
		case "mute":
			e.SetSessionWriteMuted(true)
			return "local memory writes muted for this session", nil
		case "unmute":
			e.SetSessionWriteMuted(false)
			return "local memory writes unmuted for this session", nil
		}
	}
	filterScope := ScopeAll
	if len(fields) > 0 {
		switch Scope(strings.ToLower(fields[0])) {
		case ScopeUser, ScopeProject, ScopeAll:
			filterScope = Scope(strings.ToLower(fields[0]))
		}
	}
	entries, err := e.List(ctx, ListRequest{Scope: filterScope})
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Local Memory (%s) — entries=%d muted=%v\n", filterScope, len(entries), e.IsWriteMuted()))
	if snap != nil && snap.PrefixSHA256 != "" {
		b.WriteString(fmt.Sprintf("Frozen Zone-2 SHA-256: %s (est_tokens=%d)\n", snap.PrefixSHA256[:12], snap.EstimatedTokens))
	}
	for _, ent := range entries {
		b.WriteString(fmt.Sprintf("- [%s] %s (%s): %s\n", ent.Scope, ent.Name, ent.Category, ent.Title))
	}
	return b.String(), nil
}

// Tool wrappers exposing the 5 Zone-4 lazy memory tools with canonical names.
const (
	ToolNameMemoryRead   = "memory_read"
	ToolNameMemoryWrite  = "memory_write"
	ToolNameMemoryDelete = "memory_delete"
	ToolNameMemorySearch = "memory_search"
	ToolNameMemoryList   = "memory_list"
)

func (e *Engine) ToolMemoryRead(ctx context.Context, req ReadRequest) (ReadResult, error) {
	return e.Read(ctx, req)
}

func (e *Engine) ToolMemoryWrite(ctx context.Context, req WriteRequest) (WriteResult, error) {
	return e.Write(ctx, req)
}

func (e *Engine) ToolMemoryDelete(ctx context.Context, req DeleteRequest) (DeleteResult, error) {
	return e.Delete(ctx, req)
}

func (e *Engine) ToolMemorySearch(ctx context.Context, req SearchRequest) ([]SearchHit, error) {
	return e.Search(ctx, req)
}

func (e *Engine) ToolMemoryList(ctx context.Context, req ListRequest) ([]Entry, error) {
	return e.List(ctx, req)
}

func (e *Engine) resolveReadScopes(scope Scope) []Scope {
	switch scope {
	case ScopeUser:
		return []Scope{ScopeUser}
	case ScopeProject:
		if e.projectDir == "" {
			return nil
		}
		return []Scope{ScopeProject}
	default:
		if e.projectDir == "" {
			return []Scope{ScopeUser}
		}
		return []Scope{ScopeUser, ScopeProject}
	}
}

func tokenizeQuery(q string) []string {
	raw := strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r >= 0x80)
	})
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, tok := range raw {
		if tok == "" {
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out
}

func scoreEntry(ent Entry, tokens []string) (float64, string) {
	nameL := strings.ToLower(ent.Name)
	titleL := strings.ToLower(ent.Title)
	summaryL := strings.ToLower(ent.Summary)
	contentL := strings.ToLower(ent.Content)

	var score float64
	matched := 0
	for _, tok := range tokens {
		hit := false
		if strings.Contains(nameL, tok) {
			score += 3.0
			hit = true
		}
		if strings.Contains(titleL, tok) {
			score += 2.5
			hit = true
		}
		if strings.Contains(summaryL, tok) {
			score += 1.5
			hit = true
		}
		if c := strings.Count(contentL, tok); c > 0 {
			if c > 5 {
				c = 5
			}
			score += float64(c) * 1.0
			hit = true
		}
		if hit {
			matched++
		}
	}
	if matched == 0 {
		return 0, ""
	}
	// Bonus for covering all query tokens.
	if matched == len(tokens) {
		score += 2.0
	}
	snippet := extractSnippet(ent.Content, tokens)
	if snippet == "" {
		snippet = ent.Summary
	}
	return score, snippet
}

func extractSnippet(content string, tokens []string) string {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		for _, tok := range tokens {
			if strings.Contains(lower, tok) {
				return truncateUTF8(trimmed, 180)
			}
		}
	}
	return ""
}
