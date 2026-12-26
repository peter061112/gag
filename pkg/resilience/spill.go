package resilience

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
)

// Default spill thresholds aligned with FUN-132 §3.
const (
	DefaultMaxInlineBytes  = 24 * 1024         // 24 KiB (24576 B)
	DefaultMaxInlineLines  = 400               // 400 lines
	DefaultMaxSessionBytes = 256 * 1024 * 1024 // 256 MiB
	DefaultMemoryMaxBytes  = 32 * 1024 * 1024  // 32 MiB for --ephemeral store
	spillURIPrefix         = "spill://"
)

// SpillConfig configures a session-scoped SpillManager.
type SpillConfig struct {
	// SessionDir is the session directory under which tool_outputs/ (mode 0700) is created.
	// When Ephemeral is true or SessionDir is empty, SpillManager uses the in-memory store.
	SessionDir string

	// Ephemeral forces zero host disk writes and exposes artifacts via spill://<call_id>.
	Ephemeral bool

	// MaxInlineBytes is the byte threshold above which text output spills (default 24576).
	MaxInlineBytes int

	// MaxInlineLines is the line count threshold above which text output spills (default 400).
	MaxInlineLines int

	// MaxSessionBytes is the total LRU capacity cap for the disk spill directory (default 256 MiB).
	MaxSessionBytes int64

	// MemoryMaxBytes is the total LRU capacity cap for the in-memory spill store (default 32 MiB).
	MemoryMaxBytes int64

	// Redactor overrides the credential redactor invoked strictly BEFORE spill persistence.
	Redactor *redactor.Redactor

	// Metrics optionally records gag_tool_spill_* Prometheus counters.
	Metrics *Metrics
}

// SpillArtifactRef describes a persisted or in-memory spilled tool output artifact.
type SpillArtifactRef struct {
	ID         string `json:"id"`
	Path       string `json:"path,omitempty"`
	URI        string `json:"uri"`
	SHA256     string `json:"sha256"`
	SizeBytes  int64  `json:"size_bytes"`
	TotalLines int    `json:"total_lines"`
	MimeType   string `json:"mime_type"`
	Backend    string `json:"backend"` // "disk" or "memory"
}

// ToEventArtifactRef converts SpillArtifactRef to the wire events.ArtifactRef contract.
func (r SpillArtifactRef) ToEventArtifactRef() events.ArtifactRef {
	return events.ArtifactRef{
		ID:        r.ID,
		URL:       r.URI,
		SHA256:    r.SHA256,
		SizeBytes: r.SizeBytes,
		MimeType:  r.MimeType,
	}
}

// ToArtifactUpsert builds a canonical events.ArtifactUpsertPayload for stream emission.
func (r SpillArtifactRef) ToArtifactUpsert(toolName string) events.ArtifactUpsertPayload {
	return events.ArtifactUpsertPayload{
		ID:        r.ID,
		Kind:      "tool_spill",
		Title:     fmt.Sprintf("%s output (%d lines, %d bytes)", toolName, r.TotalLines, r.SizeBytes),
		MimeType:  r.MimeType,
		URL:       r.URI,
		SHA256:    r.SHA256,
		SizeBytes: r.SizeBytes,
		Metadata: map[string]any{
			"tool_name":   toolName,
			"total_lines": r.TotalLines,
			"backend":     r.Backend,
			"path":        r.Path,
		},
	}
}

// SpillOutcome captures the result of evaluating a tool output through SpillManager.
type SpillOutcome struct {
	Spilled       bool
	Text          string
	RedactionHits int
	ArtifactRef   *SpillArtifactRef
	ArtifactEvent *events.ArtifactUpsertPayload
}

// SearchMatch represents one line matched by SpillManager.Search.
type SearchMatch struct {
	LineNumber int    `json:"line_number"`
	Line       string `json:"line"`
}

type spillEntry struct {
	id         string
	path       string
	uri        string
	sha256     string
	sizeBytes  int64
	totalLines int
	mimeType   string
	data       []byte // populated only in ephemeral/memory backend
	createdAt  time.Time
}

// SpillManager provides proactive redact-before-spill persistence with atomic 0600/0700
// disk writes, ephemeral in-memory spill:// storage, read-only cross-session isolation,
// and bounded session-level LRU quota eviction.
type SpillManager struct {
	cfg       SpillConfig
	ephemeral bool
	spillDir  string
	canonDir  string
	maxBytes  int64
	redactor  *redactor.Redactor
	metrics   *Metrics

	mu         sync.Mutex
	lru        *list.List
	byID       map[string]*list.Element
	byPath     map[string]*list.Element
	evicted    map[string]struct{}
	totalBytes int64
}

// NewSpillManager creates a SpillManager, initializing the 0700 tool_outputs directory
// when operating in persistent disk mode.
func NewSpillManager(cfg SpillConfig) (*SpillManager, error) {
	if cfg.MaxInlineBytes <= 0 {
		cfg.MaxInlineBytes = DefaultMaxInlineBytes
	}
	if cfg.MaxInlineLines <= 0 {
		cfg.MaxInlineLines = DefaultMaxInlineLines
	}
	if cfg.MaxSessionBytes <= 0 {
		cfg.MaxSessionBytes = DefaultMaxSessionBytes
	}
	if cfg.MemoryMaxBytes <= 0 {
		cfg.MemoryMaxBytes = DefaultMemoryMaxBytes
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}

	ephemeral := cfg.Ephemeral || strings.TrimSpace(cfg.SessionDir) == ""
	maxBytes := cfg.MaxSessionBytes
	if ephemeral {
		maxBytes = cfg.MemoryMaxBytes
		if cfg.MaxSessionBytes < maxBytes {
			maxBytes = cfg.MaxSessionBytes
		}
	}

	sm := &SpillManager{
		cfg:       cfg,
		ephemeral: ephemeral,
		maxBytes:  maxBytes,
		redactor:  red,
		metrics:   cfg.Metrics,
		lru:       list.New(),
		byID:      make(map[string]*list.Element),
		byPath:    make(map[string]*list.Element),
		evicted:   make(map[string]struct{}),
	}

	if !ephemeral {
		dir := filepath.Join(cfg.SessionDir, "tool_outputs")
		if err := ensureSpillDir(dir); err != nil {
			return nil, err
		}
		canon, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return nil, fmt.Errorf("resilience: resolve spill dir: %w", err)
		}
		sm.spillDir = dir
		sm.canonDir = canon
	}

	return sm, nil
}

func ensureSpillDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: spill dir %q is a symlink", ErrSecurityBlocked, dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("resilience: spill path %q is not a directory", dir)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("resilience: chmod 0700 %q: %w", dir, err)
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("resilience: create spill dir %q: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("resilience: chmod 0700 %q: %w", dir, err)
	}
	return nil
}

// IsEphemeral reports whether this manager uses the zero-disk in-memory spill:// store.
func (m *SpillManager) IsEphemeral() bool {
	return m.ephemeral
}

// SpillDir returns the on-disk tool_outputs directory path (empty in ephemeral mode).
func (m *SpillManager) SpillDir() string {
	return m.spillDir
}

// TotalBytes returns the current total bytes stored across all active spill artifacts.
func (m *SpillManager) TotalBytes() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.totalBytes
}

// EntryCount returns the number of currently resident spill artifacts.
func (m *SpillManager) EntryCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lru.Len()
}

// SanitizeCallID sanitizes a raw tool call ID into a safe basename containing only
// [a-zA-Z0-9._-] plus a deterministic 8-hex SHA-256 suffix preventing collisions
// and directory traversal.
func SanitizeCallID(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	hashSuffix := hex.EncodeToString(sum[:4])

	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isSafe := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if isSafe {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	cleaned := b.String()
	// Collapse consecutive dots so ".." can never appear.
	for strings.Contains(cleaned, "..") {
		cleaned = strings.ReplaceAll(cleaned, "..", "_")
	}
	cleaned = strings.Trim(cleaned, "._-")
	if cleaned == "" {
		cleaned = "call"
	}
	if len(cleaned) > 48 {
		cleaned = cleaned[:48]
		cleaned = strings.TrimRight(cleaned, "._-")
		if cleaned == "" {
			cleaned = "call"
		}
	}
	return cleaned + "-" + hashSuffix
}

// MaybeSpill redacts content first (irreversible pipeline invariant), then returns it
// inline if within MaxInlineBytes and MaxInlineLines, or atomically spills it and returns
// a UTF-8 line-aligned head+tail preview with artifact_ref metadata and search guidance.
func (m *SpillManager) MaybeSpill(ctx context.Context, callID, toolName, content string) (SpillOutcome, error) {
	if ctx != nil && ctx.Err() != nil {
		return SpillOutcome{}, ctx.Err()
	}

	// Step 1: Mandatory redaction BEFORE any inline or spill persistence.
	redacted, hits := m.redactor.RedactString(content)
	totalLines := countLines(redacted)

	if len(redacted) <= m.cfg.MaxInlineBytes && totalLines <= m.cfg.MaxInlineLines {
		return SpillOutcome{
			Spilled:       false,
			Text:          redacted,
			RedactionHits: hits,
		}, nil
	}

	ref, err := m.storeBytes(callID, toolName, ".log", "text/plain; charset=utf-8", []byte(redacted), totalLines)
	if err != nil {
		return SpillOutcome{}, err
	}

	preview := buildHeadTailPreview(redacted, m.cfg.MaxInlineBytes, ref)
	ev := ref.ToArtifactUpsert(toolName)

	return SpillOutcome{
		Spilled:       true,
		Text:          preview,
		RedactionHits: hits,
		ArtifactRef:   &ref,
		ArtifactEvent: &ev,
	}, nil
}

// StoreBinaryArtifact persists an already-validated binary artifact (e.g., degraded image/PDF)
// under the session's spill store with 0600 permissions and LRU quota tracking.
func (m *SpillManager) StoreBinaryArtifact(callID, toolName, ext, mimeType string, data []byte) (SpillArtifactRef, error) {
	if ext == "" || !strings.HasPrefix(ext, ".") {
		ext = ".bin"
	}
	// Sanitize extension to safe alphanumerics.
	var eb strings.Builder
	eb.WriteByte('.')
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			eb.WriteByte(c)
		}
	}
	safeExt := eb.String()
	if safeExt == "." {
		safeExt = ".bin"
	}
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	return m.storeBytes(callID, toolName, safeExt, mimeType, data, 0)
}

func (m *SpillManager) storeBytes(callID, toolName, ext, mimeType string, data []byte, totalLines int) (SpillArtifactRef, error) {
	safeID := SanitizeCallID(callID)
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	size := int64(len(data))

	backend := "disk"
	var targetPath, uri string
	if m.ephemeral {
		backend = "memory"
		uri = spillURIPrefix + safeID
	} else {
		filename := safeID + ext
		targetPath = filepath.Join(m.spillDir, filename)
		uri = targetPath
		if err := atomicWriteFile0600(m.spillDir, targetPath, data); err != nil {
			return SpillArtifactRef{}, err
		}
	}

	entry := &spillEntry{
		id:         safeID,
		path:       targetPath,
		uri:        uri,
		sha256:     shaHex,
		sizeBytes:  size,
		totalLines: totalLines,
		mimeType:   mimeType,
		createdAt:  time.Now().UTC(),
	}
	if m.ephemeral {
		entry.data = append([]byte(nil), data...)
	}

	m.mu.Lock()
	// If overwriting an existing ID, remove prior accounting first.
	if oldElem, ok := m.byID[safeID]; ok {
		old := oldElem.Value.(*spillEntry)
		m.totalBytes -= old.sizeBytes
		m.lru.Remove(oldElem)
		delete(m.byID, safeID)
		if old.path != "" {
			delete(m.byPath, old.path)
		}
	}
	delete(m.evicted, safeID)
	if targetPath != "" {
		delete(m.evicted, targetPath)
	}

	// Evict LRU entries until quota is satisfied (keep at least room for the new entry).
	evictedCount := 0
	for m.totalBytes+size > m.maxBytes && m.lru.Len() > 0 {
		oldestElem := m.lru.Back()
		if oldestElem == nil {
			break
		}
		oldest := oldestElem.Value.(*spillEntry)
		m.lru.Remove(oldestElem)
		delete(m.byID, oldest.id)
		m.evicted[oldest.id] = struct{}{}
		if oldest.path != "" {
			delete(m.byPath, oldest.path)
			m.evicted[oldest.path] = struct{}{}
			_ = os.Remove(oldest.path)
		}
		m.totalBytes -= oldest.sizeBytes
		evictedCount++
	}

	elem := m.lru.PushFront(entry)
	m.byID[safeID] = elem
	if targetPath != "" {
		m.byPath[targetPath] = elem
	}
	m.totalBytes += size
	m.mu.Unlock()

	if m.metrics != nil {
		if m.metrics.SpillTotal != nil {
			tLabel := toolName
			if tLabel == "" {
				tLabel = "unknown"
			}
			m.metrics.SpillTotal.Inc(backend, tLabel)
		}
		if m.metrics.SpillBytesTotal != nil {
			m.metrics.SpillBytesTotal.Add(float64(size))
		}
		if evictedCount > 0 && m.metrics.SpillEvictionsTotal != nil {
			m.metrics.SpillEvictionsTotal.Add(float64(evictedCount))
		}
	}

	return SpillArtifactRef{
		ID:         safeID,
		Path:       targetPath,
		URI:        uri,
		SHA256:     shaHex,
		SizeBytes:  size,
		TotalLines: totalLines,
		MimeType:   mimeType,
		Backend:    backend,
	}, nil
}

func atomicWriteFile0600(dir, targetPath string, data []byte) error {
	tmpFile, err := os.CreateTemp(dir, ".spill-*.tmp")
	if err != nil {
		return fmt.Errorf("resilience: create temp spill file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		return fmt.Errorf("resilience: chmod 0600 temp spill file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		return fmt.Errorf("resilience: write temp spill file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("resilience: fsync temp spill file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("resilience: close temp spill file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("resilience: atomic rename spill file: %w", err)
	}
	cleanup = false
	return nil
}

// CheckAccess enforces read-only and cross-session isolation boundaries for spill paths.
// Any write operation targeting the spill directory or spill:// namespace fails closed
// with ErrSecurityBlocked, as does any traversal or symlink escaping this session's spill dir.
func (m *SpillManager) CheckAccess(refOrPath string, isWrite bool) error {
	trimmed := strings.TrimSpace(refOrPath)
	if trimmed == "" {
		return fmt.Errorf("%w: empty spill path", ErrSecurityBlocked)
	}
	if strings.HasPrefix(trimmed, spillURIPrefix) {
		if isWrite {
			return fmt.Errorf("%w: write to spill:// namespace is forbidden", ErrSecurityBlocked)
		}
		id := strings.TrimPrefix(trimmed, spillURIPrefix)
		if id == "" || strings.ContainsAny(id, "/\\") || strings.Contains(id, "..") {
			return fmt.Errorf("%w: invalid spill URI %q", ErrSecurityBlocked, trimmed)
		}
		return nil
	}

	if m.ephemeral {
		if isWrite {
			return fmt.Errorf("%w: writes forbidden on spill manager", ErrSecurityBlocked)
		}
		return fmt.Errorf("%w: disk path %q not allowed in ephemeral spill store", ErrSecurityBlocked, trimmed)
	}

	// Reject any write attempting to touch this session's spill directory or any tool_outputs dir.
	if isWrite {
		return fmt.Errorf("%w: spill directory is strictly read-only (%q)", ErrSecurityBlocked, trimmed)
	}

	_, err := m.resolveContainedDiskPath(trimmed)
	return err
}

func (m *SpillManager) resolveContainedDiskPath(rawPath string) (string, error) {
	if strings.ContainsRune(rawPath, '\x00') {
		return "", fmt.Errorf("%w: NUL byte in path", ErrSecurityBlocked)
	}
	cleaned := filepath.Clean(rawPath)
	if !filepath.IsAbs(cleaned) {
		// Reject relative traversal before joining.
		if strings.HasPrefix(cleaned, "..") || strings.Contains(cleaned, string(filepath.Separator)+"..") {
			return "", fmt.Errorf("%w: path traversal %q", ErrSecurityBlocked, rawPath)
		}
		cleaned = filepath.Join(m.spillDir, cleaned)
	}

	// Inspect Lstat first to block symlinks explicitly even if the target exists elsewhere.
	if fi, err := os.Lstat(cleaned); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: symlink access forbidden (%q)", ErrSecurityBlocked, rawPath)
		}
	}

	// Check eviction before symlink resolution (evicted file no longer exists on disk).
	m.mu.Lock()
	_, isEvictedPath := m.evicted[cleaned]
	baseID := strings.TrimSuffix(filepath.Base(cleaned), filepath.Ext(cleaned))
	_, isEvictedID := m.evicted[baseID]
	m.mu.Unlock()
	if isEvictedPath || isEvictedID {
		// Still ensure the lexical path is inside m.spillDir before reporting evicted.
		if isWithinDir(m.spillDir, cleaned) {
			return "", ErrSpillEvicted
		}
	}

	// Verify parent directory resolves cleanly inside canonDir (catches symlinked parent dirs and ../).
	parent := filepath.Dir(cleaned)
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		if !isWithinDir(m.spillDir, cleaned) {
			return "", fmt.Errorf("%w: path escapes session spill directory (%q)", ErrSecurityBlocked, rawPath)
		}
		return "", err
	}
	resolved := filepath.Join(resolvedParent, filepath.Base(cleaned))
	if !isWithinDir(m.canonDir, resolved) {
		return "", fmt.Errorf("%w: cross-session or out-of-scope spill access (%q)", ErrSecurityBlocked, rawPath)
	}
	return resolved, nil
}

func isWithinDir(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	if rel == "." {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ReadBytes reads the full content of a spill artifact (disk path or spill:// URI)
// under read-only containment checks and promotes the entry in the LRU cache.
func (m *SpillManager) ReadBytes(refOrPath string) ([]byte, error) {
	if err := m.CheckAccess(refOrPath, false); err != nil {
		return nil, err
	}

	if strings.HasPrefix(refOrPath, spillURIPrefix) {
		id := strings.TrimPrefix(refOrPath, spillURIPrefix)
		m.mu.Lock()
		defer m.mu.Unlock()
		if elem, ok := m.byID[id]; ok {
			m.lru.MoveToFront(elem)
			entry := elem.Value.(*spillEntry)
			return append([]byte(nil), entry.data...), nil
		}
		if _, wasEvicted := m.evicted[id]; wasEvicted {
			return nil, ErrSpillEvicted
		}
		return nil, os.ErrNotExist
	}

	resolved, err := m.resolveContainedDiskPath(refOrPath)
	if err != nil {
		return nil, err
	}

	// Open with O_NOFOLLOW to prevent TOCTOU symlink swaps.
	f, err := openFileNoFollow(resolved, os.O_RDONLY, 0)
	if err != nil {
		if isSymlinkLoopErr(err) {
			return nil, fmt.Errorf("%w: symlink rejected on open (%q)", ErrSecurityBlocked, refOrPath)
		}
		// Re-check eviction under lock in case concurrent LRU eviction removed the file
		// between resolveContainedDiskPath and openFileNoFollow.
		if errors.Is(err, os.ErrNotExist) && m.isEvictedDiskPath(refOrPath, resolved) {
			return nil, ErrSpillEvicted
		}
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%w: cannot read directory", ErrSecurityBlocked)
	}
	data := make([]byte, info.Size())
	if _, err := f.Read(data); err != nil && info.Size() > 0 {
		return nil, err
	}

	// Promote in LRU.
	m.mu.Lock()
	if elem, ok := m.byPath[refOrPath]; ok {
		m.lru.MoveToFront(elem)
	} else {
		baseID := strings.TrimSuffix(filepath.Base(resolved), filepath.Ext(resolved))
		if elem, ok := m.byID[baseID]; ok {
			m.lru.MoveToFront(elem)
		}
	}
	m.mu.Unlock()

	return data, nil
}

func (m *SpillManager) isEvictedDiskPath(refOrPath, resolved string) bool {
	cleaned := filepath.Clean(refOrPath)
	baseID := strings.TrimSuffix(filepath.Base(resolved), filepath.Ext(resolved))
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.evicted[cleaned]; ok {
		return true
	}
	if _, ok := m.evicted[resolved]; ok {
		return true
	}
	if _, ok := m.evicted[baseID]; ok {
		return true
	}
	return false
}

// ReadLines reads a 1-based line range [startLine, startLine+maxLines-1] from a spill artifact,
// emulating paginated read_file access to omitted middle lines.
func (m *SpillManager) ReadLines(refOrPath string, startLine, maxLines int) (string, error) {
	raw, err := m.ReadBytes(refOrPath)
	if err != nil {
		return "", err
	}
	lines := splitLines(string(raw))
	if startLine <= 0 {
		startLine = 1
	}
	if maxLines <= 0 {
		maxLines = 100
	}
	if startLine > len(lines) {
		return "", nil
	}
	end := startLine - 1 + maxLines
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[startLine-1:end], "\n"), nil
}

// Search scans a spill artifact with an RE2 regular expression (emulating rg/grep)
// and returns matching 1-based line numbers and contents.
func (m *SpillManager) Search(refOrPath, pattern string) ([]SearchMatch, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("resilience: invalid search pattern: %w", err)
	}
	raw, err := m.ReadBytes(refOrPath)
	if err != nil {
		return nil, err
	}
	lines := splitLines(string(raw))
	var matches []SearchMatch
	for idx, line := range lines {
		if re.MatchString(line) {
			matches = append(matches, SearchMatch{
				LineNumber: idx + 1,
				Line:       line,
			})
		}
	}
	return matches, nil
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	n := strings.Count(s, "\n") + 1
	if strings.HasSuffix(s, "\n") {
		n--
	}
	return n
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(s, "\n")
	return strings.Split(trimmed, "\n")
}

// buildHeadTailPreview builds a UTF-8 safe, line-aligned head+tail preview capped within
// maxBytes, including omitted line range, byte count, and read_file/rg retrieval hints.
func buildHeadTailPreview(content string, maxBytes int, ref SpillArtifactRef) string {
	footer := fmt.Sprintf(
		"\n[spill_artifact path=%q uri=%q sha256=%s size_bytes=%d total_lines=%d]\n"+
			"Hint: Use read_file (with offset/limit) or rg against %q to inspect omitted lines.",
		ref.Path, ref.URI, ref.SHA256, ref.SizeBytes, ref.TotalLines, ref.URI,
	)

	// Reserve space for omission marker and footer so preview stays compact.
	const markerReserve = 96
	budget := maxBytes - len(footer) - markerReserve
	if budget < 256 {
		budget = 256
	}
	headBudget := (budget * 6) / 10
	tailBudget := budget - headBudget

	lines := splitLines(content)
	if len(lines) <= 2 {
		// Single or two huge lines: slice by UTF-8 rune boundaries.
		head := sliceUTF8Prefix(content, headBudget)
		tail := sliceUTF8Suffix(content, tailBudget)
		omittedBytes := len(content) - len(head) - len(tail)
		if omittedBytes < 0 {
			omittedBytes = 0
		}
		marker := fmt.Sprintf("\n... [omitted lines 1..%d, %d bytes] ...\n", ref.TotalLines, omittedBytes)
		return head + marker + tail + footer
	}

	// Collect head lines within headBudget.
	headEnd := 0
	usedHead := 0
	for i := 0; i < len(lines); i++ {
		add := len(lines[i]) + 1
		if usedHead+add > headBudget && headEnd > 0 {
			break
		}
		if usedHead+add > headBudget && headEnd == 0 {
			// First line alone exceeds headBudget; slice it UTF-8 safely.
			head := sliceUTF8Prefix(lines[0], headBudget)
			tail := sliceUTF8Suffix(lines[len(lines)-1], tailBudget)
			omittedBytes := len(content) - len(head) - len(tail)
			if omittedBytes < 0 {
				omittedBytes = 0
			}
			marker := fmt.Sprintf("\n... [omitted lines 2..%d, %d bytes] ...\n", len(lines)-1, omittedBytes)
			return head + marker + tail + footer
		}
		usedHead += add
		headEnd = i + 1
	}

	// Collect tail lines within tailBudget, never overlapping headEnd.
	tailStart := len(lines)
	usedTail := 0
	for i := len(lines) - 1; i >= headEnd; i-- {
		add := len(lines[i]) + 1
		if usedTail+add > tailBudget && tailStart < len(lines) {
			break
		}
		if usedTail+add > tailBudget && tailStart == len(lines) {
			break
		}
		usedTail += add
		tailStart = i
	}

	// Guarantee at least one line is omitted when spilling on line-count overflow.
	if headEnd >= tailStart && len(lines) > 2 {
		headEnd = len(lines) / 3
		if headEnd < 1 {
			headEnd = 1
		}
		tailStart = len(lines) - len(lines)/3
		if tailStart <= headEnd {
			tailStart = headEnd + 1
		}
	}

	headText := strings.Join(lines[:headEnd], "\n")
	tailText := strings.Join(lines[tailStart:], "\n")
	omittedLinesStart := headEnd + 1
	omittedLinesEnd := tailStart
	omittedBytes := len(content) - len(headText) - len(tailText)
	if omittedBytes < 0 {
		omittedBytes = 0
	}

	marker := fmt.Sprintf("\n... [omitted lines %d..%d, %d bytes] ...\n", omittedLinesStart, omittedLinesEnd, omittedBytes)
	return headText + marker + tailText + footer
}

// TruncateUTF8HeadTail truncates s cleanly to at most maxBytes at valid UTF-8 rune boundaries.
func TruncateUTF8HeadTail(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const ellipsis = "\n... [truncated] ...\n"
	if maxBytes <= len(ellipsis)+8 {
		return sliceUTF8Prefix(s, maxBytes)
	}
	rem := maxBytes - len(ellipsis)
	headLen := (rem * 6) / 10
	tailLen := rem - headLen
	return sliceUTF8Prefix(s, headLen) + ellipsis + sliceUTF8Suffix(s, tailLen)
}

func sliceUTF8Prefix(s string, maxBytes int) string {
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

func sliceUTF8Suffix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}
