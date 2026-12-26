package scratch

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// ScratchConfig configures an isolated ephemeral ScratchDir.
type ScratchConfig struct {
	// BaseDir is the parent directory under which the isolated scratch root is created.
	// Defaults to os.TempDir() when empty.
	BaseDir string
	// Prefix is the directory name prefix passed to os.MkdirTemp (defaults to "gag-scratch-").
	Prefix string
	// MaxFiles caps the number of files in the workspace (defaults to DefaultMaxScratchFiles = 32).
	MaxFiles int
	// MaxFileBytes caps any single file size (defaults to DefaultMaxScratchFileBytes = 256 KiB).
	MaxFileBytes int64
	// MaxTotalBytes caps aggregate workspace bytes (defaults to DefaultMaxScratchTotalBytes = 4 MiB).
	MaxTotalBytes int64
	// RetainScratchOnDormant keeps the materialized directory intact when Dormant() is entered,
	// allowing resumable subagents / turns to reuse scratch until Evict/Destroy is called.
	RetainScratchOnDormant bool
	// DormantTTL optionally records the retention TTL while dormant.
	DormantTTL time.Duration
	// DisableUnsafeTextCheck disables ValidateSafeText for trusted binary scenarios (false by default).
	DisableUnsafeTextCheck bool
}

// ScratchFileInfo describes one regular file stored in a ScratchDir.
type ScratchFileInfo struct {
	Path      string    `json:"path"`
	SizeBytes int64     `json:"size_bytes"`
	Mode      uint32    `json:"mode"`
	ModTime   time.Time `json:"mod_time"`
}

// ScratchStats captures current directory state and quota consumption.
type ScratchStats struct {
	Created                bool      `json:"created"`
	Dormant                bool      `json:"dormant"`
	Closed                 bool      `json:"closed"`
	RetainScratchOnDormant bool      `json:"retain_scratch_on_dormant"`
	RootDir                string    `json:"root_dir,omitempty"`
	FileCount              int       `json:"file_count"`
	TotalBytes             int64     `json:"total_bytes"`
	DormantUntil           time.Time `json:"dormant_until,omitempty"`
}

// ScratchDir manages a lazily-created, permission-hardened (0700/0600),
// quota-enforced, symlink-safe ephemeral scratch workspace.
type ScratchDir struct {
	mu            sync.Mutex
	cfg           ScratchConfig
	rootDir       string
	created       bool
	dormant       bool
	dormantUntil  time.Time
	closed        bool
	dirCreateSeq  int
	onCreateHook  func(dir string)
}

// NewScratchDir constructs a lazily initialized ScratchDir. No directory is created
// on disk until the first write (or explicit EnsureDir call).
func NewScratchDir(cfg ScratchConfig) *ScratchDir {
	if cfg.Prefix == "" {
		cfg.Prefix = "gag-scratch-"
	}
	if cfg.MaxFiles <= 0 {
		cfg.MaxFiles = DefaultMaxScratchFiles
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = DefaultMaxScratchFileBytes
	}
	if cfg.MaxTotalBytes <= 0 {
		cfg.MaxTotalBytes = DefaultMaxScratchTotalBytes
	}
	return &ScratchDir{cfg: cfg}
}

// Created reports whether the underlying filesystem directory has been materialized.
func (s *ScratchDir) Created() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.created
}

// RootDir returns the materialized scratch root directory path, or "" if not yet created.
func (s *ScratchDir) RootDir() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rootDir
}

// Stats returns a thread-safe snapshot of workspace state and quota usage.
func (s *ScratchDir) Stats() ScratchStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := ScratchStats{
		Created:                s.created,
		Dormant:                s.dormant,
		Closed:                 s.closed,
		RetainScratchOnDormant: s.cfg.RetainScratchOnDormant,
		RootDir:                s.rootDir,
		DormantUntil:           s.dormantUntil,
	}
	if s.created && !s.closed && s.rootDir != "" {
		files, total, err := s.scanUsageLocked()
		if err == nil {
			st.FileCount = files
			st.TotalBytes = total
		}
	}
	return st
}

// EnsureDir lazily materializes the 0700 scratch root directory if not yet created.
func (s *ScratchDir) EnsureDir() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ensureDirLocked()
}

func (s *ScratchDir) ensureDirLocked() (string, error) {
	if s.closed {
		return "", ErrScratchClosed
	}
	if s.created && s.rootDir != "" {
		return s.rootDir, nil
	}
	base := s.cfg.BaseDir
	if base != "" {
		if err := os.MkdirAll(base, ScratchDirPerm); err != nil {
			return "", fmt.Errorf("scratch: create base dir: %w", err)
		}
	}
	dir, err := os.MkdirTemp(base, s.cfg.Prefix)
	if err != nil {
		return "", fmt.Errorf("scratch: mkdirtemp: %w", err)
	}
	if err := os.Chmod(dir, ScratchDirPerm); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("scratch: chmod root: %w", err)
	}
	s.rootDir = dir
	s.created = true
	s.dormant = false
	s.dirCreateSeq++
	if s.onCreateHook != nil {
		s.onCreateHook(dir)
	}
	return dir, nil
}

// MarkDormant transitions the workspace into dormant state.
// If RetainScratchOnDormant is true, the directory is preserved on disk for future Resume();
// otherwise the directory is immediately cleaned up.
func (s *ScratchDir) MarkDormant() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.dormant = true
	if s.cfg.DormantTTL > 0 {
		s.dormantUntil = time.Now().UTC().Add(s.cfg.DormantTTL)
	}
	if !s.cfg.RetainScratchOnDormant {
		return s.removeDirLocked()
	}
	return nil
}

// Resume reactivates a dormant workspace so previously retained files remain usable.
func (s *ScratchDir) Resume() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrScratchClosed
	}
	s.dormant = false
	s.dormantUntil = time.Time{}
	return nil
}

// Cleanup ends the current turn or execution scope. If the workspace is dormant and
// RetainScratchOnDormant is enabled, the directory is preserved until Evict/Destroy;
// otherwise it is removed immediately.
func (s *ScratchDir) Cleanup() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dormant && s.cfg.RetainScratchOnDormant {
		return nil
	}
	return s.destroyLocked()
}

// Destroy unconditionally deletes the scratch directory (even when RetainScratchOnDormant
// is enabled) and marks the workspace permanently closed.
func (s *ScratchDir) Destroy() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.destroyLocked()
}

// Evict unconditionally deletes a dormant or active scratch directory and closes it.
func (s *ScratchDir) Evict() error {
	return s.Destroy()
}

func (s *ScratchDir) destroyLocked() error {
	err := s.removeDirLocked()
	s.closed = true
	s.dormant = false
	s.dormantUntil = time.Time{}
	return err
}

func (s *ScratchDir) removeDirLocked() error {
	if s.rootDir == "" {
		s.created = false
		return nil
	}
	dir := s.rootDir
	s.rootDir = ""
	s.created = false
	return os.RemoveAll(dir)
}

var reservedExactNames = map[string]struct{}{
	"con":             {},
	"prn":             {},
	"aux":             {},
	"nul":             {},
	"com1":            {},
	"com2":            {},
	"com3":            {},
	"com4":            {},
	"com5":            {},
	"com6":            {},
	"com7":            {},
	"com8":            {},
	"com9":            {},
	"lpt1":            {},
	"lpt2":            {},
	"lpt3":            {},
	"lpt4":            {},
	"lpt5":            {},
	"lpt6":            {},
	"lpt7":            {},
	"lpt8":            {},
	"lpt9":            {},
	"id_rsa":          {},
	"id_rsa.pub":      {},
	"id_ed25519":      {},
	"id_ed25519.pub":  {},
	"id_ecdsa":        {},
	"id_dsa":          {},
	"credentials":     {},
	"credentials.json": {},
	"credentials.yaml": {},
	"credentials.yml":  {},
	"authorized_keys": {},
	"known_hosts":     {},
	"passwd":          {},
	"shadow":          {},
}

// ValidateRelativePath validates and normalizes a scratch-relative POSIX path,
// rejecting absolute paths, drive prefixes, `..` traversal, control characters,
// hidden dot-files/directories (.env, .git, etc.), and reserved sensitive filenames.
func ValidateRelativePath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == 0 || c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("%w: control or NUL byte in path", ErrInvalidPath)
		}
	}
	// Reject backslashes and Windows drive prefixes (e.g. C:\foo) and absolute POSIX paths.
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: backslash not permitted in relative path", ErrInvalidPath)
	}
	if strings.HasPrefix(raw, "/") || (len(raw) >= 2 && raw[1] == ':') {
		return "", fmt.Errorf("%w: absolute path not allowed: %q", ErrInvalidPath, raw)
	}

	rawParts := strings.Split(raw, "/")
	cleanedParts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			return "", fmt.Errorf("%w: empty or dot segment in %q", ErrInvalidPath, raw)
		}
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal not allowed in %q", ErrInvalidPath, raw)
		}
		if err := validateSegmentName(seg); err != nil {
			return "", err
		}
		cleanedParts = append(cleanedParts, seg)
	}
	joined := path.Join(cleanedParts...)
	if joined == "" || joined == "." || strings.HasPrefix(joined, "..") || strings.HasPrefix(joined, "/") {
		return "", fmt.Errorf("%w: invalid normalized path %q", ErrInvalidPath, raw)
	}
	return joined, nil
}

func validateSegmentName(seg string) error {
	// Block all hidden dot-prefixed segments (.env, .env.local, .git, .ssh, hidden dot-escape).
	if strings.HasPrefix(seg, ".") {
		return fmt.Errorf("%w: hidden or dot-prefixed entry %q", ErrReservedFilename, seg)
	}
	lower := strings.ToLower(seg)
	if _, bad := reservedExactNames[lower]; bad {
		return fmt.Errorf("%w: reserved filename %q", ErrReservedFilename, seg)
	}
	// Check Windows device stem before extension (e.g., CON.txt, NUL.log).
	if dot := strings.IndexByte(lower, '.'); dot > 0 {
		stem := lower[:dot]
		if _, bad := reservedExactNames[stem]; bad {
			return fmt.Errorf("%w: reserved device basename %q", ErrReservedFilename, seg)
		}
	}
	if strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".key") {
		return fmt.Errorf("%w: sensitive key file extension %q", ErrReservedFilename, seg)
	}
	return nil
}

// resolveSafePathLocked verifies every path component under s.rootDir against symlinks
// and returns the clean absolute path inside s.rootDir.
func (s *ScratchDir) resolveSafePathLocked(rel string) (string, string, error) {
	norm, err := ValidateRelativePath(rel)
	if err != nil {
		return "", "", err
	}
	if s.rootDir == "" {
		return norm, "", nil
	}
	// Verify rootDir itself is not a symlink.
	if info, err := os.Lstat(s.rootDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("%w: scratch root is a symlink", ErrSymlinkEscape)
		}
	}

	cur := s.rootDir
	parts := strings.Split(norm, "/")
	for i, seg := range parts {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("%w: symlink component %q", ErrSymlinkEscape, seg)
		}
		if i < len(parts)-1 && !info.IsDir() {
			return "", "", fmt.Errorf("%w: non-directory parent component %q", ErrInvalidPath, seg)
		}
	}
	// Final prefix boundary check.
	cleanRoot := filepath.Clean(s.rootDir)
	cleanTarget := filepath.Clean(cur)
	if !strings.HasPrefix(cleanTarget, cleanRoot+string(filepath.Separator)) {
		return "", "", fmt.Errorf("%w: path escapes scratch root", ErrInvalidPath)
	}
	return norm, cleanTarget, nil
}

// WriteFile writes data to relPath (overwriting if it exists), lazily creating the
// scratch directory on first write and strictly enforcing permissions, symlink safety,
// unsafeText validation, and file/size/total quotas without damaging existing files on error.
func (s *ScratchDir) WriteFile(relPath string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeFileLocked(relPath, data, false)
}

// AppendFile appends data to relPath (creating it if needed), enforcing all guards and quotas.
func (s *ScratchDir) AppendFile(relPath string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeFileLocked(relPath, data, true)
}

func (s *ScratchDir) writeFileLocked(relPath string, data []byte, appendMode bool) error {
	if s.closed {
		return ErrScratchClosed
	}
	if _, err := ValidateRelativePath(relPath); err != nil {
		return err
	}
	if !s.cfg.DisableUnsafeTextCheck {
		if err := ValidateSafeText(data); err != nil {
			return err
		}
	}
	// Pre-check single file cap before even materializing root dir on a fresh invalid write.
	if !appendMode && int64(len(data)) > s.cfg.MaxFileBytes {
		return fmt.Errorf("%w: %d bytes > max %d bytes", ErrScratchFileTooLarge, len(data), s.cfg.MaxFileBytes)
	}
	if int64(len(data)) > s.cfg.MaxTotalBytes {
		return fmt.Errorf("%w: %d bytes > max total %d bytes", ErrScratchQuotaExceeded, len(data), s.cfg.MaxTotalBytes)
	}

	if _, err := s.ensureDirLocked(); err != nil {
		return err
	}
	norm, absPath, err := s.resolveSafePathLocked(relPath)
	if err != nil {
		return err
	}

	// Check existing file state (if any).
	var existingData []byte
	var existingSize int64
	fileExists := false
	if info, statErr := os.Lstat(absPath); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: target %q is a symlink", ErrSymlinkEscape, norm)
		}
		if info.IsDir() {
			return fmt.Errorf("%w: %q is a directory", ErrInvalidPath, norm)
		}
		fileExists = true
		existingSize = info.Size()
		if appendMode {
			existingData, err = os.ReadFile(absPath)
			if err != nil {
				return err
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}

	finalData := data
	if appendMode && fileExists {
		combined := make([]byte, len(existingData)+len(data))
		copy(combined, existingData)
		copy(combined[len(existingData):], data)
		finalData = combined
	}

	if int64(len(finalData)) > s.cfg.MaxFileBytes {
		return fmt.Errorf("%w: %d bytes > max %d bytes", ErrScratchFileTooLarge, len(finalData), s.cfg.MaxFileBytes)
	}

	fileCount, totalBytes, err := s.scanUsageLocked()
	if err != nil {
		return err
	}
	newFileCount := fileCount
	if !fileExists {
		newFileCount++
	}
	if newFileCount > s.cfg.MaxFiles {
		return fmt.Errorf("%w: %d files > max %d", ErrScratchFileLimit, newFileCount, s.cfg.MaxFiles)
	}
	newTotalBytes := totalBytes - existingSize + int64(len(finalData))
	if newTotalBytes > s.cfg.MaxTotalBytes {
		return fmt.Errorf("%w: %d bytes > max total %d bytes", ErrScratchQuotaExceeded, newTotalBytes, s.cfg.MaxTotalBytes)
	}

	// Create parent subdirectories with 0700 permissions (checking symlinks along the way).
	parentDir := filepath.Dir(absPath)
	if err := s.mkdirAllSecureLocked(parentDir); err != nil {
		return err
	}

	// Atomic write via sibling temp file + rename so failed writes never corrupt existing data.
	tmp, err := os.CreateTemp(parentDir, ".gag-tmp-*")
	if err != nil {
		return fmt.Errorf("scratch: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(ScratchFilePerm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(finalData); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Re-verify no symlink was swapped in before atomic rename.
	if info, lerr := os.Lstat(absPath); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink race detected at %q", ErrSymlinkEscape, norm)
	}
	if err := os.Rename(tmpPath, absPath); err != nil {
		return err
	}
	cleanupTmp = false
	if err := os.Chmod(absPath, ScratchFilePerm); err != nil {
		return err
	}
	return nil
}

func (s *ScratchDir) mkdirAllSecureLocked(targetDir string) error {
	cleanRoot := filepath.Clean(s.rootDir)
	cleanTarget := filepath.Clean(targetDir)
	if cleanTarget == cleanRoot {
		return nil
	}
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: subdir escapes root", ErrInvalidPath)
	}
	cur := cleanRoot
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: symlink dir %q", ErrSymlinkEscape, seg)
			}
			if !info.IsDir() {
				return fmt.Errorf("%w: non-directory component %q", ErrInvalidPath, seg)
			}
			continue
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return lerr
		}
		if err := os.Mkdir(cur, ScratchDirPerm); err != nil {
			return err
		}
		if err := os.Chmod(cur, ScratchDirPerm); err != nil {
			return err
		}
	}
	return nil
}

// ReadFile reads a regular file from the scratch directory after verifying path and symlink safety.
// Does NOT materialize the scratch directory if it has never been created.
func (s *ScratchDir) ReadFile(relPath string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrScratchClosed
	}
	if _, err := ValidateRelativePath(relPath); err != nil {
		return nil, err
	}
	if !s.created || s.rootDir == "" {
		return nil, fmt.Errorf("%w: %s", spi.ErrNotFound, relPath)
	}
	norm, absPath, err := s.resolveSafePathLocked(relPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", spi.ErrNotFound, norm)
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlinkEscape, norm)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%w: %s is a directory", ErrInvalidPath, norm)
	}
	return os.ReadFile(absPath)
}

// Exists reports whether relPath exists as a safe regular file in the scratch workspace.
func (s *ScratchDir) Exists(relPath string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.created || s.rootDir == "" {
		return false
	}
	_, absPath, err := s.resolveSafePathLocked(relPath)
	if err != nil {
		return false
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

// ListFiles lists all regular files in the scratch directory in sorted relative POSIX path order.
// Always returns a non-nil slice ([]ScratchFileInfo{} when empty). Does NOT materialize a lazy dir.
func (s *ScratchDir) ListFiles() ([]ScratchFileInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return []ScratchFileInfo{}, ErrScratchClosed
	}
	if !s.created || s.rootDir == "" {
		return []ScratchFileInfo{}, nil
	}
	files := make([]ScratchFileInfo, 0)
	err := filepath.WalkDir(s.rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == s.rootDir {
			return nil
		}
		// Skip internal temp files during atomic writes.
		if strings.HasPrefix(d.Name(), ".gag-tmp-") {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(s.rootDir, p)
		if err != nil {
			return err
		}
		files = append(files, ScratchFileInfo{
			Path:      filepath.ToSlash(rel),
			SizeBytes: info.Size(),
			Mode:      uint32(info.Mode().Perm()),
			ModTime:   info.ModTime().UTC(),
		})
		return nil
	})
	if err != nil {
		return []ScratchFileInfo{}, err
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].Path < files[j].Path
	})
	return files, nil
}

func (s *ScratchDir) scanUsageLocked() (int, int64, error) {
	if !s.created || s.rootDir == "" {
		return 0, 0, nil
	}
	var count int
	var total int64
	err := filepath.WalkDir(s.rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == s.rootDir || d.IsDir() || strings.HasPrefix(d.Name(), ".gag-tmp-") {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		count++
		total += info.Size()
		return nil
	})
	return count, total, err
}

// SnapshotAttachments reads, redacts (via pkg/security/redactor), and caps the requested
// relative scratch files into immutable in-memory snapshots so they survive directory cleanup.
func (s *ScratchDir) SnapshotAttachments(
	paths []string,
	maxFiles int,
	maxFileBytes int,
	strictBounds bool,
	red *redactor.Redactor,
) ([]AttachedFileSnapshot, bool, error) {
	if maxFiles <= 0 {
		maxFiles = MaxAttachFiles
	}
	if maxFileBytes <= 0 {
		maxFileBytes = MaxAttachFileBytes
	}
	if red == nil {
		red = redactor.New()
	}
	if len(paths) == 0 {
		return []AttachedFileSnapshot{}, false, nil
	}
	truncatedList := false
	selected := paths
	if len(selected) > maxFiles {
		if strictBounds {
			return nil, false, fmt.Errorf("%w: attach_files count %d exceeds limit %d", spi.ErrInvalidArgument, len(selected), maxFiles)
		}
		selected = selected[:maxFiles]
		truncatedList = true
	}

	out := make([]AttachedFileSnapshot, 0, len(selected))
	seen := make(map[string]struct{}, len(selected))
	anyTruncated := truncatedList
	for _, p := range selected {
		norm, err := ValidateRelativePath(p)
		if err != nil {
			return nil, false, err
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}

		raw, err := s.ReadFile(norm)
		if err != nil {
			return nil, false, fmt.Errorf("scratch: snapshot %q: %w", norm, err)
		}
		if strictBounds && len(raw) > maxFileBytes {
			return nil, false, fmt.Errorf("%w: attached file %q size %d exceeds limit %d", spi.ErrInvalidArgument, norm, len(raw), maxFileBytes)
		}
		redactedText, hits := red.RedactString(string(raw))
		content, fileTrunc := TruncateUTF8(redactedText, maxFileBytes)
		if fileTrunc {
			anyTruncated = true
		}
		sum := sha256.Sum256([]byte(content))
		out = append(out, AttachedFileSnapshot{
			Path:          norm,
			SizeBytes:     len(content),
			SHA256:        hex.EncodeToString(sum[:]),
			Content:       content,
			Truncated:     fileTrunc,
			RedactedCount: hits,
		})
	}
	return out, anyTruncated, nil
}
