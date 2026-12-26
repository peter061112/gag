package isolated

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

const maxDiffTextBytes = 256 * 1024

// TreeEntry is a normalized representation of one non-ignored file or symlink
// used to produce 100% isomorphic WorkspaceDiff across all 5 CoW backends.
type TreeEntry struct {
	Path          string
	Mode          uint32 // normalized POSIX permission bits (0755, 0644, etc.)
	IsSymlink     bool
	SymlinkTarget string
	IsBinary      bool
	ContentSHA256 string
	Size          int64
}

// Equal reports whether two TreeEntries represent the exact same file state.
func (e TreeEntry) Equal(other TreeEntry) bool {
	return e.Path == other.Path &&
		e.Mode == other.Mode &&
		e.IsSymlink == other.IsSymlink &&
		e.SymlinkTarget == other.SymlinkTarget &&
		e.IsBinary == other.IsBinary &&
		e.ContentSHA256 == other.ContentSHA256
}

// TreeSnapshot captures the immutable normalized workspace tree state and its
// deterministic SHA-256 tree hash.
type TreeSnapshot struct {
	RootDir  string
	TreeHash string
	Entries  map[string]TreeEntry
}

// IgnoreMatcher evaluates .gagignore rules consistently across all CoW backends.
type IgnoreMatcher struct {
	rules []ignoreRule
}

type ignoreRule struct {
	pattern  string
	negated  bool
	dirOnly  bool
	anchored bool
}

// LoadGagIgnore reads <rootDir>/.gagignore if present and builds an IgnoreMatcher.
func LoadGagIgnore(rootDir string) *IgnoreMatcher {
	raw, err := os.ReadFile(filepath.Join(rootDir, ".gagignore"))
	if err != nil {
		return &IgnoreMatcher{}
	}
	return ParseGagIgnore(string(raw))
}

// ParseGagIgnore parses .gagignore text lines.
func ParseGagIgnore(content string) *IgnoreMatcher {
	var rules []ignoreRule
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r := ignoreRule{}
		if strings.HasPrefix(line, "!") {
			r.negated = true
			line = strings.TrimPrefix(line, "!")
		}
		if strings.HasPrefix(line, "/") {
			r.anchored = true
			line = strings.TrimPrefix(line, "/")
		}
		if strings.HasSuffix(line, "/") {
			r.dirOnly = true
			line = strings.TrimSuffix(line, "/")
		}
		if line == "" {
			continue
		}
		if strings.Contains(line, "/") {
			r.anchored = true
		}
		r.pattern = path.Clean(line)
		rules = append(rules, r)
	}
	return &IgnoreMatcher{rules: rules}
}

// Match reports whether relPath (slash-separated) should be ignored.
func (m *IgnoreMatcher) Match(relPath string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	rel := path.Clean(filepath.ToSlash(relPath))
	base := path.Base(rel)
	ignored := false
	for _, r := range m.rules {
		if r.dirOnly && !isDir {
			// Also match files inside an ignored directory prefix.
			if strings.HasPrefix(rel, r.pattern+"/") {
				ignored = !r.negated
			}
			continue
		}
		var matched bool
		if r.anchored {
			matched = globMatch(r.pattern, rel) || strings.HasPrefix(rel, r.pattern+"/")
		} else {
			matched = globMatch(r.pattern, base) || globMatch(r.pattern, rel) || hasSegmentMatch(rel, r.pattern)
		}
		if matched {
			ignored = !r.negated
		}
	}
	return ignored
}

func hasSegmentMatch(rel, pattern string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if globMatch(pattern, seg) {
			return true
		}
	}
	return false
}

func globMatch(pattern, name string) bool {
	if strings.Contains(pattern, "**") {
		parts := strings.Split(pattern, "**")
		if len(parts) == 2 {
			prefix := strings.TrimSuffix(parts[0], "/")
			suffix := strings.TrimPrefix(parts[1], "/")
			if prefix != "" && !strings.HasPrefix(name, prefix) {
				return false
			}
			if suffix != "" {
				if ok, _ := path.Match(suffix, path.Base(name)); ok {
					return true
				}
				return strings.HasSuffix(name, suffix)
			}
			return true
		}
	}
	ok, err := path.Match(pattern, name)
	return err == nil && ok
}

// CaptureTreeSnapshot walks rootDir and computes a deterministic, backend-agnostic
// TreeSnapshot respecting .gagignore, untracked files, symlinks (no deref), binary
// detection, and POSIX mode bits.
func CaptureTreeSnapshot(rootDir string) (*TreeSnapshot, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	ignore := LoadGagIgnore(absRoot)
	entries := make(map[string]TreeEntry)

	err = filepath.WalkDir(absRoot, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relFS, err := filepath.Rel(absRoot, fullPath)
		if err != nil {
			return err
		}
		if relFS == "." {
			return nil
		}
		rel := filepath.ToSlash(relFS)
		base := d.Name()
		if base == ".git" || base == DefaultDTFSSandboxDirName || base == DefaultDTFSTrashDirName {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if ignore.Match(rel, d.IsDir()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := os.Lstat(fullPath)
		if err != nil {
			return err
		}
		mode := info.Mode()
		if mode.IsDir() {
			return nil
		}
		if mode&os.ModeSymlink != 0 {
			target, err := os.Readlink(fullPath)
			if err != nil {
				return err
			}
			sum := sha256.Sum256([]byte("symlink:" + target))
			entries[rel] = TreeEntry{
				Path:          rel,
				Mode:          0o777,
				IsSymlink:     true,
				SymlinkTarget: target,
				ContentSHA256: hex.EncodeToString(sum[:]),
				Size:          int64(len(target)),
			}
			return nil
		}
		if !mode.IsRegular() {
			return nil
		}
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		entries[rel] = TreeEntry{
			Path:          rel,
			Mode:          uint32(mode.Perm()),
			IsSymlink:     false,
			IsBinary:      isBinaryBytes(raw),
			ContentSHA256: hex.EncodeToString(sum[:]),
			Size:          int64(len(raw)),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return &TreeSnapshot{
		RootDir:  absRoot,
		TreeHash: computeTreeHash(entries),
		Entries:  entries,
	}, nil
}

func computeTreeHash(entries map[string]TreeEntry) string {
	paths := make([]string, 0, len(entries))
	for p := range entries {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	h := sha256.New()
	for _, p := range paths {
		e := entries[p]
		kind := "file"
		if e.IsSymlink {
			kind = "symlink"
		}
		fmt.Fprintf(h, "%s\x00%s\x00%04o\x00%s\n", e.Path, kind, e.Mode, e.ContentSHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func isBinaryBytes(b []byte) bool {
	n := len(b)
	if n > 8192 {
		n = 8192
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

// ComputeWorkspaceDiff computes a 100% deterministic, backend-agnostic spi.WorkspaceDiff
// between baseline snapshot (baseSnap, baseDir) and headDir (cloneDir).
func ComputeWorkspaceDiff(baseSnap *TreeSnapshot, headDir, baseCommitSHA string) (*spi.WorkspaceDiff, error) {
	if baseSnap == nil {
		return nil, fmt.Errorf("isolated: nil baseline snapshot")
	}
	headSnap, err := CaptureTreeSnapshot(headDir)
	if err != nil {
		return nil, fmt.Errorf("capture head tree snapshot: %w", err)
	}

	diff := &spi.WorkspaceDiff{
		BaseTreeHash:  baseSnap.TreeHash,
		HeadTreeHash:  headSnap.TreeHash,
		BaseCommitSHA: baseCommitSHA,
	}

	var addedPaths, deletedPaths, modifiedPaths []string
	for p := range headSnap.Entries {
		if _, ok := baseSnap.Entries[p]; !ok {
			addedPaths = append(addedPaths, p)
		}
	}
	for p, baseE := range baseSnap.Entries {
		headE, ok := headSnap.Entries[p]
		if !ok {
			deletedPaths = append(deletedPaths, p)
			continue
		}
		if !baseE.Equal(headE) {
			modifiedPaths = append(modifiedPaths, p)
		}
	}
	slices.Sort(addedPaths)
	slices.Sort(deletedPaths)
	slices.Sort(modifiedPaths)

	// Deterministic exact-content rename pairing (1-to-1 by ContentSHA256 + IsSymlink).
	type renamePair struct {
		oldPath string
		newPath string
	}
	var renames []renamePair
	usedAdded := make(map[string]bool)
	usedDeleted := make(map[string]bool)

	for _, delP := range deletedPaths {
		delE := baseSnap.Entries[delP]
		for _, addP := range addedPaths {
			if usedAdded[addP] {
				continue
			}
			addE := headSnap.Entries[addP]
			if delE.IsSymlink == addE.IsSymlink &&
				delE.ContentSHA256 == addE.ContentSHA256 &&
				delE.Size > 0 {
				usedDeleted[delP] = true
				usedAdded[addP] = true
				renames = append(renames, renamePair{oldPath: delP, newPath: addP})
				break
			}
		}
	}

	var finalAdded, finalDeleted []string
	for _, p := range addedPaths {
		if !usedAdded[p] {
			finalAdded = append(finalAdded, p)
		}
	}
	for _, p := range deletedPaths {
		if !usedDeleted[p] {
			finalDeleted = append(finalDeleted, p)
		}
	}

	diff.Added = finalAdded
	diff.Modified = modifiedPaths
	diff.Deleted = finalDeleted
	for _, rp := range renames {
		diff.Renamed = append(diff.Renamed, rp.oldPath+" -> "+rp.newPath)
	}

	var patchBuf strings.Builder

	// Build normalized DiffFile entries in deterministic path order.
	allFiles := make([]spi.DiffFile, 0, len(finalAdded)+len(modifiedPaths)+len(finalDeleted)+len(renames))

	for _, p := range finalAdded {
		headE := headSnap.Entries[p]
		df, patch := buildDiffFileEntry(spi.DiffFileAdded, "", p, TreeEntry{}, headE, baseSnap.RootDir, headSnap.RootDir)
		allFiles = append(allFiles, df)
		patchBuf.WriteString(patch)
	}
	for _, p := range modifiedPaths {
		baseE := baseSnap.Entries[p]
		headE := headSnap.Entries[p]
		df, patch := buildDiffFileEntry(spi.DiffFileModified, "", p, baseE, headE, baseSnap.RootDir, headSnap.RootDir)
		allFiles = append(allFiles, df)
		patchBuf.WriteString(patch)
	}
	for _, p := range finalDeleted {
		baseE := baseSnap.Entries[p]
		df, patch := buildDiffFileEntry(spi.DiffFileDeleted, "", p, baseE, TreeEntry{}, baseSnap.RootDir, headSnap.RootDir)
		allFiles = append(allFiles, df)
		patchBuf.WriteString(patch)
	}
	for _, rp := range renames {
		baseE := baseSnap.Entries[rp.oldPath]
		headE := headSnap.Entries[rp.newPath]
		df, patch := buildDiffFileEntry(spi.DiffFileRenamed, rp.oldPath, rp.newPath, baseE, headE, baseSnap.RootDir, headSnap.RootDir)
		allFiles = append(allFiles, df)
		patchBuf.WriteString(patch)
	}

	slices.SortFunc(allFiles, func(a, b spi.DiffFile) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.OldPath, b.OldPath)
	})
	diff.Files = allFiles
	diff.UnifiedPatch = patchBuf.String()
	return diff, nil
}

func buildDiffFileEntry(
	kind spi.DiffFileKind,
	oldPath, newPath string,
	baseE, headE TreeEntry,
	baseRoot, headRoot string,
) (spi.DiffFile, string) {
	df := spi.DiffFile{
		Path:     newPath,
		OldPath:  oldPath,
		FileKind: kind,
		ModeOld:  baseE.Mode,
		ModeNew:  headE.Mode,
	}

	switch kind {
	case spi.DiffFileAdded:
		df.IsBinary = headE.IsBinary
		df.IsSymlink = headE.IsSymlink
		df.SymlinkTarget = headE.SymlinkTarget
		df.ContentSHA256 = headE.ContentSHA256
	case spi.DiffFileDeleted:
		df.IsBinary = baseE.IsBinary
		df.IsSymlink = baseE.IsSymlink
		df.SymlinkTarget = baseE.SymlinkTarget
		df.ContentSHA256 = baseE.ContentSHA256
	case spi.DiffFileModified, spi.DiffFileRenamed:
		df.IsBinary = baseE.IsBinary || headE.IsBinary
		df.IsSymlink = headE.IsSymlink
		df.SymlinkTarget = headE.SymlinkTarget
		df.ContentSHA256 = headE.ContentSHA256
	}

	// Symlink diff
	if baseE.IsSymlink || headE.IsSymlink {
		var b strings.Builder
		fmt.Fprintf(&b, "diff --git a/%s b/%s\n", choosePath(oldPath, newPath), newPath)
		if kind == spi.DiffFileRenamed {
			fmt.Fprintf(&b, "rename from %s\nrename to %s\n", oldPath, newPath)
		}
		if baseE.IsSymlink && headE.IsSymlink {
			fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-%s\n+%s\n", choosePath(oldPath, newPath), newPath, baseE.SymlinkTarget, headE.SymlinkTarget)
		} else if headE.IsSymlink {
			fmt.Fprintf(&b, "--- /dev/null\n+++ b/%s\n@@ -0,0 +1 @@\n+%s\n", newPath, headE.SymlinkTarget)
		} else {
			fmt.Fprintf(&b, "--- a/%s\n+++ /dev/null\n@@ -1 +0,0 @@\n-%s\n", newPath, baseE.SymlinkTarget)
		}
		return df, b.String()
	}

	// Rename with identical content (possibly mode change)
	if kind == spi.DiffFileRenamed {
		var b strings.Builder
		fmt.Fprintf(&b, "diff --git a/%s b/%s\nrename from %s\nrename to %s\n", oldPath, newPath, oldPath, newPath)
		if baseE.Mode != headE.Mode {
			fmt.Fprintf(&b, "old mode %06o\nnew mode %06o\n", baseE.Mode, headE.Mode)
		}
		return df, b.String()
	}

	// Binary file diff
	if df.IsBinary {
		oldHdr := "a/" + newPath
		newHdr := "b/" + newPath
		if kind == spi.DiffFileAdded {
			oldHdr = "/dev/null"
		}
		if kind == spi.DiffFileDeleted {
			newHdr = "/dev/null"
		}
		return df, fmt.Sprintf("diff --git a/%s b/%s\n--- %s\n+++ %s\nBinary files differ (sha256:%s)\n",
			newPath, newPath, oldHdr, newHdr, df.ContentSHA256)
	}

	var oldBytes, newBytes []byte
	oldExists := kind != spi.DiffFileAdded
	newExists := kind != spi.DiffFileDeleted
	if oldExists {
		oldBytes, _ = os.ReadFile(filepath.Join(baseRoot, filepath.FromSlash(newPath)))
	}
	if newExists {
		newBytes, _ = os.ReadFile(filepath.Join(headRoot, filepath.FromSlash(newPath)))
	}

	var hdr strings.Builder
	fmt.Fprintf(&hdr, "diff --git a/%s b/%s\n", newPath, newPath)
	if oldExists && newExists && baseE.Mode != headE.Mode {
		fmt.Fprintf(&hdr, "old mode %06o\nnew mode %06o\n", baseE.Mode, headE.Mode)
	}
	if oldExists && newExists && bytes.Equal(oldBytes, newBytes) {
		return df, hdr.String()
	}

	hunks, ins, dels, unified := buildUnifiedDiffHunks(newPath, oldBytes, newBytes, oldExists, newExists)
	df.Hunks = hunks
	df.Insertions = ins
	df.Deletions = dels
	hdr.WriteString(unified)
	return df, hdr.String()
}

func choosePath(oldPath, newPath string) string {
	if oldPath != "" {
		return oldPath
	}
	return newPath
}

type diffOp struct {
	kind byte // ' ', '-', '+'
	text string
}

func buildUnifiedDiffHunks(relPath string, oldBytes, newBytes []byte, oldExists, newExists bool) ([]spi.DiffHunk, int, int, string) {
	oldHdr := "a/" + relPath
	newHdr := "b/" + relPath
	if !oldExists {
		oldHdr = "/dev/null"
	}
	if !newExists {
		newHdr = "/dev/null"
	}
	if len(oldBytes) > maxDiffTextBytes || len(newBytes) > maxDiffTextBytes {
		return nil, 0, 0, fmt.Sprintf("--- %s\n+++ %s\n@@ large file diff truncated (old=%d bytes, new=%d bytes) @@\n",
			oldHdr, newHdr, len(oldBytes), len(newBytes))
	}
	oldLines := splitLines(string(oldBytes))
	newLines := splitLines(string(newBytes))
	ops := computeLineOps(oldLines, newLines)
	if len(ops) == 0 {
		return nil, 0, 0, ""
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", oldHdr, newHdr)

	const ctxLines = 3
	type hunkSpan struct{ start, end int }
	var spans []hunkSpan
	for i, op := range ops {
		if op.kind == ' ' {
			continue
		}
		s := max(0, i-ctxLines)
		e := min(len(ops), i+ctxLines+1)
		if len(spans) > 0 && s <= spans[len(spans)-1].end {
			spans[len(spans)-1].end = e
		} else {
			spans = append(spans, hunkSpan{start: s, end: e})
		}
	}

	hunks := make([]spi.DiffHunk, 0, len(spans))
	var totalIns, totalDel int
	for idx, sp := range spans {
		oldStart, newStart := 1, 1
		for i := 0; i < sp.start; i++ {
			if ops[i].kind != '+' {
				oldStart++
			}
			if ops[i].kind != '-' {
				newStart++
			}
		}
		oldCount, newCount := 0, 0
		lines := make([]string, 0, sp.end-sp.start)
		for i := sp.start; i < sp.end; i++ {
			op := ops[i]
			if op.kind != '+' {
				oldCount++
			}
			if op.kind != '-' {
				newCount++
			}
			if op.kind == '+' {
				totalIns++
			}
			if op.kind == '-' {
				totalDel++
			}
			lines = append(lines, string(op.kind)+op.text)
		}
		if oldCount == 0 {
			oldStart--
		}
		if newCount == 0 {
			newStart--
		}
		header := fmt.Sprintf("@@ -%d,%d +%d,%d @@", oldStart, oldCount, newStart, newCount)
		out.WriteString(header)
		out.WriteByte('\n')
		for _, l := range lines {
			out.WriteString(l)
			out.WriteByte('\n')
		}
		hunks = append(hunks, spi.DiffHunk{
			HunkID:   fmt.Sprintf("%s#h%d", relPath, idx+1),
			OldStart: oldStart,
			OldLines: oldCount,
			NewStart: newStart,
			NewLines: newCount,
			Header:   header,
			Lines:    lines,
		})
	}
	return hunks, totalIns, totalDel, out.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

func computeLineOps(a, b []string) []diffOp {
	n, m := len(a), len(b)
	pre := 0
	for pre < n && pre < m && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < n-pre && suf < m-pre && a[n-1-suf] == b[m-1-suf] {
		suf++
	}
	if pre == n && pre == m {
		return nil
	}
	ops := make([]diffOp, 0, n+m)
	for i := 0; i < pre; i++ {
		ops = append(ops, diffOp{kind: ' ', text: a[i]})
	}
	midA := a[pre : n-suf]
	midB := b[pre : m-suf]
	if len(midA)*len(midB) <= 250000 {
		ops = append(ops, lcsOps(midA, midB)...)
	} else {
		for _, s := range midA {
			ops = append(ops, diffOp{kind: '-', text: s})
		}
		for _, s := range midB {
			ops = append(ops, diffOp{kind: '+', text: s})
		}
	}
	for i := n - suf; i < n; i++ {
		ops = append(ops, diffOp{kind: ' ', text: a[i]})
	}
	return ops
}

func lcsOps(a, b []string) []diffOp {
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	ops := make([]diffOp, 0, n+m)
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			ops = append(ops, diffOp{kind: ' ', text: a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffOp{kind: '-', text: a[i]})
			i++
		} else {
			ops = append(ops, diffOp{kind: '+', text: b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, diffOp{kind: '-', text: a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, diffOp{kind: '+', text: b[j]})
	}
	return ops
}
