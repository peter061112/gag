package sandbox

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

const (
	defaultDiffContextLines = 3
	symlinkGitMode          = uint32(0o120000)
	maxLCSProduct           = 250000
)

// DiffOptions configures ComputeDiff behavior.
type DiffOptions struct {
	BaseCommitSHA string
	ContextLines  int
	IgnorePaths   []string
}

type treeEntry struct {
	relPath       string
	mode          uint32
	isSymlink     bool
	symlinkTarget string
	isBinary      bool
	content       []byte
	contentSHA256 string
	gitBlobSHA1   string
}

type diffLine struct {
	text  string
	hasNL bool
}

type diffLineOp struct {
	kind  byte // ' ', '-', '+'
	text  string
	hasNL bool
}

// ValidateSafeRelPath ensures relPath is a clean workspace-relative slash path without traversal or .git access.
func ValidateSafeRelPath(relPath string) error {
	if strings.TrimSpace(relPath) == "" {
		return fmt.Errorf("%w: empty relative path", spi.ErrInvalidArgument)
	}
	if strings.ContainsRune(relPath, '\x00') || strings.ContainsRune(relPath, '\\') {
		return fmt.Errorf("%w: invalid path %q", spi.ErrInvalidArgument, relPath)
	}
	if strings.HasPrefix(relPath, "/") || filepath.IsAbs(relPath) {
		return fmt.Errorf("%w: absolute path %q not allowed", spi.ErrSymlinkEscape, relPath)
	}
	clean := filepath.ToSlash(filepath.Clean(relPath))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("%w: path traversal %q", spi.ErrSymlinkEscape, relPath)
	}
	if clean == ".git" || strings.HasPrefix(clean, ".git/") {
		return fmt.Errorf("%w: .git path %q is forbidden", spi.ErrSymlinkEscape, relPath)
	}
	return nil
}

// ValidateSafeSymlinkTarget verifies that a symlink at relPath pointing to target stays strictly
// inside the workspace root (rejecting absolute paths, ".." escapes, and .git targets).
func ValidateSafeSymlinkTarget(relPath, target string) error {
	if err := ValidateSafeRelPath(relPath); err != nil {
		return err
	}
	if strings.TrimSpace(target) == "" || strings.ContainsRune(target, '\x00') {
		return fmt.Errorf("%w: invalid symlink target %q", spi.ErrSymlinkEscape, target)
	}
	if filepath.IsAbs(target) || strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) {
		return fmt.Errorf("%w: absolute symlink target %q for %q", spi.ErrSymlinkEscape, target, relPath)
	}
	baseDir := filepath.Dir(filepath.FromSlash(relPath))
	resolved := filepath.ToSlash(filepath.Clean(filepath.Join(baseDir, filepath.FromSlash(target))))
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return fmt.Errorf("%w: symlink %q -> %q escapes workspace", spi.ErrSymlinkEscape, relPath, target)
	}
	if resolved == ".git" || strings.HasPrefix(resolved, ".git/") {
		return fmt.Errorf("%w: symlink %q -> %q targets .git", spi.ErrSymlinkEscape, relPath, target)
	}
	return nil
}

// ComputeDiff walks baseDir and sandboxDir using os.Lstat (never following symlinks)
// and computes a deterministic structured spi.WorkspaceDiff with file kinds, POSIX modes,
// binary SHA-256 digests, symlink targets, deterministic hunk_ids, and git-apply UnifiedPatch.
func ComputeDiff(baseDir, sandboxDir string, opts ...DiffOptions) (*spi.WorkspaceDiff, error) {
	var opt DiffOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	ctxLines := opt.ContextLines
	if ctxLines <= 0 {
		ctxLines = defaultDiffContextLines
	}

	ignoreSet := make(map[string]struct{}, len(opt.IgnorePaths))
	for _, p := range opt.IgnorePaths {
		ignoreSet[filepath.ToSlash(filepath.Clean(p))] = struct{}{}
	}

	baseEntries, err := scanTreeLstat(baseDir, ignoreSet)
	if err != nil {
		return nil, fmt.Errorf("sandbox diff: scan base dir: %w", err)
	}
	headEntries, err := scanTreeLstat(sandboxDir, ignoreSet)
	if err != nil {
		return nil, fmt.Errorf("sandbox diff: scan sandbox dir: %w", err)
	}

	diff := &spi.WorkspaceDiff{
		BaseTreeHash:  computeTreeHash(baseEntries),
		HeadTreeHash:  computeTreeHash(headEntries),
		BaseCommitSHA: strings.TrimSpace(opt.BaseCommitSHA),
	}

	// Collect all paths sorted deterministically.
	pathSet := make(map[string]struct{}, len(baseEntries)+len(headEntries))
	for p := range baseEntries {
		pathSet[p] = struct{}{}
	}
	for p := range headEntries {
		pathSet[p] = struct{}{}
	}
	allPaths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		allPaths = append(allPaths, p)
	}
	slices.Sort(allPaths)

	var rawAdded []string
	var rawDeleted []string
	var rawModified []string
	for _, p := range allPaths {
		oldE, inBase := baseEntries[p]
		newE, inHead := headEntries[p]
		switch {
		case !inBase && inHead:
			rawAdded = append(rawAdded, p)
		case inBase && !inHead:
			rawDeleted = append(rawDeleted, p)
		case inBase && inHead:
			if !entriesEqual(oldE, newE) {
				rawModified = append(rawModified, p)
			}
		}
	}

	// Deterministic exact-content rename detection for non-empty regular files.
	renamedFrom := make(map[string]string) // oldPath -> newPath
	renamedTo := make(map[string]string)   // newPath -> oldPath
	delByHash := make(map[string][]string)
	for _, dp := range rawDeleted {
		e := baseEntries[dp]
		if !e.isSymlink && len(e.content) > 0 {
			delByHash[e.contentSHA256] = append(delByHash[e.contentSHA256], dp)
		}
	}
	for _, ap := range rawAdded {
		e := headEntries[ap]
		if e.isSymlink || len(e.content) == 0 {
			continue
		}
		candidates := delByHash[e.contentSHA256]
		if len(candidates) > 0 {
			oldPath := candidates[0]
			delByHash[e.contentSHA256] = candidates[1:]
			renamedFrom[oldPath] = ap
			renamedTo[ap] = oldPath
		}
	}

	files := make([]spi.DiffFile, 0, len(rawAdded)+len(rawDeleted)+len(rawModified))
	patchEntries := make([]patchFileInput, 0, len(rawAdded)+len(rawDeleted)+len(rawModified))

	for _, p := range rawAdded {
		if oldPath, isRen := renamedTo[p]; isRen {
			oldE := baseEntries[oldPath]
			newE := headEntries[p]
			df := spi.DiffFile{
				Path:          p,
				OldPath:       oldPath,
				FileKind:      spi.DiffFileRenamed,
				ModeOld:       oldE.mode,
				ModeNew:       newE.mode,
				IsBinary:      newE.isBinary,
				ContentSHA256: newE.contentSHA256,
			}
			diff.Renamed = append(diff.Renamed, p)
			files = append(files, df)
			patchEntries = append(patchEntries, patchFileInput{
				file: df,
				oldE: &oldE,
				newE: &newE,
			})
			continue
		}
		newE := headEntries[p]
		df := spi.DiffFile{
			Path:          p,
			FileKind:      spi.DiffFileAdded,
			ModeNew:       newE.mode,
			IsBinary:      newE.isBinary,
			IsSymlink:     newE.isSymlink,
			SymlinkTarget: newE.symlinkTarget,
			ContentSHA256: newE.contentSHA256,
		}
		if !newE.isBinary && !newE.isSymlink {
			hunks, ins, del := computeTextHunks(p, nil, newE.content, false, true, ctxLines)
			df.Hunks = hunks
			df.Insertions = ins
			df.Deletions = del
		}
		diff.Added = append(diff.Added, p)
		files = append(files, df)
		patchEntries = append(patchEntries, patchFileInput{
			file: df,
			newE: &newE,
		})
	}

	for _, p := range rawModified {
		oldE := baseEntries[p]
		newE := headEntries[p]
		isBin := oldE.isBinary || newE.isBinary
		df := spi.DiffFile{
			Path:          p,
			FileKind:      spi.DiffFileModified,
			ModeOld:       oldE.mode,
			ModeNew:       newE.mode,
			IsBinary:      isBin,
			IsSymlink:     newE.isSymlink,
			SymlinkTarget: newE.symlinkTarget,
			ContentSHA256: newE.contentSHA256,
		}
		if !isBin && !oldE.isSymlink && !newE.isSymlink && !bytes.Equal(oldE.content, newE.content) {
			hunks, ins, del := computeTextHunks(p, oldE.content, newE.content, true, true, ctxLines)
			df.Hunks = hunks
			df.Insertions = ins
			df.Deletions = del
		}
		diff.Modified = append(diff.Modified, p)
		files = append(files, df)
		patchEntries = append(patchEntries, patchFileInput{
			file: df,
			oldE: &oldE,
			newE: &newE,
		})
	}

	for _, p := range rawDeleted {
		if _, isRen := renamedFrom[p]; isRen {
			continue
		}
		oldE := baseEntries[p]
		df := spi.DiffFile{
			Path:          p,
			FileKind:      spi.DiffFileDeleted,
			ModeOld:       oldE.mode,
			IsBinary:      oldE.isBinary,
			IsSymlink:     oldE.isSymlink,
			SymlinkTarget: oldE.symlinkTarget,
			ContentSHA256: oldE.contentSHA256,
		}
		if !oldE.isBinary && !oldE.isSymlink {
			hunks, ins, del := computeTextHunks(p, oldE.content, nil, true, false, ctxLines)
			df.Hunks = hunks
			df.Insertions = ins
			df.Deletions = del
		}
		diff.Deleted = append(diff.Deleted, p)
		files = append(files, df)
		patchEntries = append(patchEntries, patchFileInput{
			file: df,
			oldE: &oldE,
		})
	}

	// Sort Files and patchEntries deterministically by Path.
	slices.SortFunc(files, func(a, b spi.DiffFile) int {
		return strings.Compare(a.Path, b.Path)
	})
	slices.SortFunc(patchEntries, func(a, b patchFileInput) int {
		return strings.Compare(a.file.Path, b.file.Path)
	})
	slices.Sort(diff.Added)
	slices.Sort(diff.Modified)
	slices.Sort(diff.Deleted)
	slices.Sort(diff.Renamed)

	diff.Files = files
	diff.UnifiedPatch = buildGitUnifiedPatch(patchEntries)
	return diff, nil
}

func entriesEqual(a, b treeEntry) bool {
	if a.isSymlink != b.isSymlink {
		return false
	}
	if a.mode != b.mode {
		return false
	}
	if a.isSymlink {
		return a.symlinkTarget == b.symlinkTarget
	}
	return a.contentSHA256 == b.contentSHA256 && bytes.Equal(a.content, b.content)
}

func scanTreeLstat(root string, ignoreSet map[string]struct{}) (map[string]treeEntry, error) {
	entries := make(map[string]treeEntry)
	if strings.TrimSpace(root) == "" {
		return entries, nil
	}
	if _, err := os.Lstat(root); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return entries, nil
		}
		return nil, err
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == ".git" || strings.HasPrefix(relSlash, ".git/") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if _, ignored := ignoreSet[relSlash]; ignored {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if fi.IsDir() {
			return nil
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			tBytes := []byte(target)
			entries[relSlash] = treeEntry{
				relPath:       relSlash,
				mode:          symlinkGitMode,
				isSymlink:     true,
				symlinkTarget: target,
				content:       tBytes,
				contentSHA256: sha256Hex([]byte("symlink:" + target)),
				gitBlobSHA1:   gitBlobSHA1Hex(tBytes),
			}
			return nil
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		entries[relSlash] = treeEntry{
			relPath:       relSlash,
			mode:          uint32(fi.Mode().Perm()),
			isBinary:      isBinaryContent(data),
			content:       data,
			contentSHA256: sha256Hex(data),
			gitBlobSHA1:   gitBlobSHA1Hex(data),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func computeTreeHash(entries map[string]treeEntry) string {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	h := sha256.New()
	for _, k := range keys {
		e := entries[k]
		kind := "file"
		if e.isSymlink {
			kind = "symlink"
		}
		fmt.Fprintf(h, "%s\x00%s\x00%06o\x00%s\n", e.relPath, kind, e.mode, e.contentSHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeTreeHash computes the deterministic SHA-256 tree hash for dir (skipping .git).
func ComputeTreeHash(dir string) (string, error) {
	entries, err := scanTreeLstat(dir, nil)
	if err != nil {
		return "", err
	}
	return computeTreeHash(entries), nil
}

func isBinaryContent(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func gitBlobSHA1Hex(content []byte) string {
	h := sha1.New()
	h.Write([]byte("blob "))
	h.Write([]byte(strconv.Itoa(len(content))))
	h.Write([]byte{0})
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

func splitLinesPreserveNL(b []byte) []diffLine {
	if len(b) == 0 {
		return nil
	}
	var lines []diffLine
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' {
			lines = append(lines, diffLine{text: string(b[start:i]), hasNL: true})
			start = i + 1
		}
	}
	if start < len(b) {
		lines = append(lines, diffLine{text: string(b[start:]), hasNL: false})
	}
	return lines
}

func joinLinesPreserveNL(lines []diffLine) []byte {
	if len(lines) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, l := range lines {
		buf.WriteString(l.text)
		if l.hasNL {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

func computeLineOps(a, b []diffLine) []diffLineOp {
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
	ops := make([]diffLineOp, 0, n+m)
	for i := 0; i < pre; i++ {
		ops = append(ops, diffLineOp{kind: ' ', text: a[i].text, hasNL: a[i].hasNL})
	}
	midA := a[pre : n-suf]
	midB := b[pre : m-suf]
	if len(midA)*len(midB) <= maxLCSProduct {
		ops = append(ops, lcsLineDiff(midA, midB)...)
	} else {
		for _, l := range midA {
			ops = append(ops, diffLineOp{kind: '-', text: l.text, hasNL: l.hasNL})
		}
		for _, l := range midB {
			ops = append(ops, diffLineOp{kind: '+', text: l.text, hasNL: l.hasNL})
		}
	}
	for i := n - suf; i < n; i++ {
		ops = append(ops, diffLineOp{kind: ' ', text: a[i].text, hasNL: a[i].hasNL})
	}
	return ops
}

func lcsLineDiff(a, b []diffLine) []diffLineOp {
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
	var ops []diffLineOp
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			ops = append(ops, diffLineOp{kind: ' ', text: a[i].text, hasNL: a[i].hasNL})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffLineOp{kind: '-', text: a[i].text, hasNL: a[i].hasNL})
			i++
		} else {
			ops = append(ops, diffLineOp{kind: '+', text: b[j].text, hasNL: b[j].hasNL})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, diffLineOp{kind: '-', text: a[i].text, hasNL: a[i].hasNL})
	}
	for ; j < m; j++ {
		ops = append(ops, diffLineOp{kind: '+', text: b[j].text, hasNL: b[j].hasNL})
	}
	return ops
}

func computeTextHunks(path string, oldBytes, newBytes []byte, oldExists, newExists bool, ctxLines int) ([]spi.DiffHunk, int, int) {
	var oldLines, newLines []diffLine
	if oldExists {
		oldLines = splitLinesPreserveNL(oldBytes)
	}
	if newExists {
		newLines = splitLinesPreserveNL(newBytes)
	}
	ops := computeLineOps(oldLines, newLines)
	if len(ops) == 0 {
		return nil, 0, 0
	}

	type hunkRange struct{ start, end int }
	var ranges []hunkRange
	for i, op := range ops {
		if op.kind == ' ' {
			continue
		}
		s := i - ctxLines
		if s < 0 {
			s = 0
		}
		e := i + ctxLines + 1
		if e > len(ops) {
			e = len(ops)
		}
		if len(ranges) > 0 && s <= ranges[len(ranges)-1].end {
			ranges[len(ranges)-1].end = e
		} else {
			ranges = append(ranges, hunkRange{start: s, end: e})
		}
	}

	hunks := make([]spi.DiffHunk, 0, len(ranges))
	totalIns, totalDel := 0, 0
	for _, r := range ranges {
		oldStart, newStart := 1, 1
		for i := 0; i < r.start; i++ {
			if ops[i].kind != '+' {
				oldStart++
			}
			if ops[i].kind != '-' {
				newStart++
			}
		}
		oldCount, newCount := 0, 0
		lines := make([]string, 0, r.end-r.start+2)
		for i := r.start; i < r.end; i++ {
			op := ops[i]
			switch op.kind {
			case ' ':
				oldCount++
				newCount++
			case '-':
				oldCount++
				totalDel++
			case '+':
				newCount++
				totalIns++
			}
			lines = append(lines, string(op.kind)+op.text)
			if !op.hasNL {
				lines = append(lines, `\ No newline at end of file`)
			}
		}
		if oldCount == 0 {
			oldStart--
		}
		if newCount == 0 {
			newStart--
		}
		header := fmt.Sprintf("@@ -%d,%d +%d,%d @@", oldStart, oldCount, newStart, newCount)
		hunkID := computeDeterministicHunkID(path, header, lines)
		hunks = append(hunks, spi.DiffHunk{
			HunkID:   hunkID,
			OldStart: oldStart,
			OldLines: oldCount,
			NewStart: newStart,
			NewLines: newCount,
			Header:   header,
			Lines:    lines,
		})
	}
	return hunks, totalIns, totalDel
}

func computeDeterministicHunkID(path, header string, lines []string) string {
	h := sha256.New()
	h.Write([]byte(path))
	h.Write([]byte{0})
	h.Write([]byte(header))
	h.Write([]byte{0})
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	sum := h.Sum(nil)
	return "hunk-" + hex.EncodeToString(sum[:8])
}
