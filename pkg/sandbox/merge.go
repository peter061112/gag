package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// Selection specifies file-level and/or hunk-level subsets for MergeSelect or BranchOut.
type Selection struct {
	Files   []string            `json:"files,omitempty"`
	HunkIDs map[string][]string `json:"hunk_ids,omitempty"`
	All     bool                `json:"all,omitempty"`
}

// MergeOptions configures MergeSelect behavior and optional fault injection for tests.
type MergeOptions struct {
	AllowExternalSymlinks bool
	BaseDir               string
	JournalDir            string
	KeepJournalOnError    bool
	// BeforeRenameHook, if non-nil, is invoked immediately before each atomic commit step
	// during the commit phase (intended for deterministic mid-write I/O failure tests).
	BeforeRenameHook func(relPath string, stageIndex int) error
}

// MergeResult summarizes applied files and hunks after an atomic MergeSelect commit.
type MergeResult struct {
	AppliedFiles []string `json:"applied_files"`
	AppliedHunks []string `json:"applied_hunks,omitempty"`
	JournalPath  string   `json:"journal_path,omitempty"`
}

type rollbackEntry struct {
	RelPath       string `json:"rel_path"`
	DestPath      string `json:"dest_path"`
	Existed       bool   `json:"existed"`
	IsSymlink     bool   `json:"is_symlink"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
	Mode          uint32 `json:"mode,omitempty"`
	BackupPath    string `json:"backup_path,omitempty"`
	OrigSHA256    string `json:"orig_sha256,omitempty"`
}

type rollbackJournal struct {
	ParentDir   string          `json:"parent_dir"`
	JournalPath string          `json:"journal_path"`
	Entries     []rollbackEntry `json:"entries"`
	CreatedDirs []string        `json:"created_dirs,omitempty"`
}

type stagedMergeOp struct {
	relPath    string
	destPath   string
	stagePath  string
	isDelete   bool
	isSymlink  bool
	targetMode os.FileMode
}

type selectedFilePlan struct {
	file      spi.DiffFile
	wholeFile bool
	hunkIDs   []string
}

// MergeSelect performs fail-closed selective file/hunk three-way merge from sandboxDir into parentDir.
// Before mutating parentDir it verifies parent file hashes against base state, validates all symlink
// targets against workspace escape, stages atomic temporary files, and persists a write-ahead
// rollback.journal. Any conflict, parent drift, or mid-write I/O error atomically rolls back every
// touched path byte-for-byte via rollback.journal and returns *MergeConflictError.
func MergeSelect(
	ctx context.Context,
	parentDir, sandboxDir string,
	diff *spi.WorkspaceDiff,
	sel Selection,
	opts ...MergeOptions,
) (*MergeResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if diff == nil {
		return nil, fmt.Errorf("%w: diff is nil", spi.ErrInvalidArgument)
	}
	if strings.TrimSpace(parentDir) == "" {
		return nil, fmt.Errorf("%w: parentDir is required", spi.ErrInvalidArgument)
	}
	var opt MergeOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	plans, err := buildSelectionPlan(diff, sel)
	if err != nil {
		return nil, err
	}
	if len(plans) == 0 {
		return &MergeResult{}, nil
	}

	// Phase 1: Path safety & symlink escape guard BEFORE reading/writing anything.
	validatedSymlinkTargets := make(map[string]string)
	for _, pl := range plans {
		f := pl.file
		if err := ValidateSafeRelPath(f.Path); err != nil {
			return nil, err
		}
		if f.OldPath != "" {
			if err := ValidateSafeRelPath(f.OldPath); err != nil {
				return nil, err
			}
		}
		if err := verifyNoEscapingParentSymlink(parentDir, f.Path); err != nil {
			return nil, err
		}
		if f.OldPath != "" {
			if err := verifyNoEscapingParentSymlink(parentDir, f.OldPath); err != nil {
				return nil, err
			}
		}
		if f.IsSymlink && f.FileKind != spi.DiffFileDeleted {
			// Always validate caller-supplied f.SymlinkTarget directly first.
			if !opt.AllowExternalSymlinks {
				if err := ValidateSafeSymlinkTarget(f.Path, f.SymlinkTarget); err != nil {
					return nil, err
				}
			}
			resolvedTarget := f.SymlinkTarget
			if sandboxDir != "" {
				sbPath := filepath.Join(sandboxDir, filepath.FromSlash(f.Path))
				if fi, lerr := os.Lstat(sbPath); lerr == nil {
					if fi.Mode()&os.ModeSymlink == 0 {
						return nil, fmt.Errorf("%w: sandbox path %q is not a symlink", spi.ErrSymlinkEscape, f.Path)
					}
					readlinkTarget, rerr := os.Readlink(sbPath)
					if rerr != nil {
						return nil, rerr
					}
					if !opt.AllowExternalSymlinks {
						if err := ValidateSafeSymlinkTarget(f.Path, readlinkTarget); err != nil {
							return nil, err
						}
					}
					if f.SymlinkTarget != readlinkTarget {
						return nil, fmt.Errorf("%w: symlink target mismatch for %q (diff=%q sandbox=%q)", spi.ErrSymlinkEscape, f.Path, f.SymlinkTarget, readlinkTarget)
					}
					resolvedTarget = readlinkTarget
				}
			}
			validatedSymlinkTargets[f.Path] = resolvedTarget
		}
	}

	// Phase 2: Verify parent baseline hashes, compute target content in memory, detect all conflicts up front.
	patchMeta := parseUnifiedPatchMeta(diff.UnifiedPatch)
	type preparedFile struct {
		plan      selectedFilePlan
		isDelete  bool
		isSymlink bool
		symTarget string
		content   []byte
		mode      os.FileMode
		oldRemove string
	}

	prepared := make([]preparedFile, 0, len(plans))
	var conflicts []MergeConflict

	for _, pl := range plans {
		f := pl.file
		pf := preparedFile{plan: pl}

		// Verify parent baseline hash vs base (BaseDir if given, otherwise old blob SHA1 from UnifiedPatch).
		checkPath := f.Path
		if f.FileKind == spi.DiffFileRenamed && f.OldPath != "" {
			checkPath = f.OldPath
		}
		if driftReason := checkParentBaselineDrift(parentDir, opt.BaseDir, checkPath, f, patchMeta[f.Path]); driftReason != "" {
			conflicts = append(conflicts, MergeConflict{
				Path:    f.Path,
				Reason:  driftReason,
				HunkIDs: pl.hunkIDs,
			})
			continue
		}

		switch f.FileKind {
		case spi.DiffFileDeleted:
			pf.isDelete = true
			prepared = append(prepared, pf)

		case spi.DiffFileAdded:
			if f.IsSymlink {
				pf.isSymlink = true
				pf.symTarget = validatedSymlinkTargets[f.Path]
				prepared = append(prepared, pf)
				continue
			}
			data, mode, cerr := resolveAddedOrWholeContent(sandboxDir, f, patchMeta[f.Path], pl)
			if cerr != nil {
				conflicts = append(conflicts, MergeConflict{Path: f.Path, Reason: cerr.Error(), HunkIDs: pl.hunkIDs})
				continue
			}
			pf.content = data
			pf.mode = mode
			prepared = append(prepared, pf)

		case spi.DiffFileRenamed:
			pf.oldRemove = f.OldPath
			if f.IsSymlink {
				pf.isSymlink = true
				pf.symTarget = validatedSymlinkTargets[f.Path]
				prepared = append(prepared, pf)
				continue
			}
			data, mode, cerr := resolveAddedOrWholeContent(sandboxDir, f, patchMeta[f.Path], pl)
			if cerr != nil {
				conflicts = append(conflicts, MergeConflict{Path: f.Path, Reason: cerr.Error()})
				continue
			}
			pf.content = data
			pf.mode = mode
			prepared = append(prepared, pf)

		case spi.DiffFileModified:
			if f.IsSymlink {
				pf.isSymlink = true
				pf.symTarget = validatedSymlinkTargets[f.Path]
				prepared = append(prepared, pf)
				continue
			}
			parentPath := filepath.Join(parentDir, filepath.FromSlash(f.Path))
			parentBytes, rerr := os.ReadFile(parentPath)
			if rerr != nil {
				conflicts = append(conflicts, MergeConflict{Path: f.Path, Reason: "read parent file: " + rerr.Error(), HunkIDs: pl.hunkIDs})
				continue
			}
			pInfo, serr := os.Lstat(parentPath)
			if serr != nil {
				conflicts = append(conflicts, MergeConflict{Path: f.Path, Reason: "stat parent file: " + serr.Error()})
				continue
			}
			targetMode := pInfo.Mode().Perm()
			if f.ModeNew != 0 && f.ModeNew != symlinkGitMode {
				targetMode = os.FileMode(f.ModeNew & 0o777)
			}

			if f.IsBinary {
				data, mode, cerr := resolveAddedOrWholeContent(sandboxDir, f, patchMeta[f.Path], pl)
				if cerr != nil {
					conflicts = append(conflicts, MergeConflict{Path: f.Path, Reason: cerr.Error()})
					continue
				}
				pf.content = data
				pf.mode = mode
				prepared = append(prepared, pf)
				continue
			}

			if len(f.Hunks) == 0 {
				// Mode-only modification.
				pf.content = parentBytes
				pf.mode = targetMode
				prepared = append(prepared, pf)
				continue
			}

			merged, failedHunks, herr := applySelectedHunks(parentBytes, f.Hunks, pl.hunkIDs, pl.wholeFile)
			if herr != nil {
				conflicts = append(conflicts, MergeConflict{
					Path:    f.Path,
					Reason:  herr.Error(),
					HunkIDs: failedHunks,
				})
				continue
			}
			pf.content = merged
			pf.mode = targetMode
			prepared = append(prepared, pf)
		}
	}

	if len(conflicts) > 0 {
		return nil, &MergeConflictError{
			Code:       ErrCodeMergeConflict,
			Conflicts:  conflicts,
			RolledBack: true, // zero parent files were mutated
		}
	}

	// Phase 3: Build write-ahead rollback.journal & backup all touched paths BEFORE mutating parentDir.
	journalDir := strings.TrimSpace(opt.JournalDir)
	ownJournalDir := false
	if journalDir == "" {
		tmpJ, err := os.MkdirTemp("", "gag-rollback-*")
		if err != nil {
			return nil, fmt.Errorf("sandbox merge: create journal dir: %w", err)
		}
		journalDir = tmpJ
		ownJournalDir = true
	} else {
		if err := os.MkdirAll(journalDir, 0o700); err != nil {
			return nil, fmt.Errorf("sandbox merge: mkdir journal dir: %w", err)
		}
	}
	backupDir := filepath.Join(journalDir, "backups")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		if ownJournalDir {
			_ = os.RemoveAll(journalDir)
		}
		return nil, fmt.Errorf("sandbox merge: mkdir backup dir: %w", err)
	}

	journal := rollbackJournal{
		ParentDir:   parentDir,
		JournalPath: filepath.Join(journalDir, "rollback.journal"),
	}

	touchedPaths := make([]string, 0, len(prepared)*2)
	touchedSet := make(map[string]struct{}, len(prepared)*2)
	addTouched := func(rel string) {
		if rel == "" {
			return
		}
		if _, ok := touchedSet[rel]; !ok {
			touchedSet[rel] = struct{}{}
			touchedPaths = append(touchedPaths, rel)
		}
	}
	for _, pf := range prepared {
		addTouched(pf.plan.file.Path)
		if pf.oldRemove != "" {
			addTouched(pf.oldRemove)
		}
	}
	slices.Sort(touchedPaths)

	for i, rel := range touchedPaths {
		destPath := filepath.Join(parentDir, filepath.FromSlash(rel))
		entry := rollbackEntry{
			RelPath:  rel,
			DestPath: destPath,
		}
		fi, lerr := os.Lstat(destPath)
		if lerr == nil {
			entry.Existed = true
			if fi.Mode()&os.ModeSymlink != 0 {
				entry.IsSymlink = true
				target, rerr := os.Readlink(destPath)
				if rerr != nil {
					if ownJournalDir {
						_ = os.RemoveAll(journalDir)
					}
					return nil, fmt.Errorf("sandbox merge: backup readlink %q: %w", rel, rerr)
				}
				entry.SymlinkTarget = target
				entry.OrigSHA256 = sha256Hex([]byte("symlink:" + target))
			} else if fi.Mode().IsRegular() {
				origBytes, rerr := os.ReadFile(destPath)
				if rerr != nil {
					if ownJournalDir {
						_ = os.RemoveAll(journalDir)
					}
					return nil, fmt.Errorf("sandbox merge: backup read %q: %w", rel, rerr)
				}
				bPath := filepath.Join(backupDir, fmt.Sprintf("entry-%04d.bak", i))
				if werr := atomicWriteFile(bPath, origBytes, 0o600); werr != nil {
					if ownJournalDir {
						_ = os.RemoveAll(journalDir)
					}
					return nil, fmt.Errorf("sandbox merge: write backup %q: %w", rel, werr)
				}
				entry.Mode = uint32(fi.Mode().Perm())
				entry.BackupPath = bPath
				entry.OrigSHA256 = sha256Hex(origBytes)
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			if ownJournalDir {
				_ = os.RemoveAll(journalDir)
			}
			return nil, fmt.Errorf("sandbox merge: lstat %q: %w", rel, lerr)
		}
		journal.Entries = append(journal.Entries, entry)
	}

	// Stage temporary files alongside destination paths (tracking any newly created parent directories).
	var ops []stagedMergeOp
	cleanupStages := func() {
		for _, op := range ops {
			if op.stagePath != "" {
				_ = os.Remove(op.stagePath)
			}
		}
	}
	abortStaging := func(relPath, reason string, cause error) (*MergeResult, error) {
		cleanupStages()
		removeCreatedDirs(journal.CreatedDirs)
		if ownJournalDir {
			_ = os.RemoveAll(journalDir)
		}
		return nil, &MergeConflictError{
			Code:       ErrCodeMergeConflict,
			Conflicts:  []MergeConflict{{Path: relPath, Reason: reason}},
			RolledBack: true,
			Cause:      cause,
		}
	}

	createdDirSet := make(map[string]struct{})
	for _, pf := range prepared {
		if pf.isDelete {
			ops = append(ops, stagedMergeOp{
				relPath:  pf.plan.file.Path,
				destPath: filepath.Join(parentDir, filepath.FromSlash(pf.plan.file.Path)),
				isDelete: true,
			})
			continue
		}
		destPath := filepath.Join(parentDir, filepath.FromSlash(pf.plan.file.Path))
		newDirs, derr := ensureParentDirsTracked(parentDir, filepath.Dir(destPath))
		if derr != nil {
			return abortStaging(pf.plan.file.Path, "mkdir failed", derr)
		}
		for _, d := range newDirs {
			if _, ok := createdDirSet[d]; !ok {
				createdDirSet[d] = struct{}{}
				journal.CreatedDirs = append(journal.CreatedDirs, d)
			}
		}

		stagePath := filepath.Join(filepath.Dir(destPath), fmt.Sprintf(".%s.gag-stage-%s.tmp", filepath.Base(destPath), shortRandHex(4)))
		if pf.isSymlink {
			if serr := os.Symlink(pf.symTarget, stagePath); serr != nil {
				return abortStaging(pf.plan.file.Path, "stage symlink failed", serr)
			}
			ops = append(ops, stagedMergeOp{
				relPath:   pf.plan.file.Path,
				destPath:  destPath,
				stagePath: stagePath,
				isSymlink: true,
			})
		} else {
			mode := pf.mode
			if mode == 0 {
				mode = 0o644
			}
			if werr := writeAndSyncStageFile(stagePath, pf.content, mode); werr != nil {
				return abortStaging(pf.plan.file.Path, "stage file write failed", werr)
			}
			ops = append(ops, stagedMergeOp{
				relPath:    pf.plan.file.Path,
				destPath:   destPath,
				stagePath:  stagePath,
				targetMode: mode,
			})
		}

		if pf.oldRemove != "" {
			ops = append(ops, stagedMergeOp{
				relPath:  pf.oldRemove,
				destPath: filepath.Join(parentDir, filepath.FromSlash(pf.oldRemove)),
				isDelete: true,
			})
		}
	}

	// Persist write-ahead rollback.journal synchronously BEFORE committing any rename/remove.
	jBytes, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		return abortStaging("", "marshal rollback.journal failed", err)
	}
	if err := atomicWriteFile(journal.JournalPath, jBytes, 0o600); err != nil {
		return abortStaging("", "persist rollback.journal failed", err)
	}

	// Phase 4: Atomic commit phase; ANY failure triggers full byte-for-byte rollback via rollback.journal.
	for idx, op := range ops {
		var commitErr error
		if opt.BeforeRenameHook != nil {
			commitErr = opt.BeforeRenameHook(op.relPath, idx)
		}
		if commitErr == nil {
			if op.isDelete {
				if err := os.Remove(op.destPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					commitErr = err
				}
			} else {
				if err := os.Rename(op.stagePath, op.destPath); err != nil {
					commitErr = err
				} else {
					ops[idx].stagePath = "" // moved into place
					if !op.isSymlink && op.targetMode != 0 {
						_ = os.Chmod(op.destPath, op.targetMode)
					}
				}
			}
		}
		if commitErr != nil {
			cleanupStages()
			rbErr := rollbackFromJournal(journal)
			if ownJournalDir && !opt.KeepJournalOnError {
				_ = os.RemoveAll(journalDir)
			}
			cause := commitErr
			if rbErr != nil {
				cause = fmt.Errorf("%w (rollback error: %v)", commitErr, rbErr)
			}
			return nil, &MergeConflictError{
				Code:       ErrCodeMergeConflict,
				Conflicts:  []MergeConflict{{Path: op.relPath, Reason: "commit_io_error"}},
				RolledBack: rbErr == nil,
				Cause:      cause,
			}
		}
	}

	// Clean up journal after complete commit success.
	res := &MergeResult{
		JournalPath: journal.JournalPath,
	}
	for _, pf := range prepared {
		res.AppliedFiles = append(res.AppliedFiles, pf.plan.file.Path)
		if pf.plan.wholeFile {
			for _, h := range pf.plan.file.Hunks {
				res.AppliedHunks = append(res.AppliedHunks, h.HunkID)
			}
		} else {
			res.AppliedHunks = append(res.AppliedHunks, pf.plan.hunkIDs...)
		}
	}
	if ownJournalDir {
		_ = os.RemoveAll(journalDir)
		res.JournalPath = ""
	}
	return res, nil
}

func buildSelectionPlan(diff *spi.WorkspaceDiff, sel Selection) ([]selectedFilePlan, error) {
	fileMap := make(map[string]spi.DiffFile, len(diff.Files))
	for _, f := range diff.Files {
		fileMap[f.Path] = f
	}

	wholeSet := make(map[string]struct{}, len(sel.Files))
	if sel.All {
		for _, f := range diff.Files {
			wholeSet[f.Path] = struct{}{}
		}
	} else {
		for _, p := range sel.Files {
			norm := filepath.ToSlash(filepath.Clean(p))
			if _, ok := fileMap[norm]; !ok {
				return nil, &MergeConflictError{
					Code:       ErrCodeMergeConflict,
					Conflicts:  []MergeConflict{{Path: norm, Reason: "file_not_in_diff"}},
					RolledBack: true,
				}
			}
			wholeSet[norm] = struct{}{}
		}
	}

	selectedPaths := make(map[string]selectedFilePlan)
	for p := range wholeSet {
		selectedPaths[p] = selectedFilePlan{
			file:      fileMap[p],
			wholeFile: true,
		}
	}

	for rawPath, hids := range sel.HunkIDs {
		if len(hids) == 0 {
			continue
		}
		norm := filepath.ToSlash(filepath.Clean(rawPath))
		df, ok := fileMap[norm]
		if !ok {
			return nil, &MergeConflictError{
				Code:       ErrCodeMergeConflict,
				Conflicts:  []MergeConflict{{Path: norm, Reason: "file_not_in_diff", HunkIDs: hids}},
				RolledBack: true,
			}
		}
		if df.IsBinary {
			return nil, fmt.Errorf("%w: %s", ErrBinaryHunkSelectionUnsupported, norm)
		}
		if df.IsSymlink {
			return nil, &MergeConflictError{
				Code:       ErrCodeMergeConflict,
				Conflicts:  []MergeConflict{{Path: norm, Reason: "symlink_requires_whole_file_selection", HunkIDs: hids}},
				RolledBack: true,
			}
		}
		if _, alreadyWhole := wholeSet[norm]; alreadyWhole {
			continue
		}
		knownHunks := make(map[string]struct{}, len(df.Hunks))
		for _, h := range df.Hunks {
			knownHunks[h.HunkID] = struct{}{}
		}
		var unknown []string
		for _, hid := range hids {
			if _, exists := knownHunks[hid]; !exists {
				unknown = append(unknown, hid)
			}
		}
		if len(unknown) > 0 {
			return nil, &MergeConflictError{
				Code:       ErrCodeMergeConflict,
				Conflicts:  []MergeConflict{{Path: norm, Reason: "unknown_hunk_id", HunkIDs: unknown}},
				RolledBack: true,
			}
		}
		selectedPaths[norm] = selectedFilePlan{
			file:      df,
			wholeFile: false,
			hunkIDs:   slices.Clone(hids),
		}
	}

	keys := make([]string, 0, len(selectedPaths))
	for k := range selectedPaths {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]selectedFilePlan, 0, len(keys))
	for _, k := range keys {
		out = append(out, selectedPaths[k])
	}
	return out, nil
}

func checkParentBaselineDrift(parentDir, baseDir, checkRelPath string, df spi.DiffFile, meta patchFileMeta) string {
	parentPath := filepath.Join(parentDir, filepath.FromSlash(checkRelPath))
	pInfo, pErr := os.Lstat(parentPath)
	pExists := pErr == nil

	if baseDir != "" {
		basePath := filepath.Join(baseDir, filepath.FromSlash(checkRelPath))
		bInfo, bErr := os.Lstat(basePath)
		bExists := bErr == nil
		if pExists != bExists {
			return "parent_existence_drift_from_base"
		}
		if !pExists {
			return ""
		}
		pSym := pInfo.Mode()&os.ModeSymlink != 0
		bSym := bInfo.Mode()&os.ModeSymlink != 0
		if pSym != bSym {
			return "parent_file_type_drift_from_base"
		}
		if pSym {
			pt, _ := os.Readlink(parentPath)
			bt, _ := os.Readlink(basePath)
			if pt != bt {
				return "parent_symlink_drift_from_base"
			}
			return ""
		}
		if pInfo.Mode().Perm() != bInfo.Mode().Perm() {
			return "parent_mode_drift_from_base"
		}
		pb, err1 := os.ReadFile(parentPath)
		bb, err2 := os.ReadFile(basePath)
		if err1 != nil || err2 != nil || !bytes.Equal(pb, bb) {
			return "parent_content_drift_from_base"
		}
		return ""
	}

	// Without explicit BaseDir, verify using DiffFile kind & embedded Git old blob SHA-1.
	if df.FileKind == spi.DiffFileAdded {
		if pExists {
			return "file_already_exists_in_parent"
		}
		return ""
	}
	if !pExists {
		return "parent_file_missing"
	}
	if meta.oldBlobSHA1 != "" && meta.oldBlobSHA1 != gitZeroOID {
		var curBytes []byte
		if pInfo.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(parentPath)
			if err != nil {
				return "parent_readlink_error"
			}
			curBytes = []byte(target)
		} else {
			b, err := os.ReadFile(parentPath)
			if err != nil {
				return "parent_read_error"
			}
			curBytes = b
		}
		if gitBlobSHA1Hex(curBytes) != meta.oldBlobSHA1 {
			return "parent_hash_mismatch_with_base"
		}
	}
	return ""
}

func resolveAddedOrWholeContent(sandboxDir string, df spi.DiffFile, meta patchFileMeta, pl selectedFilePlan) ([]byte, os.FileMode, error) {
	mode := os.FileMode(0o644)
	if df.ModeNew != 0 && df.ModeNew != symlinkGitMode {
		mode = os.FileMode(df.ModeNew & 0o777)
	}
	if !pl.wholeFile && len(pl.hunkIDs) > 0 && len(df.Hunks) > 0 {
		data, _, err := applySelectedHunks(nil, df.Hunks, pl.hunkIDs, false)
		return data, mode, err
	}
	if sandboxDir != "" {
		sbPath := filepath.Join(sandboxDir, filepath.FromSlash(df.Path))
		data, err := os.ReadFile(sbPath)
		if err != nil {
			return nil, 0, fmt.Errorf("read sandbox file: %w", err)
		}
		if df.ContentSHA256 != "" && sha256Hex(data) != df.ContentSHA256 {
			return nil, 0, fmt.Errorf("sandbox content sha256 mismatch for %s", df.Path)
		}
		return data, mode, nil
	}
	if df.IsBinary && meta.hasBinaryNew {
		if df.ContentSHA256 != "" && sha256Hex(meta.binaryNewData) != df.ContentSHA256 {
			return nil, 0, fmt.Errorf("binary patch sha256 mismatch for %s", df.Path)
		}
		return meta.binaryNewData, mode, nil
	}
	if len(df.Hunks) > 0 {
		data, _, err := applySelectedHunks(nil, df.Hunks, nil, true)
		return data, mode, err
	}
	return nil, mode, nil
}

// applySelectedHunks applies selected hunks (exact zero-fuzz context matching) onto origBytes.
func applySelectedHunks(origBytes []byte, allHunks []spi.DiffHunk, selectedIDs []string, all bool) ([]byte, []string, error) {
	want := make(map[string]struct{}, len(selectedIDs))
	for _, id := range selectedIDs {
		want[id] = struct{}{}
	}
	var chosen []spi.DiffHunk
	for _, h := range allHunks {
		if all {
			chosen = append(chosen, h)
		} else if _, ok := want[h.HunkID]; ok {
			chosen = append(chosen, h)
		}
	}
	if len(chosen) == 0 {
		return origBytes, nil, nil
	}

	orig := splitLinesPreserveNL(origBytes)
	out := make([]diffLine, 0, len(orig)+16)
	origIdx := 0

	for _, h := range chosen {
		oldSeg, newSeg, perr := parseHunkLines(h.Lines)
		if perr != nil {
			return nil, []string{h.HunkID}, perr
		}
		var startIdx int
		if h.OldLines == 0 {
			startIdx = h.OldStart
		} else {
			startIdx = h.OldStart - 1
		}
		if startIdx < origIdx || startIdx > len(orig) || startIdx+len(oldSeg) > len(orig) {
			return nil, []string{h.HunkID}, fmt.Errorf("hunk %s out of range (start=%d, old=%d, file=%d)", h.HunkID, startIdx, len(oldSeg), len(orig))
		}
		out = append(out, orig[origIdx:startIdx]...)
		for i, exp := range oldSeg {
			got := orig[startIdx+i]
			if got != exp {
				return nil, []string{h.HunkID}, fmt.Errorf("hunk %s context conflict at line %d", h.HunkID, startIdx+i+1)
			}
		}
		out = append(out, newSeg...)
		origIdx = startIdx + len(oldSeg)
	}
	out = append(out, orig[origIdx:]...)
	return joinLinesPreserveNL(out), nil, nil
}

func parseHunkLines(lines []string) (oldSeg, newSeg []diffLine, err error) {
	var lastKind byte
	for _, l := range lines {
		if l == noNewlineMarker {
			switch lastKind {
			case ' ':
				if len(oldSeg) > 0 {
					oldSeg[len(oldSeg)-1].hasNL = false
				}
				if len(newSeg) > 0 {
					newSeg[len(newSeg)-1].hasNL = false
				}
			case '-':
				if len(oldSeg) > 0 {
					oldSeg[len(oldSeg)-1].hasNL = false
				}
			case '+':
				if len(newSeg) > 0 {
					newSeg[len(newSeg)-1].hasNL = false
				}
			}
			continue
		}
		if len(l) == 0 {
			return nil, nil, errors.New("empty line in hunk without diff prefix")
		}
		prefix := l[0]
		text := l[1:]
		switch prefix {
		case ' ':
			dl := diffLine{text: text, hasNL: true}
			oldSeg = append(oldSeg, dl)
			newSeg = append(newSeg, dl)
			lastKind = ' '
		case '-':
			oldSeg = append(oldSeg, diffLine{text: text, hasNL: true})
			lastKind = '-'
		case '+':
			newSeg = append(newSeg, diffLine{text: text, hasNL: true})
			lastKind = '+'
		default:
			return nil, nil, fmt.Errorf("invalid hunk line prefix %q", prefix)
		}
	}
	return oldSeg, newSeg, nil
}

func verifyNoEscapingParentSymlink(parentDir, relPath string) error {
	parts := strings.Split(filepath.ToSlash(relPath), "/")
	cur := parentDir
	for i := 0; i < len(parts)-1; i++ {
		cur = filepath.Join(cur, parts[i])
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(cur)
			if rerr != nil {
				return rerr
			}
			subRel := strings.Join(parts[:i+1], "/")
			if err := ValidateSafeSymlinkTarget(subRel, target); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureParentDirsTracked(rootDir, targetDir string) ([]string, error) {
	rel, err := filepath.Rel(rootDir, targetDir)
	if err != nil {
		return nil, err
	}
	if rel == "." || rel == "" {
		return nil, nil
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := rootDir
	var created []string
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		cur = filepath.Join(cur, p)
		if _, err := os.Lstat(cur); errors.Is(err, os.ErrNotExist) {
			if mkErr := os.Mkdir(cur, 0o755); mkErr != nil {
				return created, mkErr
			}
			created = append(created, cur)
		} else if err != nil {
			return created, err
		}
	}
	return created, nil
}

func removeCreatedDirs(dirs []string) {
	// Remove deepest directories first.
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Remove(dirs[i])
	}
}

func writeAndSyncStageFile(stagePath string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(stagePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(stagePath)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(stagePath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(stagePath)
		return err
	}
	return f.Close()
}

func rollbackFromJournal(j rollbackJournal) error {
	var firstErr error
	for i := len(j.Entries) - 1; i >= 0; i-- {
		e := j.Entries[i]
		if !e.Existed {
			if err := os.Remove(e.DestPath); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if e.IsSymlink {
			_ = os.Remove(e.DestPath)
			if err := os.Symlink(e.SymlinkTarget, e.DestPath); err != nil && firstErr == nil {
				firstErr = err
			}
			continue
		}
		data, err := os.ReadFile(e.BackupPath)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(e.DestPath), 0o755); err != nil && firstErr == nil {
			firstErr = err
			continue
		}
		perm := fs.FileMode(e.Mode)
		if perm == 0 {
			perm = 0o644
		}
		if err := atomicWriteFile(e.DestPath, data, perm); err != nil && firstErr == nil {
			firstErr = err
		}
		_ = os.Chmod(e.DestPath, perm)
	}
	removeCreatedDirs(j.CreatedDirs)
	return firstErr
}
