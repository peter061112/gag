package workspace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WriteFileParams configures atomic write_file operations.
type WriteFileParams struct {
	Path           string      `json:"path"`
	Content        string      `json:"content"`
	ExpectedSHA256 string      `json:"expected_sha256,omitempty"`
	Mode           fs.FileMode `json:"mode,omitempty"`
}

// WriteFileResult summarizes an atomic write_file operation.
type WriteFileResult struct {
	Path         string      `json:"path"`
	BytesWritten int         `json:"bytes_written"`
	Created      bool        `json:"created"`
	Mode         fs.FileMode `json:"mode"`
	LineEnding   LineEnding  `json:"line_ending"`
	Stamp        FileStamp   `json:"stamp"`
}

// WriteFile atomically writes content inside os.Root while enforcing optimistic
// concurrency and preserving existing POSIX mode bits and CRLF/LF line endings.
func (w *Workspace) WriteFile(ctx context.Context, params WriteFileParams) (*WriteFileResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(params.Path) == "" {
		w.recordToolCall("write_file", "error")
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "path is required", nil)
	}
	if err := w.ensureWritable("write_file", params.Path); err != nil {
		w.recordToolCall("write_file", "blocked")
		return nil, err
	}
	tfs, rel, _, err := w.resolveTargetFS(params.Path, true)
	if err != nil {
		w.recordToolCall("write_file", "blocked")
		return nil, err
	}
	if err := w.checkSensitive(rel); err != nil {
		w.recordToolCall("write_file", "blocked")
		return nil, err
	}

	mode := params.Mode
	if mode == 0 {
		mode = 0o644
	}
	le := DetectLineEnding([]byte(params.Content))
	created := true

	existingInfo, statErr := tfs.Stat(rel)
	if statErr == nil {
		if existingInfo.IsDir() {
			w.recordToolCall("write_file", "error")
			return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, rel, "target path is a directory", nil)
		}
		existingRaw, rerr := tfs.ReadFile(rel)
		if rerr != nil {
			w.recordToolCall("write_file", "error")
			return nil, rerr
		}
		if err := w.checkOptimisticConcurrency(rel, existingInfo, existingRaw, params.ExpectedSHA256); err != nil {
			w.recordToolCall("write_file", "conflict")
			return nil, err
		}
		created = false
		if params.Mode == 0 {
			mode = existingInfo.Mode().Perm()
			if mode == 0 {
				mode = 0o644
			}
		}
		le = DetectLineEnding(existingRaw)
	} else if !errors.Is(statErr, ErrNotFound) {
		if errors.Is(statErr, ErrSecurityBlocked) {
			w.recordSecurityBlock("os_root_escape")
			w.recordToolCall("write_file", "blocked")
		} else {
			w.recordToolCall("write_file", "error")
		}
		return nil, statErr
	}

	finalText := ApplyLineEnding(params.Content, le)
	finalBytes := []byte(finalText)
	if err := tfs.AtomicWriteFile(rel, finalBytes, mode); err != nil {
		if errors.Is(err, ErrSecurityBlocked) {
			w.recordSecurityBlock("os_root_escape")
			w.recordToolCall("write_file", "blocked")
		} else {
			w.recordToolCall("write_file", "error")
		}
		return nil, err
	}

	newInfo, _ := tfs.Stat(rel)
	stamp := ComputeFileStamp(newInfo, finalBytes)
	w.stamps.Record(rel, stamp)
	w.notifyLSPFileChanged(ctx, rel, finalText)

	w.recordToolCall("write_file", "ok")
	return &WriteFileResult{
		Path:         rel,
		BytesWritten: len(finalBytes),
		Created:      created,
		Mode:         mode,
		LineEnding:   le,
		Stamp:        stamp,
	}, nil
}

// TextEdit specifies one exact search-and-replace operation.
type TextEdit struct {
	OldText    string `json:"old_text"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

// EditFileParams configures exact search-replace or atomic batch edits[].
type EditFileParams struct {
	Path           string     `json:"path"`
	OldText        string     `json:"old_text,omitempty"`
	NewText        string     `json:"new_text,omitempty"`
	ReplaceAll     bool       `json:"replace_all,omitempty"`
	Edits          []TextEdit `json:"edits,omitempty"`
	ExpectedSHA256 string     `json:"expected_sha256,omitempty"`
}

// EditFileResult summarizes replacements, affected line range, and new concurrency stamp.
type EditFileResult struct {
	Path          string      `json:"path"`
	Replacements  int         `json:"replacements"`
	FirstLine     int         `json:"first_line"`
	LastLine      int         `json:"last_line"`
	Mode          fs.FileMode `json:"mode"`
	LineEnding    LineEnding  `json:"line_ending"`
	Stamp         FileStamp   `json:"stamp"`
}

// EditFile performs exact unique or replace_all replacements (single or atomic batch)
// with optimistic concurrency verification and mode + CRLF/LF preservation.
func (w *Workspace) EditFile(ctx context.Context, params EditFileParams) (*EditFileResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(params.Path) == "" {
		w.recordToolCall("edit_file", "error")
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "path is required", nil)
	}
	if err := w.ensureWritable("edit_file", params.Path); err != nil {
		w.recordToolCall("edit_file", "blocked")
		return nil, err
	}
	tfs, rel, _, err := w.resolveTargetFS(params.Path, true)
	if err != nil {
		w.recordToolCall("edit_file", "blocked")
		return nil, err
	}
	if err := w.checkSensitive(rel); err != nil {
		w.recordToolCall("edit_file", "blocked")
		return nil, err
	}

	edits := params.Edits
	if len(edits) == 0 {
		if params.OldText == "" {
			w.recordToolCall("edit_file", "error")
			return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, rel, "old_text or edits[] is required", nil)
		}
		edits = []TextEdit{{
			OldText:    params.OldText,
			NewText:    params.NewText,
			ReplaceAll: params.ReplaceAll,
		}}
	}

	info, err := tfs.Stat(rel)
	if err != nil {
		if errors.Is(err, ErrSecurityBlocked) {
			w.recordSecurityBlock("os_root_escape")
			w.recordToolCall("edit_file", "blocked")
		} else {
			w.recordToolCall("edit_file", "error")
		}
		return nil, err
	}
	raw, err := tfs.ReadFile(rel)
	if err != nil {
		w.recordToolCall("edit_file", "error")
		return nil, err
	}
	if IsBinary(raw) {
		w.recordToolCall("edit_file", "skipped_binary")
		return nil, newCodeErr(CodeBinaryFileSkipped, ErrBinaryFileSkipped, rel, "cannot edit binary file", nil)
	}
	if err := w.checkOptimisticConcurrency(rel, info, raw, params.ExpectedSHA256); err != nil {
		w.recordToolCall("edit_file", "conflict")
		return nil, err
	}

	origMode := info.Mode().Perm()
	if origMode == 0 {
		origMode = 0o644
	}
	le := DetectLineEnding(raw)
	working := strings.ReplaceAll(string(raw), "\r\n", "\n")

	totalReplacements := 0
	firstLine := 0
	lastLine := 0

	for i, ed := range edits {
		if ed.OldText == "" {
			w.recordToolCall("edit_file", "error")
			return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, rel, fmt.Sprintf("edits[%d].old_text is empty", i), nil)
		}
		oldNorm := strings.ReplaceAll(ed.OldText, "\r\n", "\n")
		newNorm := strings.ReplaceAll(ed.NewText, "\r\n", "\n")
		count := strings.Count(working, oldNorm)
		if count == 0 {
			w.recordToolCall("edit_file", "error")
			return nil, newCodeErr(CodeEditNotFound, ErrEditNotFound, rel, fmt.Sprintf("edits[%d]: old_text not found", i), nil)
		}
		replaceAll := ed.ReplaceAll || params.ReplaceAll
		if count > 1 && !replaceAll {
			w.recordToolCall("edit_file", "error")
			return nil, newCodeErr(CodeEditNotUnique, ErrEditNotUnique, rel, fmt.Sprintf("edits[%d]: old_text matched %d times; set replace_all=true or provide more context", i, count), nil)
		}
		idx := strings.Index(working, oldNorm)
		startLn := strings.Count(working[:idx], "\n") + 1
		endLn := startLn + strings.Count(newNorm, "\n")
		if firstLine == 0 || startLn < firstLine {
			firstLine = startLn
		}
		if endLn > lastLine {
			lastLine = endLn
		}
		if replaceAll {
			working = strings.ReplaceAll(working, oldNorm, newNorm)
			totalReplacements += count
		} else {
			working = strings.Replace(working, oldNorm, newNorm, 1)
			totalReplacements++
		}
	}

	finalText := ApplyLineEnding(working, le)
	finalBytes := []byte(finalText)
	if err := tfs.AtomicWriteFile(rel, finalBytes, origMode); err != nil {
		w.recordToolCall("edit_file", "error")
		return nil, err
	}

	newInfo, _ := tfs.Stat(rel)
	stamp := ComputeFileStamp(newInfo, finalBytes)
	w.stamps.Record(rel, stamp)
	w.notifyLSPFileChanged(ctx, rel, finalText)

	w.recordToolCall("edit_file", "ok")
	return &EditFileResult{
		Path:         rel,
		Replacements: totalReplacements,
		FirstLine:    firstLine,
		LastLine:     lastLine,
		Mode:         origMode,
		LineEnding:   le,
		Stamp:        stamp,
	}, nil
}

func (w *Workspace) checkOptimisticConcurrency(rel string, info fs.FileInfo, currentRaw []byte, expectedSHA string) error {
	cur := ComputeFileStamp(info, currentRaw)
	if expectedSHA != "" && cur.SHA256 != expectedSHA {
		return newCodeErr(CodeFileModifiedExternally, ErrFileModifiedExternally, rel, "file content hash differs from expected_sha256", nil)
	}
	if prev, ok := w.stamps.Get(rel); ok {
		if cur.SHA256 != prev.SHA256 || cur.Size != prev.Size || cur.ModTimeUnixNano != prev.ModTimeUnixNano {
			return newCodeErr(CodeFileModifiedExternally, ErrFileModifiedExternally, rel, "file was modified externally since last read_file", nil)
		}
	}
	return nil
}

// ApplyPatchParams configures multi-file atomic unified diff application.
type ApplyPatchParams struct {
	Patch string `json:"patch"`
}

// ApplyPatchResult lists files created, modified, deleted, or renamed by apply_patch.
type ApplyPatchResult struct {
	Created  []string `json:"created,omitempty"`
	Modified []string `json:"modified,omitempty"`
	Deleted  []string `json:"deleted,omitempty"`
	Renamed  []string `json:"renamed,omitempty"`
}

type patchHunk struct {
	oldStart int
	oldCount int
	newStart int
	newCount int
	lines    []string
}

type filePatch struct {
	oldPath    string
	newPath    string
	renameFrom string
	renameTo   string
	hunks      []patchHunk
}

type preparedOp struct {
	kind       string // "create", "modify", "delete", "rename"
	oldRel     string
	newRel     string
	newBytes   []byte
	mode       fs.FileMode
	origExists bool
	origBytes  []byte
	origMode   fs.FileMode
}

// ApplyPatch parses and atomically applies a unified diff supporting file modification,
// creation (/dev/null source), deletion (/dev/null target), and renaming (rename from/to).
// Validation failure aborts before writing; write failure rolls back all prior files.
func (w *Workspace) ApplyPatch(ctx context.Context, params ApplyPatchParams) (*ApplyPatchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(params.Patch) == "" {
		w.recordToolCall("apply_patch", "error")
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "patch is required", nil)
	}
	if err := w.ensureWritable("apply_patch", "."); err != nil {
		w.recordToolCall("apply_patch", "blocked")
		return nil, err
	}

	patches, err := parseUnifiedDiff(params.Patch)
	if err != nil || len(patches) == 0 {
		w.recordToolCall("apply_patch", "error")
		if err == nil {
			err = newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "no valid file patches found in diff", nil)
		}
		return nil, err
	}

	tfs := w.activeFS()
	ops := make([]preparedOp, 0, len(patches))

	// Phase 1: Validate every file patch completely in memory before touching disk.
	for _, fp := range patches {
		op, perr := w.preparePatchOp(tfs, fp)
		if perr != nil {
			if errors.Is(perr, ErrSecurityBlocked) {
				w.recordToolCall("apply_patch", "blocked")
			} else {
				w.recordToolCall("apply_patch", "error")
			}
			return nil, perr
		}
		ops = append(ops, op)
	}

	// Phase 2: Execute operations with atomic rollback on any failure.
	applied := make([]preparedOp, 0, len(ops))
	rollback := func() {
		for i := len(applied) - 1; i >= 0; i-- {
			rollbackPreparedOp(tfs, applied[i])
		}
	}

	res := &ApplyPatchResult{}
	for _, op := range ops {
		if err := applyPreparedOp(tfs, op, res); err != nil {
			rollback()
			w.recordToolCall("apply_patch", "error")
			return nil, err
		}
		applied = append(applied, op)
	}

	// Phase 3: Update stamps and notify LSP for all touched paths.
	for _, op := range applied {
		switch op.kind {
		case "delete":
			w.stamps.Delete(op.oldRel)
		case "rename":
			w.stamps.Delete(op.oldRel)
			if info, err := tfs.Stat(op.newRel); err == nil {
				w.stamps.Record(op.newRel, ComputeFileStamp(info, op.newBytes))
			}
			w.notifyLSPFileChanged(ctx, op.newRel, string(op.newBytes))
		default:
			if info, err := tfs.Stat(op.newRel); err == nil {
				w.stamps.Record(op.newRel, ComputeFileStamp(info, op.newBytes))
			}
			w.notifyLSPFileChanged(ctx, op.newRel, string(op.newBytes))
		}
	}

	w.recordToolCall("apply_patch", "ok")
	return res, nil
}

func applyPreparedOp(tfs WorkspaceFS, op preparedOp, res *ApplyPatchResult) error {
	switch op.kind {
	case "create":
		if err := tfs.AtomicWriteFile(op.newRel, op.newBytes, op.mode); err != nil {
			return err
		}
		res.Created = append(res.Created, op.newRel)
	case "modify":
		if err := tfs.AtomicWriteFile(op.newRel, op.newBytes, op.mode); err != nil {
			return err
		}
		res.Modified = append(res.Modified, op.newRel)
	case "delete":
		if err := tfs.Remove(op.oldRel); err != nil {
			return err
		}
		res.Deleted = append(res.Deleted, op.oldRel)
	case "rename":
		if !bytes.Equal(op.newBytes, op.origBytes) {
			if err := tfs.AtomicWriteFile(op.newRel, op.newBytes, op.mode); err != nil {
				return err
			}
			if err := tfs.Remove(op.oldRel); err != nil {
				_ = tfs.Remove(op.newRel)
				return err
			}
		} else if err := tfs.Rename(op.oldRel, op.newRel); err != nil {
			return err
		}
		res.Renamed = append(res.Renamed, op.oldRel+" -> "+op.newRel)
	}
	return nil
}

func rollbackPreparedOp(tfs WorkspaceFS, op preparedOp) {
	switch op.kind {
	case "create":
		_ = tfs.Remove(op.newRel)
	case "modify", "delete":
		if op.origExists {
			_ = tfs.AtomicWriteFile(op.oldRel, op.origBytes, op.origMode)
		}
	case "rename":
		_ = tfs.Remove(op.newRel)
		if op.origExists {
			_ = tfs.AtomicWriteFile(op.oldRel, op.origBytes, op.origMode)
		}
	}
}

func (w *Workspace) preparePatchOp(tfs WorkspaceFS, fp filePatch) (preparedOp, error) {
	isCreate := fp.oldPath == "/dev/null" && fp.renameFrom == ""
	isDelete := fp.newPath == "/dev/null" && fp.renameTo == ""
	isRename := fp.renameFrom != "" && fp.renameTo != ""

	switch {
	case isCreate:
		_, newRel, _, err := w.resolveTargetFS(stripDiffPrefix(fp.newPath), true)
		if err != nil {
			return preparedOp{}, err
		}
		if err := w.checkSensitive(newRel); err != nil {
			return preparedOp{}, err
		}
		if _, err := tfs.Stat(newRel); err == nil {
			return preparedOp{}, newCodeErr(CodePatchConflict, ErrPatchConflict, newRel, "file already exists for create patch", nil)
		}
		patched, err := applyHunks("", fp.hunks)
		if err != nil {
			return preparedOp{}, newCodeErr(CodePatchConflict, ErrPatchConflict, newRel, err.Error(), err)
		}
		return preparedOp{
			kind:     "create",
			newRel:   newRel,
			newBytes: []byte(patched),
			mode:     0o644,
		}, nil

	case isDelete:
		_, oldRel, _, err := w.resolveTargetFS(stripDiffPrefix(fp.oldPath), true)
		if err != nil {
			return preparedOp{}, err
		}
		if err := w.checkSensitive(oldRel); err != nil {
			return preparedOp{}, err
		}
		info, err := tfs.Stat(oldRel)
		if err != nil {
			return preparedOp{}, err
		}
		raw, err := tfs.ReadFile(oldRel)
		if err != nil {
			return preparedOp{}, err
		}
		if err := w.checkOptimisticConcurrency(oldRel, info, raw, ""); err != nil {
			return preparedOp{}, err
		}
		if len(fp.hunks) > 0 {
			norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
			if _, err := applyHunks(norm, fp.hunks); err != nil {
				return preparedOp{}, newCodeErr(CodePatchConflict, ErrPatchConflict, oldRel, err.Error(), err)
			}
		}
		return preparedOp{
			kind:       "delete",
			oldRel:     oldRel,
			origExists: true,
			origBytes:  raw,
			origMode:   info.Mode().Perm(),
		}, nil

	case isRename:
		_, oldRel, _, err := w.resolveTargetFS(stripDiffPrefix(fp.renameFrom), true)
		if err != nil {
			return preparedOp{}, err
		}
		_, newRel, _, err := w.resolveTargetFS(stripDiffPrefix(fp.renameTo), true)
		if err != nil {
			return preparedOp{}, err
		}
		if err := w.checkSensitive(oldRel); err != nil {
			return preparedOp{}, err
		}
		if err := w.checkSensitive(newRel); err != nil {
			return preparedOp{}, err
		}
		info, err := tfs.Stat(oldRel)
		if err != nil {
			return preparedOp{}, err
		}
		raw, err := tfs.ReadFile(oldRel)
		if err != nil {
			return preparedOp{}, err
		}
		if err := w.checkOptimisticConcurrency(oldRel, info, raw, ""); err != nil {
			return preparedOp{}, err
		}
		origMode := info.Mode().Perm()
		if origMode == 0 {
			origMode = 0o644
		}
		outBytes := raw
		if len(fp.hunks) > 0 {
			le := DetectLineEnding(raw)
			norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
			patched, err := applyHunks(norm, fp.hunks)
			if err != nil {
				return preparedOp{}, newCodeErr(CodePatchConflict, ErrPatchConflict, oldRel, err.Error(), err)
			}
			outBytes = []byte(ApplyLineEnding(patched, le))
		}
		return preparedOp{
			kind:       "rename",
			oldRel:     oldRel,
			newRel:     newRel,
			newBytes:   outBytes,
			mode:       origMode,
			origExists: true,
			origBytes:  raw,
			origMode:   origMode,
		}, nil

	default:
		targetPath := fp.newPath
		if targetPath == "" {
			targetPath = fp.oldPath
		}
		_, rel, _, err := w.resolveTargetFS(stripDiffPrefix(targetPath), true)
		if err != nil {
			return preparedOp{}, err
		}
		if err := w.checkSensitive(rel); err != nil {
			return preparedOp{}, err
		}
		info, err := tfs.Stat(rel)
		if err != nil {
			return preparedOp{}, err
		}
		raw, err := tfs.ReadFile(rel)
		if err != nil {
			return preparedOp{}, err
		}
		if err := w.checkOptimisticConcurrency(rel, info, raw, ""); err != nil {
			return preparedOp{}, err
		}
		origMode := info.Mode().Perm()
		if origMode == 0 {
			origMode = 0o644
		}
		le := DetectLineEnding(raw)
		norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
		patched, err := applyHunks(norm, fp.hunks)
		if err != nil {
			return preparedOp{}, newCodeErr(CodePatchConflict, ErrPatchConflict, rel, err.Error(), err)
		}
		outBytes := []byte(ApplyLineEnding(patched, le))
		return preparedOp{
			kind:       "modify",
			oldRel:     rel,
			newRel:     rel,
			newBytes:   outBytes,
			mode:       origMode,
			origExists: true,
			origBytes:  raw,
			origMode:   origMode,
		}, nil
	}
}

func stripDiffPrefix(p string) string {
	p = strings.TrimSpace(p)
	if idx := strings.IndexByte(p, '\t'); idx >= 0 {
		p = p[:idx]
	}
	p = strings.TrimPrefix(p, "a/")
	p = strings.TrimPrefix(p, "b/")
	return p
}

func parseUnifiedDiff(patchText string) ([]filePatch, error) {
	norm := strings.ReplaceAll(patchText, "\r\n", "\n")
	lines := strings.Split(norm, "\n")

	var patches []filePatch
	var cur *filePatch
	flush := func() {
		if cur != nil && (cur.oldPath != "" || cur.newPath != "" || cur.renameFrom != "") {
			patches = append(patches, *cur)
		}
		cur = nil
	}

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flush()
			cur = &filePatch{}
		case strings.HasPrefix(line, "rename from "):
			if cur == nil {
				cur = &filePatch{}
			}
			cur.renameFrom = strings.TrimSpace(strings.TrimPrefix(line, "rename from "))
		case strings.HasPrefix(line, "rename to "):
			if cur == nil {
				cur = &filePatch{}
			}
			cur.renameTo = strings.TrimSpace(strings.TrimPrefix(line, "rename to "))
		case strings.HasPrefix(line, "--- "):
			if cur == nil || cur.oldPath != "" {
				flush()
				cur = &filePatch{}
			}
			cur.oldPath = strings.TrimSpace(strings.TrimPrefix(line, "--- "))
		case strings.HasPrefix(line, "+++ "):
			if cur == nil {
				cur = &filePatch{}
			}
			cur.newPath = strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
		case strings.HasPrefix(line, "@@ "):
			if cur == nil {
				return nil, fmt.Errorf("hunk header without file header")
			}
			h, err := parseHunkHeader(line)
			if err != nil {
				return nil, err
			}
			for i+1 < len(lines) {
				next := lines[i+1]
				if strings.HasPrefix(next, "diff --git ") ||
					strings.HasPrefix(next, "--- ") ||
					strings.HasPrefix(next, "+++ ") ||
					strings.HasPrefix(next, "@@ ") ||
					strings.HasPrefix(next, "rename from ") {
					break
				}
				if next == "" && i+1 == len(lines)-1 {
					i++
					break
				}
				if strings.HasPrefix(next, " ") || strings.HasPrefix(next, "+") || strings.HasPrefix(next, "-") || strings.HasPrefix(next, `\`) {
					h.lines = append(h.lines, next)
					i++
					continue
				}
				break
			}
			cur.hunks = append(cur.hunks, h)
		}
	}
	flush()
	return patches, nil
}

func parseHunkHeader(line string) (patchHunk, error) {
	// Format: @@ -oldStart[,oldCount] +newStart[,newCount] @@
	rest := strings.TrimPrefix(line, "@@ ")
	endIdx := strings.Index(rest, " @@")
	if endIdx < 0 {
		return patchHunk{}, fmt.Errorf("malformed hunk header: %q", line)
	}
	fields := strings.Fields(rest[:endIdx])
	if len(fields) < 2 {
		return patchHunk{}, fmt.Errorf("malformed hunk header ranges: %q", line)
	}
	oldStart, oldCount, err := parseHunkRange(strings.TrimPrefix(fields[0], "-"))
	if err != nil {
		return patchHunk{}, err
	}
	newStart, newCount, err := parseHunkRange(strings.TrimPrefix(fields[1], "+"))
	if err != nil {
		return patchHunk{}, err
	}
	return patchHunk{
		oldStart: oldStart,
		oldCount: oldCount,
		newStart: newStart,
		newCount: newCount,
	}, nil
}

func parseHunkRange(spec string) (int, int, error) {
	if idx := strings.IndexByte(spec, ','); idx >= 0 {
		s, err := strconv.Atoi(spec[:idx])
		if err != nil {
			return 0, 0, err
		}
		c, err := strconv.Atoi(spec[idx+1:])
		if err != nil {
			return 0, 0, err
		}
		return s, c, nil
	}
	s, err := strconv.Atoi(spec)
	if err != nil {
		return 0, 0, err
	}
	return s, 1, nil
}

func applyHunks(orig string, hunks []patchHunk) (string, error) {
	hadTrailingNL := strings.HasSuffix(orig, "\n")
	var origLines []string
	if orig != "" {
		trimmed := strings.TrimSuffix(orig, "\n")
		origLines = strings.Split(trimmed, "\n")
	}

	var out []string
	cursor := 0
	newTrailingNL := hadTrailingNL
	if orig == "" {
		newTrailingNL = true
	}

	for _, h := range hunks {
		targetIdx := h.oldStart - 1
		if h.oldStart == 0 {
			targetIdx = 0
		}
		if targetIdx < cursor || targetIdx > len(origLines) {
			return "", fmt.Errorf("hunk start line %d out of bounds (cursor=%d, lines=%d)", h.oldStart, cursor, len(origLines))
		}
		out = append(out, origLines[cursor:targetIdx]...)
		cursor = targetIdx

		for li := 0; li < len(h.lines); li++ {
			hl := h.lines[li]
			if strings.HasPrefix(hl, `\`) {
				// "\ No newline at end of file" applies to the preceding line.
				if li > 0 && strings.HasPrefix(h.lines[li-1], "+") {
					newTrailingNL = false
				}
				continue
			}
			op := hl[0]
			text := hl[1:]
			switch op {
			case ' ':
				if cursor >= len(origLines) || origLines[cursor] != text {
					return "", fmt.Errorf("context mismatch at line %d", cursor+1)
				}
				out = append(out, text)
				cursor++
			case '-':
				if cursor >= len(origLines) || origLines[cursor] != text {
					return "", fmt.Errorf("deletion mismatch at line %d", cursor+1)
				}
				cursor++
			case '+':
				out = append(out, text)
			}
		}
	}

	out = append(out, origLines[cursor:]...)
	if len(out) == 0 {
		return "", nil
	}
	result := strings.Join(out, "\n")
	if newTrailingNL {
		result += "\n"
	}
	return result, nil
}

// ExecParams configures bounded command execution inside the workspace.
type ExecParams struct {
	Command   string            `json:"command"`
	Args      []string          `json:"args,omitempty"`
	WorkDir   string            `json:"cwd,omitempty"`
	Timeout   time.Duration     `json:"timeout,omitempty"`
	ExtraEnv  map[string]string `json:"extra_env,omitempty"`
	ReadOnly  bool              `json:"read_only,omitempty"` // forces ReadOnlyExecGuard for this call
}

// ExecResult contains redacted, head/tail-truncated output and exit metadata.
type ExecResult struct {
	ExitCode     int    `json:"exit_code"`
	Output       string `json:"output"`
	TimedOut     bool   `json:"timed_out,omitempty"`
	Canceled     bool   `json:"canceled,omitempty"`
	Truncated    bool   `json:"truncated,omitempty"`
	OmittedBytes int    `json:"omitted_bytes,omitempty"`
	DurationMS   int64  `json:"duration_ms"`
}

// Exec executes a command inside the workspace with credential environment stripping,
// optional ReadOnlyExecGuard enforcement, and Setpgid process-group teardown on timeout/cancel.
func (w *Workspace) Exec(ctx context.Context, params ExecParams) (*ExecResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	useROGuard := w.cfg.ReadOnlyExecGuard || params.ReadOnly

	// Virtual backends never allow exec. OS backend allows exec in ProfileCodeRW,
	// or in read-only mode ONLY when ReadOnlyExecGuard is explicitly enabled.
	if w.Backend() != BackendOS || w.activeFS().RootDir() == "" {
		w.recordSecurityBlock("exec_virtual_fs")
		w.recordToolCall("exec", "blocked")
		return nil, newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, "", "exec is disabled on virtual fs.FS backend", nil)
	}
	if !useROGuard {
		if err := w.ensureWritable("exec", params.WorkDir); err != nil {
			w.recordToolCall("exec", "blocked")
			return nil, err
		}
	}

	// Validate working directory stays within os.Root (never spill dir).
	cwdRel := "."
	if strings.TrimSpace(params.WorkDir) != "" {
		_, rel, isSpill, err := w.resolveTargetFS(params.WorkDir, true)
		if err != nil {
			w.recordToolCall("exec", "blocked")
			return nil, err
		}
		if isSpill {
			w.recordSecurityBlock("spill_exec_blocked")
			w.recordToolCall("exec", "blocked")
			return nil, securityBlockedErr("spill_exec_blocked", params.WorkDir, "exec cannot target spill directory", nil)
		}
		info, serr := w.activeFS().Stat(rel)
		if serr != nil {
			if errors.Is(serr, ErrSecurityBlocked) {
				w.recordSecurityBlock("os_root_escape")
				w.recordToolCall("exec", "blocked")
			} else {
				w.recordToolCall("exec", "error")
			}
			return nil, serr
		}
		if !info.IsDir() {
			w.recordToolCall("exec", "error")
			return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, rel, "cwd is not a directory", nil)
		}
		cwdRel = rel
	}
	absCWD := w.activeFS().RootDir()
	if cwdRel != "." {
		absCWD = filepath.Join(absCWD, filepath.FromSlash(cwdRel))
	}

	var cmd *exec.Cmd
	if useROGuard {
		cmdLine := params.Command
		if cmdLine == "" && len(params.Args) > 0 {
			cmdLine = strings.Join(params.Args, " ")
		}
		argv, verr := w.roGuard.Validate(cmdLine)
		if verr != nil {
			var we *Error
			reason := "ro_exec_blocked"
			if errors.As(verr, &we) && we.Reason != "" {
				reason = we.Reason
			}
			w.recordSecurityBlock(reason)
			w.recordToolCall("exec", "blocked")
			return nil, verr
		}
		cmd = exec.Command(argv[0], argv[1:]...)
	} else {
		if len(params.Args) > 0 {
			cmd = exec.Command(params.Args[0], params.Args[1:]...)
		} else if strings.TrimSpace(params.Command) != "" {
			cmd = exec.Command("/bin/sh", "-c", params.Command)
		} else {
			w.recordToolCall("exec", "error")
			return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "command is required", nil)
		}
	}

	cmd.Dir = absCWD
	mergedAllow := make(map[string]string, len(w.cfg.ExecEnvAllowlist)+len(params.ExtraEnv))
	for k, v := range w.cfg.ExecEnvAllowlist {
		mergedAllow[k] = v
	}
	for k, v := range params.ExtraEnv {
		mergedAllow[k] = v
	}
	cmd.Env = ScrubEnv(os.Environ(), mergedAllow)
	cmd.Stdin = nil // /dev/null to prevent hanging on interactive prompts
	setProcessGroup(cmd)

	var outBuf lockedBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	runCtx := ctx
	var cancel context.CancelFunc
	if params.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, params.Timeout)
		defer cancel()
	}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		w.recordToolCall("exec", "error")
		return nil, err
	}
	pgid := cmd.Process.Pid

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var (
		waitErr  error
		timedOut bool
		canceled bool
	)
	select {
	case waitErr = <-waitCh:
	case <-runCtx.Done():
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			timedOut = true
			w.recordExecPGIDKill("timeout")
		} else {
			canceled = true
			w.recordExecPGIDKill("cancel")
		}
		// Terminate entire process group (-pgid): SIGTERM -> grace -> SIGKILL.
		signalProcessGroupTerm(pgid)
		graceTimer := time.NewTimer(w.cfg.ExecKillGrace)
		select {
		case waitErr = <-waitCh:
			graceTimer.Stop()
		case <-graceTimer.C:
			signalProcessGroupKill(pgid)
			waitErr = <-waitCh
		}
		// Ensure no surviving grandchildren remain in the process group.
		signalProcessGroupKill(pgid)
	}

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else if timedOut || canceled {
			exitCode = -1
		}
	}

	cleanOut, truncated, omitted := SanitizeAndTruncate(outBuf.String(), w.cfg.MaxOutputBytes, w.redactor)
	status := "ok"
	if timedOut {
		status = "timeout"
	} else if canceled {
		status = "canceled"
	} else if exitCode != 0 {
		status = "nonzero"
	}
	w.recordToolCall("exec", status)

	return &ExecResult{
		ExitCode:     exitCode,
		Output:       cleanOut,
		TimedOut:     timedOut,
		Canceled:     canceled,
		Truncated:    truncated,
		OmittedBytes: omitted,
		DurationMS:   time.Since(start).Milliseconds(),
	}, nil
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var _ = path.Base
