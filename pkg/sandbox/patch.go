package sandbox

import (
	"bytes"
	"compress/zlib"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

const (
	gitZeroOID               = "0000000000000000000000000000000000000000"
	gitBase85Chars           = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
	noNewlineMarker          = `\ No newline at end of file`
	maxGitBinaryLiteralBytes = 64 * 1024 * 1024 // 64 MiB hard cap against zlib decompression bombs
)

var gitBase85DecodeTable [256]int8

func init() {
	for i := range gitBase85DecodeTable {
		gitBase85DecodeTable[i] = -1
	}
	for i := 0; i < len(gitBase85Chars); i++ {
		gitBase85DecodeTable[gitBase85Chars[i]] = int8(i)
	}
}

type patchFileInput struct {
	file spi.DiffFile
	oldE *treeEntry
	newE *treeEntry
}

// PatchExportOptions configures PatchExport artifact generation and optional file persistence.
type PatchExportOptions struct {
	ArtifactID string
	Title      string
	OutputDir  string
	OutputPath string
	URL        string
	OnEvent    func(ctx context.Context, typ events.EventType, payload any)
	Context    context.Context
}

// PatchExportResult holds the git-apply-compatible unified diff, optional persisted path,
// and canonical events.ArtifactUpsertPayload ready for wire emission.
type PatchExportResult struct {
	Patch      string                       `json:"patch"`
	PatchPath  string                       `json:"patch_path,omitempty"`
	Artifact   events.ArtifactUpsertPayload `json:"artifact"`
	FileCount  int                          `json:"file_count"`
	Insertions int                          `json:"insertions"`
	Deletions  int                          `json:"deletions"`
}

// PatchExport produces a git-apply-compatible unified diff (including mode changes,
// renames, GIT binary patches, and 120000 symlinks) plus a canonical ArtifactUpsertPayload.
func PatchExport(diff *spi.WorkspaceDiff, opts ...PatchExportOptions) (*PatchExportResult, error) {
	if diff == nil {
		return nil, fmt.Errorf("%w: diff is nil", spi.ErrInvalidArgument)
	}
	var opt PatchExportOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	patchText := diff.UnifiedPatch
	if patchText == "" && len(diff.Files) > 0 {
		patchText = reconstructUnifiedPatchFromFiles(diff.Files)
	}

	var ins, del int
	for _, f := range diff.Files {
		ins += f.Insertions
		del += f.Deletions
	}
	digest := sha256Hex([]byte(patchText))

	artID := strings.TrimSpace(opt.ArtifactID)
	if artID == "" {
		artID = "patch-" + digest[:12]
	} else if err := ValidateLeaseID(artID); err != nil {
		return nil, fmt.Errorf("%w: invalid artifact id %q", spi.ErrInvalidArgument, opt.ArtifactID)
	}
	title := strings.TrimSpace(opt.Title)
	if title == "" {
		title = fmt.Sprintf("Sandbox Patch (%d files)", len(diff.Files))
	}

	var patchPath string
	if strings.TrimSpace(opt.OutputPath) != "" {
		patchPath = filepath.Clean(opt.OutputPath)
	} else if strings.TrimSpace(opt.OutputDir) != "" {
		cleanDir := filepath.Clean(opt.OutputDir)
		patchPath = filepath.Join(cleanDir, artID+".patch")
	}
	if patchPath != "" {
		if err := ensureNonSymlinkDir(filepath.Dir(patchPath), 0o700); err != nil {
			return nil, fmt.Errorf("sandbox patch_export: mkdir: %w", err)
		}
		if err := atomicWriteFile(patchPath, []byte(patchText), 0o600); err != nil {
			return nil, fmt.Errorf("sandbox patch_export: write patch: %w", err)
		}
	}

	artURL := strings.TrimSpace(opt.URL)
	if artURL == "" && patchPath != "" {
		artURL = "file://" + patchPath
	}

	artifact := events.ArtifactUpsertPayload{
		ID:        artID,
		Kind:      "patch",
		Title:     title,
		MimeType:  "text/x-diff",
		URL:       artURL,
		SHA256:    digest,
		SizeBytes: int64(len(patchText)),
		Metadata: map[string]any{
			"file_count":     len(diff.Files),
			"insertions":     ins,
			"deletions":      del,
			"base_tree_hash": diff.BaseTreeHash,
			"head_tree_hash": diff.HeadTreeHash,
		},
	}

	if opt.OnEvent != nil {
		ctx := opt.Context
		if ctx == nil {
			ctx = context.Background()
		}
		opt.OnEvent(ctx, events.EventArtifactUpsert, artifact)
	}

	return &PatchExportResult{
		Patch:      patchText,
		PatchPath:  patchPath,
		Artifact:   artifact,
		FileCount:  len(diff.Files),
		Insertions: ins,
		Deletions:  del,
	}, nil
}

func formatGitFileMode(mode uint32, isSymlink bool) string {
	if isSymlink || mode == symlinkGitMode {
		return "120000"
	}
	if mode&0o111 != 0 {
		return "100755"
	}
	return "100644"
}

func buildGitUnifiedPatch(inputs []patchFileInput) string {
	var b strings.Builder
	for _, in := range inputs {
		f := in.file
		oldPath := f.Path
		if f.FileKind == spi.DiffFileRenamed && f.OldPath != "" {
			oldPath = f.OldPath
		}
		fmt.Fprintf(&b, "diff --git a/%s b/%s\n", oldPath, f.Path)

		oldOID := gitZeroOID
		newOID := gitZeroOID
		if in.oldE != nil && in.oldE.gitBlobSHA1 != "" {
			oldOID = in.oldE.gitBlobSHA1
		}
		if in.newE != nil && in.newE.gitBlobSHA1 != "" {
			newOID = in.newE.gitBlobSHA1
		}

		oldSymlink := in.oldE != nil && in.oldE.isSymlink
		newSymlink := in.newE != nil && in.newE.isSymlink
		oldModeStr := formatGitFileMode(f.ModeOld, oldSymlink)
		newModeStr := formatGitFileMode(f.ModeNew, newSymlink)

		switch f.FileKind {
		case spi.DiffFileAdded:
			fmt.Fprintf(&b, "new file mode %s\n", newModeStr)
			fmt.Fprintf(&b, "index %s..%s\n", gitZeroOID, newOID)
			writePatchBody(&b, f, in.oldE, in.newE)

		case spi.DiffFileDeleted:
			fmt.Fprintf(&b, "deleted file mode %s\n", oldModeStr)
			fmt.Fprintf(&b, "index %s..%s\n", oldOID, gitZeroOID)
			writePatchBody(&b, f, in.oldE, in.newE)

		case spi.DiffFileRenamed:
			if oldModeStr != newModeStr {
				fmt.Fprintf(&b, "old mode %s\n", oldModeStr)
				fmt.Fprintf(&b, "new mode %s\n", newModeStr)
			}
			b.WriteString("similarity index 100%\n")
			fmt.Fprintf(&b, "rename from %s\n", oldPath)
			fmt.Fprintf(&b, "rename to %s\n", f.Path)

		case spi.DiffFileModified:
			if oldModeStr != newModeStr {
				fmt.Fprintf(&b, "old mode %s\n", oldModeStr)
				fmt.Fprintf(&b, "new mode %s\n", newModeStr)
				if oldOID != newOID {
					fmt.Fprintf(&b, "index %s..%s\n", oldOID, newOID)
				}
			} else {
				fmt.Fprintf(&b, "index %s..%s %s\n", oldOID, newOID, newModeStr)
			}
			if oldOID != newOID || oldSymlink != newSymlink {
				writePatchBody(&b, f, in.oldE, in.newE)
			}
		}
	}
	return b.String()
}

func writePatchBody(b *strings.Builder, f spi.DiffFile, oldE, newE *treeEntry) {
	// Binary files always use standard GIT binary patch literal blocks.
	if f.IsBinary {
		var oldBytes, newBytes []byte
		if oldE != nil {
			oldBytes = oldE.content
		}
		if newE != nil {
			newBytes = newE.content
		}
		b.WriteString("GIT binary patch\n")
		b.WriteString(encodeGitBinaryLiteral(newBytes))
		b.WriteString(encodeGitBinaryLiteral(oldBytes))
		return
	}

	// Symlinks in git apply are single-line blobs without trailing newline.
	if (oldE != nil && oldE.isSymlink) || (newE != nil && newE.isSymlink) {
		switch {
		case oldE == nil && newE != nil:
			fmt.Fprintf(b, "--- /dev/null\n+++ b/%s\n@@ -0,0 +1 @@\n+%s\n%s\n", f.Path, newE.symlinkTarget, noNewlineMarker)
		case oldE != nil && newE == nil:
			fmt.Fprintf(b, "--- a/%s\n+++ /dev/null\n@@ -1 +0,0 @@\n-%s\n%s\n", f.Path, oldE.symlinkTarget, noNewlineMarker)
		default:
			fmt.Fprintf(b, "--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-%s\n%s\n+%s\n%s\n", f.Path, f.Path, oldE.symlinkTarget, noNewlineMarker, newE.symlinkTarget, noNewlineMarker)
		}
		return
	}

	if len(f.Hunks) == 0 {
		return
	}
	oldHdr := "a/" + f.Path
	newHdr := "b/" + f.Path
	if f.FileKind == spi.DiffFileAdded {
		oldHdr = "/dev/null"
	}
	if f.FileKind == spi.DiffFileDeleted {
		newHdr = "/dev/null"
	}
	fmt.Fprintf(b, "--- %s\n+++ %s\n", oldHdr, newHdr)
	for _, h := range f.Hunks {
		if h.Header != "" {
			b.WriteString(h.Header)
		} else {
			fmt.Fprintf(b, "@@ -%d,%d +%d,%d @@", h.OldStart, h.OldLines, h.NewStart, h.NewLines)
		}
		b.WriteByte('\n')
		for _, line := range h.Lines {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
}

func reconstructUnifiedPatchFromFiles(files []spi.DiffFile) string {
	var b strings.Builder
	for _, f := range files {
		oldPath := f.Path
		if f.FileKind == spi.DiffFileRenamed && f.OldPath != "" {
			oldPath = f.OldPath
		}
		fmt.Fprintf(&b, "diff --git a/%s b/%s\n", oldPath, f.Path)
		switch f.FileKind {
		case spi.DiffFileAdded:
			fmt.Fprintf(&b, "new file mode %s\n", formatGitFileMode(f.ModeNew, f.IsSymlink))
		case spi.DiffFileDeleted:
			fmt.Fprintf(&b, "deleted file mode %s\n", formatGitFileMode(f.ModeOld, f.IsSymlink))
		case spi.DiffFileRenamed:
			b.WriteString("similarity index 100%\n")
			fmt.Fprintf(&b, "rename from %s\nrename to %s\n", oldPath, f.Path)
		case spi.DiffFileModified:
			oldM := formatGitFileMode(f.ModeOld, f.IsSymlink)
			newM := formatGitFileMode(f.ModeNew, f.IsSymlink)
			if f.ModeOld != 0 && f.ModeNew != 0 && oldM != newM {
				fmt.Fprintf(&b, "old mode %s\nnew mode %s\n", oldM, newM)
			}
		}
		if f.IsSymlink {
			switch f.FileKind {
			case spi.DiffFileAdded:
				fmt.Fprintf(&b, "--- /dev/null\n+++ b/%s\n@@ -0,0 +1 @@\n+%s\n%s\n", f.Path, f.SymlinkTarget, noNewlineMarker)
			case spi.DiffFileDeleted:
				fmt.Fprintf(&b, "--- a/%s\n+++ /dev/null\n@@ -1 +0,0 @@\n-%s\n%s\n", f.Path, f.SymlinkTarget, noNewlineMarker)
			}
			continue
		}
		if f.IsBinary {
			fmt.Fprintf(&b, "Binary files a/%s and b/%s differ\n", oldPath, f.Path)
			continue
		}
		if len(f.Hunks) == 0 {
			continue
		}
		oldHdr := "a/" + f.Path
		newHdr := "b/" + f.Path
		if f.FileKind == spi.DiffFileAdded {
			oldHdr = "/dev/null"
		}
		if f.FileKind == spi.DiffFileDeleted {
			newHdr = "/dev/null"
		}
		fmt.Fprintf(&b, "--- %s\n+++ %s\n", oldHdr, newHdr)
		for _, h := range f.Hunks {
			hdr := h.Header
			if hdr == "" {
				hdr = fmt.Sprintf("@@ -%d,%d +%d,%d @@", h.OldStart, h.OldLines, h.NewStart, h.NewLines)
			}
			b.WriteString(hdr)
			b.WriteByte('\n')
			for _, l := range h.Lines {
				b.WriteString(l)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

// encodeGitBinaryLiteral encodes data as a Git "literal <size>\n<base85>\n\n" binary patch section.
func encodeGitBinaryLiteral(data []byte) string {
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	_, _ = zw.Write(data)
	_ = zw.Close()

	zbytes := compressed.Bytes()
	var b strings.Builder
	fmt.Fprintf(&b, "literal %d\n", len(data))
	for off := 0; off < len(zbytes); off += 52 {
		end := off + 52
		if end > len(zbytes) {
			end = len(zbytes)
		}
		chunk := zbytes[off:end]
		n := len(chunk)
		if n <= 26 {
			b.WriteByte(byte('A' + n - 1))
		} else {
			b.WriteByte(byte('a' + n - 27))
		}
		encodeGitBase85Chunk(&b, chunk)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	return b.String()
}

func encodeGitBase85Chunk(b *strings.Builder, chunk []byte) {
	for i := 0; i < len(chunk); i += 4 {
		var acc uint32
		for j := 0; j < 4; j++ {
			acc <<= 8
			if i+j < len(chunk) {
				acc |= uint32(chunk[i+j])
			}
		}
		var enc [5]byte
		for k := 4; k >= 0; k-- {
			enc[k] = gitBase85Chars[acc%85]
			acc /= 85
		}
		b.Write(enc[:])
	}
}

// decodeGitBinaryLiteral decodes a Git base85-encoded zlib literal block back into raw bytes
// with strict decompression size bounding (preventing zlib bomb memory exhaustion).
func decodeGitBinaryLiteral(expectedSize int, lines []string) ([]byte, error) {
	if expectedSize < 0 || expectedSize > maxGitBinaryLiteralBytes {
		return nil, fmt.Errorf("declared binary size %d outside allowed range [0, %d]", expectedSize, maxGitBinaryLiteralBytes)
	}
	var compressed bytes.Buffer
	for _, line := range lines {
		if line == "" {
			break
		}
		prefix := line[0]
		var n int
		switch {
		case prefix >= 'A' && prefix <= 'Z':
			n = int(prefix-'A') + 1
		case prefix >= 'a' && prefix <= 'z':
			n = int(prefix-'a') + 27
		default:
			return nil, fmt.Errorf("invalid base85 length prefix %q", prefix)
		}
		encoded := line[1:]
		groups := (n + 3) / 4
		if len(encoded) != groups*5 {
			return nil, fmt.Errorf("base85 line length mismatch: got %d want %d", len(encoded), groups*5)
		}
		var chunk []byte
		for g := 0; g < groups; g++ {
			var acc uint64
			for k := 0; k < 5; k++ {
				v := gitBase85DecodeTable[encoded[g*5+k]]
				if v < 0 {
					return nil, fmt.Errorf("invalid base85 char %q", encoded[g*5+k])
				}
				acc = acc*85 + uint64(v)
			}
			chunk = append(chunk, byte(acc>>24), byte(acc>>16), byte(acc>>8), byte(acc))
		}
		compressed.Write(chunk[:n])
	}
	zr, err := zlib.NewReader(&compressed)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	maxAllowed := int64(expectedSize)
	if maxAllowed > maxGitBinaryLiteralBytes {
		maxAllowed = maxGitBinaryLiteralBytes
	}
	out, err := io.ReadAll(io.LimitReader(zr, maxAllowed+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > maxAllowed {
		return nil, fmt.Errorf("decoded binary payload exceeds maximum allowed size %d", maxAllowed)
	}
	if len(out) != expectedSize {
		return nil, fmt.Errorf("decoded binary size %d != expected %d", len(out), expectedSize)
	}
	return out, nil
}

type patchFileMeta struct {
	oldBlobSHA1   string
	newBlobSHA1   string
	binaryNewData []byte
	hasBinaryNew  bool
}

// parseUnifiedPatchMeta parses `index <old>..<new>` headers and optional GIT binary patch
// literal payloads per target path from diff.UnifiedPatch.
func parseUnifiedPatchMeta(unifiedPatch string) map[string]patchFileMeta {
	meta := make(map[string]patchFileMeta)
	if strings.TrimSpace(unifiedPatch) == "" {
		return meta
	}
	lines := strings.Split(unifiedPatch, "\n")
	var curPath string
	inBinary := false
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if strings.HasPrefix(line, "diff --git ") {
			inBinary = false
			curPath = ""
			rest := strings.TrimPrefix(line, "diff --git ")
			if idx := strings.Index(rest, " b/"); idx >= 0 {
				curPath = rest[idx+3:]
			}
			continue
		}
		if curPath == "" {
			continue
		}
		if strings.HasPrefix(line, "index ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				pair := strings.Split(fields[1], "..")
				if len(pair) == 2 {
					m := meta[curPath]
					m.oldBlobSHA1 = pair[0]
					m.newBlobSHA1 = pair[1]
					meta[curPath] = m
				}
			}
			continue
		}
		if line == "GIT binary patch" {
			inBinary = true
			continue
		}
		if inBinary && strings.HasPrefix(line, "literal ") {
			sizeStr := strings.TrimSpace(strings.TrimPrefix(line, "literal "))
			sz, err := strconv.Atoi(sizeStr)
			if err == nil {
				var bLines []string
				for j := i + 1; j < len(lines); j++ {
					if lines[j] == "" {
						i = j
						break
					}
					bLines = append(bLines, lines[j])
					i = j
				}
				if decoded, derr := decodeGitBinaryLiteral(sz, bLines); derr == nil {
					m := meta[curPath]
					if !m.hasBinaryNew {
						m.binaryNewData = decoded
						m.hasBinaryNew = true
						meta[curPath] = m
					}
				}
			}
			inBinary = false
		}
	}
	return meta
}

func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".gag-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}
