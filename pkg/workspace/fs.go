package workspace

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing/fstest"
)

const (
	BackendOS      = "os"
	BackendVirtual = "virtual"
)

// WorkspaceFS abstracts OS directory (Go 1.27 os.Root) and virtual in-memory fs.FS
// backends so local_code_ro tools behave identically on both.
type WorkspaceFS interface {
	Backend() string
	ReadOnly() bool
	RootDir() string
	Open(relPath string) (fs.File, error)
	ReadFile(relPath string) ([]byte, error)
	Stat(relPath string) (fs.FileInfo, error)
	Lstat(relPath string) (fs.FileInfo, error)
	ReadDir(relPath string) ([]fs.DirEntry, error)
	Readlink(relPath string) (string, error)
	AtomicWriteFile(relPath string, data []byte, perm fs.FileMode) error
	Remove(relPath string) error
	Rename(oldRel, newRel string) error
	MkdirAll(relPath string, perm fs.FileMode) error
	Close() error
}

// cleanRelPath validates and normalizes a workspace-relative path to POSIX form
// ("." for root, or "a/b/c" without leading slash or ".." traversal).
func cleanRelPath(raw string) (string, error) {
	if raw == "" || raw == "." {
		return ".", nil
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", securityBlockedErr("path_nul", raw, "path contains NUL byte", nil)
	}
	// Reject Windows-style backslash traversal or absolute paths.
	norm := strings.ReplaceAll(raw, "\\", "/")
	if strings.HasPrefix(norm, "/") {
		return "", securityBlockedErr("path_escape", raw, "absolute path is not allowed outside workspace root", nil)
	}
	cleaned := path.Clean(norm)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", securityBlockedErr("path_escape", raw, "path escapes workspace root", nil)
	}
	if !fs.ValidPath(cleaned) {
		return "", securityBlockedErr("path_invalid", raw, "invalid relative path", nil)
	}
	return cleaned, nil
}

// OSRootFS implements WorkspaceFS backed by Go 1.27's os.Root handle, eliminating
// symlink TOCTOU root escapes at the kernel descriptor level (RESOLVE_BENEATH).
type OSRootFS struct {
	root     *os.Root
	rootDir  string
	readOnly bool
}

// OpenOSRootFS opens dir via os.OpenRoot.
func OpenOSRootFS(dir string, readOnly bool) (*OSRootFS, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "workspace root directory is required", nil)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, err
	}
	return &OSRootFS{
		root:     root,
		rootDir:  absDir,
		readOnly: readOnly,
	}, nil
}

func (o *OSRootFS) Backend() string { return BackendOS }
func (o *OSRootFS) ReadOnly() bool  { return o.readOnly }
func (o *OSRootFS) RootDir() string { return o.rootDir }

func (o *OSRootFS) Close() error {
	if o == nil || o.root == nil {
		return nil
	}
	return o.root.Close()
}

func mapOSRootErr(relPath string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrSecurityBlocked) {
		return err
	}
	if os.IsNotExist(err) {
		return newCodeErr(CodeNotFound, ErrNotFound, relPath, "path not found", err)
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "escapes from parent") ||
		strings.Contains(msg, "path escapes") ||
		strings.Contains(msg, "invalid cross-device link") ||
		strings.Contains(msg, "not local") ||
		strings.Contains(msg, "symlink") {
		return securityBlockedErr("os_root_escape", relPath, "path escapes workspace root via os.Root", err)
	}
	return err
}

func (o *OSRootFS) Open(relPath string) (fs.File, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	f, err := o.root.Open(rel)
	if err != nil {
		return nil, mapOSRootErr(rel, err)
	}
	return f, nil
}

func (o *OSRootFS) ReadFile(relPath string) ([]byte, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	data, err := o.root.ReadFile(rel)
	if err != nil {
		return nil, mapOSRootErr(rel, err)
	}
	return data, nil
}

func (o *OSRootFS) Stat(relPath string) (fs.FileInfo, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	info, err := o.root.Stat(rel)
	if err != nil {
		return nil, mapOSRootErr(rel, err)
	}
	return info, nil
}

func (o *OSRootFS) Lstat(relPath string) (fs.FileInfo, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	info, err := o.root.Lstat(rel)
	if err != nil {
		return nil, mapOSRootErr(rel, err)
	}
	return info, nil
}

func (o *OSRootFS) ReadDir(relPath string) ([]fs.DirEntry, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	f, err := o.root.Open(rel)
	if err != nil {
		return nil, mapOSRootErr(rel, err)
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, mapOSRootErr(rel, err)
	}
	return entries, nil
}

func (o *OSRootFS) Readlink(relPath string) (string, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return "", err
	}
	target, err := o.root.Readlink(rel)
	if err != nil {
		return "", mapOSRootErr(rel, err)
	}
	return target, nil
}

func (o *OSRootFS) MkdirAll(relPath string, perm fs.FileMode) error {
	if o.readOnly {
		return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, relPath, "workspace is read-only", nil)
	}
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	if perm == 0 {
		perm = 0o755
	}
	if err := o.root.MkdirAll(rel, perm); err != nil {
		return mapOSRootErr(rel, err)
	}
	return nil
}

func (o *OSRootFS) AtomicWriteFile(relPath string, data []byte, perm fs.FileMode) error {
	if o.readOnly {
		return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, relPath, "workspace is read-only", nil)
	}
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return err
	}
	if rel == "." {
		return newCodeErr(CodeInvalidArgument, ErrInvalidArgument, rel, "cannot write to workspace root directory", nil)
	}
	if perm == 0 {
		perm = 0o644
	}
	// If destination exists as a symlink, verify its target stays within os.Root (fail closed if outside).
	if linfo, err := o.root.Lstat(rel); err == nil && linfo.Mode()&os.ModeSymlink != 0 {
		if _, serr := o.root.Stat(rel); serr != nil {
			return mapOSRootErr(rel, serr)
		}
		return securityBlockedErr("symlink_write_blocked", rel, "refusing to overwrite symlink target directly", nil)
	}
	parent := path.Dir(rel)
	if parent != "." {
		if err := o.root.MkdirAll(parent, 0o755); err != nil {
			return mapOSRootErr(rel, err)
		}
	}
	var suffix [8]byte
	_, _ = rand.Read(suffix[:])
	tmpName := ".gag-tmp-" + hex.EncodeToString(suffix[:])
	tmpRel := tmpName
	if parent != "." {
		tmpRel = parent + "/" + tmpName
	}
	f, err := o.root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return mapOSRootErr(rel, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = o.root.Remove(tmpRel)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	_ = f.Chmod(perm)
	_ = f.Sync()
	if err := f.Close(); err != nil {
		return err
	}
	if err := o.root.Rename(tmpRel, rel); err != nil {
		return mapOSRootErr(rel, err)
	}
	committed = true
	return nil
}

func (o *OSRootFS) Remove(relPath string) error {
	if o.readOnly {
		return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, relPath, "workspace is read-only", nil)
	}
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return err
	}
	if rel == "." {
		return securityBlockedErr("remove_root", rel, "cannot remove workspace root", nil)
	}
	if err := o.root.Remove(rel); err != nil {
		return mapOSRootErr(rel, err)
	}
	return nil
}

func (o *OSRootFS) Rename(oldRel, newRel string) error {
	if o.readOnly {
		return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, newRel, "workspace is read-only", nil)
	}
	src, err := cleanRelPath(oldRel)
	if err != nil {
		return err
	}
	dst, err := cleanRelPath(newRel)
	if err != nil {
		return err
	}
	if parent := path.Dir(dst); parent != "." {
		if err := o.root.MkdirAll(parent, 0o755); err != nil {
			return mapOSRootErr(dst, err)
		}
	}
	if err := o.root.Rename(src, dst); err != nil {
		return mapOSRootErr(dst, err)
	}
	return nil
}

// VirtualFS wraps any standard Go io/fs.FS as a read-only WorkspaceFS suitable
// for distroless / FROM scratch containers and in-memory code snapshots.
type VirtualFS struct {
	fsys fs.FS
}

// NewVirtualFS wraps fsys in a read-only VirtualFS.
func NewVirtualFS(fsys fs.FS) (*VirtualFS, error) {
	if fsys == nil {
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "fs.FS must not be nil", nil)
	}
	return &VirtualFS{fsys: fsys}, nil
}

// NewVirtualFSFromTarGz unpacks a gzipped tar archive into an in-memory VirtualFS
// with zero external CLI dependencies. Path traversal entries and symlinks escaping
// root are skipped/rejected.
func NewVirtualFSFromTarGz(r io.Reader, maxTotalBytes int64) (*VirtualFS, error) {
	if maxTotalBytes <= 0 {
		maxTotalBytes = 64 * 1024 * 1024
	}
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("workspace: open gzip archive: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	m := make(fstest.MapFS)
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("workspace: read tar entry: %w", err)
		}
		name := strings.TrimPrefix(strings.TrimPrefix(hdr.Name, "./"), "/")
		if name == "" || name == "." {
			continue
		}
		rel, rerr := cleanRelPath(strings.TrimSuffix(name, "/"))
		if rerr != nil {
			return nil, rerr
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			m[rel] = &fstest.MapFile{Mode: fs.ModeDir | 0o755, ModTime: hdr.ModTime}
		case tar.TypeReg:
			if total+hdr.Size > maxTotalBytes {
				return nil, fmt.Errorf("workspace: archive exceeds max size limit (%d bytes)", maxTotalBytes)
			}
			data, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
			if err != nil {
				return nil, err
			}
			total += int64(len(data))
			mode := fs.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			m[rel] = &fstest.MapFile{
				Data:    data,
				Mode:    mode,
				ModTime: hdr.ModTime,
			}
		}
	}
	return NewVirtualFS(m)
}

// NewVirtualFSFromZip unpacks a zip archive into an in-memory VirtualFS with zero
// external CLI dependencies.
func NewVirtualFSFromZip(raw []byte, maxTotalBytes int64) (*VirtualFS, error) {
	if maxTotalBytes <= 0 {
		maxTotalBytes = 64 * 1024 * 1024
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("workspace: open zip archive: %w", err)
	}
	m := make(fstest.MapFS)
	var total int64
	for _, f := range zr.File {
		name := strings.TrimPrefix(strings.TrimPrefix(f.Name, "./"), "/")
		if name == "" || name == "." {
			continue
		}
		rel, rerr := cleanRelPath(strings.TrimSuffix(name, "/"))
		if rerr != nil {
			return nil, rerr
		}
		if f.FileInfo().IsDir() {
			m[rel] = &fstest.MapFile{Mode: fs.ModeDir | 0o755, ModTime: f.Modified}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxTotalBytes-total+1))
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		total += int64(len(data))
		if total > maxTotalBytes {
			return nil, fmt.Errorf("workspace: zip archive exceeds max size limit (%d bytes)", maxTotalBytes)
		}
		mode := f.Mode() & 0o777
		if mode == 0 {
			mode = 0o644
		}
		m[rel] = &fstest.MapFile{
			Data:    data,
			Mode:    mode,
			ModTime: f.Modified,
		}
	}
	return NewVirtualFS(m)
}

func (v *VirtualFS) Backend() string { return BackendVirtual }
func (v *VirtualFS) ReadOnly() bool  { return true }
func (v *VirtualFS) RootDir() string { return "" }
func (v *VirtualFS) Close() error    { return nil }

func (v *VirtualFS) Open(relPath string) (fs.File, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	f, err := v.fsys.Open(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, newCodeErr(CodeNotFound, ErrNotFound, rel, "path not found", err)
		}
		return nil, err
	}
	return f, nil
}

func (v *VirtualFS) ReadFile(relPath string) ([]byte, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	data, err := fs.ReadFile(v.fsys, rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, newCodeErr(CodeNotFound, ErrNotFound, rel, "path not found", err)
		}
		return nil, err
	}
	return data, nil
}

func (v *VirtualFS) Stat(relPath string) (fs.FileInfo, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	info, err := fs.Stat(v.fsys, rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, newCodeErr(CodeNotFound, ErrNotFound, rel, "path not found", err)
		}
		return nil, err
	}
	return info, nil
}

func (v *VirtualFS) Lstat(relPath string) (fs.FileInfo, error) {
	return v.Stat(relPath)
}

func (v *VirtualFS) ReadDir(relPath string) ([]fs.DirEntry, error) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(v.fsys, rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, newCodeErr(CodeNotFound, ErrNotFound, rel, "path not found", err)
		}
		return nil, err
	}
	return entries, nil
}

func (v *VirtualFS) Readlink(relPath string) (string, error) {
	return "", fs.ErrInvalid
}

func (v *VirtualFS) AtomicWriteFile(relPath string, _ []byte, _ fs.FileMode) error {
	return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, relPath, "virtual fs.FS workspace is read-only", nil)
}

func (v *VirtualFS) Remove(relPath string) error {
	return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, relPath, "virtual fs.FS workspace is read-only", nil)
}

func (v *VirtualFS) Rename(_, newRel string) error {
	return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, newRel, "virtual fs.FS workspace is read-only", nil)
}

func (v *VirtualFS) MkdirAll(relPath string, _ fs.FileMode) error {
	return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, relPath, "virtual fs.FS workspace is read-only", nil)
}
