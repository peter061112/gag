package workspace

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/telemetry"
)

type staticResolver struct {
	addrs []netip.Addr
}

func (s staticResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return s.addrs, nil
}

func TestWorkspaceEdgeCasesAndCoverage(t *testing.T) {
	// 1. Error formatting and unwrap.
	var nilErr *Error
	if nilErr.Error() != "" || nilErr.Unwrap() != nil {
		t.Fatalf("nil *Error methods unexpected")
	}
	e1 := securityBlockedErr("r", "p/x", "blocked", nil)
	if !strings.Contains(e1.Error(), "p/x") {
		t.Fatalf("expected path in error: %s", e1.Error())
	}
	e2 := newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "bad arg", errors.New("cause"))
	if !strings.Contains(e2.Error(), "bad arg") || !errors.Is(e2, ErrInvalidArgument) {
		t.Fatalf("unexpected error: %s", e2.Error())
	}

	// 2. Schema helpers.
	if len(LSPToolSpecs()) != 5 {
		t.Fatalf("expected 5 LSP tool specs")
	}
	if len(ActiveToolsForProfile(ProfileGeneralQA, false, false)) != 0 {
		t.Fatalf("expected 0 tools for general_qa")
	}
	if len(ActiveToolsForProfile(ProfileCodeRO, true, true)) != 9 {
		t.Fatalf("expected 4 RO + 5 LSP tools, got %d", len(ActiveToolsForProfile(ProfileCodeRO, true, true)))
	}
	if EstimateSchemaTokens(nil) != 0 {
		t.Fatalf("expected 0 tokens for nil specs")
	}

	// 3. OSRootFS & VirtualFS direct methods and error branches.
	if _, err := OpenOSRootFS("", false); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty root dir")
	}
	if _, err := OpenOSRootFS(filepath.Join(t.TempDir(), "nonexistent"), false); err == nil {
		t.Fatalf("expected error for nonexistent root dir")
	}
	var nilOSFS *OSRootFS
	if err := nilOSFS.Close(); err != nil {
		t.Fatalf("nil OSRootFS Close should be nil")
	}

	roDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(roDir, "f.txt"), []byte("hi"), 0o644)
	_ = os.Symlink("f.txt", filepath.Join(roDir, "sym.txt"))
	roFS, err := OpenOSRootFS(roDir, true)
	if err != nil {
		t.Fatalf("OpenOSRootFS ro: %v", err)
	}
	defer roFS.Close()
	if _, err := roFS.Lstat("sym.txt"); err != nil {
		t.Fatalf("OSRootFS.Lstat: %v", err)
	}
	if target, err := roFS.Readlink("sym.txt"); err != nil || target != "f.txt" {
		t.Fatalf("OSRootFS.Readlink: %q err=%v", target, err)
	}
	if err := roFS.MkdirAll("sub", 0o755); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("expected ro error on MkdirAll: %v", err)
	}
	if err := roFS.AtomicWriteFile("x", []byte("1"), 0o644); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("expected ro error on AtomicWriteFile: %v", err)
	}
	if err := roFS.Remove("f.txt"); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("expected ro error on Remove: %v", err)
	}
	if err := roFS.Rename("f.txt", "g.txt"); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("expected ro error on Rename: %v", err)
	}

	rwDir := t.TempDir()
	rwFS, err := OpenOSRootFS(rwDir, false)
	if err != nil {
		t.Fatalf("OpenOSRootFS rw: %v", err)
	}
	defer rwFS.Close()
	if err := rwFS.MkdirAll(".", 0); err != nil {
		t.Fatalf("MkdirAll dot: %v", err)
	}
	if err := rwFS.MkdirAll("dir1/dir2", 0); err != nil {
		t.Fatalf("MkdirAll nested: %v", err)
	}
	if err := rwFS.AtomicWriteFile(".", []byte("x"), 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument writing to root dir")
	}
	if err := rwFS.AtomicWriteFile("dir1/a.txt", []byte("abc"), 0); err != nil {
		t.Fatalf("AtomicWriteFile: %v", err)
	}
	if err := rwFS.Rename("dir1/a.txt", "dir3/b.txt"); err != nil {
		t.Fatalf("Rename across dirs: %v", err)
	}
	if err := rwFS.Remove("."); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("expected ErrSecurityBlocked removing root")
	}
	if _, err := cleanRelPath("bad\x00name"); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("expected ErrSecurityBlocked on NUL path")
	}
	if _, err := rwFS.Open("does_not_exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound: %v", err)
	}
	if _, err := rwFS.ReadDir("does_not_exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound ReadDir: %v", err)
	}
	if _, err := rwFS.Lstat("does_not_exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound Lstat: %v", err)
	}
	if _, err := rwFS.Readlink("does_not_exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound Readlink: %v", err)
	}

	// Symlink write refusal inside os.Root.
	_ = os.Symlink("dir3/b.txt", filepath.Join(rwDir, "inner_sym.txt"))
	if err := rwFS.AtomicWriteFile("inner_sym.txt", []byte("x"), 0o644); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("expected ErrSecurityBlocked overwriting symlink: %v", err)
	}

	// VirtualFS direct methods & error paths.
	if _, err := NewVirtualFS(nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil fs.FS")
	}
	vfs, _ := NewVirtualFS(fstest.MapFS{"hello.txt": &fstest.MapFile{Data: []byte("hi"), Mode: 0o644}})
	if vfs.RootDir() != "" || vfs.Close() != nil {
		t.Fatalf("VirtualFS RootDir/Close unexpected")
	}
	if _, err := vfs.Lstat("hello.txt"); err != nil {
		t.Fatalf("VirtualFS.Lstat: %v", err)
	}
	if _, err := vfs.Readlink("hello.txt"); err == nil {
		t.Fatalf("VirtualFS.Readlink should fail")
	}
	if err := vfs.AtomicWriteFile("a", nil, 0); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("VirtualFS.AtomicWriteFile")
	}
	if err := vfs.Remove("hello.txt"); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("VirtualFS.Remove")
	}
	if err := vfs.Rename("hello.txt", "b.txt"); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("VirtualFS.Rename")
	}
	if err := vfs.MkdirAll("sub", 0o755); !errors.Is(err, ErrWorkspaceReadOnly) {
		t.Fatalf("VirtualFS.MkdirAll")
	}
	if _, err := vfs.Open("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("VirtualFS.Open missing")
	}
	if _, err := vfs.ReadFile("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("VirtualFS.ReadFile missing")
	}
	if _, err := vfs.Stat("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("VirtualFS.Stat missing")
	}
	if _, err := vfs.ReadDir("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("VirtualFS.ReadDir missing")
	}

	// Traversal rejections across OSRootFS & VirtualFS methods.
	for _, fn := range []func() error{
		func() error { _, err := rwFS.Open("../x"); return err },
		func() error { _, err := rwFS.ReadFile("../x"); return err },
		func() error { _, err := rwFS.Stat("../x"); return err },
		func() error { _, err := rwFS.Lstat("../x"); return err },
		func() error { _, err := rwFS.ReadDir("../x"); return err },
		func() error { _, err := rwFS.Readlink("../x"); return err },
		func() error { return rwFS.MkdirAll("../x", 0o755) },
		func() error { return rwFS.AtomicWriteFile("../x", []byte("1"), 0o644) },
		func() error { return rwFS.Remove("../x") },
		func() error { return rwFS.Rename("../x", "y") },
		func() error { return rwFS.Rename("dir3/b.txt", "../y") },
		func() error { _, err := vfs.Open("../x"); return err },
		func() error { _, err := vfs.ReadFile("../x"); return err },
		func() error { _, err := vfs.Stat("../x"); return err },
		func() error { _, err := vfs.ReadDir("../x"); return err },
	} {
		if err := fn(); !errors.Is(err, ErrSecurityBlocked) {
			t.Fatalf("expected ErrSecurityBlocked on traversal, got %v", err)
		}
	}
	if alignUTF8End("abc", 0) != 0 || alignUTF8End("abc", 99) != 3 {
		t.Fatalf("alignUTF8End bounds")
	}
	if alignUTF8Start("abc", -1) != 0 || alignUTF8Start("abc", 99) != 3 {
		t.Fatalf("alignUTF8Start bounds")
	}
	if got, trunc, _ := TruncateHeadTailUTF8(strings.Repeat("中", 200), 80); !trunc || len(got) > 80 {
		t.Fatalf("TruncateHeadTailUTF8 tight budget failed: len=%d", len(got))
	}

	// Archive loader edge cases: dir entry, bad gzip, bad zip, oversized, traversal.
	if _, err := NewVirtualFSFromTarGz(strings.NewReader("not gzip"), 1024); err == nil {
		t.Fatalf("expected invalid gzip error")
	}
	if _, err := NewVirtualFSFromZip([]byte("not zip"), 1024); err == nil {
		t.Fatalf("expected invalid zip error")
	}
	var tarBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{Name: "sub/", Typeflag: tar.TypeDir, Mode: 0o755})
	_ = tw.WriteHeader(&tar.Header{Name: "sub/a.txt", Typeflag: tar.TypeReg, Size: 5, Mode: 0o644})
	_, _ = tw.Write([]byte("12345"))
	_ = tw.Close()
	_ = gzw.Close()
	if _, err := NewVirtualFSFromTarGz(bytes.NewReader(tarBuf.Bytes()), 2); err == nil {
		t.Fatalf("expected tar max size error")
	}
	if v, err := NewVirtualFSFromTarGz(bytes.NewReader(tarBuf.Bytes()), 0); err != nil {
		t.Fatalf("valid tar with dir failed: %v", err)
	} else if data, _ := v.ReadFile("sub/a.txt"); string(data) != "12345" {
		t.Fatalf("tar read mismatch: %q", string(data))
	}
	zipBig := buildTestZip(t, map[string]string{"d/": "", "d/a.txt": "1234567890"})
	if _, err := NewVirtualFSFromZip(zipBig, 3); err == nil {
		t.Fatalf("expected zip max size error")
	}

	// 4. Guardrails: SensitivePolicy extra deny & allowlist, Truncate tiny & invalid UTF-8, ReadOnlyExecGuard branches.
	sp := NewSensitivePolicy([]string{"*.secret", "cfg/*.ini", ""}, []string{"allowed.pem"})
	if blocked, _ := sp.IsBlocked("."); blocked {
		t.Fatalf("root '.' must not be blocked")
	}
	if blocked, _ := sp.IsBlocked("allowed.pem"); blocked {
		t.Fatalf("allowlisted file must be allowed")
	}
	if blocked, _ := sp.IsBlocked("sub/app.secret"); !blocked {
		t.Fatalf("extra deny glob should block")
	}
	if blocked, _ := sp.IsBlocked("cfg/prod.ini"); !blocked {
		t.Fatalf("extra deny path glob should block")
	}
	outSmall, trunc, _ := SanitizeAndTruncate("hello世界\xffinvalid", 10, nil)
	if !trunc || len(outSmall) > 10 {
		t.Fatalf("tiny truncate failed: %q len=%d", outSmall, len(outSmall))
	}
	if IsSensitiveEnvVar("") {
		t.Fatalf("empty env var must not be sensitive")
	}
	if got := ScrubEnv([]string{"PATH=/bin", "BADENTRY", "AWS_KEY=1"}, map[string]string{"OK_VAR": "1", "MY_SECRET": "no"}); len(got) != 2 {
		t.Fatalf("ScrubEnv unexpected: %v", got)
	}

	guard := NewReadOnlyExecGuard()
	for _, okCmd := range []string{
		`echo "hello world" 'single' \x`,
		"git status",
		"git -C . log -n 1",
		"git branch --list",
		"curl -X GET https://example.org",
		"go version",
		"find . -name '*.go'",
	} {
		if _, err := guard.Validate(okCmd); err != nil {
			t.Fatalf("ReadOnlyExecGuard should allow %q: %v", okCmd, err)
		}
	}
	for _, badCmd := range []string{
		"",
		`echo "unterminated`,
		"unknown_binary_xyz arg",
		"git",
		"git --exec-path=/tmp status",
		"git branch -D main",
		"curl -X",
		"curl -XPUT https://example.org",
		"curl -o out.txt https://example.org",
		"go",
		"go test ./...",
		"find . -delete",
	} {
		if _, err := guard.Validate(badCmd); err == nil {
			t.Fatalf("ReadOnlyExecGuard should block %q", badCmd)
		}
	}

	// 5. IgnoreMatcher: comments, negation, escaped \#, dir-only parent, ? and **.
	im := NewIgnoreMatcher()
	im.LoadFile(".", []byte("# comment\n\n!keep.log\n*.log\n!important.log\nbuild/\n\\#hash.txt\nfoo?bar\n**/gen/**\n"))
	if !im.Match("a.log", false) || im.Match("important.log", false) {
		t.Fatalf("negation rule failed")
	}
	if !im.Match("build/nested/a.o", false) || !im.Match("#hash.txt", false) || !im.Match("foo1bar", false) || !im.Match("x/gen/y/z", false) {
		t.Fatalf("ignore pattern matching failed")
	}
	if !MatchDoubleStarGlob("", "a/b") || !MatchDoubleStarGlob("**", "a/b") || !MatchDoubleStarGlob("a/**/c.go", "a/b/c.go") {
		t.Fatalf("MatchDoubleStarGlob failed")
	}
}

func TestWorkspaceToolsErrorAndEdgeBranches(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	if _, err := New(Config{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("New with empty config should fail")
	}
	if _, err := New(Config{RootDir: t.TempDir(), SpillDir: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatalf("New with missing spill dir should fail")
	}
	// Duplicate metrics registration error path.
	dupReg := telemetry.NewRegistry()
	_, _ = RegisterMetrics(dupReg)
	if _, err := New(Config{RootDir: t.TempDir(), Registry: dupReg}); err == nil {
		t.Fatalf("expected duplicate metric error")
	}

	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "sub/a.txt"), []byte("alpha\nBeta\ngamma\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "sub/bin.dat"), []byte("a\x00b"), 0o644)
	_ = os.Symlink("nonexistent_target", filepath.Join(root, "sub/dangling"))

	ws, err := New(Config{
		RootDir:           root,
		Profile:           ProfileCodeRW,
		SourceURLTemplate: "https://example.org/repo/{{path}}",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ws.Close()
	if ws.Profile() != ProfileCodeRW {
		t.Fatalf("Profile() mismatch")
	}

	// ReadFile edge cases.
	if _, err := ws.ReadFile(canceledCtx, ReadFileParams{Path: "sub/a.txt"}); err == nil {
		t.Fatalf("expected canceled ctx err")
	}
	if _, err := ws.ReadFile(ctx, ReadFileParams{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected invalid arg for empty path")
	}
	if _, err := ws.ReadFile(ctx, ReadFileParams{Path: "sub"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected invalid arg reading dir")
	}
	if _, err := ws.ReadFile(ctx, ReadFileParams{Path: "spill://x"}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("expected blocked when spill unconfigured")
	}
	rf, err := ws.ReadFile(ctx, ReadFileParams{Path: "sub/a.txt", Offset: 2, Limit: 1})
	if err != nil || rf.StartLine != 2 || rf.EndLine != 2 || !rf.HasMore {
		t.Fatalf("ReadFile offset/limit unexpected: %+v err=%v", rf, err)
	}

	// Find edge cases: dir type, MaxDepth, ModifiedAfter, MaxResults truncation, subdir, dangling symlink warning.
	frDirs, err := ws.Find(ctx, FindParams{Type: "dir"})
	if err != nil || len(frDirs.Entries) != 1 {
		t.Fatalf("Find dir unexpected: %+v err=%v", frDirs, err)
	}
	frSub, err := ws.Find(ctx, FindParams{Path: "sub", MaxResults: 1, ModifiedAfter: time.Now().Add(-time.Hour)})
	if err != nil || len(frSub.Entries) != 1 || !frSub.Truncated {
		t.Fatalf("Find subdir/truncated unexpected: %+v err=%v", frSub, err)
	}
	frWarn, err := ws.Find(ctx, FindParams{Path: "sub"})
	if err != nil || len(frWarn.Warnings) == 0 {
		t.Fatalf("Find dangling symlink warning expected: %+v err=%v", frWarn, err)
	}
	if _, err := ws.Find(ctx, FindParams{Path: ".env"}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("Find sensitive path must be blocked")
	}

	// Grep edge cases: single file, explicit CaseSensitive, Literal, ContextLines clamp, MaxResults, SourceURL without {{line}}.
	if _, err := ws.Grep(ctx, GrepParams{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Grep empty query should fail")
	}
	csTrue := true
	gr1, err := ws.Grep(ctx, GrepParams{Path: "sub/a.txt", Query: "Beta", CaseSensitive: &csTrue, Literal: true, ContextLines: 9, MaxResults: 1})
	if err != nil || len(gr1.Matches) != 1 || gr1.Matches[0].SourceURL != "https://example.org/repo/sub/a.txt#L2" {
		t.Fatalf("Grep single file unexpected: %+v err=%v", gr1, err)
	}
	if got := formatSourceURL("https://example.org/base", "a/b.go", 7); got != "https://example.org/base/a/b.go#L7" {
		t.Fatalf("formatSourceURL prefix form: %q", got)
	}

	// WriteFile / EditFile / ApplyPatch edge cases.
	if _, err := ws.WriteFile(ctx, WriteFileParams{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("WriteFile empty path")
	}
	if _, err := ws.WriteFile(ctx, WriteFileParams{Path: "sub", Content: "x"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("WriteFile to dir")
	}
	if _, err := ws.WriteFile(ctx, WriteFileParams{Path: "sub/a.txt", Content: "x", ExpectedSHA256: "wrong"}); !errors.Is(err, ErrFileModifiedExternally) {
		t.Fatalf("WriteFile wrong ExpectedSHA256: %v", err)
	}
	if _, err := ws.EditFile(ctx, EditFileParams{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("EditFile empty path")
	}
	if _, err := ws.EditFile(ctx, EditFileParams{Path: "sub/a.txt"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("EditFile empty old_text")
	}
	if _, err := ws.EditFile(ctx, EditFileParams{Path: "sub/bin.dat", OldText: "a", NewText: "b"}); !errors.Is(err, ErrBinaryFileSkipped) {
		t.Fatalf("EditFile binary should return ErrBinaryFileSkipped: %v", err)
	}
	if _, err := ws.EditFile(ctx, EditFileParams{Path: "sub/a.txt", OldText: "NOT_PRESENT", NewText: "x"}); !errors.Is(err, ErrEditNotFound) {
		t.Fatalf("EditFile not found: %v", err)
	}
	if _, err := ws.EditFile(ctx, EditFileParams{Path: "sub/a.txt", Edits: []TextEdit{{OldText: "", NewText: "x"}}}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("EditFile empty batch old_text")
	}

	// ApplyPatch: empty, pure rename (no hunks), \ No newline at end of file, create existing conflict.
	if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ApplyPatch empty")
	}
	if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: "not a diff"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ApplyPatch invalid")
	}
	_ = os.WriteFile(filepath.Join(root, "pure_old.txt"), []byte("same"), 0o644)
	pureRename := "diff --git a/pure_old.txt b/pure_new.txt\nrename from pure_old.txt\nrename to pure_new.txt\n"
	if pr, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: pureRename}); err != nil || len(pr.Renamed) != 1 {
		t.Fatalf("ApplyPatch pure rename failed: %+v err=%v", pr, err)
	}
	noNL := "--- a/pure_new.txt\n+++ b/pure_new.txt\n@@ -1 +1 @@\n-same\n+updated\n\\ No newline at end of file\n"
	if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: noNL}); err != nil {
		t.Fatalf("ApplyPatch no-newline failed: %v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(root, "pure_new.txt")); string(raw) != "updated" {
		t.Fatalf("expected no trailing newline: %q", string(raw))
	}
	dupCreate := "--- /dev/null\n+++ b/pure_new.txt\n@@ -0,0 +1 @@\n+x\n"
	if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: dupCreate}); !errors.Is(err, ErrPatchConflict) {
		t.Fatalf("create existing file should conflict: %v", err)
	}

	// Exec edge cases: Args slice, subdir WorkDir, nonzero exit, file WorkDir, empty cmd.
	if _, err := ws.Exec(ctx, ExecParams{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Exec empty cmd")
	}
	if _, err := ws.Exec(ctx, ExecParams{Command: "echo hi", WorkDir: "sub/a.txt"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Exec cwd is file")
	}
	exArgs, err := ws.Exec(ctx, ExecParams{Args: []string{"/bin/sh", "-c", "pwd; exit 3"}, WorkDir: "sub"})
	if err != nil || exArgs.ExitCode != 3 || !strings.Contains(exArgs.Output, "sub") {
		t.Fatalf("Exec args/cwd/nonzero unexpected: %+v err=%v", exArgs, err)
	}

	// SyncRepo edge cases: empty URL, HTTP 404, zip sync, unsupported format, DNS private IP block.
	if _, err := ws.SyncRepo(ctx, SyncRepoParams{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SyncRepo empty url")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/404":
			w.WriteHeader(http.StatusNotFound)
		case "/bad":
			_, _ = w.Write([]byte("plain text not archive"))
		case "/ok.zip":
			_, _ = w.Write(buildTestZip(t, map[string]string{"z.go": "package z\n"}))
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)
	portNum, _ := strconv.Atoi(portStr)

	syncWS, _ := New(Config{
		RootDir: t.TempDir(),
		NetGuardPolicy: &netguard.Policy{
			AllowedLoopbackPorts: []uint16{uint16(portNum)},
		},
	})
	defer syncWS.Close()
	if _, err := syncWS.SyncRepo(ctx, SyncRepoParams{URL: srv.URL + "/404"}); err == nil {
		t.Fatalf("expected HTTP 404 error")
	}
	if _, err := syncWS.SyncRepo(ctx, SyncRepoParams{URL: srv.URL + "/bad"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected unsupported archive error: %v", err)
	}
	if sr, err := syncWS.SyncRepo(ctx, SyncRepoParams{URL: srv.URL + "/ok.zip"}); err != nil || sr.FileCount != 1 {
		t.Fatalf("SyncRepo zip failed: %+v err=%v", sr, err)
	}

	// DNS resolving to private RFC1918 blocked by netguard DialContext.
	dnsBlockWS, _ := New(Config{
		RootDir: t.TempDir(),
		NetGuardPolicy: &netguard.Policy{
			Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("192.168.10.20")}},
		},
	})
	defer dnsBlockWS.Close()
	if _, err := dnsBlockWS.SyncRepo(ctx, SyncRepoParams{URL: "http://internal.example.org/repo.tar.gz"}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("expected netguard DNS SSRF block, got %v", err)
	}

	// LSP helper & fallback edge cases (unit-level without extra binary spawn).
	if (&rpcError{Code: -32601, Message: "missing"}).Error() == "" {
		t.Fatalf("rpcError.Error empty")
	}
	if got := extractHoverContents(json.RawMessage(`"plain hover"`)); got != "plain hover" {
		t.Fatalf("extractHoverContents string: %q", got)
	}
	if got := extractHoverContents(json.RawMessage(`null`)); got != "" {
		t.Fatalf("extractHoverContents null: %q", got)
	}
	if got := extractHoverContents(json.RawMessage(`{"raw":1}`)); got == "" {
		t.Fatalf("extractHoverContents fallback")
	}
	mgr := NewLSPManager(LSPManagerConfig{RootDir: root})
	singleLoc := parseLSPLocations(mgr, json.RawMessage(`{"uri":"file://`+filepath.ToSlash(filepath.Join(root, "sub/a.txt"))+`","range":{"start":{"line":1,"character":0},"end":{"line":1,"character":2}}}`))
	if len(singleLoc) != 1 || singleLoc[0].Path != "sub/a.txt" {
		t.Fatalf("parseLSPLocations single object: %+v", singleLoc)
	}
	if parseLSPLocations(mgr, json.RawMessage(`null`)) != nil {
		t.Fatalf("parseLSPLocations null should be nil")
	}
	if _, _, err := mgr.langForPath("unknown.xyz"); !errors.Is(err, ErrLSPDisabled) {
		t.Fatalf("expected ErrLSPDisabled for unknown ext")
	}
	_ = mgr.Close()
	if _, err := mgr.getOrStartClient(ctx, "a.go"); !errors.Is(err, ErrLSPDisabled) {
		t.Fatalf("closed manager should return ErrLSPDisabled")
	}
	// Additional WriteFile/Find/ApplyPatch error branches.
	if _, err := ws.WriteFile(canceledCtx, WriteFileParams{Path: "x", Content: "1"}); err == nil {
		t.Fatalf("WriteFile canceled ctx")
	}
	if _, err := ws.WriteFile(ctx, WriteFileParams{Path: "sub/a.txt", Content: "over", Mode: 0o600}); err != nil {
		t.Fatalf("WriteFile explicit mode: %v", err)
	}
	if _, err := ws.Find(canceledCtx, FindParams{}); err == nil {
		t.Fatalf("Find canceled ctx")
	}
	if _, err := ws.Find(ctx, FindParams{Path: "missing_dir"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Find missing dir")
	}
	if _, err := ws.Find(ctx, FindParams{MaxDepth: 1}); err != nil {
		t.Fatalf("Find MaxDepth=1: %v", err)
	}
	if _, err := ws.ApplyPatch(canceledCtx, ApplyPatchParams{Patch: "x"}); err == nil {
		t.Fatalf("ApplyPatch canceled ctx")
	}
	// Delete & rename hunk conflicts.
	if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: "--- a/sub/a.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-WRONG\n"}); !errors.Is(err, ErrPatchConflict) {
		t.Fatalf("delete hunk conflict expected")
	}
	if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: "diff --git a/sub/a.txt b/sub/r.txt\nrename from sub/a.txt\nrename to sub/r.txt\n--- a/sub/a.txt\n+++ b/sub/r.txt\n@@ -1 +1 @@\n-WRONG\n+NEW\n"}); !errors.Is(err, ErrPatchConflict) {
		t.Fatalf("rename hunk conflict expected")
	}
	// applyPreparedOp error branches on read-only VirtualFS.
	roVFS, _ := NewVirtualFS(fstest.MapFS{"x.txt": &fstest.MapFile{Data: []byte("1"), Mode: 0o644}})
	for _, op := range []preparedOp{
		{kind: "create", newRel: "a.txt"},
		{kind: "modify", newRel: "x.txt"},
		{kind: "delete", oldRel: "x.txt"},
		{kind: "rename", oldRel: "x.txt", newRel: "y.txt", origBytes: []byte("1"), newBytes: []byte("2")},
		{kind: "rename", oldRel: "x.txt", newRel: "y.txt", origBytes: []byte("1"), newBytes: []byte("1")},
	} {
		if err := applyPreparedOp(roVFS, op, &ApplyPatchResult{}); err == nil {
			t.Fatalf("expected applyPreparedOp error on read-only FS for %s", op.kind)
		}
	}

	// Additional targeted branch tests (fast, pure-Go).
	// 1. Grep subdir, Glob, MaxResults truncation, blocked/missing/canceled paths.
	_ = os.WriteFile(filepath.Join(root, "sub/b.go"), []byte("package sub\n// Beta line 1\n// Beta line 2\n"), 0o644)
	if _, err := ws.Grep(canceledCtx, GrepParams{Query: "Beta"}); err == nil {
		t.Fatalf("Grep canceled ctx")
	}
	if _, err := ws.Grep(ctx, GrepParams{Path: ".env", Query: "a"}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("Grep sensitive path")
	}
	if _, err := ws.Grep(ctx, GrepParams{Path: "missing_dir", Query: "a"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Grep missing path")
	}
	grGlob, err := ws.Grep(ctx, GrepParams{Path: "sub", Glob: "*.go", Query: "Beta", MaxResults: 1})
	if err != nil || len(grGlob.Matches) != 1 {
		t.Fatalf("Grep glob unexpected: %+v err=%v", grGlob, err)
	}
	grTrunc, err := ws.Grep(ctx, GrepParams{Path: "sub", Query: "Beta", MaxResults: 1})
	if err != nil || !grTrunc.Truncated {
		t.Fatalf("Grep truncation across files expected: %+v err=%v", grTrunc, err)
	}

	// 2. ApplyPatch malformed hunks, sensitive targets, and rollback helper coverage.
	for _, bad := range []string{
		"@@ -1,1 +1,1 @@\n",
		"--- a/sub/a.txt\n+++ b/sub/a.txt\n@@ malformed\n",
		"--- a/sub/a.txt\n+++ b/sub/a.txt\n@@ -1 @@\n",
		"--- a/sub/a.txt\n+++ b/sub/a.txt\n@@ -bad,1 +1,1 @@\n",
		"--- a/sub/a.txt\n+++ b/sub/a.txt\n@@ -1,bad +1,1 @@\n",
		"--- a/sub/a.txt\n+++ b/sub/a.txt\n@@ -1,1 +bad,1 @@\n",
		"--- /dev/null\n+++ b/.env\n@@ -0,0 +1 @@\n+x\n",
		"--- a/.env\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n",
		"diff --git a/sub/a.txt b/.env\nrename from sub/a.txt\nrename to .env\n",
		"diff --git a/.env b/sub/x.txt\nrename from .env\nrename to sub/x.txt\n",
		"--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-a\n+b\n",
		"--- a/missing.txt\n+++ b/missing.txt\n@@ -1 +1 @@\n-a\n+b\n",
		"--- a/missing.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n",
		"diff --git a/missing.txt b/out.txt\nrename from missing.txt\nrename to out.txt\n",
	} {
		if _, err := ws.ApplyPatch(ctx, ApplyPatchParams{Patch: bad}); err == nil {
			t.Fatalf("ApplyPatch expected failure for %q", bad)
		}
	}
	if stripDiffPrefix("a/foo.go\t2026-01-01") != "foo.go" {
		t.Fatalf("stripDiffPrefix tab timestamp failed")
	}
	// Exercise rollbackPreparedOp directly across create/modify/delete/rename.
	tfs := ws.activeFS()
	_ = tfs.AtomicWriteFile("rb_create.txt", []byte("c"), 0o644)
	rollbackPreparedOp(tfs, preparedOp{kind: "create", newRel: "rb_create.txt"})
	rollbackPreparedOp(tfs, preparedOp{kind: "modify", oldRel: "rb_mod.txt", newRel: "rb_mod.txt", origExists: true, origBytes: []byte("m"), origMode: 0o644})
	rollbackPreparedOp(tfs, preparedOp{kind: "delete", oldRel: "rb_del.txt", origExists: true, origBytes: []byte("d"), origMode: 0o644})
	_ = tfs.AtomicWriteFile("rb_rnew.txt", []byte("r"), 0o644)
	rollbackPreparedOp(tfs, preparedOp{kind: "rename", oldRel: "rb_rold.txt", newRel: "rb_rnew.txt", origExists: true, origBytes: []byte("r"), origMode: 0o644})
	if raw, err := tfs.ReadFile("rb_rold.txt"); err != nil || string(raw) != "r" {
		t.Fatalf("rollback rename failed: %q err=%v", string(raw), err)
	}

	// 3. Exec canceled ctx & spill cwd rejection; Workspace nil Close/Backend.
	if _, err := ws.Exec(canceledCtx, ExecParams{Command: "echo hi"}); err == nil {
		t.Fatalf("Exec canceled ctx")
	}
	if _, err := ws.Exec(ctx, ExecParams{Command: "echo hi", WorkDir: "spill://x"}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("Exec spill cwd must be blocked")
	}
	var nilWS *Workspace
	if nilWS.Close() != nil {
		t.Fatalf("nil Workspace.Close should be nil")
	}

	// 4. LSP error paths: disabled calls, bad server command, virtual FS LSP rejection.
	wsDis, _ := New(Config{RootDir: root})
	defer wsDis.Close()
	if _, err := wsDis.LSPDefinition(ctx, "a.go", 0, 0); !errors.Is(err, ErrLSPDisabled) {
		t.Fatalf("LSPDefinition disabled")
	}
	if _, err := wsDis.LSPReferences(ctx, "a.go", 0, 0, false); !errors.Is(err, ErrLSPDisabled) {
		t.Fatalf("LSPReferences disabled")
	}
	if _, err := wsDis.LSPDocumentSymbols(ctx, "a.go"); !errors.Is(err, ErrLSPDisabled) {
		t.Fatalf("LSPDocumentSymbols disabled")
	}
	if _, err := wsDis.LSPHover(ctx, "a.go", 0, 0); !errors.Is(err, ErrLSPDisabled) {
		t.Fatalf("LSPHover disabled")
	}
	wsBadLSP, _ := New(Config{
		RootDir:    root,
		LSPEnabled: true,
		LSPServers: []LSPServerConfig{{Language: "go", Command: "/nonexistent/lsp-bin", Extensions: []string{"go"}}},
	})
	defer wsBadLSP.Close()
	if _, err := wsBadLSP.LSPHover(ctx, "sub/b.go", 0, 0); err == nil {
		t.Fatalf("expected error starting missing LSP binary")
	}
	vfsLSP, _ := NewVirtualFS(fstest.MapFS{"a.go": &fstest.MapFile{Data: []byte("package a\n"), Mode: 0o644}})
	wsVirtLSP, _ := New(Config{
		FS:         vfsLSP,
		LSPEnabled: true,
		LSPServers: []LSPServerConfig{{Language: "go", Command: "echo", Extensions: []string{".go"}}},
	})
	defer wsVirtLSP.Close()
	if _, err := wsVirtLSP.LSPHover(ctx, "a.go", 0, 0); !errors.Is(err, ErrLSPDisabled) {
		t.Fatalf("LSP on virtual FS should fail with ErrLSPDisabled: %v", err)
	}

	// 5. Final precision checks: nil helpers, RegisterMetrics(nil), mapOSRootErr, SyncRepo size limit, symlink depth cap.
	if m, err := RegisterMetrics(nil); m != nil || err != nil {
		t.Fatalf("RegisterMetrics(nil) unexpected")
	}
	if mapOSRootErr("a", nil) != nil || !errors.Is(mapOSRootErr("a", ErrSecurityBlocked), ErrSecurityBlocked) {
		t.Fatalf("mapOSRootErr edge cases failed")
	}
	var nilLSP *LSPManager
	if nilLSP.ActiveServerPIDs() != nil || nilLSP.Close() != nil {
		t.Fatalf("nil LSPManager methods failed")
	}
	nilLSP.NotifyFileChanged(ctx, "a.go", "")
	// Closed workspace Backend() returns "".
	tmpWS, _ := New(Config{RootDir: t.TempDir()})
	_ = tmpWS.Close()
	if tmpWS.Backend() != "" {
		t.Fatalf("closed workspace Backend() should be empty")
	}
	// SyncRepo MaxArchiveSize exceeded over HTTP.
	if _, err := syncWS.SyncRepo(ctx, SyncRepoParams{URL: srv.URL + "/ok.zip", MaxArchiveSize: 4}); err == nil {
		t.Fatalf("expected SyncRepo MaxArchiveSize error")
	}
	// AtomicWriteFile over symlink pointing outside root -> SECURITY_BLOCKED.
	outDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(outDir, "ext.txt"), []byte("nope"), 0o600)
	symRoot := t.TempDir()
	_ = os.Symlink(filepath.Join(outDir, "ext.txt"), filepath.Join(symRoot, "bad_sym.txt"))
	symFS, _ := OpenOSRootFS(symRoot, false)
	defer symFS.Close()
	if err := symFS.AtomicWriteFile("bad_sym.txt", []byte("x"), 0o644); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("expected SECURITY_BLOCKED writing outside symlink, got %v", err)
	}
	// IgnoreMatcher nil & empty Match.
	var nilIM *IgnoreMatcher
	if nilIM.Match("a.txt", false) || nilIM.Clone().Match(".", false) {
		t.Fatalf("nil/dot IgnoreMatcher failed")
	}
	if _, ok := fileDirKey(nil); ok {
		t.Fatalf("fileDirKey(nil) should be false")
	}
}
