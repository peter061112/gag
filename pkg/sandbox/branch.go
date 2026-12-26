package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// BranchOutOptions configures shadow-index Git branch export.
type BranchOutOptions struct {
	SandboxDir            string
	Selection             *Selection
	ConflictPolicy        string // "fail" (default) | "suffix"
	CommitMessage         string
	AuthorName            string
	AuthorEmail           string
	AllowExternalSymlinks bool
}

// BranchOutResult describes the newly created Git branch and commit objects.
type BranchOutResult struct {
	Branch    string `json:"branch"`
	CommitSHA string `json:"commit_sha"`
	TreeSHA   string `json:"tree_sha"`
	BaseSHA   string `json:"base_sha"`
}

// BranchOut exports diff (all or selected files/hunks) into an independent local Git branch
// (default namespace gag/subagent/<id>) using an isolated shadow GIT_INDEX_FILE and Git plumbing
// (read-tree, hash-object, update-index, mktree, commit-tree, update-ref).
// It guarantees ZERO mutation of the repository working tree, .git/index, and HEAD.
// On non-Git directories it fails closed with spi.ErrNotGitRepo.
func BranchOut(
	ctx context.Context,
	repoDir string,
	diff *spi.WorkspaceDiff,
	branchName string,
	opts ...BranchOutOptions,
) (*BranchOutResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if diff == nil {
		return nil, fmt.Errorf("%w: diff is nil", spi.ErrInvalidArgument)
	}
	if strings.TrimSpace(repoDir) == "" {
		return nil, fmt.Errorf("%w: repoDir is required", spi.ErrInvalidArgument)
	}
	var opt BranchOutOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	// Verify repoDir is a valid Git repository without mutating anything.
	if _, err := runGitPlumbing(ctx, repoDir, nil, nil, "rev-parse", "--git-dir"); err != nil {
		return nil, fmt.Errorf("%w: %s", spi.ErrNotGitRepo, ErrCodeNotGitRepo)
	}

	baseRef := strings.TrimSpace(diff.BaseCommitSHA)
	if baseRef == "" {
		baseRef = "HEAD"
	}
	baseOut, err := runGitPlumbing(ctx, repoDir, nil, nil, "rev-parse", "--verify", baseRef+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("sandbox branch_out: resolve base commit %q: %w", baseRef, err)
	}
	baseSHA := strings.TrimSpace(string(baseOut))

	normBranch, err := resolveBranchName(ctx, repoDir, branchName, opt.ConflictPolicy)
	if err != nil {
		return nil, err
	}

	sel := Selection{All: true}
	if opt.Selection != nil {
		sel = *opt.Selection
	}
	plans, err := buildSelectionPlan(diff, sel)
	if err != nil {
		return nil, err
	}

	// Validate paths & symlink targets before writing any Git objects.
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
		if f.IsSymlink && f.FileKind != spi.DiffFileDeleted && !opt.AllowExternalSymlinks {
			if err := ValidateSafeSymlinkTarget(f.Path, f.SymlinkTarget); err != nil {
				return nil, err
			}
		}
	}

	// Create an isolated shadow index outside repoDir so .git/index is NEVER touched.
	tmpIdxDir, err := os.MkdirTemp("", "gag-shadow-idx-*")
	if err != nil {
		return nil, fmt.Errorf("sandbox branch_out: create shadow index dir: %w", err)
	}
	defer os.RemoveAll(tmpIdxDir)
	shadowIdxPath := filepath.Join(tmpIdxDir, "index")

	authorName := strings.TrimSpace(opt.AuthorName)
	if authorName == "" {
		authorName = "gag-sandbox"
	}
	authorEmail := strings.TrimSpace(opt.AuthorEmail)
	if authorEmail == "" {
		authorEmail = "sandbox@localhost"
	}
	gitEnv := []string{
		"GIT_INDEX_FILE=" + shadowIdxPath,
		"GIT_AUTHOR_NAME=" + authorName,
		"GIT_AUTHOR_EMAIL=" + authorEmail,
		"GIT_COMMITTER_NAME=" + authorName,
		"GIT_COMMITTER_EMAIL=" + authorEmail,
	}

	// Populate ONLY the shadow index from baseSHA.
	if _, err := runGitPlumbing(ctx, repoDir, gitEnv, nil, "read-tree", baseSHA); err != nil {
		return nil, fmt.Errorf("sandbox branch_out: read-tree: %w", err)
	}

	patchMeta := parseUnifiedPatchMeta(diff.UnifiedPatch)
	for _, pl := range plans {
		f := pl.file
		switch f.FileKind {
		case spi.DiffFileDeleted:
			if _, err := runGitPlumbing(ctx, repoDir, gitEnv, nil, "update-index", "--force-remove", "--", f.Path); err != nil {
				return nil, fmt.Errorf("sandbox branch_out: remove %q: %w", f.Path, err)
			}
			continue
		case spi.DiffFileRenamed:
			if _, err := runGitPlumbing(ctx, repoDir, gitEnv, nil, "update-index", "--force-remove", "--", f.OldPath); err != nil {
				return nil, fmt.Errorf("sandbox branch_out: remove old %q: %w", f.OldPath, err)
			}
		}

		content, err := resolveBranchFileBytes(ctx, repoDir, opt.SandboxDir, baseSHA, pl, patchMeta[f.Path])
		if err != nil {
			return nil, err
		}
		blobOut, err := runGitPlumbing(ctx, repoDir, gitEnv, content, "hash-object", "-w", "--stdin")
		if err != nil {
			return nil, fmt.Errorf("sandbox branch_out: hash-object %q: %w", f.Path, err)
		}
		blobSHA := strings.TrimSpace(string(blobOut))
		gitMode := formatGitFileMode(f.ModeNew, f.IsSymlink)
		cacheInfo := fmt.Sprintf("%s,%s,%s", gitMode, blobSHA, f.Path)
		if _, err := runGitPlumbing(ctx, repoDir, gitEnv, nil, "update-index", "--add", "--cacheinfo", cacheInfo); err != nil {
			return nil, fmt.Errorf("sandbox branch_out: update-index %q: %w", f.Path, err)
		}
	}

	// Assemble tree object from shadow index using recursive `git mktree`.
	treeSHA, err := buildTreeWithMkTree(ctx, repoDir, gitEnv)
	if err != nil {
		return nil, fmt.Errorf("sandbox branch_out: mktree: %w", err)
	}

	msg := strings.TrimSpace(opt.CommitMessage)
	if msg == "" {
		msg = fmt.Sprintf("gag sandbox branch_out (%s)", normBranch)
	}
	commitOut, err := runGitPlumbing(ctx, repoDir, gitEnv, []byte(msg+"\n"), "commit-tree", treeSHA, "-p", baseSHA)
	if err != nil {
		return nil, fmt.Errorf("sandbox branch_out: commit-tree: %w", err)
	}
	commitSHA := strings.TrimSpace(string(commitOut))

	// Atomically create refs/heads/<normBranch> asserting it does not already exist (old OID = zero OID).
	fullRef := "refs/heads/" + normBranch
	if _, err := runGitPlumbing(ctx, repoDir, gitEnv, nil, "update-ref", fullRef, commitSHA, gitZeroOID); err != nil {
		return nil, fmt.Errorf("%w: update-ref %s: %v", spi.ErrConflict, fullRef, err)
	}

	return &BranchOutResult{
		Branch:    normBranch,
		CommitSHA: commitSHA,
		TreeSHA:   treeSHA,
		BaseSHA:   baseSHA,
	}, nil
}

func resolveBranchName(ctx context.Context, repoDir, rawName, conflictPolicy string) (string, error) {
	name := strings.TrimSpace(rawName)
	if name == "" {
		name = "gag/subagent/" + shortRandHex(6)
	}
	name = strings.TrimPrefix(name, "refs/heads/")
	if !strings.ContainsRune(name, '/') {
		name = "gag/subagent/" + name
	}
	if _, err := runGitPlumbing(ctx, repoDir, nil, nil, "check-ref-format", "--branch", name); err != nil {
		return "", fmt.Errorf("%w: invalid branch name %q", spi.ErrInvalidArgument, rawName)
	}

	exists := func(b string) bool {
		_, err := runGitPlumbing(ctx, repoDir, nil, nil, "show-ref", "--verify", "--quiet", "refs/heads/"+b)
		return err == nil
	}
	if !exists(name) {
		return name, nil
	}
	if strings.EqualFold(strings.TrimSpace(conflictPolicy), "suffix") {
		for i := 2; i <= 1000; i++ {
			cand := fmt.Sprintf("%s-%d", name, i)
			if !exists(cand) {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("%w: branch %q already exists", spi.ErrConflict, name)
}

func resolveBranchFileBytes(
	ctx context.Context,
	repoDir, sandboxDir, baseSHA string,
	pl selectedFilePlan,
	meta patchFileMeta,
) ([]byte, error) {
	f := pl.file
	if f.IsSymlink {
		return []byte(f.SymlinkTarget), nil
	}
	if pl.wholeFile && sandboxDir != "" {
		data, err := os.ReadFile(filepath.Join(sandboxDir, filepath.FromSlash(f.Path)))
		if err != nil {
			return nil, fmt.Errorf("sandbox branch_out: read sandbox %q: %w", f.Path, err)
		}
		if f.ContentSHA256 != "" && sha256Hex(data) != f.ContentSHA256 {
			return nil, fmt.Errorf("%w: sha256 mismatch for %q", spi.ErrConflict, f.Path)
		}
		return data, nil
	}
	if f.IsBinary {
		if meta.hasBinaryNew {
			return meta.binaryNewData, nil
		}
		return nil, fmt.Errorf("%w: binary content unavailable for %q (provide SandboxDir or UnifiedPatch)", spi.ErrInvalidArgument, f.Path)
	}

	var baseBytes []byte
	if f.FileKind == spi.DiffFileModified || f.FileKind == spi.DiffFileRenamed {
		srcPath := f.Path
		if f.FileKind == spi.DiffFileRenamed && f.OldPath != "" {
			srcPath = f.OldPath
		}
		out, err := runGitPlumbing(ctx, repoDir, nil, nil, "show", baseSHA+":"+srcPath)
		if err != nil {
			return nil, fmt.Errorf("sandbox branch_out: read base blob %q: %w", srcPath, err)
		}
		baseBytes = out
	}
	if len(f.Hunks) == 0 {
		return baseBytes, nil
	}
	merged, failed, err := applySelectedHunks(baseBytes, f.Hunks, pl.hunkIDs, pl.wholeFile)
	if err != nil {
		return nil, &MergeConflictError{
			Code:       ErrCodeMergeConflict,
			Conflicts:  []MergeConflict{{Path: f.Path, Reason: err.Error(), HunkIDs: failed}},
			RolledBack: true,
		}
	}
	return merged, nil
}

type mkTreeNode struct {
	blobs   map[string]mkTreeBlob
	subdirs map[string]*mkTreeNode
}

type mkTreeBlob struct {
	mode string
	sha  string
}

func newMkTreeNode() *mkTreeNode {
	return &mkTreeNode{
		blobs:   make(map[string]mkTreeBlob),
		subdirs: make(map[string]*mkTreeNode),
	}
}

// buildTreeWithMkTree reads the shadow index (`git ls-files -s`) and builds the Git tree hierarchy
// bottom-up using `git mktree`.
func buildTreeWithMkTree(ctx context.Context, repoDir string, gitEnv []string) (string, error) {
	lsOut, err := runGitPlumbing(ctx, repoDir, gitEnv, nil, "ls-files", "-s")
	if err != nil {
		return "", err
	}
	root := newMkTreeNode()
	for _, line := range strings.Split(string(lsOut), "\n") {
		if line == "" {
			continue
		}
		tab := strings.IndexByte(line, '\t')
		if tab < 0 {
			continue
		}
		header := strings.Fields(line[:tab])
		if len(header) < 3 {
			continue
		}
		mode := header[0]
		sha := header[1]
		relPath := unquoteGitPath(line[tab+1:])
		parts := strings.Split(relPath, "/")
		cur := root
		for i := 0; i < len(parts)-1; i++ {
			sub, ok := cur.subdirs[parts[i]]
			if !ok {
				sub = newMkTreeNode()
				cur.subdirs[parts[i]] = sub
			}
			cur = sub
		}
		cur.blobs[parts[len(parts)-1]] = mkTreeBlob{mode: mode, sha: sha}
	}
	return writeMkTreeNode(ctx, repoDir, gitEnv, root)
}

func writeMkTreeNode(ctx context.Context, repoDir string, gitEnv []string, node *mkTreeNode) (string, error) {
	var buf bytes.Buffer

	dirNames := make([]string, 0, len(node.subdirs))
	for name := range node.subdirs {
		dirNames = append(dirNames, name)
	}
	slices.Sort(dirNames)
	for _, name := range dirNames {
		subSHA, err := writeMkTreeNode(ctx, repoDir, gitEnv, node.subdirs[name])
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&buf, "040000 tree %s\t%s\n", subSHA, name)
	}

	blobNames := make([]string, 0, len(node.blobs))
	for name := range node.blobs {
		blobNames = append(blobNames, name)
	}
	slices.Sort(blobNames)
	for _, name := range blobNames {
		b := node.blobs[name]
		fmt.Fprintf(&buf, "%s blob %s\t%s\n", b.mode, b.sha, name)
	}

	out, err := runGitPlumbing(ctx, repoDir, gitEnv, buf.Bytes(), "mktree")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func unquoteGitPath(p string) string {
	if len(p) >= 2 && p[0] == '"' && p[len(p)-1] == '"' {
		p = p[1 : len(p)-1]
		p = strings.ReplaceAll(p, `\"`, `"`)
		p = strings.ReplaceAll(p, `\\`, `\`)
	}
	return p
}

func runGitPlumbing(ctx context.Context, repoDir string, extraEnv []string, stdin []byte, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repoDir
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"GIT_TERMINAL_PROMPT=0",
	}
	env = append(env, extraEnv...)
	cmd.Env = env
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s: %w", strings.Join(args, " "), msg, err)
	}
	return stdout.Bytes(), nil
}
