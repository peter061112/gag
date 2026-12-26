package channel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WorktreeOps abstracts git worktree lifecycle for ThreadWorktreeBinder.
// DefaultGitWorktreeOps executes real `git worktree add/remove`.
type WorktreeOps interface {
	Create(ctx context.Context, repoDir, worktreePath, baseRef string) error
	Remove(ctx context.Context, repoDir, worktreePath string) error
}

// GitWorktreeOps implements WorktreeOps via the local git binary.
type GitWorktreeOps struct{}

// Create creates an isolated detached git worktree at worktreePath from repoDir at baseRef (default HEAD).
func (GitWorktreeOps) Create(ctx context.Context, repoDir, worktreePath, baseRef string) error {
	if strings.TrimSpace(repoDir) == "" {
		return errors.New("channel: repo_dir is required for git worktree creation")
	}
	if strings.TrimSpace(baseRef) == "" {
		baseRef = "HEAD"
	}
	if err := os.MkdirAll(filepath.Dir(worktreePath), 0o700); err != nil {
		return fmt.Errorf("channel: create worktree parent dir: %w", err)
	}
	cmd := exec.CommandContext(ctx, "git", "-C", repoDir, "worktree", "add", "--detach", worktreePath, baseRef)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("channel: git worktree add failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Remove force-removes a previously created git worktree and prunes stale admin files.
func (GitWorktreeOps) Remove(ctx context.Context, repoDir, worktreePath string) error {
	if strings.TrimSpace(repoDir) != "" {
		cmd := exec.CommandContext(ctx, "git", "-C", repoDir, "worktree", "remove", "--force", worktreePath)
		if _, err := cmd.CombinedOutput(); err == nil {
			return nil
		}
	}
	if err := os.RemoveAll(worktreePath); err != nil {
		return fmt.Errorf("channel: remove worktree dir: %w", err)
	}
	if strings.TrimSpace(repoDir) != "" {
		_ = exec.CommandContext(ctx, "git", "-C", repoDir, "worktree", "prune").Run()
	}
	return nil
}

// ThreadWorktreeBinderConfig configures the persistent thread <-> session <-> worktree binder.
type ThreadWorktreeBinderConfig struct {
	StorePath     string // atomic 0600 JSON store file
	WorktreeRoot  string // root directory under which per-thread worktrees are created
	DefaultRepo   string // optional default git repo path
	DefaultRef    string // optional default base ref (default "HEAD")
	WorktreeOps   WorktreeOps
	SessionIDGen  func(channel, threadID string) string
	Clock         func() time.Time
}

// BindRequest specifies the thread identity and repository context for BindOrGet.
type BindRequest struct {
	Channel       string
	ChatID        string
	RootMessageID string
	ThreadID      string
	RepoDir       string
	BaseRef       string
	SessionID     string // optional pre-assigned session ID
}

type binderStorePayload struct {
	Version  int                      `json:"version"`
	Bindings map[string]ThreadBinding `json:"bindings"`
}

// ThreadWorktreeBinder persists (channel, chat_id:root_message_id) <-> session_id <-> git worktree
// mappings to an atomic 0600 JSON file surviving process restarts cleanly.
type ThreadWorktreeBinder struct {
	cfg ThreadWorktreeBinderConfig
	seq atomic.Uint64

	mu       sync.Mutex
	bindings map[string]ThreadBinding
}

// NewThreadWorktreeBinder constructs a ThreadWorktreeBinder and reloads existing bindings from StorePath.
func NewThreadWorktreeBinder(cfg ThreadWorktreeBinderConfig) (*ThreadWorktreeBinder, error) {
	if strings.TrimSpace(cfg.StorePath) == "" {
		return nil, errors.New("channel: binder StorePath is required")
	}
	if strings.TrimSpace(cfg.WorktreeRoot) == "" {
		cfg.WorktreeRoot = filepath.Join(filepath.Dir(cfg.StorePath), "worktrees")
	}
	if cfg.WorktreeOps == nil {
		cfg.WorktreeOps = GitWorktreeOps{}
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}

	b := &ThreadWorktreeBinder{
		cfg:      cfg,
		bindings: make(map[string]ThreadBinding),
	}
	if err := b.load(); err != nil {
		return nil, err
	}
	return b, nil
}

func canonicalBindKey(channel, threadID string) string {
	return strings.TrimSpace(channel) + "|" + strings.TrimSpace(threadID)
}

func resolveThreadID(req BindRequest) string {
	if t := strings.TrimSpace(req.ThreadID); t != "" {
		return t
	}
	chat := strings.TrimSpace(req.ChatID)
	root := strings.TrimSpace(req.RootMessageID)
	if chat != "" && root != "" {
		return chat + ":" + root
	}
	return chat
}

// BindOrGet resolves an existing binding for (channel, thread_id) or atomically creates a new
// session_id and isolated git worktree, persisting the 3-way mapping to disk.
func (b *ThreadWorktreeBinder) BindOrGet(ctx context.Context, req BindRequest) (ThreadBinding, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ch := strings.TrimSpace(req.Channel)
	tid := resolveThreadID(req)
	if ch == "" || tid == "" {
		return ThreadBinding{}, false, errors.New("channel: channel and thread_id (or chat_id:root_message_id) are required")
	}
	key := canonicalBindKey(ch, tid)

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.cfg.Clock().UTC()
	if existing, ok := b.bindings[key]; ok {
		if info, statErr := os.Stat(existing.WorktreePath); statErr == nil && info.IsDir() {
			existing.LastActiveAt = now
			b.bindings[key] = existing
			if err := b.persistLocked(); err != nil {
				return ThreadBinding{}, false, err
			}
			return existing, false, nil
		}
	}

	repoDir := strings.TrimSpace(req.RepoDir)
	if repoDir == "" {
		repoDir = strings.TrimSpace(b.cfg.DefaultRepo)
	}
	baseRef := strings.TrimSpace(req.BaseRef)
	if baseRef == "" {
		baseRef = strings.TrimSpace(b.cfg.DefaultRef)
	}

	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		if b.cfg.SessionIDGen != nil {
			sessionID = b.cfg.SessionIDGen(ch, tid)
		} else {
			sessionID = fmt.Sprintf("sess-%d-%d", now.UnixNano(), b.seq.Add(1))
		}
	}

	sum := sha256.Sum256([]byte(key))
	dirSlug := "wt-" + hex.EncodeToString(sum[:8])
	wtPath := filepath.Join(b.cfg.WorktreeRoot, dirSlug)

	if err := b.cfg.WorktreeOps.Create(ctx, repoDir, wtPath, baseRef); err != nil {
		return ThreadBinding{}, false, err
	}

	binding := ThreadBinding{
		Channel:       ch,
		ThreadID:      tid,
		ChatID:        strings.TrimSpace(req.ChatID),
		RootMessageID: strings.TrimSpace(req.RootMessageID),
		SessionID:     sessionID,
		WorktreePath:  wtPath,
		RepoDir:       repoDir,
		CreatedAt:     now,
		LastActiveAt:  now,
	}
	b.bindings[key] = binding
	if err := b.persistLocked(); err != nil {
		_ = b.cfg.WorktreeOps.Remove(ctx, repoDir, wtPath)
		delete(b.bindings, key)
		return ThreadBinding{}, false, err
	}
	return binding, true, nil
}

// Lookup retrieves the persisted ThreadBinding for (channel, threadID), if present.
func (b *ThreadWorktreeBinder) Lookup(channel, threadID string) (ThreadBinding, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	binding, ok := b.bindings[canonicalBindKey(channel, threadID)]
	return binding, ok
}

// List returns all active persisted thread bindings sorted deterministically by (channel, thread_id).
func (b *ThreadWorktreeBinder) List() []ThreadBinding {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]ThreadBinding, 0, len(b.bindings))
	for _, binding := range b.bindings {
		out = append(out, binding)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Channel != out[j].Channel {
			return out[i].Channel < out[j].Channel
		}
		return out[i].ThreadID < out[j].ThreadID
	})
	return out
}

// Archive cleanly removes the worktree and deletes the binding from the persistent store.
func (b *ThreadWorktreeBinder) Archive(ctx context.Context, channel, threadID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	key := canonicalBindKey(channel, threadID)

	b.mu.Lock()
	defer b.mu.Unlock()

	binding, ok := b.bindings[key]
	if !ok {
		return nil
	}
	if err := b.cfg.WorktreeOps.Remove(ctx, binding.RepoDir, binding.WorktreePath); err != nil {
		return err
	}
	delete(b.bindings, key)
	return b.persistLocked()
}

// PruneExpired archives all bindings whose LastActiveAt is older than ttl.
func (b *ThreadWorktreeBinder) PruneExpired(ctx context.Context, ttl time.Duration) (int, error) {
	if ttl <= 0 {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	cutoff := b.cfg.Clock().UTC().Add(-ttl)
	removed := 0
	for key, binding := range b.bindings {
		if binding.LastActiveAt.Before(cutoff) {
			if err := b.cfg.WorktreeOps.Remove(ctx, binding.RepoDir, binding.WorktreePath); err != nil {
				return removed, err
			}
			delete(b.bindings, key)
			removed++
		}
	}
	if removed > 0 {
		if err := b.persistLocked(); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func (b *ThreadWorktreeBinder) load() error {
	raw, err := readFileNoSymlink(b.cfg.StorePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	var payload binderStorePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("channel: decode thread binder store: %w", err)
	}
	if payload.Bindings != nil {
		b.bindings = payload.Bindings
	}
	return nil
}

func (b *ThreadWorktreeBinder) persistLocked() error {
	payload := binderStorePayload{
		Version:  1,
		Bindings: b.bindings,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("channel: marshal thread binder store: %w", err)
	}
	return writeFileAtomic0600(b.cfg.StorePath, raw)
}
