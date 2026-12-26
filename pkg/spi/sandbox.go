package spi

import (
	"context"
	"time"
)

// NetworkPolicy declares the explicit 3-level egress isolation policy for a sandbox.
type NetworkPolicy string

const (
	NetworkPolicyNone           NetworkPolicy = "none"
	NetworkPolicyAllowlistProxy NetworkPolicy = "allowlist-proxy"
	NetworkPolicyHost           NetworkPolicy = "host"
)

// Valid reports whether p is a canonical NetworkPolicy value.
func (p NetworkPolicy) Valid() bool {
	switch p {
	case NetworkPolicyNone, NetworkPolicyAllowlistProxy, NetworkPolicyHost:
		return true
	default:
		return false
	}
}

// ProbeResult reports host/cluster capability probing for a SandboxBackend.
type ProbeResult struct {
	Backend      string          `json:"backend"`
	Available    bool            `json:"available"`
	Reason       string          `json:"reason,omitempty"`
	Capabilities map[string]bool `json:"capabilities,omitempty"`
}

// SandboxSpec specifies resource, filesystem, and network bounds for provisioning a sandbox.
type SandboxSpec struct {
	LeaseID          string        `json:"lease_id"`
	SessionID        string        `json:"session_id"`
	OwnerID          string        `json:"owner_id"`
	WorkspaceDir     string        `json:"workspace_dir"`
	IsolationBackend string        `json:"isolation_backend,omitempty"`
	NetworkPolicy    NetworkPolicy `json:"network_policy"`
	AllowDomains     []string      `json:"allow_domains,omitempty"`
	AllowCIDRs       []string      `json:"allow_cidrs,omitempty"`
	MaxEgressBytes   int64         `json:"max_egress_bytes,omitempty"`
	MaxIngressBytes  int64         `json:"max_ingress_bytes,omitempty"`
	CPUMax           string        `json:"cpu_max,omitempty"`
	MemoryMaxBytes   int64         `json:"memory_max_bytes,omitempty"`
	PIDsMax          int           `json:"pids_max,omitempty"`
	Timeout          time.Duration `json:"timeout,omitempty"`
}

// SandboxHandle identifies a provisioned isolated sandbox instance.
type SandboxHandle struct {
	LeaseID         string            `json:"lease_id"`
	Backend         string            `json:"backend"`
	WorkspacePath   string            `json:"workspace_path"`
	ProxySocketPath string            `json:"proxy_socket_path,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	Metadata        map[string]string `json:"metadata,omitempty"`
}

// WorkspaceSource identifies the parent workspace baseline synced into a sandbox.
type WorkspaceSource struct {
	RootDir       string   `json:"root_dir"`
	BaseCommitSHA string   `json:"base_commit_sha,omitempty"`
	Paths         []string `json:"paths,omitempty"`
}

// ExecRequest specifies a command or worker invocation inside a sandbox.
// TraceParent and TraceState are propagated via RPC metadata, never host env vars.
type ExecRequest struct {
	Command      []string          `json:"command"`
	WorkDir      string            `json:"work_dir,omitempty"`
	Stdin        []byte            `json:"stdin,omitempty"`
	EnvAllowlist map[string]string `json:"env_allowlist,omitempty"`
	Timeout      time.Duration     `json:"timeout,omitempty"`
	TraceParent  string            `json:"traceparent,omitempty"`
	TraceState   string            `json:"tracestate,omitempty"`
}

// ExecResult captures the outcome of an isolated sandbox command execution.
type ExecResult struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     []byte `json:"stdout,omitempty"`
	Stderr     []byte `json:"stderr,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// ReapPolicy configures orphan sandbox cleanup.
type ReapPolicy struct {
	MaxAge time.Duration `json:"max_age,omitempty"`
	DryRun bool          `json:"dry_run,omitempty"`
}

// ReapReport summarizes cleaned orphan sandbox resources.
type ReapReport struct {
	Backend   string   `json:"backend"`
	ReapedIDs []string `json:"reaped_ids,omitempty"`
	Errors    []string `json:"errors,omitempty"`
}

// DiffFileKind classifies a file-level change in WorkspaceDiff.
type DiffFileKind string

const (
	DiffFileAdded    DiffFileKind = "added"
	DiffFileModified DiffFileKind = "modified"
	DiffFileDeleted  DiffFileKind = "deleted"
	DiffFileRenamed  DiffFileKind = "renamed"
)

// DiffHunk represents one deterministic indexed hunk within a DiffFile.
type DiffHunk struct {
	HunkID   string   `json:"hunk_id"`
	OldStart int      `json:"old_start"`
	OldLines int      `json:"old_lines"`
	NewStart int      `json:"new_start"`
	NewLines int      `json:"new_lines"`
	Header   string   `json:"header,omitempty"`
	Lines    []string `json:"lines,omitempty"`
}

// DiffFile describes a single file entry inside a WorkspaceDiff, including
// POSIX mode bits, binary digest, symlink target, and Hunk index.
type DiffFile struct {
	Path          string       `json:"path"`
	OldPath       string       `json:"old_path,omitempty"`
	FileKind      DiffFileKind `json:"file_kind"`
	ModeOld       uint32       `json:"mode_old,omitempty"`
	ModeNew       uint32       `json:"mode_new,omitempty"`
	IsBinary      bool         `json:"is_binary,omitempty"`
	IsSymlink     bool         `json:"is_symlink,omitempty"`
	SymlinkTarget string       `json:"symlink_target,omitempty"`
	ContentSHA256 string       `json:"content_sha256,omitempty"`
	Insertions    int          `json:"insertions,omitempty"`
	Deletions     int          `json:"deletions,omitempty"`
	Hunks         []DiffHunk   `json:"hunks,omitempty"`
}

// WorkspaceDiff is the immutable, backend-agnostic structured diff produced by
// isolated sandbox executions across all CoW and remote backends.
type WorkspaceDiff struct {
	BaseTreeHash  string     `json:"base_tree_hash"`
	HeadTreeHash  string     `json:"head_tree_hash"`
	BaseCommitSHA string     `json:"base_commit_sha,omitempty"`
	Added         []string   `json:"added,omitempty"`
	Modified      []string   `json:"modified,omitempty"`
	Deleted       []string   `json:"deleted,omitempty"`
	Renamed       []string   `json:"renamed,omitempty"`
	Files         []DiffFile `json:"files,omitempty"`
	UnifiedPatch  string     `json:"unified_patch,omitempty"`
}

// SandboxBackend is the pluggable Layer 0 SPI for isolated execution backends
// (local-os, container, k8s-sandbox, remote, or external plugins).
type SandboxBackend interface {
	Probe(ctx context.Context) (ProbeResult, error)
	Provision(ctx context.Context, spec SandboxSpec) (SandboxHandle, error)
	Exec(ctx context.Context, handle SandboxHandle, req ExecRequest) (ExecResult, error)
	SyncIn(ctx context.Context, handle SandboxHandle, src WorkspaceSource) error
	DiffOut(ctx context.Context, handle SandboxHandle) (*WorkspaceDiff, error)
	Teardown(ctx context.Context, handle SandboxHandle) error
	ReapOrphans(ctx context.Context, policy ReapPolicy) (ReapReport, error)
}
