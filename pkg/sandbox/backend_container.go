package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

const (
	defaultContainerImage       = "alpine:3.20"
	defaultContainerUser        = "65532:65532"
	defaultContainerCPUs        = "1.0"
	defaultContainerMemoryBytes = 512 * 1024 * 1024
	defaultContainerPIDsLimit   = 256
	defaultContainerTmpfsSize   = "64m"
	containerProxySocketPath    = "/run/gag/proxy.sock"
)

// CommandRunner abstracts external CLI execution (podman/docker/nerdctl) for deterministic testing.
type CommandRunner interface {
	Run(ctx context.Context, name string, args []string, stdin []byte) (stdout []byte, stderr []byte, exitCode int, err error)
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	// Minimal clean environment; never forward host API keys into CLI invocations.
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR"),
	}
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return stdout.Bytes(), stderr.Bytes(), exitCode, err
}

// ContainerConfig configures the rootless OCI ContainerBackend (Podman, Docker, or nerdctl/containerd).
type ContainerConfig struct {
	Runtime          string                       // "podman", "docker", "nerdctl", or "" to auto-detect (preferring rootless)
	Image            string                       // default "alpine:3.20"
	User             string                       // non-root "uid:gid", default "65532:65532"
	TmpfsSize        string                       // default "64m"
	StateDir         string                       // base directory for sandbox workspace copies and leases
	RequireRootless  bool                         // when true, Probe rejects non-rootless daemons
	HostHomeDir      string                       // optional override for forbidden $HOME mount check (defaults to os.UserHomeDir)
	Runner           CommandRunner                // injectable command runner
	LookPath         func(string) (string, error) // injectable binary lookup
	Clock            func() time.Time             // injectable UTC clock
}

type containerLease struct {
	leaseID       string
	containerName string
	baseDir       string
	workDir       string
	leaseDir      string
	baseCommitSHA string
	proxySock     string
	createdAt     time.Time
}

// ContainerBackend implements spi.SandboxBackend over rootless OCI container runtimes
// (Podman, Docker, nerdctl/containerd) with mandatory read-only rootfs, dropped capabilities,
// no-new-privileges, non-root user, cgroup limits, and strict mount hygiene.
type ContainerBackend struct {
	cfg ContainerConfig

	mu             sync.Mutex
	detectedBinary string
	leases         map[string]*containerLease
}

// NewContainerBackend creates a hardened OCI ContainerBackend.
func NewContainerBackend(cfg ContainerConfig) *ContainerBackend {
	if cfg.Image == "" {
		cfg.Image = defaultContainerImage
	}
	if cfg.User == "" {
		cfg.User = defaultContainerUser
	}
	if cfg.TmpfsSize == "" {
		cfg.TmpfsSize = defaultContainerTmpfsSize
	}
	if cfg.Runner == nil {
		cfg.Runner = execCommandRunner{}
	}
	if cfg.LookPath == nil {
		cfg.LookPath = exec.LookPath
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &ContainerBackend{
		cfg:    cfg,
		leases: make(map[string]*containerLease),
	}
}

func (b *ContainerBackend) candidateRuntimes() []string {
	if rt := strings.TrimSpace(b.cfg.Runtime); rt != "" {
		return []string{rt}
	}
	// Prefer Podman (rootless-native) first, then Docker, then nerdctl (containerd).
	return []string{"podman", "docker", "nerdctl"}
}

func (b *ContainerBackend) resolveRuntime(ctx context.Context) (string, bool, string) {
	var reasons []string
	for _, rt := range b.candidateRuntimes() {
		bin, err := b.cfg.LookPath(rt)
		if err != nil || bin == "" {
			reasons = append(reasons, rt+":not_found")
			continue
		}
		stdout, stderr, code, runErr := b.cfg.Runner.Run(ctx, bin, []string{"info", "--format", "{{json .}}"}, nil)
		if runErr != nil || code != 0 {
			msg := strings.TrimSpace(string(stderr))
			if msg == "" && runErr != nil {
				msg = runErr.Error()
			}
			reasons = append(reasons, fmt.Sprintf("%s:daemon_unreachable(%s)", rt, msg))
			continue
		}
		infoLower := strings.ToLower(string(stdout))
		rootlessExplicitFalse := strings.Contains(infoLower, `"rootless":false`) ||
			strings.Contains(infoLower, `"rootless": false`)
		rootless := !rootlessExplicitFalse &&
			(strings.Contains(infoLower, `"rootless":true`) ||
				strings.Contains(infoLower, `"rootless": true`) ||
				strings.Contains(infoLower, "name=rootless"))
		if b.cfg.RequireRootless && !rootless {
			reasons = append(reasons, rt+":not_rootless")
			continue
		}
		return bin, rootless, ""
	}
	if len(reasons) == 0 {
		return "", false, "no_oci_runtime_available"
	}
	return "", false, strings.Join(reasons, "; ")
}

// Probe verifies OCI runtime availability, daemon responsiveness, and rootless capability.
func (b *ContainerBackend) Probe(ctx context.Context) (spi.ProbeResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ProbeResult{Backend: BackendContainer, Available: false, Reason: ctx.Err().Error()}, ctx.Err()
	}
	bin, rootless, reason := b.resolveRuntime(ctx)
	if bin == "" {
		return spi.ProbeResult{
			Backend:   BackendContainer,
			Available: false,
			Reason:    reason,
			Capabilities: map[string]bool{
				"readonly_rootfs": true,
				"netns_none":      true,
				"rootless":        false,
			},
		}, nil
	}
	b.mu.Lock()
	b.detectedBinary = bin
	b.mu.Unlock()
	return spi.ProbeResult{
		Backend:   BackendContainer,
		Available: true,
		Capabilities: map[string]bool{
			"readonly_rootfs": true,
			"netns_none":      true,
			"rootless":        rootless,
			"cap_drop_all":    true,
		},
	}, nil
}

// ValidateContainerUser rejects root or empty user specifications.
func ValidateContainerUser(user string) error {
	u := strings.TrimSpace(user)
	if u == "" {
		return fmt.Errorf("%w: non-root --user is required", ErrInsecureContainerConfig)
	}
	parts := strings.Split(u, ":")
	uid := strings.ToLower(strings.TrimSpace(parts[0]))
	if uid == "" || uid == "0" || uid == "root" {
		return fmt.Errorf("%w: root user %q is forbidden", ErrInsecureContainerConfig, user)
	}
	if len(parts) > 1 {
		gid := strings.ToLower(strings.TrimSpace(parts[1]))
		if gid == "0" || gid == "root" {
			return fmt.Errorf("%w: root group in %q is forbidden", ErrInsecureContainerConfig, user)
		}
	}
	return nil
}

// ValidateLeaseID enforces ^[a-zA-Z0-9._-]+$ while rejecting empty, ".", or ".." traversal.
func ValidateLeaseID(leaseID string) error {
	if leaseID == "" || leaseID == "." || leaseID == ".." || strings.Contains(leaseID, "..") {
		return fmt.Errorf("%w: invalid lease_id %q", spi.ErrInvalidArgument, leaseID)
	}
	for i := 0; i < len(leaseID); i++ {
		c := leaseID[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("%w: invalid lease_id %q", spi.ErrInvalidArgument, leaseID)
		}
	}
	return nil
}

// evalSymlinksBestEffort resolves symlinks for p; if leaf components do not exist yet,
// it resolves the deepest existing ancestor via filepath.EvalSymlinks and re-attaches the suffix.
func evalSymlinksBestEffort(p string) string {
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}
	cur := clean
	var suffix []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, suffix...)
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

// ValidateContainerMount rejects host $HOME, credential directories, and container daemon sockets,
// resolving symlinks via filepath.EvalSymlinks before checking containment.
func ValidateContainerMount(hostPath, hostHomeDir string) error {
	raw := strings.TrimSpace(hostPath)
	if raw == "" || strings.ContainsRune(raw, '\x00') {
		return fmt.Errorf("%w: mount path %q is forbidden", ErrForbiddenMount, hostPath)
	}
	clean := filepath.Clean(raw)
	if clean == "" || clean == "/" {
		return fmt.Errorf("%w: mount path %q is forbidden", ErrForbiddenMount, hostPath)
	}

	candidates := []string{clean}
	resolved := evalSymlinksBestEffort(clean)
	if resolved != clean {
		candidates = append(candidates, resolved)
	}

	home := strings.TrimSpace(hostHomeDir)
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	var homes []string
	if home != "" {
		cleanHome := filepath.Clean(home)
		homes = append(homes, cleanHome)
		if resolvedHome := evalSymlinksBestEffort(cleanHome); resolvedHome != cleanHome {
			homes = append(homes, resolvedHome)
		}
	}

	for _, cand := range candidates {
		if cand == "" || cand == "/" {
			return fmt.Errorf("%w: mount path %q resolves to root and is forbidden", ErrForbiddenMount, hostPath)
		}
		for _, h := range homes {
			if cand == h {
				return fmt.Errorf("%w: mounting host $HOME (%q) is forbidden", ErrForbiddenMount, cand)
			}
			for _, credDir := range []string{".ssh", ".aws", ".kube", ".gnupg", ".docker", ".config/gcloud"} {
				forbidden := filepath.Join(h, credDir)
				if cand == forbidden || strings.HasPrefix(cand, forbidden+string(os.PathSeparator)) {
					return fmt.Errorf("%w: mounting credential path %q is forbidden", ErrForbiddenMount, cand)
				}
			}
		}
		low := strings.ToLower(filepath.ToSlash(cand))
		for _, sock := range []string{
			"/var/run/docker.sock",
			"/run/docker.sock",
			"docker.sock",
			"podman.sock",
			"containerd.sock",
			"/etc/shadow",
			"/etc/passwd",
			"/proc",
			"/sys",
		} {
			if low == sock || strings.HasSuffix(low, "/"+sock) || strings.HasPrefix(low, sock+"/") {
				return fmt.Errorf("%w: mounting sensitive host path %q is forbidden", ErrForbiddenMount, cand)
			}
		}
	}
	return nil
}

// BuildContainerRunArgs constructs hardened OCI `run` arguments enforcing read-only rootfs,
// dropped capabilities, no-new-privileges, non-root user, CPU/memory/no-swap/PIDs limits,
// bounded tmpfs mounts, network isolation, and zero forbidden host mounts.
func BuildContainerRunArgs(spec spi.SandboxSpec, handle spi.SandboxHandle, cfg ContainerConfig) ([]string, error) {
	user := cfg.User
	if user == "" {
		user = defaultContainerUser
	}
	if err := ValidateContainerUser(user); err != nil {
		return nil, err
	}
	image := cfg.Image
	if image == "" {
		image = defaultContainerImage
	}
	tmpfsSize := cfg.TmpfsSize
	if tmpfsSize == "" {
		tmpfsSize = defaultContainerTmpfsSize
	}

	netPol := spec.NetworkPolicy
	if netPol == "" {
		netPol = spi.NetworkPolicyNone
	}
	if !netPol.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidNetworkPolicy, netPol)
	}

	workPath := strings.TrimSpace(handle.WorkspacePath)
	if workPath == "" {
		workPath = strings.TrimSpace(spec.WorkspaceDir)
	}
	if err := ValidateContainerMount(workPath, cfg.HostHomeDir); err != nil {
		return nil, err
	}

	cpus := strings.TrimSpace(spec.CPUMax)
	if cpus == "" {
		cpus = defaultContainerCPUs
	}
	memBytes := spec.MemoryMaxBytes
	if memBytes <= 0 {
		memBytes = defaultContainerMemoryBytes
	}
	memStr := strconv.FormatInt(memBytes, 10)
	pids := spec.PIDsMax
	if pids <= 0 {
		pids = defaultContainerPIDsLimit
	}

	leaseID := strings.TrimSpace(handle.LeaseID)
	if leaseID == "" {
		leaseID = strings.TrimSpace(spec.LeaseID)
	}
	if leaseID == "" {
		leaseID = "sbox-" + shortRandHex(6)
	}
	createdAt := handle.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	containerName := containerNameForLease(leaseID)

	args := []string{
		"run", "-d",
		"--name", containerName,
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--user", user,
		"--cpus", cpus,
		"--memory", memStr,
		"--memory-swap", memStr,
		"--pids-limit", strconv.Itoa(pids),
		"--tmpfs", fmt.Sprintf("/tmp:rw,noexec,nosuid,size=%s", tmpfsSize),
		"--tmpfs", fmt.Sprintf("/home/agent:rw,nosuid,size=%s", tmpfsSize),
		"--label", "gag.sandbox=true",
		"--label", "gag.lease=" + leaseID,
		"--label", "gag.created_at=" + strconv.FormatInt(createdAt.Unix(), 10),
		"-v", workPath + ":/workspace:rw",
		"-w", "/workspace",
	}

	switch netPol {
	case spi.NetworkPolicyNone:
		args = append(args, "--network=none")
	case spi.NetworkPolicyAllowlistProxy:
		// Sandbox stays in isolated --network=none; only the per-sandbox UDS proxy socket is mounted.
		args = append(args, "--network=none")
		if sock := strings.TrimSpace(handle.ProxySocketPath); sock != "" {
			if err := ValidateContainerMount(sock, cfg.HostHomeDir); err != nil {
				return nil, err
			}
			args = append(args, "-v", sock+":"+containerProxySocketPath+":rw")
		}
	case spi.NetworkPolicyHost:
		args = append(args, "--network=host")
	}

	args = append(args,
		"-e", "HOME=/home/agent",
		"-e", "NO_PROXY=127.0.0.1,localhost,::1",
		image,
		"sleep", "infinity",
	)
	return args, nil
}

func containerNameForLease(leaseID string) string {
	var b strings.Builder
	b.WriteString("gag-sbox-")
	for i := 0; i < len(leaseID) && b.Len() < 56; i++ {
		c := leaseID[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func (b *ContainerBackend) binary(ctx context.Context) (string, error) {
	b.mu.Lock()
	bin := b.detectedBinary
	b.mu.Unlock()
	if bin != "" {
		return bin, nil
	}
	resolved, _, reason := b.resolveRuntime(ctx)
	if resolved == "" {
		return "", &BackendUnavailableError{
			Code:      ErrCodeBackendUnavailable,
			Requested: BackendContainer,
			Probes: []spi.ProbeResult{{
				Backend:   BackendContainer,
				Available: false,
				Reason:    reason,
			}},
		}
	}
	b.mu.Lock()
	b.detectedBinary = resolved
	b.mu.Unlock()
	return resolved, nil
}

// Provision prepares an isolated workspace copy and starts a hardened OCI container.
// Any partial failure rolls back both the container and temporary workspace directories.
func (b *ContainerBackend) Provision(ctx context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.SandboxHandle{}, ctx.Err()
	}
	bin, err := b.binary(ctx)
	if err != nil {
		return spi.SandboxHandle{}, err
	}

	leaseID := strings.TrimSpace(spec.LeaseID)
	if leaseID == "" {
		leaseID = "lease-" + shortRandHex(6)
	} else if err := ValidateLeaseID(leaseID); err != nil {
		return spi.SandboxHandle{}, err
	}
	stateRoot := strings.TrimSpace(b.cfg.StateDir)
	if stateRoot == "" {
		stateRoot = filepath.Join(os.TempDir(), "gag-container-sandboxes")
	}
	leaseDir := filepath.Join(stateRoot, leaseID)
	baseDir := filepath.Join(leaseDir, "base")
	workDir := filepath.Join(leaseDir, "work")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return spi.SandboxHandle{}, fmt.Errorf("sandbox container: create base dir: %w", err)
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		_ = os.RemoveAll(leaseDir)
		return spi.SandboxHandle{}, fmt.Errorf("sandbox container: create work dir: %w", err)
	}

	// Copy initial workspace snapshot if spec.WorkspaceDir is set.
	if srcDir := strings.TrimSpace(spec.WorkspaceDir); srcDir != "" {
		if err := copyTreeSafe(srcDir, baseDir, nil); err != nil {
			_ = os.RemoveAll(leaseDir)
			return spi.SandboxHandle{}, fmt.Errorf("sandbox container: snapshot base workspace: %w", err)
		}
		if err := copyTreeSafe(srcDir, workDir, nil); err != nil {
			_ = os.RemoveAll(leaseDir)
			return spi.SandboxHandle{}, fmt.Errorf("sandbox container: clone sandbox workspace: %w", err)
		}
	}

	now := b.cfg.Clock()
	cName := containerNameForLease(leaseID)
	handle := spi.SandboxHandle{
		LeaseID:         leaseID,
		Backend:         BackendContainer,
		WorkspacePath:   workDir,
		ProxySocketPath: ProxySocketFromContext(ctx),
		CreatedAt:       now,
		Metadata: map[string]string{
			"container_name": cName,
			"base_dir":       baseDir,
			"lease_dir":      leaseDir,
		},
	}

	runArgs, err := BuildContainerRunArgs(spec, handle, b.cfg)
	if err != nil {
		_ = os.RemoveAll(leaseDir)
		return spi.SandboxHandle{}, err
	}

	_, stderr, code, runErr := b.cfg.Runner.Run(ctx, bin, runArgs, nil)
	if runErr != nil || code != 0 {
		// Atomic rollback: remove container if partially created and remove workspace dirs.
		_, _, _, _ = b.cfg.Runner.Run(context.Background(), bin, []string{"rm", "-f", cName}, nil)
		_ = os.RemoveAll(leaseDir)
		return spi.SandboxHandle{}, fmt.Errorf("sandbox container: provision failed (exit=%d): %s", code, strings.TrimSpace(string(stderr)))
	}

	b.mu.Lock()
	b.leases[leaseID] = &containerLease{
		leaseID:       leaseID,
		containerName: cName,
		baseDir:       baseDir,
		workDir:       workDir,
		leaseDir:      leaseDir,
		createdAt:     now,
	}
	b.mu.Unlock()
	return handle, nil
}

// Exec runs req inside the provisioned OCI container with strict env allowlisting.
func (b *ContainerBackend) Exec(ctx context.Context, handle spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ExecResult{}, ctx.Err()
	}
	if len(req.Command) == 0 {
		return spi.ExecResult{}, fmt.Errorf("%w: command is required", spi.ErrInvalidArgument)
	}
	bin, err := b.binary(ctx)
	if err != nil {
		return spi.ExecResult{}, err
	}
	cName := handle.Metadata["container_name"]
	if cName == "" {
		cName = containerNameForLease(handle.LeaseID)
	}

	execCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	args := []string{"exec", "-i"}
	if wd := strings.TrimSpace(req.WorkDir); wd != "" {
		args = append(args, "-w", wd)
	}
	sanitizedEnv := sanitizeEnvAllowlist(req.EnvAllowlist)
	envKeys := make([]string, 0, len(sanitizedEnv))
	for k := range sanitizedEnv {
		envKeys = append(envKeys, k)
	}
	slices.Sort(envKeys)
	for _, k := range envKeys {
		args = append(args, "-e", k+"="+sanitizedEnv[k])
	}
	args = append(args, cName)
	args = append(args, req.Command...)

	start := time.Now()
	stdout, stderr, code, runErr := b.cfg.Runner.Run(execCtx, bin, args, req.Stdin)
	durMS := time.Since(start).Milliseconds()
	res := spi.ExecResult{
		ExitCode:   code,
		Stdout:     stdout,
		Stderr:     stderr,
		DurationMS: durMS,
	}
	if runErr != nil && code < 0 {
		return res, runErr
	}
	return res, nil
}

// SyncIn copies workspace files from src into the container's base and work directories.
func (b *ContainerBackend) SyncIn(ctx context.Context, handle spi.SandboxHandle, src spi.WorkspaceSource) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if strings.TrimSpace(src.RootDir) == "" {
		return fmt.Errorf("%w: WorkspaceSource.RootDir is required", spi.ErrInvalidArgument)
	}
	b.mu.Lock()
	lease, ok := b.leases[handle.LeaseID]
	b.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: unknown container lease %q", spi.ErrNotFound, handle.LeaseID)
	}
	if err := copyTreeSafe(src.RootDir, lease.baseDir, src.Paths); err != nil {
		return err
	}
	if err := copyTreeSafe(src.RootDir, lease.workDir, src.Paths); err != nil {
		return err
	}
	b.mu.Lock()
	lease.baseCommitSHA = src.BaseCommitSHA
	b.mu.Unlock()
	return nil
}

// DiffOut computes the deterministic WorkspaceDiff between the sandbox baseline and workspace.
func (b *ContainerBackend) DiffOut(ctx context.Context, handle spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	b.mu.Lock()
	lease, ok := b.leases[handle.LeaseID]
	b.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: unknown container lease %q", spi.ErrNotFound, handle.LeaseID)
	}
	return ComputeDiff(lease.baseDir, lease.workDir, DiffOptions{
		BaseCommitSHA: lease.baseCommitSHA,
	})
}

// Teardown idempotently removes the OCI container and cleans its local workspace directories.
func (b *ContainerBackend) Teardown(ctx context.Context, handle spi.SandboxHandle) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	b.mu.Lock()
	lease := b.leases[handle.LeaseID]
	delete(b.leases, handle.LeaseID)
	b.mu.Unlock()

	cName := handle.Metadata["container_name"]
	if cName == "" && lease != nil {
		cName = lease.containerName
	}
	if cName == "" && handle.LeaseID != "" {
		cName = containerNameForLease(handle.LeaseID)
	}

	if bin, err := b.binary(ctx); err == nil && cName != "" {
		_, _, _, _ = b.cfg.Runner.Run(ctx, bin, []string{"rm", "-f", cName}, nil)
	}
	if lease != nil && lease.leaseDir != "" {
		_ = os.RemoveAll(lease.leaseDir)
	} else if ld := handle.Metadata["lease_dir"]; ld != "" {
		_ = os.RemoveAll(ld)
	}
	return nil
}

// ReapOrphans scans containers labeled gag.sandbox=true and removes orphaned instances
// whose leases are no longer active and exceed policy.MaxAge.
func (b *ContainerBackend) ReapOrphans(ctx context.Context, policy spi.ReapPolicy) (spi.ReapReport, error) {
	rep := spi.ReapReport{Backend: BackendContainer}
	if ctx != nil && ctx.Err() != nil {
		return rep, ctx.Err()
	}
	bin, err := b.binary(ctx)
	if err != nil {
		return rep, nil
	}
	stdout, stderr, code, runErr := b.cfg.Runner.Run(ctx, bin, []string{
		"ps", "-a",
		"--filter", "label=gag.sandbox=true",
		"--format", `{{.Names}}	{{.Label "gag.lease"}}	{{.Label "gag.created_at"}}`,
	}, nil)
	if runErr != nil || code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		rep.Errors = append(rep.Errors, msg)
		return rep, nil
	}

	now := b.cfg.Clock()
	b.mu.Lock()
	active := make(map[string]struct{}, len(b.leases))
	for id := range b.leases {
		active[id] = struct{}{}
	}
	b.mu.Unlock()

	for _, line := range strings.Split(strings.TrimSpace(string(stdout)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		cName := strings.TrimSpace(parts[0])
		leaseID := ""
		if len(parts) > 1 {
			leaseID = strings.TrimSpace(parts[1])
		}
		if leaseID != "" {
			if _, ok := active[leaseID]; ok {
				continue
			}
		}
		if len(parts) > 2 && policy.MaxAge > 0 {
			if ts, perr := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64); perr == nil && ts > 0 {
				if now.Sub(time.Unix(ts, 0).UTC()) < policy.MaxAge {
					continue
				}
			}
		}
		if !policy.DryRun {
			_, rmErrOut, rmCode, rmErr := b.cfg.Runner.Run(ctx, bin, []string{"rm", "-f", cName}, nil)
			if rmErr != nil || rmCode != 0 {
				rep.Errors = append(rep.Errors, fmt.Sprintf("rm %s: %s", cName, strings.TrimSpace(string(rmErrOut))))
				continue
			}
			if b.cfg.StateDir != "" && leaseID != "" && ValidateLeaseID(leaseID) == nil {
				_ = os.RemoveAll(filepath.Join(b.cfg.StateDir, leaseID))
			}
		}
		if leaseID != "" {
			rep.ReapedIDs = append(rep.ReapedIDs, leaseID)
		} else {
			rep.ReapedIDs = append(rep.ReapedIDs, cName)
		}
	}
	return rep, nil
}

func shortRandHex(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// copyTreeSafe copies regular files and safe symlinks from srcRoot to dstRoot using Lstat,
// skipping .git internals and rejecting symlinks that escape srcRoot.
func copyTreeSafe(srcRoot, dstRoot string, filterPaths []string) error {
	var allow map[string]struct{}
	if len(filterPaths) > 0 {
		allow = make(map[string]struct{}, len(filterPaths))
		for _, p := range filterPaths {
			allow[filepath.ToSlash(filepath.Clean(p))] = struct{}{}
		}
	}
	return filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcRoot, path)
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
		if allow != nil && !d.IsDir() {
			if _, ok := allow[relSlash]; !ok {
				return nil
			}
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		dstPath := filepath.Join(dstRoot, rel)
		if fi.IsDir() {
			return os.MkdirAll(dstPath, fi.Mode().Perm()|0o700)
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if err := ValidateSafeSymlinkTarget(relSlash, target); err != nil {
				return err
			}
			_ = os.Remove(dstPath)
			return os.Symlink(target, dstPath)
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		return copyFilePreserveMode(path, dstPath, fi.Mode().Perm())
	})
}

func copyFilePreserveMode(src, dst string, perm fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Chmod(dst, perm)
}
