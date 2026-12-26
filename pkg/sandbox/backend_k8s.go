package sandbox

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

const (
	defaultK8sNamespace = "default"
	defaultK8sImage     = "alpine:3.20"
	defaultK8sUID       = int64(65532)
	defaultK8sGID       = int64(65532)
)

// PodSecurityContext models vendor-neutral Pod-level Kubernetes security hardening.
type PodSecurityContext struct {
	RunAsNonRoot       bool   `json:"run_as_non_root"`
	RunAsUser          int64  `json:"run_as_user"`
	RunAsGroup         int64  `json:"run_as_group"`
	FSGroup            int64  `json:"fs_group"`
	SeccompProfileType string `json:"seccomp_profile_type"`
}

// ContainerSecurityContext models vendor-neutral container-level Kubernetes security hardening.
type ContainerSecurityContext struct {
	RunAsNonRoot             bool     `json:"run_as_non_root"`
	ReadOnlyRootFilesystem   bool     `json:"read_only_root_filesystem"`
	AllowPrivilegeEscalation bool     `json:"allow_privilege_escalation"`
	DropCapabilities         []string `json:"drop_capabilities"`
	SeccompProfileType       string   `json:"seccomp_profile_type"`
}

// PodSpec is a vendor-neutral hardened Kubernetes sandbox Pod specification.
type PodSpec struct {
	Name                         string                   `json:"name"`
	Namespace                    string                   `json:"namespace"`
	Image                        string                   `json:"image"`
	Labels                       map[string]string        `json:"labels,omitempty"`
	AutomountServiceAccountToken bool                     `json:"automount_service_account_token"`
	SecurityContext              PodSecurityContext       `json:"security_context"`
	ContainerSecurityContext     ContainerSecurityContext `json:"container_security_context"`
	NetworkPolicy                spi.NetworkPolicy        `json:"network_policy"`
	CPULimit                     string                   `json:"cpu_limit,omitempty"`
	MemoryLimitBytes             int64                    `json:"memory_limit_bytes,omitempty"`
	PIDsLimit                    int                      `json:"pids_limit,omitempty"`
	WorkspaceMountPath           string                   `json:"workspace_mount_path"`
}

// WarmPoolClaim identifies a claimed pre-warmed or dynamically provisioned Kubernetes Pod.
type WarmPoolClaim struct {
	ClaimID       string            `json:"claim_id"`
	PodName       string            `json:"pod_name"`
	Namespace     string            `json:"namespace"`
	WorkspacePath string            `json:"workspace_path"`
	CreatedAt     time.Time         `json:"created_at"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// WarmPoolClaimer is the open-source vendor-neutral SPI for claiming, executing inside,
// releasing, and reaping Kubernetes sandbox Pods or WarmPool claims.
// Enterprise/private cluster adapters stay outside this repository and plug in via RegisterBackend
// or by supplying a custom WarmPoolClaimer implementation.
type WarmPoolClaimer interface {
	Probe(ctx context.Context) (spi.ProbeResult, error)
	Claim(ctx context.Context, pod PodSpec, spec spi.SandboxSpec) (WarmPoolClaim, error)
	Exec(ctx context.Context, claim WarmPoolClaim, req spi.ExecRequest) (spi.ExecResult, error)
	SyncIn(ctx context.Context, claim WarmPoolClaim, src spi.WorkspaceSource) error
	DiffOut(ctx context.Context, claim WarmPoolClaim) (*spi.WorkspaceDiff, error)
	Release(ctx context.Context, claim WarmPoolClaim) error
	Reap(ctx context.Context, policy spi.ReapPolicy) ([]string, error)
}

// K8sSandboxConfig configures the vendor-neutral K8sSandboxBackend.
type K8sSandboxConfig struct {
	Namespace string
	Image     string
	RunAsUser int64
	RunAsGroup int64
	Claimer   WarmPoolClaimer
	Clock     func() time.Time
}

// BuildHardenedPodSpec constructs a hardened Kubernetes PodSpec enforcing
// automountServiceAccountToken=false, runAsNonRoot=true, readOnlyRootFilesystem=true,
// allowPrivilegeEscalation=false, cap drop ALL, and seccompProfile=RuntimeDefault.
func BuildHardenedPodSpec(spec spi.SandboxSpec, cfg K8sSandboxConfig) (PodSpec, error) {
	ns := strings.TrimSpace(cfg.Namespace)
	if ns == "" {
		ns = defaultK8sNamespace
	}
	img := strings.TrimSpace(cfg.Image)
	if img == "" {
		img = defaultK8sImage
	}
	uid := cfg.RunAsUser
	if uid == 0 {
		uid = defaultK8sUID
	}
	gid := cfg.RunAsGroup
	if gid == 0 {
		gid = defaultK8sGID
	}
	netPol := spec.NetworkPolicy
	if netPol == "" {
		netPol = spi.NetworkPolicyNone
	}
	if !netPol.Valid() {
		return PodSpec{}, fmt.Errorf("%w: %q", ErrInvalidNetworkPolicy, netPol)
	}
	leaseID := strings.TrimSpace(spec.LeaseID)
	if leaseID == "" {
		leaseID = "lease-" + shortRandHex(6)
	}
	cpuLimit := strings.TrimSpace(spec.CPUMax)
	if cpuLimit == "" {
		cpuLimit = defaultContainerCPUs
	}
	memLimit := spec.MemoryMaxBytes
	if memLimit <= 0 {
		memLimit = defaultContainerMemoryBytes
	}
	pidsLimit := spec.PIDsMax
	if pidsLimit <= 0 {
		pidsLimit = defaultContainerPIDsLimit
	}

	pod := PodSpec{
		Name:                         containerNameForLease(leaseID),
		Namespace:                    ns,
		Image:                        img,
		AutomountServiceAccountToken: false,
		Labels: map[string]string{
			"app.kubernetes.io/managed-by": "gag-sandbox",
			"gag.sandbox/lease-id":         leaseID,
			"gag.sandbox/network-policy":   string(netPol),
		},
		SecurityContext: PodSecurityContext{
			RunAsNonRoot:       true,
			RunAsUser:          uid,
			RunAsGroup:         gid,
			FSGroup:            gid,
			SeccompProfileType: "RuntimeDefault",
		},
		ContainerSecurityContext: ContainerSecurityContext{
			RunAsNonRoot:             true,
			ReadOnlyRootFilesystem:   true,
			AllowPrivilegeEscalation: false,
			DropCapabilities:         []string{"ALL"},
			SeccompProfileType:       "RuntimeDefault",
		},
		NetworkPolicy:      netPol,
		CPULimit:           cpuLimit,
		MemoryLimitBytes:   memLimit,
		PIDsLimit:          pidsLimit,
		WorkspaceMountPath: "/workspace",
	}
	if err := ValidateHardenedPodSpec(pod); err != nil {
		return PodSpec{}, err
	}
	return pod, nil
}

// ValidateHardenedPodSpec Fail-Closed validates all mandatory Pod hardening invariants.
func ValidateHardenedPodSpec(pod PodSpec) error {
	if pod.AutomountServiceAccountToken {
		return fmt.Errorf("%w: automountServiceAccountToken must be false", ErrInsecurePodSpec)
	}
	if !pod.SecurityContext.RunAsNonRoot || pod.SecurityContext.RunAsUser <= 0 || pod.SecurityContext.RunAsGroup <= 0 {
		return fmt.Errorf("%w: pod securityContext must enforce runAsNonRoot with non-zero UID/GID", ErrInsecurePodSpec)
	}
	if !pod.ContainerSecurityContext.RunAsNonRoot {
		return fmt.Errorf("%w: container securityContext.runAsNonRoot must be true", ErrInsecurePodSpec)
	}
	if !pod.ContainerSecurityContext.ReadOnlyRootFilesystem {
		return fmt.Errorf("%w: container readOnlyRootFilesystem must be true", ErrInsecurePodSpec)
	}
	if pod.ContainerSecurityContext.AllowPrivilegeEscalation {
		return fmt.Errorf("%w: container allowPrivilegeEscalation must be false", ErrInsecurePodSpec)
	}
	if !slices.Contains(pod.ContainerSecurityContext.DropCapabilities, "ALL") {
		return fmt.Errorf("%w: container must drop ALL capabilities", ErrInsecurePodSpec)
	}
	if pod.SecurityContext.SeccompProfileType != "RuntimeDefault" ||
		pod.ContainerSecurityContext.SeccompProfileType != "RuntimeDefault" {
		return fmt.Errorf("%w: seccompProfile must be RuntimeDefault", ErrInsecurePodSpec)
	}
	return nil
}

// K8sSandboxBackend implements spi.SandboxBackend over any vendor-neutral WarmPoolClaimer SPI.
type K8sSandboxBackend struct {
	cfg K8sSandboxConfig

	mu     sync.Mutex
	claims map[string]WarmPoolClaim
}

// NewK8sSandboxBackend constructs a vendor-neutral Kubernetes sandbox backend.
func NewK8sSandboxBackend(cfg K8sSandboxConfig) *K8sSandboxBackend {
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &K8sSandboxBackend{
		cfg:    cfg,
		claims: make(map[string]WarmPoolClaim),
	}
}

// Probe checks Kubernetes API / WarmPoolClaimer availability.
func (b *K8sSandboxBackend) Probe(ctx context.Context) (spi.ProbeResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ProbeResult{Backend: BackendK8sSandbox, Available: false, Reason: ctx.Err().Error()}, ctx.Err()
	}
	if b.cfg.Claimer == nil {
		return spi.ProbeResult{
			Backend:   BackendK8sSandbox,
			Available: false,
			Reason:    "k8s_claimer_not_configured",
		}, nil
	}
	res, err := b.cfg.Claimer.Probe(ctx)
	res.Backend = BackendK8sSandbox
	if err != nil {
		res.Available = false
		if res.Reason == "" {
			res.Reason = err.Error()
		}
		return res, nil
	}
	if !res.Available && res.Reason == "" {
		res.Reason = "k8s_sandbox_unavailable"
	}
	return res, nil
}

// Provision builds a validated hardened PodSpec and claims a Pod via WarmPoolClaimer.
func (b *K8sSandboxBackend) Provision(ctx context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.SandboxHandle{}, ctx.Err()
	}
	if b.cfg.Claimer == nil {
		return spi.SandboxHandle{}, &BackendUnavailableError{
			Code:      ErrCodeBackendUnavailable,
			Requested: BackendK8sSandbox,
			Probes: []spi.ProbeResult{{
				Backend:   BackendK8sSandbox,
				Available: false,
				Reason:    "k8s_claimer_not_configured",
			}},
		}
	}
	podSpec, err := BuildHardenedPodSpec(spec, b.cfg)
	if err != nil {
		return spi.SandboxHandle{}, err
	}
	claim, err := b.cfg.Claimer.Claim(ctx, podSpec, spec)
	if err != nil {
		return spi.SandboxHandle{}, err
	}
	leaseID := strings.TrimSpace(spec.LeaseID)
	if leaseID == "" {
		leaseID = claim.ClaimID
	}
	if claim.CreatedAt.IsZero() {
		claim.CreatedAt = b.cfg.Clock()
	}
	b.mu.Lock()
	b.claims[leaseID] = claim
	b.mu.Unlock()

	meta := map[string]string{
		"claim_id":  claim.ClaimID,
		"pod_name":  claim.PodName,
		"namespace": claim.Namespace,
	}
	for k, v := range claim.Metadata {
		meta[k] = v
	}
	return spi.SandboxHandle{
		LeaseID:       leaseID,
		Backend:       BackendK8sSandbox,
		WorkspacePath: claim.WorkspacePath,
		CreatedAt:     claim.CreatedAt,
		Metadata:      meta,
	}, nil
}

func (b *K8sSandboxBackend) claimFor(handle spi.SandboxHandle) (WarmPoolClaim, error) {
	b.mu.Lock()
	claim, ok := b.claims[handle.LeaseID]
	b.mu.Unlock()
	if ok {
		return claim, nil
	}
	if handle.Metadata != nil && handle.Metadata["claim_id"] != "" {
		return WarmPoolClaim{
			ClaimID:       handle.Metadata["claim_id"],
			PodName:       handle.Metadata["pod_name"],
			Namespace:     handle.Metadata["namespace"],
			WorkspacePath: handle.WorkspacePath,
			CreatedAt:     handle.CreatedAt,
		}, nil
	}
	return WarmPoolClaim{}, fmt.Errorf("%w: unknown k8s sandbox claim %q", spi.ErrNotFound, handle.LeaseID)
}

// Exec executes req inside the claimed Kubernetes sandbox Pod.
func (b *K8sSandboxBackend) Exec(ctx context.Context, handle spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ExecResult{}, ctx.Err()
	}
	if b.cfg.Claimer == nil {
		return spi.ExecResult{}, spi.ErrSandboxBackendUnavailable
	}
	claim, err := b.claimFor(handle)
	if err != nil {
		return spi.ExecResult{}, err
	}
	reqCopy := req
	reqCopy.EnvAllowlist = sanitizeEnvAllowlist(req.EnvAllowlist)
	return b.cfg.Claimer.Exec(ctx, claim, reqCopy)
}

// SyncIn synchronizes workspace baseline files into the claimed Kubernetes Pod.
func (b *K8sSandboxBackend) SyncIn(ctx context.Context, handle spi.SandboxHandle, src spi.WorkspaceSource) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if b.cfg.Claimer == nil {
		return spi.ErrSandboxBackendUnavailable
	}
	claim, err := b.claimFor(handle)
	if err != nil {
		return err
	}
	return b.cfg.Claimer.SyncIn(ctx, claim, src)
}

// DiffOut extracts the deterministic structured WorkspaceDiff from the claimed Pod.
func (b *K8sSandboxBackend) DiffOut(ctx context.Context, handle spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if b.cfg.Claimer == nil {
		return nil, spi.ErrSandboxBackendUnavailable
	}
	claim, err := b.claimFor(handle)
	if err != nil {
		return nil, err
	}
	return b.cfg.Claimer.DiffOut(ctx, claim)
}

// Teardown idempotently releases the claimed Kubernetes Pod.
func (b *K8sSandboxBackend) Teardown(ctx context.Context, handle spi.SandboxHandle) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	b.mu.Lock()
	claim, ok := b.claims[handle.LeaseID]
	delete(b.claims, handle.LeaseID)
	b.mu.Unlock()
	if b.cfg.Claimer == nil {
		return nil
	}
	if !ok {
		var err error
		claim, err = b.claimFor(handle)
		if err != nil {
			return nil
		}
	}
	return b.cfg.Claimer.Release(ctx, claim)
}

// ReapOrphans triggers orphan claim/Pod reclamation via WarmPoolClaimer.Reap.
func (b *K8sSandboxBackend) ReapOrphans(ctx context.Context, policy spi.ReapPolicy) (spi.ReapReport, error) {
	rep := spi.ReapReport{Backend: BackendK8sSandbox}
	if ctx != nil && ctx.Err() != nil {
		return rep, ctx.Err()
	}
	if b.cfg.Claimer == nil {
		return rep, nil
	}
	ids, err := b.cfg.Claimer.Reap(ctx, policy)
	rep.ReapedIDs = ids
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
	}
	return rep, nil
}
