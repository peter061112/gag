package sandbox

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"runtime"
	"strings"
	"syscall"

	"github.com/peter061112/gag/pkg/spi"
)

// OSIsolator is the injectable OS-level isolation adapter consumed by LocalOSBackend.
// Keeping this interface independent of concrete OS isolator packages preserves clean
// module boundaries between pkg/sandbox and platform-specific isolation engines.
type OSIsolator interface {
	Probe(ctx context.Context) (spi.ProbeResult, error)
	Provision(ctx context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error)
	Exec(ctx context.Context, handle spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error)
	SyncIn(ctx context.Context, handle spi.SandboxHandle, src spi.WorkspaceSource) error
	DiffOut(ctx context.Context, handle spi.SandboxHandle) (*spi.WorkspaceDiff, error)
	Teardown(ctx context.Context, handle spi.SandboxHandle) error
	ReapOrphans(ctx context.Context, policy spi.ReapPolicy) (spi.ReapReport, error)
}

// LocalOSBackend wraps an injectable OSIsolator behind the standard spi.SandboxBackend
// contract, gracefully translating kernel EPERM probe failures into structured
// ProbeResult diagnostics rather than crashing at runtime.
type LocalOSBackend struct {
	isolator OSIsolator
	probeFn  func(ctx context.Context) (spi.ProbeResult, error)
}

// LocalOSOption customizes a LocalOSBackend.
type LocalOSOption func(*LocalOSBackend)

// WithOSProbeFunc overrides the fallback OS capability probe when no OSIsolator is set.
func WithOSProbeFunc(fn func(ctx context.Context) (spi.ProbeResult, error)) LocalOSOption {
	return func(b *LocalOSBackend) {
		b.probeFn = fn
	}
}

// NewLocalOSBackend constructs a LocalOSBackend wrapping isolator.
// If isolator is nil, Probe cleanly reports unavailability so AutoSelect can fall through.
func NewLocalOSBackend(isolator OSIsolator, opts ...LocalOSOption) *LocalOSBackend {
	b := &LocalOSBackend{
		isolator: isolator,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

// Probe verifies host OS isolation capabilities (Linux userns/pivot_root/cgroup v2 or macOS Seatbelt).
// EPERM/EACCES errors are converted into clean ProbeResult{Available: false, Reason: "userns_or_cgroup_eperm"}.
func (b *LocalOSBackend) Probe(ctx context.Context) (spi.ProbeResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ProbeResult{Backend: BackendLocalOS, Available: false, Reason: ctx.Err().Error()}, ctx.Err()
	}
	if b.isolator != nil {
		res, err := b.isolator.Probe(ctx)
		res.Backend = BackendLocalOS
		if err != nil {
			if isPermissionError(err) {
				return spi.ProbeResult{
					Backend:   BackendLocalOS,
					Available: false,
					Reason:    "userns_or_cgroup_eperm",
				}, nil
			}
			res.Available = false
			if res.Reason == "" {
				res.Reason = err.Error()
			}
			return res, nil
		}
		if !res.Available && res.Reason == "" {
			res.Reason = "local_os_unavailable"
		}
		return res, nil
	}
	if b.probeFn != nil {
		res, err := b.probeFn(ctx)
		res.Backend = BackendLocalOS
		if err != nil {
			if isPermissionError(err) {
				return spi.ProbeResult{
					Backend:   BackendLocalOS,
					Available: false,
					Reason:    "userns_or_cgroup_eperm",
				}, nil
			}
			return spi.ProbeResult{
				Backend:   BackendLocalOS,
				Available: false,
				Reason:    err.Error(),
			}, nil
		}
		return res, nil
	}
	return defaultLocalOSProbe(), nil
}

func defaultLocalOSProbe() spi.ProbeResult {
	caps := map[string]bool{
		"os_" + runtime.GOOS: true,
		"isolator_wired":     false,
	}
	if runtime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); err == nil {
			caps["unprivileged_userns"] = strings.TrimSpace(string(raw)) == "1"
		}
		if fi, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil && !fi.IsDir() {
			caps["cgroup_v2"] = true
		}
	}
	return spi.ProbeResult{
		Backend:      BackendLocalOS,
		Available:    false,
		Reason:       "os_isolator_not_configured",
		Capabilities: caps,
	}
}

func isPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "eperm") || strings.Contains(low, "operation not permitted")
}

// Provision creates a local-os isolated sandbox through the injected OSIsolator.
func (b *LocalOSBackend) Provision(ctx context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.SandboxHandle{}, ctx.Err()
	}
	if b.isolator == nil {
		return spi.SandboxHandle{}, &BackendUnavailableError{
			Code:      ErrCodeBackendUnavailable,
			Requested: BackendLocalOS,
			Probes: []spi.ProbeResult{{
				Backend:   BackendLocalOS,
				Available: false,
				Reason:    "os_isolator_not_configured",
			}},
		}
	}
	if spec.NetworkPolicy == "" {
		spec.NetworkPolicy = spi.NetworkPolicyNone
	}
	if !spec.NetworkPolicy.Valid() {
		return spi.SandboxHandle{}, fmt.Errorf("%w: %q", ErrInvalidNetworkPolicy, spec.NetworkPolicy)
	}
	h, err := b.isolator.Provision(ctx, spec)
	if err != nil {
		return spi.SandboxHandle{}, err
	}
	h.Backend = BackendLocalOS
	return h, nil
}

// Exec executes req inside the local-os sandbox with strict env allowlisting.
func (b *LocalOSBackend) Exec(ctx context.Context, handle spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ExecResult{}, ctx.Err()
	}
	if b.isolator == nil {
		return spi.ExecResult{}, spi.ErrSandboxBackendUnavailable
	}
	sanitizedReq := req
	sanitizedReq.EnvAllowlist = sanitizeEnvAllowlist(req.EnvAllowlist)
	return b.isolator.Exec(ctx, handle, sanitizedReq)
}

// SyncIn synchronizes workspace baseline into the local-os sandbox.
func (b *LocalOSBackend) SyncIn(ctx context.Context, handle spi.SandboxHandle, src spi.WorkspaceSource) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if b.isolator == nil {
		return spi.ErrSandboxBackendUnavailable
	}
	return b.isolator.SyncIn(ctx, handle, src)
}

// DiffOut extracts the deterministic WorkspaceDiff from the local-os sandbox.
func (b *LocalOSBackend) DiffOut(ctx context.Context, handle spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if b.isolator == nil {
		return nil, spi.ErrSandboxBackendUnavailable
	}
	return b.isolator.DiffOut(ctx, handle)
}

// Teardown idempotently releases the local-os sandbox.
func (b *LocalOSBackend) Teardown(ctx context.Context, handle spi.SandboxHandle) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if b.isolator == nil {
		return nil
	}
	return b.isolator.Teardown(ctx, handle)
}

// ReapOrphans cleans orphaned local-os sandbox leases, cgroups, or temp workspaces.
func (b *LocalOSBackend) ReapOrphans(ctx context.Context, policy spi.ReapPolicy) (spi.ReapReport, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ReapReport{Backend: BackendLocalOS}, ctx.Err()
	}
	if b.isolator == nil {
		return spi.ReapReport{Backend: BackendLocalOS}, nil
	}
	rep, err := b.isolator.ReapOrphans(ctx, policy)
	rep.Backend = BackendLocalOS
	return rep, err
}

var deniedEnvKeyPatterns = []string{
	"TOKEN",
	"SECRET",
	"PASSWORD",
	"PASSWD",
	"API_KEY",
	"APIKEY",
	"PRIVATE_KEY",
	"ACCESS_KEY",
	"AUTH",
	"CREDENTIAL",
	"COOKIE",
	"AWS_",
	"OPENAI_",
	"ANTHROPIC_",
	"GH_",
	"GITHUB_",
	"GITLAB_",
	"AZURE_",
	"GCP_",
	"GOOGLE_APPLICATION_CREDENTIALS",
}

func isDeniedCredentialEnvKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || strings.ContainsAny(trimmed, "=\x00\r\n") {
		return true
	}
	upper := strings.ToUpper(trimmed)
	for _, pat := range deniedEnvKeyPatterns {
		if strings.Contains(upper, pat) {
			return true
		}
	}
	return false
}

// sanitizeEnvAllowlist returns a defensive copy of env actively stripping
// empty, malformed, and credential-like environment variable keys.
func sanitizeEnvAllowlist(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if isDeniedCredentialEnvKey(k) {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return maps.Clone(out)
}
