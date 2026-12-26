package sandbox

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// RemoteWorkerClient is the injectable RPC client SPI for routing sandbox lifecycle
// operations to a remote cluster worker with isolation capabilities.
type RemoteWorkerClient interface {
	Probe(ctx context.Context) (spi.ProbeResult, error)
	Provision(ctx context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error)
	Exec(ctx context.Context, handle spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error)
	SyncIn(ctx context.Context, handle spi.SandboxHandle, src spi.WorkspaceSource) error
	DiffOut(ctx context.Context, handle spi.SandboxHandle) (*spi.WorkspaceDiff, error)
	Teardown(ctx context.Context, handle spi.SandboxHandle) error
	ReapOrphans(ctx context.Context, policy spi.ReapPolicy) (spi.ReapReport, error)
}

// RemoteBackend routes sandbox lifecycle calls transparently to an injectable RemoteWorkerClient.
type RemoteBackend struct {
	mu      sync.Mutex
	client  RemoteWorkerClient
	handles map[string]spi.SandboxHandle
	clock   func() time.Time
}

// NewRemoteBackend constructs a RemoteBackend backed by client.
// If client is nil, Probe cleanly reports unavailability.
func NewRemoteBackend(client RemoteWorkerClient) *RemoteBackend {
	return &RemoteBackend{
		client:  client,
		handles: make(map[string]spi.SandboxHandle),
		clock:   func() time.Time { return time.Now().UTC() },
	}
}

// Probe checks remote worker pool reachability and capability labels.
func (b *RemoteBackend) Probe(ctx context.Context) (spi.ProbeResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ProbeResult{Backend: BackendRemote, Available: false, Reason: ctx.Err().Error()}, ctx.Err()
	}
	if b.client == nil {
		return spi.ProbeResult{
			Backend:   BackendRemote,
			Available: false,
			Reason:    "remote_worker_not_configured",
		}, nil
	}
	res, err := b.client.Probe(ctx)
	res.Backend = BackendRemote
	if err != nil {
		res.Available = false
		if res.Reason == "" {
			res.Reason = err.Error()
		}
		return res, nil
	}
	if !res.Available && res.Reason == "" {
		res.Reason = "remote_worker_unavailable"
	}
	return res, nil
}

// Provision allocates an isolated sandbox on a capable remote worker node.
func (b *RemoteBackend) Provision(ctx context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.SandboxHandle{}, ctx.Err()
	}
	if b.client == nil {
		return spi.SandboxHandle{}, &BackendUnavailableError{
			Code:      ErrCodeBackendUnavailable,
			Requested: BackendRemote,
			Probes: []spi.ProbeResult{{
				Backend:   BackendRemote,
				Available: false,
				Reason:    "remote_worker_not_configured",
			}},
		}
	}
	if spec.NetworkPolicy == "" {
		spec.NetworkPolicy = spi.NetworkPolicyNone
	}
	if !spec.NetworkPolicy.Valid() {
		return spi.SandboxHandle{}, fmt.Errorf("%w: %q", ErrInvalidNetworkPolicy, spec.NetworkPolicy)
	}
	h, err := b.client.Provision(ctx, spec)
	if err != nil {
		return spi.SandboxHandle{}, err
	}
	h.Backend = BackendRemote
	if h.LeaseID == "" {
		h.LeaseID = spec.LeaseID
	}
	if h.CreatedAt.IsZero() {
		h.CreatedAt = b.clock()
	}
	b.mu.Lock()
	b.handles[h.LeaseID] = h
	b.mu.Unlock()
	return h, nil
}

// Exec executes a command inside the remote sandbox via RPC (propagating trace fields over RPC metadata).
func (b *RemoteBackend) Exec(ctx context.Context, handle spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ExecResult{}, ctx.Err()
	}
	if b.client == nil {
		return spi.ExecResult{}, spi.ErrSandboxBackendUnavailable
	}
	reqCopy := req
	reqCopy.EnvAllowlist = sanitizeEnvAllowlist(req.EnvAllowlist)
	return b.client.Exec(ctx, handle, reqCopy)
}

// SyncIn pushes the workspace baseline snapshot to the remote worker sandbox.
func (b *RemoteBackend) SyncIn(ctx context.Context, handle spi.SandboxHandle, src spi.WorkspaceSource) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if b.client == nil {
		return spi.ErrSandboxBackendUnavailable
	}
	return b.client.SyncIn(ctx, handle, src)
}

// DiffOut retrieves the deterministic structured WorkspaceDiff from the remote worker.
func (b *RemoteBackend) DiffOut(ctx context.Context, handle spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if b.client == nil {
		return nil, spi.ErrSandboxBackendUnavailable
	}
	return b.client.DiffOut(ctx, handle)
}

// Teardown idempotently releases the remote sandbox instance.
func (b *RemoteBackend) Teardown(ctx context.Context, handle spi.SandboxHandle) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	b.mu.Lock()
	delete(b.handles, handle.LeaseID)
	b.mu.Unlock()
	if b.client == nil {
		return nil
	}
	return b.client.Teardown(ctx, handle)
}

// ReapOrphans triggers remote orphan cleanup across worker nodes.
func (b *RemoteBackend) ReapOrphans(ctx context.Context, policy spi.ReapPolicy) (spi.ReapReport, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.ReapReport{Backend: BackendRemote}, ctx.Err()
	}
	if b.client == nil {
		return spi.ReapReport{Backend: BackendRemote}, nil
	}
	rep, err := b.client.ReapOrphans(ctx, policy)
	rep.Backend = BackendRemote
	return rep, err
}
