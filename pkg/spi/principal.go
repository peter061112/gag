package spi

import (
	"context"
	"slices"
	"strings"
)

// Role identifies the normalized RBAC role assigned to a Principal.
type Role string

const (
	RoleGlobalAdmin    Role = "global_admin"
	RoleDomainApprover Role = "domain_approver"
	RoleGlobalReadOnly Role = "global_readonly"
	RoleUser           Role = "user"
	RoleSharedToken    Role = "shared_token"
)

// AuthType identifies how the Principal was authenticated.
type AuthType string

const (
	AuthTypeCookie      AuthType = "cookie"
	AuthTypeOIDCJWT     AuthType = "oidc_jwt"
	AuthTypePAT         AuthType = "pat"
	AuthTypeMTLS        AuthType = "mtls"
	AuthTypeSharedToken AuthType = "shared_token"
	AuthTypeService     AuthType = "service"
)

// Visibility governs privacy propagation and leak-blocking boundaries.
type Visibility string

const (
	VisibilityDefault    Visibility = "default"
	VisibilityRestricted Visibility = "restricted"
)

// Principal is the first-class, immutable caller identity propagated across
// HTTP/SDK, RunKey scheduling, tools, subagents, MCP, memory, and audit logs.
type Principal struct {
	Subject    string     `json:"subject"`
	TenantID   string     `json:"tenant_id"`
	Roles      []Role     `json:"roles,omitempty"`
	Scopes     []string   `json:"scopes,omitempty"`
	AuthType   AuthType   `json:"auth_type"`
	AppScope   string     `json:"app_scope,omitempty"`
	Visibility Visibility `json:"visibility,omitempty"`
}

// OwnerID returns the canonical composite owner identifier used for tenant
// isolation, storage ownership checks, and RunKey indexing.
func (p Principal) OwnerID() string {
	subj := strings.TrimSpace(p.Subject)
	if subj == "" {
		return ""
	}
	tenant := strings.TrimSpace(p.TenantID)
	if tenant == "" {
		return subj
	}
	return tenant + ":" + subj
}

// Clone returns a deep copy of p so callers cannot mutate shared slice backing arrays.
func (p Principal) Clone() Principal {
	cp := p
	if p.Roles != nil {
		cp.Roles = slices.Clone(p.Roles)
	}
	if p.Scopes != nil {
		cp.Scopes = slices.Clone(p.Scopes)
	}
	return cp
}

// HasRole reports whether p holds role r.
func (p Principal) HasRole(r Role) bool {
	return slices.Contains(p.Roles, r)
}

// HasScope reports whether p holds permission scope s.
func (p Principal) HasScope(s string) bool {
	return slices.Contains(p.Scopes, s)
}

// IsRestricted reports whether p carries the monotonic VisibilityRestricted mark.
func (p Principal) IsRestricted() bool {
	return p.Visibility == VisibilityRestricted
}

// IsReadOnly reports whether p must be hard-blocked from mutating operations
// with ErrReadOnlyAccount (global_readonly role or shared_token credential/role).
func (p Principal) IsReadOnly() bool {
	if p.AuthType == AuthTypeSharedToken {
		return true
	}
	return p.HasRole(RoleGlobalReadOnly) || p.HasRole(RoleSharedToken)
}

type principalContextKey struct{}

// ContextWithPrincipal stores an immutable clone of p on ctx.
func ContextWithPrincipal(ctx context.Context, p Principal) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, principalContextKey{}, p.Clone())
}

// PrincipalFromContext extracts a defensive clone of the Principal stored on ctx.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	if !ok {
		return Principal{}, false
	}
	return p.Clone(), true
}

// RunKey is the composite index key preventing cross-tenant or cross-user collisions
// when independent principals choose identical session IDs.
type RunKey struct {
	OwnerID   string `json:"owner_id"`
	SessionID string `json:"session_id"`
}

// Valid reports whether both OwnerID and SessionID are non-empty.
func (k RunKey) Valid() bool {
	return strings.TrimSpace(k.OwnerID) != "" && strings.TrimSpace(k.SessionID) != ""
}

// String formats RunKey as "<owner_id>/<session_id>".
func (k RunKey) String() string {
	return k.OwnerID + "/" + k.SessionID
}
