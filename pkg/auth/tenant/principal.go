package tenant

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// IsValidRole reports whether r is one of the canonical RBAC roles.
func IsValidRole(r spi.Role) bool {
	switch r {
	case spi.RoleGlobalAdmin,
		spi.RoleDomainApprover,
		spi.RoleGlobalReadOnly,
		spi.RoleUser,
		spi.RoleSharedToken:
		return true
	default:
		return false
	}
}

// IsValidAuthType reports whether a is one of the canonical Principal AuthTypes.
func IsValidAuthType(a spi.AuthType) bool {
	switch a {
	case spi.AuthTypeCookie,
		spi.AuthTypeOIDCJWT,
		spi.AuthTypePAT,
		spi.AuthTypeMTLS,
		spi.AuthTypeSharedToken,
		spi.AuthTypeService:
		return true
	default:
		return false
	}
}

// IsValidVisibility reports whether v is empty or a canonical Visibility level.
func IsValidVisibility(v spi.Visibility) bool {
	switch v {
	case "", spi.VisibilityDefault, spi.VisibilityRestricted:
		return true
	default:
		return false
	}
}

// NormalizePrincipal returns a deep-cloned, trimmed, deduplicated Principal with
// default Visibility filled when empty. It never adds ungranted roles or scopes.
func NormalizePrincipal(p spi.Principal) spi.Principal {
	cp := p.Clone()
	cp.Subject = strings.TrimSpace(cp.Subject)
	cp.TenantID = strings.TrimSpace(cp.TenantID)
	cp.AppScope = strings.TrimSpace(cp.AppScope)
	if cp.Visibility == "" {
		cp.Visibility = spi.VisibilityDefault
	}
	if len(cp.Roles) > 0 {
		dedup := make([]spi.Role, 0, len(cp.Roles))
		for _, r := range cp.Roles {
			trimmed := spi.Role(strings.TrimSpace(string(r)))
			if trimmed != "" && !slices.Contains(dedup, trimmed) {
				dedup = append(dedup, trimmed)
			}
		}
		cp.Roles = dedup
	}
	if len(cp.Scopes) > 0 {
		dedup := make([]string, 0, len(cp.Scopes))
		for _, s := range cp.Scopes {
			trimmed := strings.TrimSpace(s)
			if trimmed != "" && !slices.Contains(dedup, trimmed) {
				dedup = append(dedup, trimmed)
			}
		}
		cp.Scopes = dedup
	}
	return cp
}

// ValidatePrincipal enforces Fail-Closed identity invariants on p.
func ValidatePrincipal(p spi.Principal) error {
	if strings.TrimSpace(p.Subject) == "" {
		return fmt.Errorf("%w: subject is required", ErrInvalidPrincipal)
	}
	if strings.TrimSpace(p.TenantID) == "" {
		return fmt.Errorf("%w: tenant_id is required", ErrInvalidPrincipal)
	}
	if hasUnsafeIdentChar(p.Subject) || hasUnsafeIdentChar(p.TenantID) {
		return fmt.Errorf("%w: subject and tenant_id must not contain control characters or path separators", ErrInvalidPrincipal)
	}
	if !IsValidAuthType(p.AuthType) {
		return fmt.Errorf("%w: unsupported auth_type %q", ErrInvalidPrincipal, p.AuthType)
	}
	if !IsValidVisibility(p.Visibility) {
		return fmt.Errorf("%w: unsupported visibility %q", ErrInvalidPrincipal, p.Visibility)
	}
	for _, r := range p.Roles {
		if !IsValidRole(r) {
			return fmt.Errorf("%w: unknown role %q", ErrInvalidPrincipal, r)
		}
	}
	if p.AuthType != spi.AuthTypeSharedToken && len(p.Roles) == 0 {
		return fmt.Errorf("%w: at least one role is required", ErrInvalidPrincipal)
	}
	return nil
}

func hasUnsafeIdentChar(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '/' || c == '\\' {
			return true
		}
	}
	return strings.Contains(s, "..")
}

// AttachPrincipal validates, normalizes, and freezes p onto ctx.
func AttachPrincipal(ctx context.Context, p spi.Principal) (context.Context, error) {
	norm := NormalizePrincipal(p)
	if err := ValidatePrincipal(norm); err != nil {
		return nil, err
	}
	return spi.ContextWithPrincipal(ctx, norm), nil
}

// RequirePrincipal extracts and validates the Principal from ctx (Fail-Closed).
func RequirePrincipal(ctx context.Context) (spi.Principal, error) {
	p, ok := spi.PrincipalFromContext(ctx)
	if !ok {
		return spi.Principal{}, ErrMissingPrincipal
	}
	norm := NormalizePrincipal(p)
	if err := ValidatePrincipal(norm); err != nil {
		return spi.Principal{}, err
	}
	return norm, nil
}

// PropagateVisibility computes the monotonic child visibility from parent and
// requested visibility. VisibilityRestricted can NEVER be downgraded.
func PropagateVisibility(parentVis, reqVis spi.Visibility) spi.Visibility {
	if parentVis == spi.VisibilityRestricted || reqVis == spi.VisibilityRestricted {
		return spi.VisibilityRestricted
	}
	return spi.VisibilityDefault
}

// DeriveChildPrincipal creates an immutable derived Principal for child runs,
// subagents, or tool invocations while enforcing monotonic VisibilityRestricted
// propagation (VisibilityRestricted can NEVER be downgraded).
func DeriveChildPrincipal(parent spi.Principal, reqVisibility spi.Visibility) spi.Principal {
	child := NormalizePrincipal(parent)
	child.Visibility = PropagateVisibility(child.Visibility, reqVisibility)
	return child
}

// DeriveChildContext derives a child context carrying a monotonically propagated
// Principal. Fails closed if parentCtx lacks a valid Principal.
func DeriveChildContext(parentCtx context.Context, reqVisibility spi.Visibility) (context.Context, spi.Principal, error) {
	parent, err := RequirePrincipal(parentCtx)
	if err != nil {
		return nil, spi.Principal{}, err
	}
	child := DeriveChildPrincipal(parent, reqVisibility)
	return spi.ContextWithPrincipal(parentCtx, child), child, nil
}

// AGMemNamespace builds the canonical tenant- and owner-bound AGMem namespace
// prefix so memory records are strictly partitioned by TenantID and OwnerID.
func AGMemNamespace(p spi.Principal) (string, error) {
	norm := NormalizePrincipal(p)
	if err := ValidatePrincipal(norm); err != nil {
		return "", err
	}
	return "tenant/" + norm.TenantID + "/owner/" + norm.OwnerID(), nil
}

// ToRPCView produces a normalized read-only Principal view suitable for UDS RPC
// metadata frames delivered to isolated subagents without environment injection.
func ToRPCView(p spi.Principal) (spi.Principal, error) {
	norm := NormalizePrincipal(p)
	if err := ValidatePrincipal(norm); err != nil {
		return spi.Principal{}, err
	}
	return norm, nil
}

// SanitizeSubagentEnv strips credential, token, secret, cookie, and key variables
// from an environment slice so isolated subagents maintain a zero-credential
// os.Environ() surface.
func SanitizeSubagentEnv(env []string) []string {
	if len(env) == 0 {
		return nil
	}
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		keyUpper := strings.ToUpper(strings.TrimSpace(entry[:eq]))
		if isSensitiveEnvKey(keyUpper) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func isSensitiveEnvKey(keyUpper string) bool {
	sensitiveSubstrings := []string{
		"API_KEY",
		"APIKEY",
		"TOKEN",
		"SECRET",
		"PASSWORD",
		"PASSWD",
		"PRIVATE_KEY",
		"ACCESS_KEY",
		"CREDENTIAL",
		"COOKIE",
		"AUTHORIZATION",
		"AUTH_HEADER",
		"SIGNING_KEY",
		"CLIENT_SECRET",
		"AWS_SESSION",
		"DATABASE_URL",
		"REDIS_URL",
	}
	for _, sub := range sensitiveSubstrings {
		if strings.Contains(keyUpper, sub) {
			return true
		}
	}
	return false
}
