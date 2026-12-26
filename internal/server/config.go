package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/peter061112/gag/internal/buildinfo"
	"github.com/peter061112/gag/internal/cluster"
	"github.com/peter061112/gag/internal/uiembed"
	"github.com/peter061112/gag/pkg/assist"
	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/ha/idempotency"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/sandbox"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/sdk/httpapi"
)

const (
	DefaultListenAddr        = "127.0.0.1:8080"
	DefaultMetricsAddr       = "127.0.0.1:9091"
	DefaultDrainTimeout      = 25 * time.Second
	DefaultReadHeaderTimeout = 10 * time.Second
	DefaultMaxBodyBytes      = int64(4 << 20)  // 4 MiB
	DefaultMaxUploadBytes    = int64(32 << 20) // 32 MiB
	DefaultStreamTokenTTL    = 60 * time.Second
	DefaultCookieSessionTTL  = 24 * time.Hour
	DefaultSchemaVersion     = 3
	MaxOrderBatchSize        = 500
	MaxFeedbackCommentBytes  = 4096
)

// Sentinel errors returned by internal/server operations.
var (
	ErrInvalidConfig    = errors.New("server: invalid configuration")
	ErrAlreadyStarted   = errors.New("server: already started")
	ErrNotStarted       = errors.New("server: not started")
	ErrPeerUIDMismatch  = errors.New("server: unix peer uid mismatch")
	ErrOpenAPIDrift     = errors.New("server: openapi specification drift detected")
	ErrStoreUnavailable = errors.New("server: store unavailable")
)

// CommandAliases returns the first-class equivalent CLI command names for server mode.
func CommandAliases() []string {
	return []string{"serve", "server"}
}

// ServeFlags captures CLI flags shared identically by `gag serve` and its alias `gag server`.
type ServeFlags struct {
	Listen                  string
	MetricsAddr             string
	DrainTimeout            time.Duration
	MountPrefix             string
	DataDir                 string
	MaxBodyBytes            int64
	EnablePasswordTestLogin bool
	EnableGRPC              bool
}

// ParseServeFlags parses command-line flags identically for both `gag serve` and `gag server`.
func ParseServeFlags(cmdName string, args []string, errOut io.Writer) (ServeFlags, error) {
	name := strings.TrimSpace(cmdName)
	if name == "" {
		name = "serve"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	if errOut != nil {
		fs.SetOutput(errOut)
	}

	var f ServeFlags
	fs.StringVar(&f.Listen, "listen", DefaultListenAddr, "business HTTP/UDS listen address (host:port or unix:///path/to.sock)")
	fs.StringVar(&f.MetricsAddr, "metrics-addr", DefaultMetricsAddr, "dedicated metrics HTTP listen address (empty to disable)")
	fs.DurationVar(&f.DrainTimeout, "drain-timeout", DefaultDrainTimeout, "graceful shutdown drain timeout")
	fs.StringVar(&f.MountPrefix, "mount-prefix", "", "optional URL path prefix for embedded Web UI static assets")
	fs.StringVar(&f.DataDir, "data-dir", "", "optional data directory for durable runtime and ask_user state")
	fs.Int64Var(&f.MaxBodyBytes, "max-body-bytes", DefaultMaxBodyBytes, "hard request body limit in bytes")
	fs.BoolVar(&f.EnablePasswordTestLogin, "enable-password-test-login", false, "enable non-prod password test login endpoint (fail-closed false by default)")
	fs.BoolVar(&f.EnableGRPC, "enable-grpc", false, "enable optional gRPC-compatible session control adapter")

	if err := fs.Parse(args); err != nil {
		return ServeFlags{}, err
	}
	if fs.NArg() > 0 {
		return ServeFlags{}, fmt.Errorf("%w: unexpected arguments: %s", ErrInvalidConfig, strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(f.Listen) == "" {
		return ServeFlags{}, fmt.Errorf("%w: --listen must not be empty", ErrInvalidConfig)
	}
	if f.DrainTimeout <= 0 {
		return ServeFlags{}, fmt.Errorf("%w: --drain-timeout must be positive", ErrInvalidConfig)
	}
	if f.MaxBodyBytes <= 0 {
		return ServeFlags{}, fmt.Errorf("%w: --max-body-bytes must be positive", ErrInvalidConfig)
	}
	return f, nil
}

// TestLoginAccount defines a non-prod test account for TC-PW-LOGIN when EnablePasswordTestLogin is true.
type TestLoginAccount struct {
	Username  string
	Password  string
	Principal spi.Principal
}

// OIDCConfig configures ES384 JWKS JWT verification.
type OIDCConfig struct {
	Issuer          string
	Audience        string
	JWKSURL         string
	HTTPClient      *http.Client
	StaticKeys      map[string]*ecdsa.PublicKey
	ClockSkew       time.Duration
	CacheTTL        time.Duration
	RefreshCooldown time.Duration
	AllowLoopback   bool
	DefaultRoles    []spi.Role
}

// MTLSConfig configures client certificate authentication mapping.
type MTLSConfig struct {
	Enabled       bool
	ClientCAs     *x509.CertPool
	DefaultTenant string
	DefaultRoles  []spi.Role
	MapCert       func(cert *x509.Certificate) (spi.Principal, error)
}

// AuthConfig configures multi-mode authentication, RBAC, CSRF, Origin, and test-login policies.
type AuthConfig struct {
	// Authenticator optionally provides a custom request-to-Principal resolver.
	Authenticator func(r *http.Request) (spi.Principal, error)
	// StaticTokens maps bearer/PAT tokens to their authenticated Principals.
	StaticTokens map[string]spi.Principal
	// OIDC enables ES384 JWKS JWT verification.
	OIDC *OIDCConfig
	// MTLS enables client certificate CN/SAN identity mapping.
	MTLS *MTLSConfig
	// Authorizer optionally overrides the default fail-closed RBAC authorizer.
	Authorizer httpapi.Authorizer
	// AllowedOrigins specifies the explicit Origin allowlist for WebSocket CSWSH and Cookie CSRF guards.
	AllowedOrigins []string
	// RequireWSOrigin rejects WebSocket upgrades omitting Origin when true.
	RequireWSOrigin bool
	// ExpectedAppScope optionally restricts tokens to a specific AppScope.
	ExpectedAppScope string
	// EnablePasswordTestLogin controls POST /v1/auth/login (fail-closed false by default!).
	EnablePasswordTestLogin bool
	// TestLoginUsers registers non-prod test accounts usable ONLY when EnablePasswordTestLogin is true.
	TestLoginUsers map[string]TestLoginAccount
	// CookieSessionTTL configures interactive cookie session lifetime (default 24h).
	CookieSessionTTL time.Duration
	// CookieSecure sets the Secure attribute on issued session cookies.
	CookieSecure bool
	// AllowAnonymous allows fallback to DefaultPrincipal when no credentials are presented (dev/test only).
	AllowAnonymous bool
	// DefaultPrincipal supplies the fallback principal when AllowAnonymous is true.
	DefaultPrincipal *spi.Principal
	// MetricsAuth optionally guards the dedicated --metrics-addr /metrics endpoint.
	MetricsAuth func(r *http.Request) bool
}

// RateLimitConfig configures per-user QPS and active concurrent turn limits.
type RateLimitConfig struct {
	PerUserQPS                float64
	PerUserBurst              int
	MaxConcurrentTurnsPerUser int
}

// StoreHealthCheck returns (schemaVersion, storeOK) for structured /readyz probes.
type StoreHealthCheck func(ctx context.Context) (schemaVersion int, ok bool)

// Config configures the headless shared-engine gag control plane Server (FUN-120).
type Config struct {
	Listen            string
	MetricsAddr       string
	DrainTimeout      time.Duration
	ReadHeaderTimeout time.Duration
	MaxBodyBytes      int64
	MountPrefix       string
	DataDir           string
	BuildInfo         buildinfo.Info

	// StaticFS optionally injects the static Web UI filesystem (defaults to uiembed.Dist()).
	// Setting a Mock fs.FS allows full cache-header verification even under -tags noembedui.
	StaticFS        fs.FS
	DisableStaticUI bool

	// Shared engine and optional subsystems.
	Runtime            *gag.Runtime
	Store              spi.Store
	SchemaVersion      int
	StoreHealthCheck   StoreHealthCheck
	AskUserStore       AskUserStore
	MetricsRegistry    *telemetry.Registry
	StandardMetrics    *telemetry.StandardMetrics
	IdempotencyStore   idempotency.Store
	IdempotencyTTL     time.Duration
	SandboxManager     *sandbox.Manager
	WarmupManager      *kv.WarmupManager
	AssistHandler      *assist.Handler
	ClusterCoordinator *cluster.Coordinator
	MCPServer          *mcp.Server
	MCPClientManager   *mcp.ClientManager
	QuotaLedger        *quota.HierarchicalLedger
	AuditSink          audit.Sink
	Tracer             telemetry.Tracer

	// Security, rate limiting, stream tokens, UDS, and lifecycle hooks.
	Auth              AuthConfig
	RateLimit         RateLimitConfig
	StreamTokenTTL    time.Duration
	EnableGRPC        bool
	UDSExpectedUID    *uint32
	LeaseCleanupHooks []func(context.Context) error
	Clock             func() time.Time
}

func (c *Config) normalize() error {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = DefaultListenAddr
	}
	if c.DrainTimeout <= 0 {
		c.DrainTimeout = DefaultDrainTimeout
	}
	if c.ReadHeaderTimeout <= 0 {
		c.ReadHeaderTimeout = DefaultReadHeaderTimeout
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.StreamTokenTTL <= 0 {
		c.StreamTokenTTL = DefaultStreamTokenTTL
	}
	if c.Auth.CookieSessionTTL <= 0 {
		c.Auth.CookieSessionTTL = DefaultCookieSessionTTL
	}
	if c.IdempotencyTTL <= 0 {
		c.IdempotencyTTL = idempotency.DefaultTTL
	}
	if c.SchemaVersion <= 0 {
		c.SchemaVersion = DefaultSchemaVersion
	}
	if c.BuildInfo.Version == "" {
		c.BuildInfo = buildinfo.Current()
		c.BuildInfo.Variant = uiembed.Variant()
	}
	if c.Clock == nil {
		c.Clock = func() time.Time { return time.Now().UTC() }
	}
	if c.Tracer == nil {
		c.Tracer = telemetry.NoopTracer()
	}
	return nil
}

// IsUnixListenAddr reports whether listenAddr targets a Unix Domain Socket (unix:// or unix:).
func IsUnixListenAddr(listenAddr string) (string, bool) {
	trimmed := strings.TrimSpace(listenAddr)
	switch {
	case strings.HasPrefix(trimmed, "unix://"):
		return strings.TrimPrefix(trimmed, "unix://"), true
	case strings.HasPrefix(trimmed, "unix:"):
		return strings.TrimPrefix(trimmed, "unix:"), true
	default:
		return "", false
	}
}
