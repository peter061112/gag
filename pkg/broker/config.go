package broker

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// PlaneType enumerates the 4 declarative L7/L4 broker policy planes.
type PlaneType string

const (
	PlaneReadOnlyHTTP    PlaneType = "readonly_http"
	PlaneScopedJSONWrite PlaneType = "scoped_json_write"
	PlaneGitSmartHTTP    PlaneType = "git_smart_http"
	PlaneConnectTunnel   PlaneType = "connect_tunnel"
)

// Hard broker body and JSON nesting limits.
const (
	MaxScopedWriteBodyBytes int64 = 4 * 1024 * 1024  // 4 MiB hard cap for Plane 2
	MaxGitBodyBytes         int64 = 32 * 1024 * 1024 // 32 MiB hard cap for Plane 3
	DefaultMaxJSONDepth           = 32
	MaxAllowedJSONDepth           = 64
	defaultUpstreamTimeout        = 30 * time.Second
)

// DefaultDeniedCredentialPaths is the built-in Plane 1 denylist blocking
// credential issuance, STS token exchange, OAuth token minting, key export,
// and credential rotation paths even over read-only HTTP methods.
var DefaultDeniedCredentialPaths = []string{
	"/sts",
	"/assume-role",
	"/assumerole",
	"/oauth/token",
	"/oauth2/token",
	"/token/issue",
	"/tokens/issue",
	"/token/create",
	"/token/rotate",
	"/token/refresh",
	"/issue-token",
	"/credentials",
	"/credential",
	"/security-credentials",
	"/private-key",
	"/private_key",
	"/privatekey",
	"/export-key",
	"/rotate",
	"/keys/rotate",
	"/secret/rotate",
	"/api-keys",
	"/apikeys",
	"/access-keys",
	"/accesskeys",
	"/auth/token",
	"/session/token",
}

// DefaultActionParamNames lists query parameter keys inspected for Plane 1
// RPC Action allowlist enforcement.
var DefaultActionParamNames = []string{"Action", "action", "op", "operation"}

// DefaultBodyTargetFields lists JSON object fields inspected for Plane 2
// target-prefix authorization when BodyTargetFields is left empty.
var DefaultBodyTargetFields = []string{"target", "space_id", "wiki_space", "path", "dir", "namespace"}

// RouteRule defines one declarative broker policy rule.
type RouteRule struct {
	Name        string            `json:"name"`
	Plane       PlaneType         `json:"plane"`
	MatchHost   string            `json:"match_host,omitempty"`
	PathPrefix  string            `json:"path_prefix,omitempty"`
	StripPrefix bool              `json:"strip_prefix,omitempty"`
	UpstreamURL string            `json:"upstream_url,omitempty"`
	AuthHeaders map[string]string `json:"auth_headers,omitempty"`
	Signer      CloudSigner       `json:"-"`

	// Plane 1: ReadOnly HTTP/API options.
	ExtraDeniedPaths   []string `json:"extra_denied_paths,omitempty"`
	AllowedQueryParams []string `json:"allowed_query_params,omitempty"`
	ActionParamNames   []string `json:"action_param_names,omitempty"`
	AllowedActions     []string `json:"allowed_actions,omitempty"`
	RequireActionParam bool     `json:"require_action_param,omitempty"`

	// Plane 2: Scoped JSON Body Write options.
	AllowedMethods            []string `json:"allowed_methods,omitempty"`
	MaxBodyBytes              int64    `json:"max_body_bytes,omitempty"`
	MaxJSONDepth              int      `json:"max_json_depth,omitempty"`
	AllowedPathPrefixes       []string `json:"allowed_path_prefixes,omitempty"`
	BodyTargetFields          []string `json:"body_target_fields,omitempty"`
	AllowedBodyTargetPrefixes []string `json:"allowed_body_target_prefixes,omitempty"`

	// Plane 3: Single-Repo Git Smart-HTTP options.
	AllowedRepoPath  string   `json:"allowed_repo_path,omitempty"`
	AllowReceivePack bool     `json:"allow_receive_pack,omitempty"`
	AllowedPushRefs  []string `json:"allowed_push_refs,omitempty"`
	AllowRefDeletion bool     `json:"allow_ref_deletion,omitempty"`

	// Plane 4: Restricted HTTP CONNECT allowlist (alternative to Config.AllowedConnectHosts).
	AllowedConnectHosts []string `json:"allowed_connect_hosts,omitempty"`
}

// Config configures a gag-ro-broker instance.
type Config struct {
	Routes              []RouteRule
	AllowedConnectHosts []string
	NetGuardPolicy      netguard.Policy
	UpstreamTimeout     time.Duration
	AuditSink           audit.Sink
	Redactor            *redactor.Redactor
	Metrics             *telemetry.StandardMetrics
}

// Valid reports whether p is one of the 4 canonical broker planes.
func (p PlaneType) Valid() bool {
	switch p {
	case PlaneReadOnlyHTTP, PlaneScopedJSONWrite, PlaneGitSmartHTTP, PlaneConnectTunnel:
		return true
	default:
		return false
	}
}

// ValidateConfig performs strict Fail-Closed validation on cfg, rejecting
// unknown plane types, unsafe bounds, overridable DELETE bans, invalid repo paths,
// duplicate route keys, and any CONNECT allowlist host overlapping Planes 1-3.
func ValidateConfig(cfg Config) error {
	if len(cfg.Routes) == 0 && len(cfg.AllowedConnectHosts) == 0 {
		return fmt.Errorf("%w: at least one route or connect allowlist host is required", ErrInvalidConfig)
	}

	seenNames := make(map[string]struct{}, len(cfg.Routes))
	seenRouteKeys := make(map[string]string, len(cfg.Routes))
	managedL7Hosts := make(map[string]struct{})
	connectHosts := make([]string, 0, len(cfg.AllowedConnectHosts))
	connectHosts = append(connectHosts, cfg.AllowedConnectHosts...)

	for i, r := range cfg.Routes {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return fmt.Errorf("%w: route[%d] name is required", ErrInvalidConfig, i)
		}
		if _, dup := seenNames[name]; dup {
			return fmt.Errorf("%w: duplicate route name %q", ErrConfigConflict, name)
		}
		seenNames[name] = struct{}{}

		if !r.Plane.Valid() {
			return fmt.Errorf("%w: route %q has unknown plane %q", ErrInvalidConfig, name, r.Plane)
		}

		if r.Plane == PlaneConnectTunnel {
			if len(r.AllowedConnectHosts) == 0 {
				return fmt.Errorf("%w: connect_tunnel route %q requires non-empty allowed_connect_hosts", ErrInvalidConfig, name)
			}
			connectHosts = append(connectHosts, r.AllowedConnectHosts...)
			continue
		}

		upstream, err := parseAndValidateUpstreamURL(r.UpstreamURL)
		if err != nil {
			return fmt.Errorf("%w: route %q: %v", ErrInvalidConfig, name, err)
		}

		prefix, err := normalizePathPrefix(r.PathPrefix)
		if err != nil {
			return fmt.Errorf("%w: route %q: %v", ErrInvalidConfig, name, err)
		}

		normMatchHost := ""
		if strings.TrimSpace(r.MatchHost) != "" {
			nh, err := validateHostMatch(r.MatchHost)
			if err != nil {
				return fmt.Errorf("%w: route %q match_host: %v", ErrInvalidConfig, name, err)
			}
			normMatchHost = nh
			managedL7Hosts[stripPortLower(nh)] = struct{}{}
		}
		managedL7Hosts[normalizeHostname(upstream.Hostname())] = struct{}{}

		routeKey := normMatchHost + "|" + prefix
		if prev, dup := seenRouteKeys[routeKey]; dup {
			return fmt.Errorf("%w: route %q conflicts with %q on key %q", ErrConfigConflict, name, prev, routeKey)
		}
		seenRouteKeys[routeKey] = name

		switch r.Plane {
		case PlaneReadOnlyHTTP:
			if err := validateReadOnlyRule(name, r); err != nil {
				return err
			}
		case PlaneScopedJSONWrite:
			if err := validateScopedWriteRule(name, r); err != nil {
				return err
			}
		case PlaneGitSmartHTTP:
			if err := validateGitRule(name, r); err != nil {
				return err
			}
		}
	}

	seenConnect := make(map[string]struct{}, len(connectHosts))
	for _, rawHost := range connectHosts {
		host, err := validateConnectHost(rawHost)
		if err != nil {
			return fmt.Errorf("%w: invalid connect host %q: %v", ErrInvalidConfig, rawHost, err)
		}
		if _, managed := managedL7Hosts[host]; managed {
			return fmt.Errorf("%w: connect host %q is already managed by an L7 plane (anti-bypass guard)", ErrConfigConflict, host)
		}
		if _, dup := seenConnect[host]; dup {
			return fmt.Errorf("%w: duplicate connect host %q", ErrConfigConflict, host)
		}
		seenConnect[host] = struct{}{}
	}

	return nil
}

func parseAndValidateUpstreamURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("upstream_url is required")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return nil, fmt.Errorf("upstream_url contains control character")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("malformed upstream_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported upstream scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("upstream_url missing host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("upstream_url must not embed userinfo credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("upstream_url must not include query or fragment")
	}
	return u, nil
}

func normalizePathPrefix(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/", nil
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("path_prefix %q must start with '/'", raw)
	}
	if hasPathTraversal(trimmed) {
		return "", fmt.Errorf("path_prefix %q must not contain traversal or double slashes", raw)
	}
	if len(trimmed) > 1 {
		trimmed = strings.TrimRight(trimmed, "/")
	}
	return trimmed, nil
}

func validateHostMatch(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty host")
	}
	if strings.ContainsAny(trimmed, "/*? \t\r\n") {
		return "", fmt.Errorf("host %q contains illegal characters", raw)
	}
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		if host == "" || port == "" {
			return "", fmt.Errorf("invalid host:port %q", raw)
		}
		return net.JoinHostPort(normalizeHostname(host), port), nil
	}
	return normalizeHostname(trimmed), nil
}

func validateConnectHost(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty host")
	}
	if strings.Contains(trimmed, "://") || strings.ContainsAny(trimmed, "/*?@ \t\r\n:") {
		return "", fmt.Errorf("must be a bare hostname without scheme, port, wildcard, or path")
	}
	norm := normalizeHostname(trimmed)
	if norm == "" {
		return "", fmt.Errorf("empty normalized host")
	}
	return norm, nil
}

func validateReadOnlyRule(name string, r RouteRule) error {
	for _, p := range r.ExtraDeniedPaths {
		if strings.TrimSpace(p) == "" {
			return fmt.Errorf("%w: route %q has empty extra_denied_paths entry", ErrInvalidConfig, name)
		}
	}
	for _, act := range r.AllowedActions {
		if strings.TrimSpace(act) == "" {
			return fmt.Errorf("%w: route %q has empty allowed_actions entry", ErrInvalidConfig, name)
		}
	}
	return nil
}

func validateScopedWriteRule(name string, r RouteRule) error {
	for _, m := range r.AllowedMethods {
		upper := strings.ToUpper(strings.TrimSpace(m))
		if upper == http.MethodDelete {
			return fmt.Errorf("%w: route %q cannot allow DELETE on scoped_json_write plane (hard banned)", ErrInvalidConfig, name)
		}
		switch upper {
		case http.MethodPost, http.MethodPut, http.MethodPatch:
		default:
			return fmt.Errorf("%w: route %q unsupported scoped_json_write method %q", ErrInvalidConfig, name, m)
		}
	}
	if r.MaxBodyBytes < 0 || r.MaxBodyBytes > MaxScopedWriteBodyBytes {
		return fmt.Errorf("%w: route %q max_body_bytes %d exceeds hard 4 MiB cap", ErrInvalidConfig, name, r.MaxBodyBytes)
	}
	if r.MaxJSONDepth < 0 || r.MaxJSONDepth > MaxAllowedJSONDepth {
		return fmt.Errorf("%w: route %q max_json_depth %d out of range [1..%d]", ErrInvalidConfig, name, r.MaxJSONDepth, MaxAllowedJSONDepth)
	}
	if len(r.AllowedPathPrefixes) == 0 {
		return fmt.Errorf("%w: route %q requires non-empty allowed_path_prefixes", ErrInvalidConfig, name)
	}
	for _, p := range r.AllowedPathPrefixes {
		if _, err := normalizePathPrefix(p); err != nil {
			return fmt.Errorf("%w: route %q allowed_path_prefixes: %v", ErrInvalidConfig, name, err)
		}
	}
	if len(r.AllowedBodyTargetPrefixes) == 0 {
		return fmt.Errorf("%w: route %q requires non-empty allowed_body_target_prefixes", ErrInvalidConfig, name)
	}
	for _, p := range r.AllowedBodyTargetPrefixes {
		t := strings.TrimSpace(p)
		if t == "" || hasPathTraversal(t) {
			return fmt.Errorf("%w: route %q invalid allowed_body_target_prefixes entry %q", ErrInvalidConfig, name, p)
		}
	}
	return nil
}

func validateGitRule(name string, r RouteRule) error {
	repo := strings.TrimSpace(r.AllowedRepoPath)
	if repo == "" || !strings.HasPrefix(repo, "/") || repo == "/" {
		return fmt.Errorf("%w: route %q allowed_repo_path %q must be a single canonical repo path", ErrInvalidConfig, name, r.AllowedRepoPath)
	}
	if strings.ContainsAny(repo, "*?#\\ \t\r\n") || hasPathTraversal(repo) {
		return fmt.Errorf("%w: route %q allowed_repo_path %q contains illegal characters or traversal", ErrInvalidConfig, name, r.AllowedRepoPath)
	}
	if r.MaxBodyBytes < 0 || r.MaxBodyBytes > MaxGitBodyBytes {
		return fmt.Errorf("%w: route %q max_body_bytes %d exceeds hard 32 MiB cap", ErrInvalidConfig, name, r.MaxBodyBytes)
	}
	if r.AllowReceivePack && len(r.AllowedPushRefs) == 0 {
		return fmt.Errorf("%w: route %q enables allow_receive_pack without allowed_push_refs", ErrInvalidConfig, name)
	}
	for _, ref := range r.AllowedPushRefs {
		trimmed := strings.TrimSpace(ref)
		if trimmed == "" || !strings.HasPrefix(trimmed, "refs/") || strings.Contains(trimmed, "..") {
			return fmt.Errorf("%w: route %q invalid allowed_push_refs pattern %q", ErrInvalidConfig, name, ref)
		}
	}
	return nil
}

func normalizeHostname(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func stripPortLower(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return normalizeHostname(h)
	}
	return normalizeHostname(hostport)
}

func hasPathTraversal(p string) bool {
	if strings.Contains(p, "..") || strings.Contains(p, "//") || strings.Contains(p, "\\") || strings.ContainsRune(p, 0) {
		return true
	}
	lower := strings.ToLower(p)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return true
	}
	return false
}
