package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/telemetry"
)

const (
	defaultOAuthHTTPTimeout = 10 * time.Second
	oauthExpirySkew         = 15 * time.Second
	maxOAuthBodyBytes       = 1 << 20 // 1 MiB
)

// AuthConfig configures authentication and transport security for an MCP HTTP client connection.
type AuthConfig struct {
	Mode          string                                      `toml:"mode" json:"mode,omitempty"` // none|bearer|mtls|oauth2|headers
	BearerToken   string                                      `toml:"bearer_token" json:"-"`
	TokenProvider func(ctx context.Context) (string, error)   `toml:"-" json:"-"`
	Headers       map[string]string                           `toml:"headers" json:"headers,omitempty"`
	TLS           *TLSConfig                                  `toml:"tls" json:"tls,omitempty"`
	OAuth         *OAuthConfig                                `toml:"oauth" json:"oauth,omitempty"`
}

// TLSConfig configures optional mTLS client certificates and custom CA roots.
type TLSConfig struct {
	CertFile           string `toml:"cert_file" json:"cert_file,omitempty"`
	KeyFile            string `toml:"key_file" json:"key_file,omitempty"`
	CAFile             string `toml:"ca_file" json:"ca_file,omitempty"`
	CertPEM            []byte `toml:"-" json:"-"`
	KeyPEM             []byte `toml:"-" json:"-"`
	CAPEM              []byte `toml:"-" json:"-"`
	ServerName         string `toml:"server_name" json:"server_name,omitempty"`
	InsecureSkipVerify bool   `toml:"insecure_skip_verify" json:"insecure_skip_verify,omitempty"`
}

// OAuthAuthorizeRequest carries the RFC 8707 + PKCE S256 authorization URL and parameters
// delivered to the interactive or callback authorization handler.
type OAuthAuthorizeRequest struct {
	AuthorizationURL string
	State            string
	CodeChallenge    string
	Resource         string
	Scopes           []string
}

// OAuthConfig configures OAuth 2.1 (RFC 9728 + RFC 8414 + RFC 8707 + PKCE S256) for an MCP client.
type OAuthConfig struct {
	Resource       string                                                                `toml:"resource" json:"resource,omitempty"`
	ClientID       string                                                                `toml:"client_id" json:"client_id,omitempty"`
	ClientSecret   string                                                                `toml:"client_secret" json:"-"`
	Scopes         []string                                                              `toml:"scopes" json:"scopes,omitempty"`
	RedirectURI    string                                                                `toml:"redirect_uri" json:"redirect_uri,omitempty"`
	TokenStorePath string                                                                `toml:"token_store_path" json:"token_store_path,omitempty"`
	TokenStore     TokenStore                                                            `toml:"-" json:"-"`
	AuthorizeFunc  func(ctx context.Context, req OAuthAuthorizeRequest) (string, string, error) `toml:"-" json:"-"`
	Now            func() time.Time                                                      `toml:"-" json:"-"`
}

// OAuthToken represents a persisted OAuth 2.1 access/refresh token bound to an RFC 8707 resource.
type OAuthToken struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	Scope        string    `json:"scope,omitempty"`
	Resource     string    `json:"resource,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
}

// IsExpired reports whether the token has expired relative to now (with skew margin).
func (t OAuthToken) IsExpired(now time.Time) bool {
	if t.ExpiresAt.IsZero() {
		return false
	}
	return !now.Add(oauthExpirySkew).Before(t.ExpiresAt)
}

// TokenStore persists OAuth 2.1 tokens keyed by MCP server identifier.
type TokenStore interface {
	Load(serverKey string) (OAuthToken, bool, error)
	Save(serverKey string, tok OAuthToken) error
	Delete(serverKey string) error
}

// MemoryTokenStore is an in-memory TokenStore for ephemeral sessions and tests.
type MemoryTokenStore struct {
	mu     sync.RWMutex
	tokens map[string]OAuthToken
}

// NewMemoryTokenStore constructs an empty MemoryTokenStore.
func NewMemoryTokenStore() *MemoryTokenStore {
	return &MemoryTokenStore{tokens: make(map[string]OAuthToken)}
}

func (s *MemoryTokenStore) Load(serverKey string) (OAuthToken, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tok, ok := s.tokens[serverKey]
	return tok, ok, nil
}

func (s *MemoryTokenStore) Save(serverKey string, tok OAuthToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[serverKey] = tok
	return nil
}

func (s *MemoryTokenStore) Delete(serverKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, serverKey)
	return nil
}

// FileTokenStore stores OAuth 2.1 tokens atomically on disk with strict 0700 directory
// and 0600 file permissions.
type FileTokenStore struct {
	mu   sync.Mutex
	path string
}

// NewFileTokenStore creates a FileTokenStore backed by path.
func NewFileTokenStore(path string) (*FileTokenStore, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("mcp: token store path is required")
	}
	return &FileTokenStore{path: trimmed}, nil
}

func (s *FileTokenStore) readMapLocked() (map[string]OAuthToken, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return make(map[string]OAuthToken), nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return make(map[string]OAuthToken), nil
	}
	out := make(map[string]OAuthToken)
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("mcp: decode token store: %w", err)
	}
	return out, nil
}

func (s *FileTokenStore) writeMapLocked(m map[string]OAuthToken) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mcp: create token store dir: %w", err)
	}
	_ = os.Chmod(dir, 0o700)

	encoded, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("mcp: marshal token store: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".mcp-tokens-*.tmp")
	if err != nil {
		return fmt.Errorf("mcp: create temp token file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("mcp: chmod 0600 token file: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		return fmt.Errorf("mcp: write token file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("mcp: fsync token file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("mcp: close token file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("mcp: atomic rename token file: %w", err)
	}
	cleanup = false
	return nil
}

func (s *FileTokenStore) Load(serverKey string) (OAuthToken, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.readMapLocked()
	if err != nil {
		return OAuthToken{}, false, err
	}
	tok, ok := m[serverKey]
	return tok, ok, nil
}

func (s *FileTokenStore) Save(serverKey string, tok OAuthToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.readMapLocked()
	if err != nil {
		return err
	}
	m[serverKey] = tok
	return s.writeMapLocked(m)
}

func (s *FileTokenStore) Delete(serverKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.readMapLocked()
	if err != nil {
		return err
	}
	delete(m, serverKey)
	return s.writeMapLocked(m)
}

// BuildNetguardPolicy builds a fail-closed netguard.Policy for an MCP client server,
// blocking loopback, RFC 1918 private networks, CGNAT, IPv6 ULA, and cloud metadata IPs
// by default, while honoring explicit NetguardAllowlist exemptions (IPs, CIDRs, host:port, hosts).
func BuildNetguardPolicy(serverName string, allowlist []string, resolver netguard.HostResolver) netguard.Policy {
	p := netguard.Policy{
		Consumer: "mcp:" + SanitizeIdentifier(serverName),
		Resolver: resolver,
	}
	for _, entry := range allowlist {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(e); err == nil {
			p.AllowedCIDRs = append(p.AllowedCIDRs, prefix)
			continue
		}
		if addr, err := netip.ParseAddr(e); err == nil {
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			p.AllowedCIDRs = append(p.AllowedCIDRs, netip.PrefixFrom(addr.Unmap(), bits))
			continue
		}
		if host, portStr, err := net.SplitHostPort(e); err == nil {
			if port, perr := strconv.ParseUint(portStr, 10, 16); perr == nil && port > 0 {
				if isLoopbackHostName(host) {
					p.AllowedLoopbackPorts = append(p.AllowedLoopbackPorts, uint16(port))
					continue
				}
			}
			e = host
		}
		if strings.EqualFold(e, "localhost") {
			p.AllowLoopback = true
			continue
		}
		p.AllowedHosts = append(p.AllowedHosts, e)
	}
	return p
}

func isLoopbackHostName(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

// BuildTLSConfig constructs a *tls.Config from TLSConfig supporting mTLS client certificates and custom CA roots.
func BuildTLSConfig(cfg *TLSConfig) (*tls.Config, error) {
	if cfg == nil {
		return nil, nil
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         cfg.ServerName,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}

	if len(cfg.CertPEM) > 0 && len(cfg.KeyPEM) > 0 {
		cert, err := tls.X509KeyPair(cfg.CertPEM, cfg.KeyPEM)
		if err != nil {
			return nil, fmt.Errorf("mcp: load mTLS PEM keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	} else if cfg.CertFile != "" || cfg.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("mcp: load mTLS keypair files: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	if len(cfg.CAPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CAPEM) {
			return nil, errors.New("mcp: invalid CA PEM bundle")
		}
		tlsCfg.RootCAs = pool
	} else if cfg.CAFile != "" {
		pemBytes, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("mcp: read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("mcp: invalid CA PEM in %q", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

// OAuthClient implements OAuth 2.1 with RFC 9728 Protected Resource Metadata discovery,
// RFC 8414 Authorization Server discovery, RFC 8707 Resource Indicators, PKCE S256,
// automatic token refresh, and mandatory netguard SSRF enforcement on every outbound request.
type OAuthClient struct {
	serverKey  string
	resource   string
	cfg        OAuthConfig
	store      TokenStore
	httpClient *http.Client
	policy     netguard.Policy
	now        func() time.Time

	mu          sync.Mutex
	cachedAS    *oauthex.AuthServerMeta
	cachedPRM   *oauthex.ProtectedResourceMetadata
}

// NewOAuthClient constructs an OAuthClient enforcing policy on all metadata and token endpoints.
func NewOAuthClient(serverKey, serverURL string, cfg OAuthConfig, policy netguard.Policy, tlsCfg *tls.Config) (*OAuthClient, error) {
	resource := strings.TrimSpace(cfg.Resource)
	if resource == "" {
		resource = strings.TrimSpace(serverURL)
	}
	if resource == "" {
		return nil, errors.New("mcp: oauth resource URL is required")
	}
	store := cfg.TokenStore
	if store == nil {
		if cfg.TokenStorePath != "" {
			fs, err := NewFileTokenStore(cfg.TokenStorePath)
			if err != nil {
				return nil, err
			}
			store = fs
		} else {
			store = NewMemoryTokenStore()
		}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	httpClient := newNetguardHTTPClient(policy, tlsCfg, defaultOAuthHTTPTimeout)
	return &OAuthClient{
		serverKey:  serverKey,
		resource:   resource,
		cfg:        cfg,
		store:      store,
		httpClient: httpClient,
		policy:     policy,
		now:        nowFn,
	}, nil
}

// DiscoverProtectedResource fetches and validates RFC 9728 Protected Resource Metadata
// strictly through netguard, rejecting RFC 8707/9728 resource mismatches fail-closed.
func (c *OAuthClient) DiscoverProtectedResource(ctx context.Context, metadataURL string) (*oauthex.ProtectedResourceMetadata, error) {
	target := strings.TrimSpace(metadataURL)
	if target == "" {
		var err error
		target, err = buildProtectedResourceMetadataURL(c.resource)
		if err != nil {
			return nil, err
		}
	}
	if err := c.policy.ValidateURL(target); err != nil {
		return nil, err
	}

	var prm oauthex.ProtectedResourceMetadata
	if err := c.fetchJSON(ctx, target, &prm); err != nil {
		return nil, err
	}
	if prm.Resource == "" || !oauthex.MatchesResource([]string{prm.Resource}, c.resource) {
		return nil, fmt.Errorf("%w: metadata resource %q does not match expected %q", ErrOAuthResourceMismatch, prm.Resource, c.resource)
	}
	if len(prm.AuthorizationServers) == 0 {
		return nil, fmt.Errorf("%w: protected resource metadata missing authorization_servers", ErrOAuthUnauthorized)
	}
	for _, asURL := range prm.AuthorizationServers {
		if err := c.policy.ValidateURL(asURL); err != nil {
			return nil, err
		}
	}
	c.mu.Lock()
	c.cachedPRM = &prm
	c.mu.Unlock()
	return &prm, nil
}

// DiscoverAuthServer fetches RFC 8414 Authorization Server Metadata strictly through netguard.
func (c *OAuthClient) DiscoverAuthServer(ctx context.Context, issuerURL string) (*oauthex.AuthServerMeta, error) {
	if err := c.policy.ValidateURL(issuerURL); err != nil {
		return nil, err
	}
	metaURL, err := buildAuthServerMetadataURL(issuerURL)
	if err != nil {
		return nil, err
	}
	if err := c.policy.ValidateURL(metaURL); err != nil {
		return nil, err
	}

	var meta oauthex.AuthServerMeta
	if err := c.fetchJSON(ctx, metaURL, &meta); err != nil {
		return nil, err
	}
	if meta.TokenEndpoint == "" {
		return nil, fmt.Errorf("%w: authorization server metadata missing token_endpoint", ErrOAuthUnauthorized)
	}
	if err := c.policy.ValidateURL(meta.TokenEndpoint); err != nil {
		return nil, err
	}
	if meta.AuthorizationEndpoint != "" {
		if err := c.policy.ValidateURL(meta.AuthorizationEndpoint); err != nil {
			return nil, err
		}
	}
	c.mu.Lock()
	c.cachedAS = &meta
	c.mu.Unlock()
	return &meta, nil
}

// AccessToken returns a valid, RFC 8707 audience-checked access token, refreshing an expired
// token automatically or triggering the PKCE S256 authorization flow if needed.
func (c *OAuthClient) AccessToken(ctx context.Context, wwwAuthenticate []string) (string, error) {
	c.mu.Lock()
	tok, hasTok, err := c.store.Load(c.serverKey)
	c.mu.Unlock()
	if err != nil {
		return "", err
	}

	if hasTok && tok.AccessToken != "" {
		// Fail closed if stored token is bound to a different RFC 8707 resource!
		if tok.Resource != "" && !oauthex.MatchesResource([]string{tok.Resource}, c.resource) {
			return "", fmt.Errorf("%w: stored token resource %q != expected %q", ErrOAuthResourceMismatch, tok.Resource, c.resource)
		}
		if !tok.IsExpired(c.now()) {
			return tok.AccessToken, nil
		}
		// Expired: try refresh token first.
		if tok.RefreshToken != "" {
			refreshed, rErr := c.refreshToken(ctx, tok.RefreshToken, wwwAuthenticate)
			if rErr != nil {
				return "", rErr
			}
			return refreshed.AccessToken, nil
		}
		// Expired and no refresh token; if no interactive AuthorizeFunc, return 401.
		if c.cfg.AuthorizeFunc == nil {
			return "", fmt.Errorf("%w: access token expired and no refresh token available", ErrOAuthUnauthorized)
		}
	}

	if len(wwwAuthenticate) == 0 && !hasTok && c.cfg.AuthorizeFunc == nil {
		return "", nil
	}
	acquired, err := c.AcquireTokenPKCE(ctx, wwwAuthenticate)
	if err != nil {
		return "", err
	}
	return acquired.AccessToken, nil
}

// AcquireTokenPKCE performs full OAuth 2.1 discovery (RFC 9728 + RFC 8414) + PKCE S256
// authorization code exchange with RFC 8707 resource binding and 0600 token persistence.
func (c *OAuthClient) AcquireTokenPKCE(ctx context.Context, wwwAuthenticate []string) (OAuthToken, error) {
	asMeta, prm, err := c.resolveAuthMetadata(ctx, wwwAuthenticate)
	if err != nil {
		return OAuthToken{}, err
	}
	if c.cfg.AuthorizeFunc == nil {
		return OAuthToken{}, fmt.Errorf("%w: interactive OAuth AuthorizeFunc not configured", ErrOAuthUnauthorized)
	}
	if asMeta.AuthorizationEndpoint == "" {
		return OAuthToken{}, fmt.Errorf("%w: authorization_endpoint missing", ErrOAuthUnauthorized)
	}

	verifier, challenge, err := generatePKCES256()
	if err != nil {
		return OAuthToken{}, err
	}
	state, err := randomURLToken(24)
	if err != nil {
		return OAuthToken{}, err
	}

	scopes := c.cfg.Scopes
	if len(scopes) == 0 && prm != nil {
		scopes = prm.ScopesSupported
	}

	authURL, err := url.Parse(asMeta.AuthorizationEndpoint)
	if err != nil {
		return OAuthToken{}, err
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.effectiveClientID())
	if c.cfg.RedirectURI != "" {
		q.Set("redirect_uri", c.cfg.RedirectURI)
	}
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, " "))
	}
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("resource", c.resource) // RFC 8707
	authURL.RawQuery = q.Encode()

	code, returnedState, err := c.cfg.AuthorizeFunc(ctx, OAuthAuthorizeRequest{
		AuthorizationURL: authURL.String(),
		State:            state,
		CodeChallenge:    challenge,
		Resource:         c.resource,
		Scopes:           scopes,
	})
	if err != nil {
		return OAuthToken{}, fmt.Errorf("%w: authorize callback failed: %v", ErrOAuthUnauthorized, err)
	}
	if returnedState != state {
		return OAuthToken{}, fmt.Errorf("%w: oauth state mismatch", ErrOAuthUnauthorized)
	}
	if strings.TrimSpace(code) == "" {
		return OAuthToken{}, fmt.Errorf("%w: empty authorization code", ErrOAuthUnauthorized)
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {c.effectiveClientID()},
		"code_verifier": {verifier},
		"resource":      {c.resource}, // RFC 8707
	}
	if c.cfg.RedirectURI != "" {
		form.Set("redirect_uri", c.cfg.RedirectURI)
	}
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}

	tok, err := c.postTokenForm(ctx, asMeta.TokenEndpoint, form)
	if err != nil {
		return OAuthToken{}, err
	}
	if err := c.store.Save(c.serverKey, tok); err != nil {
		return OAuthToken{}, err
	}
	return tok, nil
}

func (c *OAuthClient) refreshToken(ctx context.Context, refreshToken string, wwwAuthenticate []string) (OAuthToken, error) {
	asMeta, _, err := c.resolveAuthMetadata(ctx, wwwAuthenticate)
	if err != nil {
		return OAuthToken{}, err
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {c.effectiveClientID()},
		"resource":      {c.resource}, // RFC 8707
	}
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}

	tok, err := c.postTokenForm(ctx, asMeta.TokenEndpoint, form)
	if err != nil {
		return OAuthToken{}, err
	}
	if tok.RefreshToken == "" {
		tok.RefreshToken = refreshToken
	}
	if err := c.store.Save(c.serverKey, tok); err != nil {
		return OAuthToken{}, err
	}
	return tok, nil
}

func (c *OAuthClient) resolveAuthMetadata(ctx context.Context, wwwAuthenticate []string) (*oauthex.AuthServerMeta, *oauthex.ProtectedResourceMetadata, error) {
	c.mu.Lock()
	cachedAS := c.cachedAS
	cachedPRM := c.cachedPRM
	c.mu.Unlock()
	if cachedAS != nil && cachedPRM != nil {
		return cachedAS, cachedPRM, nil
	}

	metaURL := extractResourceMetadataURL(wwwAuthenticate)
	prm, err := c.DiscoverProtectedResource(ctx, metaURL)
	if err != nil {
		return nil, nil, err
	}
	asMeta, err := c.DiscoverAuthServer(ctx, prm.AuthorizationServers[0])
	if err != nil {
		return nil, prm, err
	}
	return asMeta, prm, nil
}

func (c *OAuthClient) postTokenForm(ctx context.Context, tokenEndpoint string, form url.Values) (OAuthToken, error) {
	if err := c.policy.ValidateURL(tokenEndpoint); err != nil {
		return OAuthToken{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return OAuthToken{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return OAuthToken{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthBodyBytes))
	if err != nil {
		return OAuthToken{}, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden {
		return OAuthToken{}, fmt.Errorf("%w: token endpoint returned HTTP %d", ErrOAuthUnauthorized, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return OAuthToken{}, fmt.Errorf("mcp: token endpoint returned HTTP %d", resp.StatusCode)
	}

	var raw struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		Scope        string `json:"scope"`
		ExpiresIn    int64  `json:"expires_in"`
		Resource     string `json:"resource"`
		Audience     any    `json:"aud"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return OAuthToken{}, fmt.Errorf("mcp: decode token response: %w", err)
	}
	if raw.AccessToken == "" {
		return OAuthToken{}, fmt.Errorf("%w: empty access_token in token response", ErrOAuthUnauthorized)
	}

	// Enforce RFC 8707 audience / resource consistency when reported by the authorization server.
	if raw.Resource != "" && !oauthex.MatchesResource([]string{raw.Resource}, c.resource) {
		return OAuthToken{}, fmt.Errorf("%w: token resource %q != expected %q", ErrOAuthResourceMismatch, raw.Resource, c.resource)
	}
	if audClaims := extractAudienceClaims(raw.Audience); len(audClaims) > 0 && !oauthex.MatchesResource(audClaims, c.resource) {
		return OAuthToken{}, fmt.Errorf("%w: token audience %v != expected %q", ErrOAuthResourceMismatch, audClaims, c.resource)
	}

	tok := OAuthToken{
		AccessToken:  raw.AccessToken,
		RefreshToken: raw.RefreshToken,
		TokenType:    raw.TokenType,
		Scope:        raw.Scope,
		Resource:     c.resource,
	}
	if raw.ExpiresIn > 0 {
		tok.ExpiresAt = c.now().Add(time.Duration(raw.ExpiresIn) * time.Second)
	}
	return tok, nil
}

func (c *OAuthClient) fetchJSON(ctx context.Context, rawURL string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthBodyBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("mcp: metadata endpoint %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("mcp: decode metadata JSON: %w", err)
	}
	return nil
}

func (c *OAuthClient) effectiveClientID() string {
	if c.cfg.ClientID != "" {
		return c.cfg.ClientID
	}
	return "gag-mcp-client"
}

func extractAudienceClaims(v any) []string {
	switch aud := v.(type) {
	case string:
		if aud != "" {
			return []string{aud}
		}
	case []any:
		out := make([]string, 0, len(aud))
		for _, item := range aud {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func extractResourceMetadataURL(wwwAuthHeaders []string) string {
	if len(wwwAuthHeaders) == 0 {
		return ""
	}
	challenges, err := oauthex.ParseWWWAuthenticate(wwwAuthHeaders)
	if err != nil {
		return ""
	}
	for _, ch := range challenges {
		if ch.Scheme == "bearer" && ch.Params != nil {
			if u := strings.TrimSpace(ch.Params["resource_metadata"]); u != "" {
				return u
			}
		}
	}
	return ""
}

func buildProtectedResourceMetadataURL(resourceURL string) (string, error) {
	u, err := url.Parse(resourceURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("mcp: invalid resource URL %q", resourceURL)
	}
	base := &url.URL{Scheme: u.Scheme, Host: u.Host}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	if path != "" && path != "/" {
		base.Path = "/.well-known/oauth-protected-resource" + path
	} else {
		base.Path = "/.well-known/oauth-protected-resource"
	}
	return base.String(), nil
}

func buildAuthServerMetadataURL(issuerURL string) (string, error) {
	u, err := url.Parse(issuerURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("mcp: invalid issuer URL %q", issuerURL)
	}
	base := &url.URL{Scheme: u.Scheme, Host: u.Host}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	if path != "" && path != "/" {
		base.Path = "/.well-known/oauth-authorization-server" + path
	} else {
		base.Path = "/.well-known/oauth-authorization-server"
	}
	return base.String(), nil
}

func generatePKCES256() (verifier string, challenge string, err error) {
	verifier, err = randomURLToken(32)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func randomURLToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func newNetguardHTTPClient(policy netguard.Policy, tlsCfg *tls.Config, timeout time.Duration) *http.Client {
	tr := netguard.NewTransport(policy)
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	baseClient := netguard.NewHTTPClient(policy, timeout)
	// Replace inner transport with TLS-configured netguard transport while keeping
	// netguard URL validation and refusing cross-origin redirects (preventing 307/308
	// POST credential/secret replay to foreign hosts).
	return &http.Client{
		Timeout: timeout,
		Transport: &policyTransport{
			base:   tr,
			policy: policy,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 && via[0] != nil && via[0].URL != nil {
				if canonicalOrigin(req.URL) != canonicalOrigin(via[0].URL) {
					return &netguard.BlockedError{
						Host:     req.URL.Hostname(),
						Consumer: policy.Consumer,
						Reason:   netguard.ReasonHostNotAllowed,
						Detail: fmt.Sprintf("cross-origin redirect from %s to %s is forbidden",
							canonicalOrigin(via[0].URL), canonicalOrigin(req.URL)),
					}
				}
			}
			if baseClient.CheckRedirect != nil {
				return baseClient.CheckRedirect(req, via)
			}
			return nil
		},
	}
}

type policyTransport struct {
	base   *http.Transport
	policy netguard.Policy
}

func (p *policyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, &netguard.BlockedError{
			Consumer: p.policy.Consumer,
			Reason:   netguard.ReasonSchemeDenied,
			Detail:   "nil request or URL",
		}
	}
	if err := p.policy.ValidateURL(req.URL.String()); err != nil {
		return nil, err
	}
	return p.base.RoundTrip(req)
}

// canonicalOrigin returns the normalized "scheme://host:port" origin of u
// (explicitly including default ports 80/443), or "" if u lacks scheme/host.
func canonicalOrigin(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if scheme == "" || host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]:" + port
	}
	return scheme + "://" + host + ":" + port
}

// authAndTraceRoundTripper wraps a netguard-protected RoundTripper to attach custom headers,
// W3C traceparent/tracestate, static/dynamic Bearer tokens, and OAuth 2.1 authorization + 401 retry.
// Credentials and sensitive auth headers are strictly bound to expectedOrigin so they can NEVER
// leak to a different scheme/host/port.
type authAndTraceRoundTripper struct {
	base           http.RoundTripper
	expectedOrigin string
	headers        map[string]string
	authCfg        AuthConfig
	oauth          *OAuthClient
}

func (rt *authAndTraceRoundTripper) isExpectedOrigin(u *url.URL) bool {
	if rt.expectedOrigin == "" {
		return true
	}
	return canonicalOrigin(u) == rt.expectedOrigin
}

func (rt *authAndTraceRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	sameOrigin := rt.isExpectedOrigin(clone.URL)
	if sameOrigin {
		for k, v := range rt.headers {
			clone.Header.Set(k, v)
		}
		for k, v := range rt.authCfg.Headers {
			clone.Header.Set(k, v)
		}
	} else {
		// Defense-in-depth: strip any inherited Authorization or auth headers on cross-origin requests.
		clone.Header.Del("Authorization")
		for k := range rt.authCfg.Headers {
			clone.Header.Del(k)
		}
	}
	telemetry.InjectHTTP(req.Context(), clone.Header)

	if sameOrigin {
		if err := rt.attachAuth(req.Context(), clone, nil); err != nil {
			return nil, err
		}
	}

	// Buffer body bytes if OAuth retry might be needed on 401.
	var savedBody []byte
	if sameOrigin && rt.oauth != nil && clone.Body != nil && clone.GetBody == nil {
		var err error
		savedBody, err = io.ReadAll(clone.Body)
		_ = clone.Body.Close()
		if err != nil {
			return nil, err
		}
		clone.Body = io.NopCloser(bytes.NewReader(savedBody))
	}

	resp, err := rt.base.RoundTrip(clone)
	if err != nil {
		return nil, err
	}

	if sameOrigin && resp.StatusCode == http.StatusUnauthorized && rt.oauth != nil {
		wwwAuth := resp.Header.Values("WWW-Authenticate")
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		tok, tokErr := rt.oauth.AccessToken(req.Context(), wwwAuth)
		if tokErr != nil {
			return nil, tokErr
		}
		if tok == "" {
			return nil, ErrOAuthUnauthorized
		}

		retryReq := req.Clone(req.Context())
		for k, v := range rt.headers {
			retryReq.Header.Set(k, v)
		}
		for k, v := range rt.authCfg.Headers {
			retryReq.Header.Set(k, v)
		}
		telemetry.InjectHTTP(req.Context(), retryReq.Header)
		retryReq.Header.Set("Authorization", "Bearer "+tok)

		if savedBody != nil {
			retryReq.Body = io.NopCloser(bytes.NewReader(savedBody))
		} else if req.GetBody != nil {
			b, bErr := req.GetBody()
			if bErr != nil {
				return nil, bErr
			}
			retryReq.Body = b
		}
		return rt.base.RoundTrip(retryReq)
	}

	return resp, nil
}

func (rt *authAndTraceRoundTripper) attachAuth(ctx context.Context, req *http.Request, wwwAuth []string) error {
	if rt.oauth != nil {
		tok, err := rt.oauth.AccessToken(ctx, wwwAuth)
		if err != nil {
			return err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return nil
	}
	if rt.authCfg.TokenProvider != nil {
		tok, err := rt.authCfg.TokenProvider(ctx)
		if err != nil {
			return err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return nil
	}
	if rt.authCfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+rt.authCfg.BearerToken)
	}
	return nil
}

// BuildStreamableHTTPClient builds an *http.Client wired with netguard SSRF protection,
// optional mTLS, Bearer/OAuth 2.1 authentication, custom headers, and W3C Trace Context propagation.
// Note: Timeout is intentionally 0 so long-lived SSE streams are bounded by request context rather than client timeout.
func BuildStreamableHTTPClient(cfg ServerConfig) (*http.Client, *OAuthClient, error) {
	policy := BuildNetguardPolicy(cfg.Name, cfg.NetguardAllowlist, cfg.NetguardResolver)
	if cfg.Timeout > 0 {
		policy.DialTimeout = cfg.Timeout
	}
	if err := policy.ValidateURL(cfg.URL); err != nil {
		return nil, nil, err
	}

	tlsCfg, err := BuildTLSConfig(cfg.Auth.TLS)
	if err != nil {
		return nil, nil, err
	}

	var oauthClient *OAuthClient
	if cfg.Auth.OAuth != nil || strings.EqualFold(cfg.Auth.Mode, "oauth2") {
		ocfg := OAuthConfig{}
		if cfg.Auth.OAuth != nil {
			ocfg = *cfg.Auth.OAuth
		}
		oauthClient, err = NewOAuthClient(cfg.Name, cfg.URL, ocfg, policy, tlsCfg)
		if err != nil {
			return nil, nil, err
		}
	}

	baseClient := newNetguardHTTPClient(policy, tlsCfg, 0)
	headers := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		headers[k] = v
	}

	parsedTarget, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, nil, err
	}
	expectedOrigin := canonicalOrigin(parsedTarget)

	client := &http.Client{
		Timeout: 0, // SSE streams rely on per-request context cancellation/deadlines.
		Transport: &authAndTraceRoundTripper{
			base:           baseClient.Transport,
			expectedOrigin: expectedOrigin,
			headers:        headers,
			authCfg:        cfg.Auth,
			oauth:          oauthClient,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req == nil || req.URL == nil {
				return &netguard.BlockedError{
					Consumer: policy.Consumer,
					Reason:   netguard.ReasonSchemeDenied,
					Detail:   "redirect missing target URL",
				}
			}
			if baseClient.CheckRedirect != nil {
				if err := baseClient.CheckRedirect(req, via); err != nil {
					return err
				}
			}
			origin := expectedOrigin
			if origin == "" && len(via) > 0 && via[0] != nil {
				origin = canonicalOrigin(via[0].URL)
			}
			if origin != "" && canonicalOrigin(req.URL) != origin {
				return &netguard.BlockedError{
					Host:     req.URL.Hostname(),
					Consumer: policy.Consumer,
					Reason:   netguard.ReasonHostNotAllowed,
					Detail:   fmt.Sprintf("cross-origin redirect refused (%s -> %s)", origin, canonicalOrigin(req.URL)),
				}
			}
			return nil
		},
	}
	return client, oauthClient, nil
}
