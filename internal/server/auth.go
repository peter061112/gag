package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/spi"
)

const (
	sessionCookieName = "gag_session"
	csrfCookieName    = "gag_csrf"
)

var (
	errUnauthorized      = errors.New("unauthorized")
	errURLTokenForbidden = errors.New("url_token_forbidden")
)

// forbiddenURLTokenParams lists query parameters that must NEVER carry long-lived credentials.
var forbiddenURLTokenParams = []string{
	"token",
	"access_token",
	"api_key",
	"apikey",
	"bearer",
	"jwt",
	"authorization",
}

type cookieSession struct {
	ID        string
	Principal spi.Principal
	CSRFToken string
	ExpiresAt time.Time
}

type streamTokenEntry struct {
	Token     string
	SessionID string
	Principal spi.Principal
	ExpiresAt time.Time
}

type issuedPATRecord struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	OwnerID   string        `json:"owner_id"`
	Scopes    []string      `json:"scopes"`
	CreatedAt time.Time     `json:"created_at"`
	Revoked   bool          `json:"revoked"`
	tokenHash string        `json:"-"`
	principal spi.Principal `json:"-"`
}

const defaultJWKSRefreshCooldown = 15 * time.Second

type oidcVerifier struct {
	cfg   OIDCConfig
	clock func() time.Time

	refreshMu          sync.Mutex
	mu                 sync.RWMutex
	keys               map[string]*ecdsa.PublicKey
	fetchedAt          time.Time
	lastRefreshAttempt time.Time
}

func newOIDCVerifier(cfg OIDCConfig, clock func() time.Time) *oidcVerifier {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 5 * time.Minute
	}
	if cfg.RefreshCooldown <= 0 {
		cfg.RefreshCooldown = defaultJWKSRefreshCooldown
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = netguard.NewHTTPClient(netguard.Policy{
			Consumer:      "oidc_jwks",
			AllowLoopback: cfg.AllowLoopback,
			MaxRedirects:  3,
		}, 5*time.Second)
	}
	keys := make(map[string]*ecdsa.PublicKey, len(cfg.StaticKeys))
	for kid, pub := range cfg.StaticKeys {
		if pub != nil {
			keys[kid] = pub
		}
	}
	return &oidcVerifier{
		cfg:   cfg,
		clock: clock,
		keys:  keys,
	}
}

func (v *oidcVerifier) Verify(token string) (spi.Principal, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return spi.Principal{}, errUnauthorized
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return spi.Principal{}, errUnauthorized
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return spi.Principal{}, errUnauthorized
	}
	// Strictly require ES384 (fail-closed against alg=none, HS256, RS256 confusion).
	if hdr.Alg != "ES384" {
		return spi.Principal{}, errUnauthorized
	}

	pub, err := v.resolveKey(hdr.Kid)
	if err != nil || pub == nil {
		return spi.Principal{}, errUnauthorized
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return spi.Principal{}, errUnauthorized
	}
	signingInput := parts[0] + "." + parts[1]
	digest := sha512.Sum384([]byte(signingInput))

	if !verifyES384Signature(pub, digest[:], sigBytes) {
		return spi.Principal{}, errUnauthorized
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return spi.Principal{}, errUnauthorized
	}
	var claims struct {
		Sub      string          `json:"sub"`
		Iss      string          `json:"iss"`
		Aud      json.RawMessage `json:"aud"`
		Exp      *int64          `json:"exp"`
		Nbf      *int64          `json:"nbf"`
		TenantID string          `json:"tenant_id"`
		Role     string          `json:"role"`
		Roles    []string        `json:"roles"`
		Scope    string          `json:"scope"`
		Scopes   []string        `json:"scopes"`
		AppScope string          `json:"app_scope"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return spi.Principal{}, errUnauthorized
	}

	now := v.clock().UTC()
	skew := v.cfg.ClockSkew
	if claims.Exp == nil || now.After(time.Unix(*claims.Exp, 0).Add(skew)) {
		return spi.Principal{}, errUnauthorized
	}
	if claims.Nbf != nil && now.Before(time.Unix(*claims.Nbf, 0).Add(-skew)) {
		return spi.Principal{}, errUnauthorized
	}
	if v.cfg.Issuer != "" && claims.Iss != v.cfg.Issuer {
		return spi.Principal{}, errUnauthorized
	}
	if v.cfg.Audience != "" && !jwtAudienceMatches(claims.Aud, v.cfg.Audience) {
		return spi.Principal{}, errUnauthorized
	}
	if strings.TrimSpace(claims.Sub) == "" {
		return spi.Principal{}, errUnauthorized
	}

	tenantID := strings.TrimSpace(claims.TenantID)
	if tenantID == "" {
		tenantID = "default"
	}
	var roles []spi.Role
	for _, r := range claims.Roles {
		if sr := spi.Role(strings.TrimSpace(r)); tenant.IsValidRole(sr) {
			roles = append(roles, sr)
		}
	}
	if sr := spi.Role(strings.TrimSpace(claims.Role)); len(roles) == 0 && tenant.IsValidRole(sr) {
		roles = append(roles, sr)
	}
	if len(roles) == 0 {
		if len(v.cfg.DefaultRoles) > 0 {
			roles = slices.Clone(v.cfg.DefaultRoles)
		} else {
			roles = []spi.Role{spi.RoleUser}
		}
	}

	scopes := slices.Clone(claims.Scopes)
	if len(scopes) == 0 && strings.TrimSpace(claims.Scope) != "" {
		scopes = strings.Fields(claims.Scope)
	}

	p := spi.Principal{
		Subject:  strings.TrimSpace(claims.Sub),
		TenantID: tenantID,
		Roles:    roles,
		Scopes:   scopes,
		AuthType: spi.AuthTypeOIDCJWT,
		AppScope: strings.TrimSpace(claims.AppScope),
	}
	p = tenant.NormalizePrincipal(p)
	if err := tenant.ValidatePrincipal(p); err != nil {
		return spi.Principal{}, errUnauthorized
	}
	return p, nil
}

func (v *oidcVerifier) lookupKeyLocked(kid string) (*ecdsa.PublicKey, bool) {
	if pub, ok := v.keys[kid]; ok {
		return pub, true
	}
	if kid == "" && len(v.keys) == 1 {
		for _, pub := range v.keys {
			return pub, true
		}
	}
	return nil, false
}

func (v *oidcVerifier) resolveKey(kid string) (*ecdsa.PublicKey, error) {
	now := v.clock()
	v.mu.RLock()
	if pub, ok := v.lookupKeyLocked(kid); ok {
		v.mu.RUnlock()
		return pub, nil
	}
	if v.cfg.JWKSURL == "" {
		v.mu.RUnlock()
		return nil, errUnauthorized
	}
	// Fast-path anti-amplification cooldown check against unknown-kid DoS floods.
	if !v.lastRefreshAttempt.IsZero() && now.Sub(v.lastRefreshAttempt) < v.cfg.RefreshCooldown {
		v.mu.RUnlock()
		return nil, errUnauthorized
	}
	v.mu.RUnlock()

	// Singleflight/mutex coalescing so concurrent unknown-kid bursts trigger at most 1 JWKS fetch.
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now = v.clock()
	v.mu.RLock()
	if pub, ok := v.lookupKeyLocked(kid); ok {
		v.mu.RUnlock()
		return pub, nil
	}
	inCooldown := !v.lastRefreshAttempt.IsZero() && now.Sub(v.lastRefreshAttempt) < v.cfg.RefreshCooldown
	v.mu.RUnlock()
	if inCooldown {
		return nil, errUnauthorized
	}

	v.mu.Lock()
	v.lastRefreshAttempt = now
	v.mu.Unlock()

	if err := v.refreshJWKS(); err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if pub, ok := v.lookupKeyLocked(kid); ok {
		return pub, nil
	}
	return nil, errUnauthorized
}

func (v *oidcVerifier) refreshJWKS() error {
	req, err := http.NewRequest(http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	parsed := make(map[string]*ecdsa.PublicKey)
	for _, k := range doc.Keys {
		if k.Kty != "EC" || k.Crv != "P-384" {
			continue
		}
		xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
		yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil {
			continue
		}
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !elliptic.P384().IsOnCurve(x, y) {
			continue
		}
		parsed[k.Kid] = &ecdsa.PublicKey{
			Curve: elliptic.P384(),
			X:     x,
			Y:     y,
		}
	}

	v.mu.Lock()
	for kid, pub := range v.cfg.StaticKeys {
		if pub != nil {
			parsed[kid] = pub
		}
	}
	v.keys = parsed
	v.fetchedAt = v.clock()
	v.mu.Unlock()
	return nil
}

func verifyES384Signature(pub *ecdsa.PublicKey, digest, sig []byte) bool {
	if pub == nil || pub.Curve != elliptic.P384() {
		return false
	}
	// RFC 7518 JWA ES384 uses fixed 96-byte R || S encoding (48 bytes each).
	if len(sig) == 96 {
		r := new(big.Int).SetBytes(sig[:48])
		s := new(big.Int).SetBytes(sig[48:])
		return ecdsa.Verify(pub, digest, r, s)
	}
	return ecdsa.VerifyASN1(pub, digest, sig)
}

func jwtAudienceMatches(raw json.RawMessage, want string) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return false
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == want
	}
	var multi []string
	if json.Unmarshal(raw, &multi) == nil {
		return slices.Contains(multi, want)
	}
	return false
}

// authManager orchestrates multi-mode authentication, cookie sessions + CSRF,
// PAT issuance (cookieOnly=true), read-only share tokens, and single-use stream tokens.
type authManager struct {
	cfg            AuthConfig
	clock          func() time.Time
	streamTokenTTL time.Duration
	oidc           *oidcVerifier

	mu           sync.RWMutex
	staticTokens map[string]spi.Principal
	cookies      map[string]*cookieSession
	streamTokens map[string]streamTokenEntry
	shareTokens  map[string]spi.Principal
	patsByID     map[string]*issuedPATRecord
	patsBySecret map[string]*issuedPATRecord
}

func newAuthManager(cfg AuthConfig, streamTokenTTL time.Duration, clock func() time.Time) *authManager {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	tokens := make(map[string]spi.Principal, len(cfg.StaticTokens))
	for tok, p := range cfg.StaticTokens {
		if strings.TrimSpace(tok) != "" {
			tokens[tok] = tenant.NormalizePrincipal(p)
		}
	}
	var ov *oidcVerifier
	if cfg.OIDC != nil {
		ov = newOIDCVerifier(*cfg.OIDC, clock)
	}
	return &authManager{
		cfg:            cfg,
		clock:          clock,
		streamTokenTTL: streamTokenTTL,
		oidc:           ov,
		staticTokens:   tokens,
		cookies:        make(map[string]*cookieSession),
		streamTokens:   make(map[string]streamTokenEntry),
		shareTokens:    make(map[string]spi.Principal),
		patsByID:       make(map[string]*issuedPATRecord),
		patsBySecret:   make(map[string]*issuedPATRecord),
	}
}

// SetBearerToken dynamically adds or rotates a static bearer token mapping.
func (a *authManager) SetBearerToken(tok string, p spi.Principal) {
	if strings.TrimSpace(tok) == "" {
		return
	}
	a.mu.Lock()
	a.staticTokens[tok] = tenant.NormalizePrincipal(p)
	a.mu.Unlock()
}

// RevokeBearerToken immediately revokes a static bearer token.
func (a *authManager) RevokeBearerToken(tok string) {
	a.mu.Lock()
	delete(a.staticTokens, tok)
	a.mu.Unlock()
}

// RegisterShareToken registers a read-only share token bound to a specific share ID.
func (a *authManager) RegisterShareToken(tok string, tenantID, shareID, sessionID string) {
	if tenantID == "" {
		tenantID = "default"
	}
	p := tenant.NormalizePrincipal(spi.Principal{
		Subject:  "share:" + shareID,
		TenantID: tenantID,
		Roles:    []spi.Role{spi.RoleSharedToken},
		Scopes:   []string{"session:read", "share:" + shareID, "session:" + sessionID},
		AuthType: spi.AuthTypeSharedToken,
	})
	a.mu.Lock()
	a.shareTokens[tok] = p
	a.mu.Unlock()
}

// RevokeShareToken removes a previously issued read-only share token.
func (a *authManager) RevokeShareToken(tok string) {
	a.mu.Lock()
	delete(a.shareTokens, tok)
	a.mu.Unlock()
}

// IssueStreamToken mints a short-lived, single-use stream token bound to (principal, sessionID).
func (a *authManager) IssueStreamToken(p spi.Principal, sessionID string) (string, time.Time) {
	tok := "st_" + randomSecureHex(24)
	exp := a.clock().UTC().Add(a.streamTokenTTL)
	entry := streamTokenEntry{
		Token:     tok,
		SessionID: sessionID,
		Principal: tenant.NormalizePrincipal(p),
		ExpiresAt: exp,
	}
	a.mu.Lock()
	a.purgeExpiredStreamTokensLocked()
	a.streamTokens[tok] = entry
	a.mu.Unlock()
	return tok, exp
}

// ConsumeStreamToken atomically consumes tok ONCE if valid, unexpired, and bound to sessionID.
func (a *authManager) ConsumeStreamToken(tok, sessionID string) (spi.Principal, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return spi.Principal{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.streamTokens[tok]
	if !ok {
		return spi.Principal{}, false
	}
	// Strictly single-use: delete immediately regardless of match/expiry.
	delete(a.streamTokens, tok)
	if a.clock().UTC().After(entry.ExpiresAt) {
		return spi.Principal{}, false
	}
	if entry.SessionID != sessionID {
		return spi.Principal{}, false
	}
	return entry.Principal.Clone(), true
}

func (a *authManager) purgeExpiredStreamTokensLocked() {
	now := a.clock().UTC()
	for k, e := range a.streamTokens {
		if now.After(e.ExpiresAt) {
			delete(a.streamTokens, k)
		}
	}
}

// hasForbiddenURLToken reports whether r carries a long-lived token/API key in URL query params.
func hasForbiddenURLToken(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	q := r.URL.Query()
	for _, k := range forbiddenURLTokenParams {
		if strings.TrimSpace(q.Get(k)) != "" {
			return true
		}
	}
	return false
}

// Authenticate resolves the request Principal fail-closed across all configured auth modes.
// For stream endpoints (allowStreamToken == true), `?stream_token=...` is atomically consumed once.
func (a *authManager) Authenticate(r *http.Request, allowStreamToken bool, streamSessionID string) (spi.Principal, error) {
	if hasForbiddenURLToken(r) {
		return spi.Principal{}, errURLTokenForbidden
	}

	// 1. Single-use stream-token on SSE/WS subscribe routes.
	if allowStreamToken {
		if st := strings.TrimSpace(r.URL.Query().Get("stream_token")); st != "" {
			p, ok := a.ConsumeStreamToken(st, streamSessionID)
			if !ok {
				return spi.Principal{}, errUnauthorized
			}
			return a.validateScope(p)
		}
	}

	// 2. Authorization: Bearer <token> (Static, PAT, ShareToken, or OIDC ES384 JWT).
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); authz != "" {
		scheme, val, ok := strings.Cut(authz, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(val) == "" {
			return spi.Principal{}, errUnauthorized
		}
		tok := strings.TrimSpace(val)

		a.mu.RLock()
		if p, found := a.staticTokens[tok]; found {
			a.mu.RUnlock()
			return a.validateScope(p)
		}
		if pat, found := a.patsBySecret[tok]; found && !pat.Revoked {
			p := pat.principal.Clone()
			a.mu.RUnlock()
			return a.validateScope(p)
		}
		if sp, found := a.shareTokens[tok]; found {
			a.mu.RUnlock()
			return a.validateScope(sp)
		}
		a.mu.RUnlock()

		if a.oidc != nil {
			p, err := a.oidc.Verify(tok)
			if err == nil {
				return a.validateScope(p)
			}
		}
		if a.cfg.Authenticator != nil {
			p, err := a.cfg.Authenticator(r)
			if err == nil {
				return a.validateScope(p)
			}
		}
		return spi.Principal{}, errUnauthorized
	}

	// 3. Interactive Cookie Session (gag_session).
	if ck, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(ck.Value) != "" {
		a.mu.RLock()
		sess, ok := a.cookies[ck.Value]
		a.mu.RUnlock()
		if !ok || a.clock().UTC().After(sess.ExpiresAt) {
			if ok {
				a.mu.Lock()
				delete(a.cookies, ck.Value)
				a.mu.Unlock()
			}
			return spi.Principal{}, errUnauthorized
		}
		return a.validateScope(sess.Principal)
	}

	// 4. mTLS client certificate CN/SAN identity mapping.
	if a.cfg.MTLS != nil && a.cfg.MTLS.Enabled && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		p, err := a.authenticateMTLS(r.TLS.PeerCertificates[0])
		if err != nil {
			return spi.Principal{}, errUnauthorized
		}
		return a.validateScope(p)
	}

	// 5. Custom Authenticator hook (e.g. trusted gateway headers or test hook).
	if a.cfg.Authenticator != nil {
		p, err := a.cfg.Authenticator(r)
		if err != nil {
			return spi.Principal{}, errUnauthorized
		}
		return a.validateScope(p)
	}

	// 6. Explicit dev/local anonymous fallback if configured.
	if a.cfg.AllowAnonymous && a.cfg.DefaultPrincipal != nil {
		return a.validateScope(*a.cfg.DefaultPrincipal)
	}

	return spi.Principal{}, errUnauthorized
}

func (a *authManager) validateScope(p spi.Principal) (spi.Principal, error) {
	norm := tenant.NormalizePrincipal(p)
	if err := tenant.ValidatePrincipal(norm); err != nil {
		return spi.Principal{}, errUnauthorized
	}
	if a.cfg.ExpectedAppScope != "" && norm.AppScope != a.cfg.ExpectedAppScope {
		return spi.Principal{}, tenant.ErrAppScopeMismatch
	}
	return norm, nil
}

func (a *authManager) authenticateMTLS(cert *x509.Certificate) (spi.Principal, error) {
	if cert == nil {
		return spi.Principal{}, errUnauthorized
	}
	if a.cfg.MTLS.ClientCAs != nil {
		if _, err := cert.Verify(x509.VerifyOptions{
			Roots:       a.cfg.MTLS.ClientCAs,
			CurrentTime: a.clock(),
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			return spi.Principal{}, err
		}
	}
	if a.cfg.MTLS.MapCert != nil {
		return a.cfg.MTLS.MapCert(cert)
	}
	subj := strings.TrimSpace(cert.Subject.CommonName)
	if subj == "" && len(cert.EmailAddresses) > 0 {
		subj = strings.TrimSpace(cert.EmailAddresses[0])
	}
	if subj == "" && len(cert.DNSNames) > 0 {
		subj = strings.TrimSpace(cert.DNSNames[0])
	}
	if subj == "" && len(cert.URIs) > 0 {
		subj = strings.TrimSpace(cert.URIs[0].String())
	}
	if subj == "" {
		return spi.Principal{}, errUnauthorized
	}
	tenantID := strings.TrimSpace(a.cfg.MTLS.DefaultTenant)
	if tenantID == "" {
		tenantID = "default"
	}
	roles := slices.Clone(a.cfg.MTLS.DefaultRoles)
	if len(roles) == 0 {
		roles = []spi.Role{spi.RoleUser}
	}
	return spi.Principal{
		Subject:  subj,
		TenantID: tenantID,
		Roles:    roles,
		AuthType: spi.AuthTypeMTLS,
	}, nil
}

// VerifyCookieCSRF checks X-CSRF-Token (constant-time) and optional Origin allowlist for Cookie sessions.
func (a *authManager) VerifyCookieCSRF(r *http.Request, p spi.Principal) error {
	if p.AuthType != spi.AuthTypeCookie || tenant.IsSafeHTTPMethod(r.Method) {
		return nil
	}
	ck, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(ck.Value) == "" {
		return tenant.ErrCSRFInvalid
	}
	a.mu.RLock()
	sess, ok := a.cookies[ck.Value]
	a.mu.RUnlock()
	if !ok || a.clock().UTC().After(sess.ExpiresAt) {
		return tenant.ErrCSRFInvalid
	}
	got := r.Header.Get(tenant.DefaultCSRFHeader)
	if !tenant.ConstantTimeTokenEqual(got, sess.CSRFToken) {
		return tenant.ErrCSRFInvalid
	}
	if len(a.cfg.AllowedOrigins) > 0 {
		if err := tenant.VerifyOrigin(r, a.cfg.AllowedOrigins); err != nil {
			return err
		}
	}
	return nil
}

// CreateCookieSession creates a new cookie session and bound CSRF token for p.
func (a *authManager) CreateCookieSession(p spi.Principal) *cookieSession {
	p = tenant.NormalizePrincipal(p)
	p.AuthType = spi.AuthTypeCookie
	sess := &cookieSession{
		ID:        "cs_" + randomSecureHex(24),
		Principal: p,
		CSRFToken: "csrf_" + randomSecureHex(16),
		ExpiresAt: a.clock().UTC().Add(a.cfg.CookieSessionTTL),
	}
	a.mu.Lock()
	a.cookies[sess.ID] = sess
	a.mu.Unlock()
	return sess
}

// RevokeCookieSession deletes a cookie session by ID.
func (a *authManager) RevokeCookieSession(id string) {
	a.mu.Lock()
	delete(a.cookies, id)
	a.mu.Unlock()
}

// AuthenticateTestPassword verifies credentials for TC-PW-LOGIN (only called when EnablePasswordTestLogin == true).
func (a *authManager) AuthenticateTestPassword(username, password string) (spi.Principal, bool) {
	acct, ok := a.cfg.TestLoginUsers[username]
	if !ok {
		return spi.Principal{}, false
	}
	if subtle.ConstantTimeCompare([]byte(password), []byte(acct.Password)) != 1 {
		return spi.Principal{}, false
	}
	p := acct.Principal.Clone()
	if p.Subject == "" {
		p.Subject = username
	}
	if p.TenantID == "" {
		p.TenantID = "default"
	}
	if len(p.Roles) == 0 {
		p.Roles = []spi.Role{spi.RoleUser}
	}
	p.AuthType = spi.AuthTypeCookie
	return tenant.NormalizePrincipal(p), true
}

// IssuePAT creates a personal access token scoped to p's owner with requested scopes,
// enforcing no privilege/scope escalation relative to the caller's scopes (H-4).
func (a *authManager) IssuePAT(p spi.Principal, name string, scopes []string) (issuedPATRecord, string, error) {
	var effective []string
	if len(scopes) == 0 {
		if len(p.Scopes) > 0 && !p.HasScope("*") {
			effective = slices.Clone(p.Scopes)
		} else {
			effective = []string{"session:read", "session:write"}
		}
	} else {
		effective = make([]string, 0, len(scopes))
		for _, raw := range scopes {
			reqScope := strings.TrimSpace(raw)
			if reqScope == "" {
				return issuedPATRecord{}, "", tenant.ErrInsufficientScope
			}
			// Never allow minting a wildcard "*" PAT unless caller explicitly holds "*".
			if reqScope == "*" && !p.HasScope("*") {
				return issuedPATRecord{}, "", tenant.ErrInsufficientScope
			}
			// When caller carries explicit scopes (and not "*"), every requested scope must be held.
			if len(p.Scopes) > 0 && !p.HasScope("*") && !p.HasScope(reqScope) {
				return issuedPATRecord{}, "", tenant.ErrInsufficientScope
			}
			effective = append(effective, reqScope)
		}
	}
	secret := "gpat_" + randomSecureHex(20)
	patPrincipal := tenant.NormalizePrincipal(spi.Principal{
		Subject:    p.Subject,
		TenantID:   p.TenantID,
		Roles:      slices.Clone(p.Roles),
		Scopes:     slices.Clone(effective),
		AuthType:   spi.AuthTypePAT,
		AppScope:   p.AppScope,
		Visibility: p.Visibility,
	})
	rec := &issuedPATRecord{
		ID:        "pat_" + randomSecureHex(8),
		Name:      strings.TrimSpace(name),
		OwnerID:   p.OwnerID(),
		Scopes:    slices.Clone(effective),
		CreatedAt: a.clock().UTC(),
		tokenHash: secret,
		principal: patPrincipal,
	}
	a.mu.Lock()
	a.patsByID[rec.ID] = rec
	a.patsBySecret[secret] = rec
	a.mu.Unlock()
	return *rec, secret, nil
}

// ListPATs returns all non-revoked PAT metadata owned by ownerID (never exposes raw secret).
func (a *authManager) ListPATs(ownerID string) []issuedPATRecord {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]issuedPATRecord, 0)
	for _, rec := range a.patsByID {
		if rec.OwnerID == ownerID && !rec.Revoked {
			out = append(out, *rec)
		}
	}
	return out
}

// RevokePAT revokes a PAT owned by ownerID.
func (a *authManager) RevokePAT(ownerID, patID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.patsByID[patID]
	if !ok || rec.OwnerID != ownerID || rec.Revoked {
		return false
	}
	rec.Revoked = true
	delete(a.patsBySecret, rec.tokenHash)
	return true
}

func randomSecureHex(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
