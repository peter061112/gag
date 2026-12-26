package cluster

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
)

const (
	defaultJoinTokenTTL        = 5 * time.Minute
	defaultWorkerCredentialTTL = 15 * time.Minute
	defaultRotationOverlap     = 2 * time.Minute
)

// JoinToken is a single-use enrollment token allowing a Worker's initial registration.
type JoinToken struct {
	ID         string    `json:"id"`
	Token      string    `json:"token"`
	WorkerHint string    `json:"worker_hint,omitempty"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Consumed   bool      `json:"consumed,omitempty"`
	ConsumedBy string    `json:"consumed_by,omitempty"`
}

// WorkerCredential is a short-lived rotating credential bound to a specific worker_id.
type WorkerCredential struct {
	JTI         string    `json:"jti"`
	Token       string    `json:"token"`
	WorkerID    string    `json:"worker_id"`
	Fingerprint string    `json:"fingerprint"`
	IssuedAt    time.Time `json:"issued_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type storedJoinToken struct {
	token      JoinToken
	secretHash [32]byte
}

type storedCredential struct {
	cred       WorkerCredential
	secretHash [32]byte
	graceUntil time.Time // set on rotation to permit zero-downtime overlap
}

// AuthManager enforces zero-trust cluster enrollment, short-lived rotating worker credentials,
// and persistent CRL/JTI instant revocation.
type AuthManager struct {
	mu                  sync.RWMutex
	clock               func() time.Time
	adminToken          string
	allowInsecureNoAuth bool
	credTTL             time.Duration
	rotationGrace       time.Duration
	joinTokens          map[string]*storedJoinToken // keyed by token hash hex
	credentials         map[string]*storedCredential // keyed by token hash hex
	workerCredKeys      map[string][]string          // workerID -> credential hash keys
	revokedWorkers      map[string]time.Time         // workerID -> revokedAt
	revokedJTIs         map[string]time.Time         // jti -> revokedAt
}

// NewAuthManager constructs an AuthManager.
func NewAuthManager(adminToken string, clock func() time.Time) *AuthManager {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &AuthManager{
		clock:          clock,
		adminToken:     strings.TrimSpace(adminToken),
		credTTL:        defaultWorkerCredentialTTL,
		rotationGrace:  defaultRotationOverlap,
		joinTokens:     make(map[string]*storedJoinToken),
		credentials:    make(map[string]*storedCredential),
		workerCredKeys: make(map[string][]string),
		revokedWorkers: make(map[string]time.Time),
		revokedJTIs:    make(map[string]time.Time),
	}
}

// SetCredentialTTL configures the lifetime of newly issued short-lived worker credentials.
func (a *AuthManager) SetCredentialTTL(ttl, rotationOverlap time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ttl > 0 {
		a.credTTL = ttl
	}
	if rotationOverlap >= 0 {
		a.rotationGrace = rotationOverlap
	}
}

// SetAllowInsecureNoAuth explicitly permits empty-AdminToken requests (local tests only).
// By default AuthManager fails closed when adminToken is empty.
func (a *AuthManager) SetAllowInsecureNoAuth(allow bool) {
	a.mu.Lock()
	a.allowInsecureNoAuth = allow
	a.mu.Unlock()
}

// VerifyAdminToken checks bearer authentication against the Coordinator admin token.
// Fails closed when no adminToken is configured unless AllowInsecureNoAuth was explicitly enabled.
func (a *AuthManager) VerifyAdminToken(bearer string) bool {
	a.mu.RLock()
	expected := a.adminToken
	allowInsecure := a.allowInsecureNoAuth
	a.mu.RUnlock()
	if expected == "" {
		return allowInsecure
	}
	got := strings.TrimSpace(bearer)
	if len(got) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// IssueJoinToken creates a single-use enrollment token expiring after ttl.
func (a *AuthManager) IssueJoinToken(ttl time.Duration, workerHint string) (JoinToken, error) {
	if ttl <= 0 {
		ttl = defaultJoinTokenTTL
	}
	raw, err := randomHexToken(24)
	if err != nil {
		return JoinToken{}, err
	}
	id, err := randomHexToken(8)
	if err != nil {
		return JoinToken{}, err
	}
	now := a.clock().UTC()
	tok := JoinToken{
		ID:         "jt-" + id,
		Token:      "gjt_" + raw,
		WorkerHint: strings.TrimSpace(workerHint),
		IssuedAt:   now,
		ExpiresAt:  now.Add(ttl),
	}
	sum := sha256.Sum256([]byte(tok.Token))
	key := hex.EncodeToString(sum[:])

	a.mu.Lock()
	a.joinTokens[key] = &storedJoinToken{
		token:      tok,
		secretHash: sum,
	}
	a.mu.Unlock()
	return tok, nil
}

// ConsumeJoinToken atomically consumes a single-use JoinToken and issues a short-lived
// WorkerCredential bound to workerID. Replay or revoked workerIDs are rejected.
func (a *AuthManager) ConsumeJoinToken(rawJoinToken, workerID string) (WorkerCredential, error) {
	workerID = strings.TrimSpace(workerID)
	rawJoinToken = strings.TrimSpace(rawJoinToken)
	if workerID == "" || rawJoinToken == "" {
		return WorkerCredential{}, ErrInvalidJoinToken
	}

	sum := sha256.Sum256([]byte(rawJoinToken))
	key := hex.EncodeToString(sum[:])

	a.mu.Lock()
	defer a.mu.Unlock()

	if _, revoked := a.revokedWorkers[workerID]; revoked {
		return WorkerCredential{}, fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, workerID)
	}

	st, ok := a.joinTokens[key]
	if !ok || subtle.ConstantTimeCompare(st.secretHash[:], sum[:]) != 1 {
		return WorkerCredential{}, ErrInvalidJoinToken
	}
	now := a.clock().UTC()
	if st.token.Consumed {
		return WorkerCredential{}, fmt.Errorf("%w: token %s already consumed", ErrInvalidJoinToken, st.token.ID)
	}
	if !now.Before(st.token.ExpiresAt) {
		return WorkerCredential{}, fmt.Errorf("%w: token %s expired", ErrInvalidJoinToken, st.token.ID)
	}
	if st.token.WorkerHint != "" && st.token.WorkerHint != workerID {
		return WorkerCredential{}, fmt.Errorf("%w: token bound to worker %q", ErrInvalidJoinToken, st.token.WorkerHint)
	}

	st.token.Consumed = true
	st.token.ConsumedBy = workerID
	return a.issueCredentialLocked(workerID, now)
}

// IssueCredentialForWorker issues a short-lived credential for an authenticated worker
// (e.g., mTLS/OIDC/static enrollment) unless the worker is revoked.
func (a *AuthManager) IssueCredentialForWorker(workerID string) (WorkerCredential, error) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return WorkerCredential{}, ErrInvalidArgument
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, revoked := a.revokedWorkers[workerID]; revoked {
		return WorkerCredential{}, fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, workerID)
	}
	return a.issueCredentialLocked(workerID, a.clock().UTC())
}

func (a *AuthManager) issueCredentialLocked(workerID string, now time.Time) (WorkerCredential, error) {
	raw, err := randomHexToken(24)
	if err != nil {
		return WorkerCredential{}, err
	}
	jti, err := randomHexToken(10)
	if err != nil {
		return WorkerCredential{}, err
	}
	tokStr := "gwc_" + raw
	sum := sha256.Sum256([]byte(tokStr))
	key := hex.EncodeToString(sum[:])
	fp := key[:16]

	cred := WorkerCredential{
		JTI:         "jti-" + jti,
		Token:       tokStr,
		WorkerID:    workerID,
		Fingerprint: fp,
		IssuedAt:    now,
		ExpiresAt:   now.Add(a.credTTL),
	}
	a.credentials[key] = &storedCredential{
		cred:       cred,
		secretHash: sum,
	}
	a.workerCredKeys[workerID] = append(a.workerCredKeys[workerID], key)
	return cred, nil
}

// VerifyCredential validates a worker bearer token against the CRL and expiry window.
// Revoked credentials or revoked workers ALWAYS return ErrWorkerRevoked (HTTP 403).
func (a *AuthManager) VerifyCredential(rawToken string) (WorkerCredential, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return WorkerCredential{}, ErrUnauthorized
	}
	sum := sha256.Sum256([]byte(rawToken))
	key := hex.EncodeToString(sum[:])

	a.mu.RLock()
	defer a.mu.RUnlock()

	sc, ok := a.credentials[key]
	if !ok || subtle.ConstantTimeCompare(sc.secretHash[:], sum[:]) != 1 {
		return WorkerCredential{}, ErrUnauthorized
	}
	if _, wRevoked := a.revokedWorkers[sc.cred.WorkerID]; wRevoked {
		return WorkerCredential{}, fmt.Errorf("%w: worker %q revoked", ErrWorkerRevoked, sc.cred.WorkerID)
	}
	if _, jRevoked := a.revokedJTIs[sc.cred.JTI]; jRevoked {
		return WorkerCredential{}, fmt.Errorf("%w: credential %q revoked", ErrWorkerRevoked, sc.cred.JTI)
	}
	now := a.clock().UTC()
	if !now.Before(sc.cred.ExpiresAt) {
		return WorkerCredential{}, fmt.Errorf("%w: credential expired", ErrUnauthorized)
	}
	if !sc.graceUntil.IsZero() && !now.Before(sc.graceUntil) {
		return WorkerCredential{}, fmt.Errorf("%w: rotated credential overlap expired", ErrUnauthorized)
	}
	return sc.cred, nil
}

// RotateCredential issues a fresh short-lived WorkerCredential for the authenticated worker
// while keeping the previous credential valid for a brief overlap grace period (zero interruption).
func (a *AuthManager) RotateCredential(rawToken string) (WorkerCredential, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return WorkerCredential{}, ErrUnauthorized
	}
	sum := sha256.Sum256([]byte(rawToken))
	key := hex.EncodeToString(sum[:])

	a.mu.Lock()
	defer a.mu.Unlock()

	sc, ok := a.credentials[key]
	if !ok || subtle.ConstantTimeCompare(sc.secretHash[:], sum[:]) != 1 {
		return WorkerCredential{}, ErrUnauthorized
	}
	if _, wRevoked := a.revokedWorkers[sc.cred.WorkerID]; wRevoked {
		return WorkerCredential{}, fmt.Errorf("%w: worker %q revoked", ErrWorkerRevoked, sc.cred.WorkerID)
	}
	if _, jRevoked := a.revokedJTIs[sc.cred.JTI]; jRevoked {
		return WorkerCredential{}, fmt.Errorf("%w: credential %q revoked", ErrWorkerRevoked, sc.cred.JTI)
	}
	now := a.clock().UTC()
	if !now.Before(sc.cred.ExpiresAt) {
		return WorkerCredential{}, fmt.Errorf("%w: credential expired", ErrUnauthorized)
	}

	// Keep the old credential alive only during rotationGrace for seamless in-flight requests.
	if a.rotationGrace > 0 {
		overlapEnd := now.Add(a.rotationGrace)
		if overlapEnd.Before(sc.cred.ExpiresAt) {
			sc.graceUntil = overlapEnd
		}
	} else {
		a.revokedJTIs[sc.cred.JTI] = now
	}
	return a.issueCredentialLocked(sc.cred.WorkerID, now)
}

// RevokeWorker immediately adds workerID and all of its issued JTIs to the CRL.
func (a *AuthManager) RevokeWorker(workerID string) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return
	}
	now := a.clock().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.revokedWorkers[workerID] = now
	for _, key := range a.workerCredKeys[workerID] {
		if sc, ok := a.credentials[key]; ok {
			a.revokedJTIs[sc.cred.JTI] = now
		}
	}
}

// IsWorkerRevoked reports whether workerID is in the CRL.
func (a *AuthManager) IsWorkerRevoked(workerID string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.revokedWorkers[strings.TrimSpace(workerID)]
	return ok
}

// ExportCRL returns defensive copies of the persisted worker & JTI revocation tables.
func (a *AuthManager) ExportCRL() (workers map[string]time.Time, jtis map[string]time.Time) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return maps.Clone(a.revokedWorkers), maps.Clone(a.revokedJTIs)
}

// ImportCRL merges persisted revocation tables into the AuthManager (used on Coordinator restart).
func (a *AuthManager) ImportCRL(workers, jtis map[string]time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, v := range workers {
		a.revokedWorkers[k] = v
	}
	for k, v := range jtis {
		a.revokedJTIs[k] = v
	}
}

// ValidateCallbackURL enforces dual-gate registration security (FUN-121 §5):
//  1. Identity SAN / OIDC claim binding: if peerCert or oidcClaimHost is provided,
//     the callback URL host MUST match an authorized SAN DNS/IP or OIDC claim host.
//  2. pkg/security/netguard SSRF guard: validates URL scheme/host/IP AND resolves DNS
//     to verify every resolved address BEFORE any outbound connection (zero outbound probes).
func ValidateCallbackURL(
	ctx context.Context,
	rawURL string,
	peerCert *x509.Certificate,
	oidcClaimHost string,
	policy netguard.Policy,
) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: malformed callback URL: %v", ErrCallbackSSRFBlocked, err)
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return fmt.Errorf("%w: callback URL missing host", ErrCallbackSSRFBlocked)
	}

	// Gate 1: mTLS SAN identity binding.
	if peerCert != nil {
		if !certMatchesHost(peerCert, host) {
			return fmt.Errorf("%w: callback host %q not present in client certificate SANs", ErrCallbackSANMismatch, host)
		}
	}
	if claim := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(oidcClaimHost), ".")); claim != "" {
		if host != claim {
			return fmt.Errorf("%w: callback host %q does not match OIDC host claim %q", ErrCallbackSANMismatch, host, claim)
		}
	}

	// Gate 2: pkg/security/netguard URL + DNS resolution anti-SSRF check (zero outbound dial).
	if policy.Consumer == "" {
		policy.Consumer = "cluster_register_callback"
	}
	if err := policy.ValidateURL(trimmed); err != nil {
		return fmt.Errorf("%w: %w", ErrCallbackSSRFBlocked, err)
	}

	port, err := callbackPort(u)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCallbackSSRFBlocked, err)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		ap := netip.AddrPortFrom(ip.Unmap(), port)
		if blocked, reason := netguard.IsBlockedAddrPort(ap, policy); blocked {
			return fmt.Errorf("%w: %w", ErrCallbackSSRFBlocked, &netguard.BlockedError{
				Host:     host,
				Addr:     ip.Unmap().String(),
				Consumer: policy.Consumer,
				Reason:   reason,
			})
		}
		return nil
	}

	// Always resolve DNS (falling back to net.DefaultResolver when policy.Resolver is nil)
	// to catch DNS rebinding and private/loopback/metadata A/AAAA targets.
	resolver := policy.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if ctx == nil {
		ctx = context.Background()
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("%w: dns lookup failed for %q: %v", ErrCallbackSSRFBlocked, host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("%w: dns lookup returned no addresses for %q", ErrCallbackSSRFBlocked, host)
	}
	for _, ip := range addrs {
		ap := netip.AddrPortFrom(ip.Unmap(), port)
		if blocked, reason := netguard.IsBlockedAddrPort(ap, policy); blocked {
			return fmt.Errorf("%w: %w", ErrCallbackSSRFBlocked, &netguard.BlockedError{
				Host:     host,
				Addr:     ip.Unmap().String(),
				Consumer: policy.Consumer,
				Reason:   reason,
			})
		}
	}
	return nil
}

func certMatchesHost(cert *x509.Certificate, host string) bool {
	if cert == nil || host == "" {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		target := ip.Unmap()
		for _, certIP := range cert.IPAddresses {
			if parsed, ok := netip.AddrFromSlice(certIP); ok && parsed.Unmap() == target {
				return true
			}
		}
		return false
	}
	for _, dns := range cert.DNSNames {
		pat := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dns), "."))
		if pat == host {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:]
			if strings.HasSuffix(host, suffix) {
				prefix := host[:len(host)-len(suffix)]
				if prefix != "" && !strings.ContainsRune(prefix, '.') {
					return true
				}
			}
		}
	}
	return false
}

func callbackPort(u *url.URL) (uint16, error) {
	if p := u.Port(); p != "" {
		v, err := strconv.ParseUint(p, 10, 16)
		if err != nil || v == 0 {
			return 0, fmt.Errorf("invalid port %q", p)
		}
		return uint16(v), nil
	}
	if strings.EqualFold(u.Scheme, "https") {
		return 443, nil
	}
	return 80, nil
}

func randomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("cluster: crypto/rand read: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
