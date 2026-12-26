package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

const (
	denyReasonNotInAllowlist = "not_in_allowlist"
	denyReasonSSRFBlocked    = "ssrf_blocked"
	denyReasonQuotaExceeded  = "quota_exceeded"
	denyReasonHostMismatch   = "host_mismatch"
	denyReasonInvalidRequest = "invalid_request"
)

// NetworkIsolationSpec describes the concrete namespace, loopback, and proxy wiring
// corresponding to a canonical spi.NetworkPolicy.
type NetworkIsolationSpec struct {
	Policy             spi.NetworkPolicy `json:"policy"`
	CloneNewNet        bool              `json:"clone_new_net"`
	EnableLoopback     bool              `json:"enable_loopback"`
	LoopbackCIDRs      []string          `json:"loopback_cidrs,omitempty"`
	ExternalEgress     bool              `json:"external_egress"`
	HostPortsReachable bool              `json:"host_ports_reachable"`
	UsesProxyUDS       bool              `json:"uses_proxy_uds"`
	RequiresApproval   bool              `json:"requires_approval"`
	NoProxy            string            `json:"no_proxy"`
}

// BuildNetworkIsolationSpec translates a canonical 3-level spi.NetworkPolicy into its
// explicit isolation invariants. Empty policy defaults to NetworkPolicyNone.
func BuildNetworkIsolationSpec(policy spi.NetworkPolicy) (NetworkIsolationSpec, error) {
	if policy == "" {
		policy = spi.NetworkPolicyNone
	}
	switch policy {
	case spi.NetworkPolicyNone:
		return NetworkIsolationSpec{
			Policy:             spi.NetworkPolicyNone,
			CloneNewNet:        true,
			EnableLoopback:     true,
			LoopbackCIDRs:      []string{"127.0.0.1/8", "::1/128"},
			ExternalEgress:     false,
			HostPortsReachable: false,
			UsesProxyUDS:       false,
			RequiresApproval:   false,
			NoProxy:            "127.0.0.1,localhost,::1",
		}, nil
	case spi.NetworkPolicyAllowlistProxy:
		return NetworkIsolationSpec{
			Policy:             spi.NetworkPolicyAllowlistProxy,
			CloneNewNet:        true,
			EnableLoopback:     true,
			LoopbackCIDRs:      []string{"127.0.0.1/8", "::1/128"},
			ExternalEgress:     false,
			HostPortsReachable: false,
			UsesProxyUDS:       true,
			RequiresApproval:   false,
			NoProxy:            "127.0.0.1,localhost,::1",
		}, nil
	case spi.NetworkPolicyHost:
		return NetworkIsolationSpec{
			Policy:             spi.NetworkPolicyHost,
			CloneNewNet:        false,
			EnableLoopback:     true,
			LoopbackCIDRs:      []string{"127.0.0.1/8", "::1/128"},
			ExternalEgress:     true,
			HostPortsReachable: true,
			UsesProxyUDS:       false,
			RequiresApproval:   true,
			NoProxy:            "127.0.0.1,localhost,::1",
		}, nil
	default:
		return NetworkIsolationSpec{}, fmt.Errorf("%w: %q", ErrInvalidNetworkPolicy, policy)
	}
}

// ProxyAuditEntry is the structured, credential-free audit record emitted for every
// request handled by AllowlistProxy.
type ProxyAuditEntry struct {
	Timestamp  time.Time `json:"ts"`
	SandboxID  string    `json:"sandbox_id"`
	SessionID  string    `json:"session_id"`
	Method     string    `json:"method"`
	TargetHost string    `json:"target_host"`
	ResolvedIP string    `json:"resolved_ip,omitempty"`
	Port       uint16    `json:"port"`
	Decision   string    `json:"decision"`
	DenyReason string    `json:"deny_reason,omitempty"`
	BytesIn    int64     `json:"bytes_in"`
	BytesOut   int64     `json:"bytes_out"`
	DurationMS int64     `json:"duration_ms"`
}

// ProxyConfig configures a per-sandbox parent-hosted AllowlistProxy bound to a 0600 AF_UNIX socket.
type ProxyConfig struct {
	SandboxID       string
	SessionID       string
	SocketPath      string
	AllowDomains    []string
	AllowCIDRs      []string
	MaxEgressBytes  int64
	MaxIngressBytes int64
	DialTimeout     time.Duration
	Resolver        netguard.HostResolver
	// DialValidated is an optional dialer invoked ONLY AFTER DNS resolution and netguard
	// SSRF validation pass for every resolved IP (defaults to netguard.NewDialer).
	DialValidated func(ctx context.Context, network, validatedAddr string) (net.Conn, error)
	AuditSink     audit.Sink
	Redactor      *redactor.Redactor
	Metrics       *Metrics
	OnEvent       func(ctx context.Context, typ events.EventType, payload any)
	OnAudit       func(ProxyAuditEntry)
	Clock         func() time.Time
}

// AllowlistProxy is a parent-hosted HTTP/HTTPS CONNECT proxy bound to a per-sandbox
// 0600 AF_UNIX socket, enforcing exact/single-level-wildcard IDNA domain & CIDR
// allowlists, dial-time netguard SSRF defense, bidirectional byte quotas, and
// redacted structured audit logs.
type AllowlistProxy struct {
	cfg            ProxyConfig
	allowDomains   []string
	allowCIDRs     []netip.Prefix
	ngPolicy       netguard.Policy
	listener       net.Listener
	server         *http.Server
	redactor       *redactor.Redactor
	clock          func() time.Time

	egressUsed    atomic.Int64
	ingressUsed   atomic.Int64
	quotaNotice   atomic.Bool
	closed        atomic.Bool

	mu          sync.Mutex
	activeConns map[net.Conn]struct{}
	auditLog    []ProxyAuditEntry
	doneCh      chan struct{}
}

// NewAllowlistProxy creates and starts an AllowlistProxy bound to cfg.SocketPath with 0600 permissions.
func NewAllowlistProxy(cfg ProxyConfig) (*AllowlistProxy, error) {
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, fmt.Errorf("%w: SocketPath is required", spi.ErrInvalidArgument)
	}
	parentDir := filepath.Dir(sockPath)
	if err := ensureNonSymlinkDir(parentDir, 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: proxy socket path %q is a symlink", spi.ErrSymlinkEscape, sockPath)
		}
		_ = os.Remove(sockPath)
	}

	normDomains := make([]string, 0, len(cfg.AllowDomains))
	for _, pat := range cfg.AllowDomains {
		norm, err := normalizeDomainPattern(pat)
		if err != nil {
			return nil, fmt.Errorf("%w: allow_domain %q: %v", spi.ErrInvalidArgument, pat, err)
		}
		normDomains = append(normDomains, norm)
	}

	prefixes := make([]netip.Prefix, 0, len(cfg.AllowCIDRs))
	for _, rawCIDR := range cfg.AllowCIDRs {
		rawCIDR = strings.TrimSpace(rawCIDR)
		if rawCIDR == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(rawCIDR)
		if err != nil {
			// Also allow bare IP as /32 or /128.
			addr, aerr := netip.ParseAddr(rawCIDR)
			if aerr != nil {
				return nil, fmt.Errorf("%w: invalid allow_cidr %q", spi.ErrInvalidArgument, rawCIDR)
			}
			addr = addr.Unmap()
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		prefixes = append(prefixes, pfx)
	}

	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("sandbox proxy: listen unix %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("sandbox proxy: chmod 0600 %q: %w", sockPath, err)
	}

	// Overlay netguard SSRF policy with strict defaults: AllowLoopback=false, AllowedCIDRs=nil.
	// Private/loopback/metadata/ULA/CGNAT addresses are ALWAYS blocked even for allowlisted domains.
	ngPolicy := netguard.Policy{
		Consumer:      "sandbox-allowlist-proxy",
		AllowLoopback: false,
		AllowedCIDRs:  nil,
		DialTimeout:   cfg.DialTimeout,
		Resolver:      cfg.Resolver,
	}

	p := &AllowlistProxy{
		cfg:          cfg,
		allowDomains: normDomains,
		allowCIDRs:   prefixes,
		ngPolicy:     ngPolicy,
		listener:     ln,
		redactor:     red,
		clock:        cfg.Clock,
		activeConns:  make(map[net.Conn]struct{}),
		doneCh:       make(chan struct{}),
	}

	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		defer close(p.doneCh)
		_ = p.server.Serve(ln)
	}()

	return p, nil
}

// SocketPath returns the path to the 0600 AF_UNIX socket.
func (p *AllowlistProxy) SocketPath() string {
	return p.cfg.SocketPath
}

// EgressBytes returns total egress (sandbox -> upstream) bytes accounted across this proxy.
func (p *AllowlistProxy) EgressBytes() int64 {
	return p.egressUsed.Load()
}

// IngressBytes returns total ingress (upstream -> sandbox) bytes accounted across this proxy.
func (p *AllowlistProxy) IngressBytes() int64 {
	return p.ingressUsed.Load()
}

// AuditEntries returns a defensive copy of all recorded proxy audit entries.
func (p *AllowlistProxy) AuditEntries() []ProxyAuditEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]ProxyAuditEntry, len(p.auditLog))
	copy(out, p.auditLog)
	return out
}

// Close shuts down the proxy server, severs active tunnels, and removes the AF_UNIX socket file.
func (p *AllowlistProxy) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	p.severActiveConns()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = p.server.Shutdown(ctx)
	_ = p.listener.Close()
	<-p.doneCh
	_ = os.Remove(p.cfg.SocketPath)
	return nil
}

func (p *AllowlistProxy) trackConn(c net.Conn) {
	if c == nil {
		return
	}
	p.mu.Lock()
	if p.closed.Load() {
		p.mu.Unlock()
		_ = c.Close()
		return
	}
	p.activeConns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *AllowlistProxy) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	p.mu.Lock()
	delete(p.activeConns, c)
	p.mu.Unlock()
}

func (p *AllowlistProxy) severActiveConns() {
	p.mu.Lock()
	conns := make([]net.Conn, 0, len(p.activeConns))
	for c := range p.activeConns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *AllowlistProxy) isQuotaExhausted() (bool, string) {
	if p.cfg.MaxEgressBytes > 0 && p.egressUsed.Load() >= p.cfg.MaxEgressBytes {
		return true, "egress"
	}
	if p.cfg.MaxIngressBytes > 0 && p.ingressUsed.Load() >= p.cfg.MaxIngressBytes {
		return true, "ingress"
	}
	return false, ""
}

// tryConsumeQuota reserves up to want bytes for direction ("egress"|"ingress").
// Returns (allowedBytes, exceeded). Never allows total accounted bytes to exceed the configured limit.
func (p *AllowlistProxy) tryConsumeQuota(direction string, want int64) (int64, bool) {
	if want <= 0 {
		return 0, false
	}
	var limit int64
	var counter *atomic.Int64
	if direction == "egress" {
		limit = p.cfg.MaxEgressBytes
		counter = &p.egressUsed
	} else {
		limit = p.cfg.MaxIngressBytes
		counter = &p.ingressUsed
	}
	if limit <= 0 {
		counter.Add(want)
		p.cfg.Metrics.recordProxyBytes(direction, want)
		return want, false
	}
	for {
		cur := counter.Load()
		rem := limit - cur
		if rem <= 0 {
			return 0, true
		}
		grant := want
		exceeded := false
		if grant > rem {
			grant = rem
			exceeded = true
		}
		if counter.CompareAndSwap(cur, cur+grant) {
			p.cfg.Metrics.recordProxyBytes(direction, grant)
			return grant, exceeded
		}
	}
}

func (p *AllowlistProxy) emitQuotaExceededNotice(ctx context.Context, direction string) {
	if !p.quotaNotice.CompareAndSwap(false, true) {
		return
	}
	limit := p.cfg.MaxEgressBytes
	used := p.egressUsed.Load()
	if direction == "ingress" {
		limit = p.cfg.MaxIngressBytes
		used = p.ingressUsed.Load()
	}
	if p.cfg.OnEvent != nil {
		p.cfg.OnEvent(ctx, events.EventNotice, events.NoticePayload{
			Level:   "warning",
			Code:    ErrCodeProxyQuotaExceeded,
			Message: fmt.Sprintf("sandbox proxy %s byte quota exceeded (%d/%d bytes); active tunnels severed", direction, used, limit),
			Details: map[string]any{
				"sandbox_id":  p.cfg.SandboxID,
				"session_id":  p.cfg.SessionID,
				"direction":   direction,
				"used_bytes":  used,
				"limit_bytes": limit,
			},
		})
	}
}

func (p *AllowlistProxy) recordAudit(ctx context.Context, entry ProxyAuditEntry) {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = p.clock()
	}
	entry.SandboxID = p.cfg.SandboxID
	entry.SessionID = p.cfg.SessionID

	// Redact target host defensively in case any unexpected secret text appeared.
	entry.TargetHost, _ = p.redactor.RedactString(entry.TargetHost)
	entry.DenyReason, _ = p.redactor.RedactString(entry.DenyReason)

	p.mu.Lock()
	p.auditLog = append(p.auditLog, entry)
	p.mu.Unlock()

	p.cfg.Metrics.recordProxyRequest(entry.Decision, entry.DenyReason)

	if p.cfg.OnAudit != nil {
		p.cfg.OnAudit(entry)
	}
	if p.cfg.AuditSink != nil {
		summary := fmt.Sprintf("method=%s target=%s:%d resolved_ip=%s decision=%s reason=%s bytes_in=%d bytes_out=%d",
			entry.Method, entry.TargetHost, entry.Port, entry.ResolvedIP, entry.Decision, entry.DenyReason, entry.BytesIn, entry.BytesOut)
		summary, _ = p.redactor.RedactString(summary)
		summary = audit.SanitizeText(summary, audit.DefaultMaxSummaryRunes)
		_ = p.cfg.AuditSink.Record(ctx, audit.Event{
			TS:                  entry.Timestamp.UTC().Format(time.RFC3339Nano),
			EventType:           "sandbox.proxy.request",
			SessionID:           entry.SessionID,
			ToolName:            "sandbox.allowlist_proxy",
			RedactedArgsSummary: summary,
			DurationMS:          entry.DurationMS,
		}, false)
	}
}

func (p *AllowlistProxy) isTargetAllowed(normHost string) bool {
	if normHost == "" {
		return false
	}
	if addr, err := netip.ParseAddr(normHost); err == nil {
		addr = addr.Unmap().WithZone("")
		for _, pfx := range p.allowCIDRs {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, pat := range p.allowDomains {
		if matchNormalizedDomain(normHost, pat) {
			return true
		}
	}
	return false
}

// resolveAndValidate resolves target host (or parses literal IP), validates EVERY resolved IP
// with pkg/security/netguard against SSRF ranges (RFC 1918, loopback, cloud metadata,
// link-local, IPv6 ULA, CGNAT, unspecified/multicast), and returns the validated IPs.
func (p *AllowlistProxy) resolveAndValidate(ctx context.Context, normHost string, port uint16) ([]netip.Addr, error) {
	var resolved []netip.Addr
	if literal, err := netip.ParseAddr(normHost); err == nil {
		resolved = []netip.Addr{literal.Unmap().WithZone("")}
	} else {
		resolver := p.ngPolicy.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		addrs, err := resolver.LookupNetIP(ctx, "ip", normHost)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: normHost, IsNotFound: true}
		}
		resolved = make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			resolved = append(resolved, a.Unmap().WithZone(""))
		}
	}

	// Fail closed if ANY resolved IP falls inside a netguard-blocked range.
	for _, addr := range resolved {
		ap := netip.AddrPortFrom(addr, port)
		if blocked, reason := netguard.IsBlockedAddrPort(ap, p.ngPolicy); blocked {
			return nil, &netguard.BlockedError{
				Host:     normHost,
				Addr:     addr.String(),
				Consumer: p.ngPolicy.Consumer,
				Reason:   reason,
			}
		}
	}
	return resolved, nil
}

func (p *AllowlistProxy) dialValidatedIPs(ctx context.Context, addrs []netip.Addr, port uint16) (net.Conn, netip.Addr, error) {
	dialFn := p.cfg.DialValidated
	if dialFn == nil {
		dialer := netguard.NewDialer(p.ngPolicy)
		dialFn = dialer.DialContext
	}
	var firstErr error
	for _, addr := range addrs {
		target := net.JoinHostPort(addr.String(), strconv.Itoa(int(port)))
		conn, err := dialFn(ctx, "tcp", target)
		if err == nil {
			return conn, addr, nil
		}
		if errors.Is(err, netguard.ErrSSRFBlocked) {
			return nil, addr, err
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, netip.Addr{}, firstErr
}

// ServeHTTP handles both HTTPS CONNECT tunneling and plain HTTP proxy forwarding.
func (p *AllowlistProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *AllowlistProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rawTarget := strings.TrimSpace(r.Host)
	if rawTarget == "" && r.URL != nil {
		rawTarget = strings.TrimSpace(r.URL.Host)
	}
	host, port, err := parseHostPortStrict(rawTarget, 443)
	if err != nil {
		p.denyRequest(w, r, start, rawTarget, "", 0, http.StatusBadRequest, denyReasonInvalidRequest)
		return
	}
	normHost, err := NormalizeHostIDNA(host)
	if err != nil {
		p.denyRequest(w, r, start, host, "", port, http.StatusBadRequest, denyReasonInvalidRequest)
		return
	}
	// Verify Host and URL.Host agree when both are supplied.
	if r.URL != nil && r.URL.Host != "" && r.Host != "" {
		uHost, uPort, uErr := parseHostPortStrict(r.URL.Host, 443)
		if uErr != nil {
			p.denyRequest(w, r, start, normHost, "", port, http.StatusForbidden, denyReasonHostMismatch)
			return
		}
		uNorm, uNormErr := NormalizeHostIDNA(uHost)
		if uNormErr != nil || uNorm != normHost || uPort != port {
			p.denyRequest(w, r, start, normHost, "", port, http.StatusForbidden, denyReasonHostMismatch)
			return
		}
	}

	if exhausted, dir := p.isQuotaExhausted(); exhausted {
		p.emitQuotaExceededNotice(r.Context(), dir)
		p.denyRequest(w, r, start, normHost, "", port, http.StatusTooManyRequests, denyReasonQuotaExceeded)
		return
	}
	if !p.isTargetAllowed(normHost) {
		p.denyRequest(w, r, start, normHost, "", port, http.StatusForbidden, denyReasonNotInAllowlist)
		return
	}

	addrs, err := p.resolveAndValidate(r.Context(), normHost, port)
	if err != nil {
		if bErr, ok := errors.AsType[*netguard.BlockedError](err); ok {
			p.denyRequest(w, r, start, normHost, bErr.Addr, port, http.StatusForbidden, denyReasonSSRFBlocked)
			return
		}
		p.denyRequest(w, r, start, normHost, "", port, http.StatusBadGateway, "dns_failed")
		return
	}

	upConn, resolvedAddr, err := p.dialValidatedIPs(r.Context(), addrs, port)
	if err != nil {
		if bErr, ok := errors.AsType[*netguard.BlockedError](err); ok {
			p.denyRequest(w, r, start, normHost, bErr.Addr, port, http.StatusForbidden, denyReasonSSRFBlocked)
			return
		}
		p.denyRequest(w, r, start, normHost, resolvedAddr.String(), port, http.StatusBadGateway, "dial_failed")
		return
	}
	p.trackConn(upConn)
	defer func() {
		p.untrackConn(upConn)
		_ = upConn.Close()
	}()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	p.trackConn(clientConn)
	defer func() {
		p.untrackConn(clientConn)
		_ = clientConn.Close()
	}()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	var clientReader io.Reader = clientConn
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(clientBuf.Reader, clientConn)
	}

	var bytesOut, bytesIn atomic.Int64
	var quotaHit atomic.Bool
	var quotaDir atomic.Value

	var wg sync.WaitGroup
	wg.Add(2)

	// Egress: sandbox (client) -> upstream.
	go func() {
		defer wg.Done()
		n, exceeded := p.copyWithQuota(r.Context(), upConn, clientReader, "egress")
		bytesOut.Add(n)
		if exceeded {
			quotaHit.Store(true)
			quotaDir.Store("egress")
			_ = upConn.Close()
			_ = clientConn.Close()
			p.severActiveConns()
			p.emitQuotaExceededNotice(r.Context(), "egress")
			return
		}
		if tc, ok := upConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()

	// Ingress: upstream -> sandbox (client).
	go func() {
		defer wg.Done()
		n, exceeded := p.copyWithQuota(r.Context(), clientConn, upConn, "ingress")
		bytesIn.Add(n)
		if exceeded {
			quotaHit.Store(true)
			quotaDir.Store("ingress")
			_ = upConn.Close()
			_ = clientConn.Close()
			p.severActiveConns()
			p.emitQuotaExceededNotice(r.Context(), "ingress")
			return
		}
		if tc, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()

	wg.Wait()

	decision := "allow"
	reason := ""
	if quotaHit.Load() {
		decision = "deny"
		reason = denyReasonQuotaExceeded
	}
	p.recordAudit(r.Context(), ProxyAuditEntry{
		Method:     http.MethodConnect,
		TargetHost: normHost,
		ResolvedIP: resolvedAddr.String(),
		Port:       port,
		Decision:   decision,
		DenyReason: reason,
		BytesIn:    bytesIn.Load(),
		BytesOut:   bytesOut.Load(),
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *AllowlistProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.URL == nil || r.URL.Host == "" {
		p.denyRequest(w, r, start, r.Host, "", 0, http.StatusBadRequest, denyReasonInvalidRequest)
		return
	}
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		p.denyRequest(w, r, start, r.URL.Host, "", 0, http.StatusForbidden, denyReasonInvalidRequest)
		return
	}
	defaultPort := uint16(80)
	if scheme == "https" {
		defaultPort = 443
	}
	urlHost, port, err := parseHostPortStrict(r.URL.Host, defaultPort)
	if err != nil {
		p.denyRequest(w, r, start, r.URL.Host, "", 0, http.StatusBadRequest, denyReasonInvalidRequest)
		return
	}
	normHost, err := NormalizeHostIDNA(urlHost)
	if err != nil {
		p.denyRequest(w, r, start, urlHost, "", port, http.StatusBadRequest, denyReasonInvalidRequest)
		return
	}
	// Verify HTTP Host header matches request target URL host.
	if r.Host != "" {
		hdrHost, _, herr := parseHostPortStrict(r.Host, defaultPort)
		if herr != nil {
			p.denyRequest(w, r, start, normHost, "", port, http.StatusForbidden, denyReasonHostMismatch)
			return
		}
		hdrNorm, hnErr := NormalizeHostIDNA(hdrHost)
		if hnErr != nil || hdrNorm != normHost {
			p.denyRequest(w, r, start, normHost, "", port, http.StatusForbidden, denyReasonHostMismatch)
			return
		}
	}

	if exhausted, dir := p.isQuotaExhausted(); exhausted {
		p.emitQuotaExceededNotice(r.Context(), dir)
		p.denyRequest(w, r, start, normHost, "", port, http.StatusTooManyRequests, denyReasonQuotaExceeded)
		return
	}
	if !p.isTargetAllowed(normHost) {
		p.denyRequest(w, r, start, normHost, "", port, http.StatusForbidden, denyReasonNotInAllowlist)
		return
	}

	addrs, err := p.resolveAndValidate(r.Context(), normHost, port)
	if err != nil {
		if bErr, ok := errors.AsType[*netguard.BlockedError](err); ok {
			p.denyRequest(w, r, start, normHost, bErr.Addr, port, http.StatusForbidden, denyReasonSSRFBlocked)
			return
		}
		p.denyRequest(w, r, start, normHost, "", port, http.StatusBadGateway, "dns_failed")
		return
	}

	var resolvedIP string
	var trackedUpConn net.Conn
	var upMu sync.Mutex
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, ip, derr := p.dialValidatedIPs(ctx, addrs, port)
			if derr != nil {
				return nil, derr
			}
			upMu.Lock()
			resolvedIP = ip.String()
			trackedUpConn = c
			upMu.Unlock()
			p.trackConn(c)
			return c, nil
		},
	}
	defer func() {
		tr.CloseIdleConnections()
		upMu.Lock()
		c := trackedUpConn
		upMu.Unlock()
		if c != nil {
			p.untrackConn(c)
			_ = c.Close()
		}
	}()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	var qr *quotaTrackReader
	if r.Body != nil {
		qr = &quotaTrackReader{
			r:         r.Body,
			proxy:     p,
			direction: "egress",
		}
		outReq.Body = qr
	}

	resp, err := tr.RoundTrip(outReq)
	var egressBytes int64
	var egressExceeded bool
	if qr != nil {
		egressBytes = qr.count.Load()
		egressExceeded = qr.exceeded.Load()
	}
	if err != nil {
		if errors.Is(err, spi.ErrQuotaExceeded) || egressExceeded {
			p.emitQuotaExceededNotice(r.Context(), "egress")
			p.denyRequest(w, r, start, normHost, resolvedIP, port, http.StatusTooManyRequests, denyReasonQuotaExceeded)
			return
		}
		if bErr, ok := errors.AsType[*netguard.BlockedError](err); ok {
			p.denyRequest(w, r, start, normHost, bErr.Addr, port, http.StatusForbidden, denyReasonSSRFBlocked)
			return
		}
		p.denyRequest(w, r, start, normHost, resolvedIP, port, http.StatusBadGateway, "upstream_error")
		return
	}
	defer resp.Body.Close()

	// Copy response headers excluding hop-by-hop headers.
	dstHdr := w.Header()
	for k, vals := range resp.Header {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range vals {
			dstHdr.Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)

	ingressBytes, ingressExceeded := p.copyWithQuota(r.Context(), w, resp.Body, "ingress")
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	decision := "allow"
	reason := ""
	if ingressExceeded {
		decision = "deny"
		reason = denyReasonQuotaExceeded
		p.severActiveConns()
		p.emitQuotaExceededNotice(r.Context(), "ingress")
		// Abort chunked HTTP response cleanly if hijacking is unavailable by panicking http.ErrAbortHandler.
		p.recordAudit(r.Context(), ProxyAuditEntry{
			Method:     r.Method,
			TargetHost: normHost,
			ResolvedIP: resolvedIP,
			Port:       port,
			Decision:   decision,
			DenyReason: reason,
			BytesIn:    ingressBytes,
			BytesOut:   egressBytes,
			DurationMS: time.Since(start).Milliseconds(),
		})
		panic(http.ErrAbortHandler)
	}
	if egressExceeded {
		decision = "deny"
		reason = denyReasonQuotaExceeded
	}
	p.recordAudit(r.Context(), ProxyAuditEntry{
		Method:     r.Method,
		TargetHost: normHost,
		ResolvedIP: resolvedIP,
		Port:       port,
		Decision:   decision,
		DenyReason: reason,
		BytesIn:    ingressBytes,
		BytesOut:   egressBytes,
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *AllowlistProxy) denyRequest(
	w http.ResponseWriter,
	r *http.Request,
	start time.Time,
	host, resolvedIP string,
	port uint16,
	status int,
	reason string,
) {
	w.Header().Set("X-Gag-Deny-Reason", reason)
	http.Error(w, fmt.Sprintf("proxy denied (%s)", reason), status)
	p.recordAudit(r.Context(), ProxyAuditEntry{
		Method:     r.Method,
		TargetHost: host,
		ResolvedIP: resolvedIP,
		Port:       port,
		Decision:   "deny",
		DenyReason: reason,
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *AllowlistProxy) copyWithQuota(ctx context.Context, dst io.Writer, src io.Reader, direction string) (int64, bool) {
	buf := make([]byte, 4096)
	var total int64
	for {
		if ctx != nil && ctx.Err() != nil {
			return total, false
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			grant, exceeded := p.tryConsumeQuota(direction, int64(n))
			if grant > 0 {
				wn, werr := dst.Write(buf[:grant])
				total += int64(wn)
				if werr != nil {
					return total, exceeded
				}
			}
			if exceeded {
				return total, true
			}
		}
		if rerr != nil {
			return total, false
		}
	}
}

type quotaTrackReader struct {
	r         io.ReadCloser
	proxy     *AllowlistProxy
	direction string
	count     atomic.Int64
	exceeded  atomic.Bool
}

func (q *quotaTrackReader) Read(p []byte) (int, error) {
	n, err := q.r.Read(p)
	if n > 0 {
		grant, exceeded := q.proxy.tryConsumeQuota(q.direction, int64(n))
		q.count.Add(grant)
		if exceeded {
			q.exceeded.Store(true)
			return int(grant), spi.ErrQuotaExceeded
		}
	}
	return n, err
}

type proxySocketCtxKey struct{}

// WithProxySocket attaches the per-sandbox 0600 AF_UNIX proxy socket path to ctx
// for consumption by isolation backends during Provision.
func WithProxySocket(ctx context.Context, sockPath string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, proxySocketCtxKey{}, sockPath)
}

// ProxySocketFromContext extracts the per-sandbox AF_UNIX proxy socket path from ctx, if set.
func ProxySocketFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(proxySocketCtxKey{}).(string)
	return v
}

func (q *quotaTrackReader) Close() error {
	return q.r.Close()
}

func stripHopByHopHeaders(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for _, field := range strings.Split(conn, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, k := range []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"TE",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(k)
	}
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

// UDSTCPBridgeOption customizes a UDSTCPBridge.
type UDSTCPBridgeOption func(*udsTCPBridgeOptions)

type udsTCPBridgeOptions struct {
	requireAuth bool
	authToken   string
}

// WithBridgeRequireAuth enables or disables ephemeral Proxy-Authorization authentication
// on the loopback TCP bridge (recommended whenever the bridge runs outside an isolated netns).
func WithBridgeRequireAuth(required bool) UDSTCPBridgeOption {
	return func(o *udsTCPBridgeOptions) {
		o.requireAuth = required
	}
}

// WithBridgeAuthToken sets an explicit proxy authentication token and enables RequireAuth.
func WithBridgeAuthToken(token string) UDSTCPBridgeOption {
	return func(o *udsTCPBridgeOptions) {
		o.authToken = strings.TrimSpace(token)
		if o.authToken != "" {
			o.requireAuth = true
		}
	}
}

// UDSTCPBridge exposes a per-sandbox AF_UNIX AllowlistProxy over a local loopback TCP port
// (127.0.0.1:<ephemeral>) so standard HTTP_PROXY/HTTPS_PROXY clients inside a network-isolated
// sandbox can reach the parent-hosted proxy without any external network interface.
// When RequireAuth is enabled, every incoming connection must authenticate with the ephemeral
// per-bridge Proxy-Authorization token before any bytes are forwarded to the UDS socket.
type UDSTCPBridge struct {
	udsPath     string
	requireAuth bool
	authToken   string
	listener    net.Listener
	closed      atomic.Bool
	mu          sync.Mutex
	conns       map[net.Conn]struct{}
	wg          sync.WaitGroup
}

// StartUDSTCPBridge binds a local 127.0.0.1 TCP listener forwarding streams to udsPath.
func StartUDSTCPBridge(udsPath string, opts ...UDSTCPBridgeOption) (*UDSTCPBridge, error) {
	if strings.TrimSpace(udsPath) == "" {
		return nil, fmt.Errorf("%w: udsPath is required", spi.ErrInvalidArgument)
	}
	var cfg udsTCPBridgeOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	token := cfg.authToken
	if cfg.requireAuth && token == "" {
		token = shortRandHex(32)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("sandbox uds bridge: listen tcp: %w", err)
	}
	b := &UDSTCPBridge{
		udsPath:     udsPath,
		requireAuth: cfg.requireAuth,
		authToken:   token,
		listener:    ln,
		conns:       make(map[net.Conn]struct{}),
	}
	b.wg.Add(1)
	go b.acceptLoop()
	return b, nil
}

// StartAuthenticatedUDSTCPBridge binds a loopback TCP bridge with ephemeral
// Proxy-Authorization enforcement enabled by default (for non-netns loopback bridges).
func StartAuthenticatedUDSTCPBridge(udsPath string) (*UDSTCPBridge, error) {
	return StartUDSTCPBridge(udsPath, WithBridgeRequireAuth(true))
}

// Addr returns the bound loopback TCP host:port (e.g., "127.0.0.1:41234").
func (b *UDSTCPBridge) Addr() string {
	return b.listener.Addr().String()
}

// RequireAuth reports whether this loopback bridge enforces Proxy-Authorization.
func (b *UDSTCPBridge) RequireAuth() bool {
	return b.requireAuth
}

// AuthToken returns the ephemeral per-bridge proxy authentication token (empty if RequireAuth is false).
func (b *UDSTCPBridge) AuthToken() string {
	return b.authToken
}

// ProxyURL returns the http://[gag:<token>@]127.0.0.1:<port> URL suitable for HTTP_PROXY/HTTPS_PROXY.
func (b *UDSTCPBridge) ProxyURL() string {
	if b.requireAuth && b.authToken != "" {
		return "http://gag:" + b.authToken + "@" + b.Addr()
	}
	return "http://" + b.Addr()
}

// Env returns the canonical sandbox proxy environment variables including NO_PROXY for loopback.
func (b *UDSTCPBridge) Env() map[string]string {
	u := b.ProxyURL()
	return map[string]string{
		"HTTP_PROXY":  u,
		"HTTPS_PROXY": u,
		"NO_PROXY":    "127.0.0.1,localhost,::1",
	}
}

// Close shuts down the loopback listener and severs active bridged connections.
func (b *UDSTCPBridge) Close() error {
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = b.listener.Close()
	b.mu.Lock()
	for c := range b.conns {
		_ = c.Close()
	}
	b.mu.Unlock()
	b.wg.Wait()
	return nil
}

func (b *UDSTCPBridge) track(c net.Conn) {
	b.mu.Lock()
	b.conns[c] = struct{}{}
	b.mu.Unlock()
}

func (b *UDSTCPBridge) untrack(c net.Conn) {
	b.mu.Lock()
	delete(b.conns, c)
	b.mu.Unlock()
}

func (b *UDSTCPBridge) acceptLoop() {
	defer b.wg.Done()
	for {
		client, err := b.listener.Accept()
		if err != nil {
			return
		}
		if b.closed.Load() {
			_ = client.Close()
			return
		}
		b.wg.Add(1)
		go b.handleConn(client)
	}
}

func (b *UDSTCPBridge) handleConn(client net.Conn) {
	defer b.wg.Done()
	b.track(client)
	defer func() {
		b.untrack(client)
		_ = client.Close()
	}()

	var clientSrc io.Reader = client
	if b.requireAuth {
		sanitizedHead, br, ok := b.authenticateBridgeConn(client)
		if !ok {
			_, _ = client.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"gag-sandbox-proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}
		clientSrc = io.MultiReader(bytes.NewReader(sanitizedHead), br)
	}

	udsConn, err := net.DialTimeout("unix", b.udsPath, 3*time.Second)
	if err != nil {
		return
	}
	b.track(udsConn)
	defer func() {
		b.untrack(udsConn)
		_ = udsConn.Close()
	}()

	var cpWG sync.WaitGroup
	cpWG.Add(2)
	go func() {
		defer cpWG.Done()
		_, _ = io.Copy(udsConn, clientSrc)
		if uc, ok := udsConn.(interface{ CloseWrite() error }); ok {
			_ = uc.CloseWrite()
		}
	}()
	go func() {
		defer cpWG.Done()
		_, _ = io.Copy(client, udsConn)
		if tc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	cpWG.Wait()
}

const maxBridgeHeaderBytes = 64 * 1024

func (b *UDSTCPBridge) authenticateBridgeConn(client net.Conn) ([]byte, *bufio.Reader, bool) {
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = client.SetReadDeadline(time.Time{}) }()

	br := bufio.NewReaderSize(client, 8192)
	var lines []string
	totalBytes := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, nil, false
		}
		totalBytes += len(line)
		if totalBytes > maxBridgeHeaderBytes {
			return nil, nil, false
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		lines = append(lines, trimmed)
	}
	if len(lines) == 0 {
		return nil, nil, false
	}

	reqLine := lines[0]
	isConnect := strings.HasPrefix(strings.ToUpper(reqLine), "CONNECT ")
	authed := false
	var out bytes.Buffer
	out.WriteString(reqLine)
	out.WriteString("\r\n")

	for _, hdr := range lines[1:] {
		k, v, ok := strings.Cut(hdr, ":")
		if !ok {
			return nil, nil, false
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if strings.EqualFold(key, "Proxy-Authorization") {
			if b.verifyProxyAuthHeader(val) {
				authed = true
			}
			continue // never forward bridge auth token downstream
		}
		if !isConnect && (strings.EqualFold(key, "Connection") || strings.EqualFold(key, "Proxy-Connection")) {
			continue
		}
		out.WriteString(hdr)
		out.WriteString("\r\n")
	}
	if !authed {
		return nil, nil, false
	}
	if !isConnect {
		// Prevent HTTP/1.1 keep-alive connection reuse bypassing per-request auth check.
		out.WriteString("Connection: close\r\n")
	}
	out.WriteString("\r\n")
	return out.Bytes(), br, true
}

func (b *UDSTCPBridge) verifyProxyAuthHeader(headerVal string) bool {
	if b.authToken == "" {
		return false
	}
	scheme, cred, ok := strings.Cut(strings.TrimSpace(headerVal), " ")
	if !ok {
		return false
	}
	cred = strings.TrimSpace(cred)
	switch strings.ToLower(scheme) {
	case "basic":
		decoded, err := base64.StdEncoding.DecodeString(cred)
		if err != nil {
			return false
		}
		want := []byte("gag:" + b.authToken)
		return subtle.ConstantTimeCompare(decoded, want) == 1
	case "bearer":
		return subtle.ConstantTimeCompare([]byte(cred), []byte(b.authToken)) == 1
	default:
		return false
	}
}

func parseHostPortStrict(hostPort string, defaultPort uint16) (string, uint16, error) {
	s := strings.TrimSpace(hostPort)
	if s == "" {
		return "", 0, errors.New("empty host")
	}
	// Handle bracketed IPv6 without port like "[::1]".
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return s[1 : len(s)-1], defaultPort, nil
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		v, perr := strconv.ParseUint(pStr, 10, 16)
		if perr != nil || v == 0 {
			return "", 0, fmt.Errorf("invalid port %q", pStr)
		}
		return h, uint16(v), nil
	}
	// No port present; verify it doesn't contain stray colons unless valid literal IPv6.
	if strings.ContainsRune(s, ':') {
		if _, err := netip.ParseAddr(s); err != nil {
			return "", 0, fmt.Errorf("invalid host:port %q", s)
		}
	}
	return s, defaultPort, nil
}

func normalizeDomainPattern(pat string) (string, error) {
	p := strings.TrimSpace(pat)
	if p == "" {
		return "", errors.New("empty domain pattern")
	}
	if strings.HasPrefix(p, "*.") {
		rest := p[2:]
		if rest == "" || strings.ContainsRune(rest, '*') {
			return "", fmt.Errorf("invalid wildcard pattern %q", pat)
		}
		norm, err := NormalizeHostIDNA(rest)
		if err != nil {
			return "", err
		}
		return "*." + norm, nil
	}
	if strings.ContainsRune(p, '*') {
		return "", fmt.Errorf("unsupported wildcard pattern %q (only single-level *.domain is allowed)", pat)
	}
	return NormalizeHostIDNA(p)
}

func matchNormalizedDomain(normHost, normPattern string) bool {
	if strings.HasPrefix(normPattern, "*.") {
		suffix := normPattern[1:] // ".example.org"
		if !strings.HasSuffix(normHost, suffix) {
			return false
		}
		prefix := normHost[:len(normHost)-len(suffix)]
		return prefix != "" && !strings.ContainsRune(prefix, '.')
	}
	return normHost == normPattern
}

// NormalizeHostIDNA normalizes a hostname or IP literal to lowercase ASCII,
// converting Unicode domain labels to RFC 3492 Punycode ("xn--...") without external deps.
func NormalizeHostIDNA(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", errors.New("empty host")
	}
	for i := 0; i < len(h); i++ {
		if h[i] <= 0x20 || h[i] == 0x7f {
			return "", errors.New("host contains whitespace or control character")
		}
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().WithZone("").String(), nil
	}
	labels := strings.Split(h, ".")
	out := make([]string, len(labels))
	for i, lbl := range labels {
		if lbl == "" {
			return "", fmt.Errorf("empty DNS label in %q", raw)
		}
		normLbl, err := encodeIDNALabel(lbl)
		if err != nil {
			return "", err
		}
		out[i] = normLbl
	}
	return strings.Join(out, "."), nil
}

// encodeIDNALabel converts a single DNS label to lowercase ASCII / RFC 3492 Punycode.
func encodeIDNALabel(label string) (string, error) {
	lower := strings.ToLower(label)
	allASCII := true
	for i := 0; i < len(lower); i++ {
		if lower[i] >= utf8.RuneSelf {
			allASCII = false
			break
		}
	}
	if allASCII {
		for i := 0; i < len(lower); i++ {
			c := lower[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", fmt.Errorf("invalid ASCII label char %q", c)
			}
		}
		return lower, nil
	}
	// Case-fold Unicode runes and encode using RFC 3492 Punycode.
	runes := make([]rune, 0, utf8.RuneCountInString(lower))
	for _, r := range lower {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("invalid rune in label %q", label)
		}
		runes = append(runes, unicode.ToLower(r))
	}
	encoded, err := punycodeEncode(runes)
	if err != nil {
		return "", err
	}
	return "xn--" + encoded, nil
}

// punycodeEncode implements RFC 3492 section 6.3 encoding for non-ASCII IDNA labels.
func punycodeEncode(input []rune) (string, error) {
	const (
		base        = 36
		tmin        = 1
		tmax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 128
	)
	var out []byte
	for _, r := range input {
		if r < initialN {
			out = append(out, byte(r))
		}
	}
	h := len(out)
	b := h
	if b > 0 {
		out = append(out, '-')
	}
	n := rune(initialN)
	delta := 0
	bias := initialBias

	for h < len(input) {
		m := rune(0x7fffffff)
		for _, r := range input {
			if r >= n && r < m {
				m = r
			}
		}
		if int(m-n) > (0x7fffffff-delta)/(h+1) {
			return "", errors.New("punycode overflow")
		}
		delta += int(m-n) * (h + 1)
		n = m

		for _, r := range input {
			if r < n {
				delta++
				if delta < 0 {
					return "", errors.New("punycode overflow")
				}
			}
			if r == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tmin {
						t = tmin
					} else if t > tmax {
						t = tmax
					}
					if q < t {
						break
					}
					digit := t + (q-t)%(base-t)
					out = append(out, encodePunyDigit(digit))
					q = (q - t) / (base - t)
				}
				out = append(out, encodePunyDigit(q))
				bias = adaptPunyBias(delta, h+1, h == b)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return string(out), nil
}

func encodePunyDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + (d - 26))
}

func adaptPunyBias(delta, numPoints int, firstTime bool) int {
	const (
		base = 36
		tmin = 1
		tmax = 26
		skew = 38
		damp = 700
	)
	if firstTime {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((base-tmin)*tmax)/2 {
		delta /= base - tmin
		k += base
	}
	return k + ((base-tmin+1)*delta)/(delta+skew)
}

func ensureNonSymlinkDir(dir string, perm os.FileMode) error {
	fi, err := os.Lstat(dir)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory %q is a symlink", spi.ErrSymlinkEscape, dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: %q is not a directory", spi.ErrInvalidArgument, dir)
		}
		// Enforce requested directory mode (e.g. 0700 for UDS parent dirs) even if dir pre-existed (L-4).
		if err := os.Chmod(dir, perm); err != nil {
			return fmt.Errorf("chmod %04o %q: %w", perm, dir, err)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	fi, err = os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: directory %q is a symlink", spi.ErrSymlinkEscape, dir)
	}
	if err := os.Chmod(dir, perm); err != nil {
		return fmt.Errorf("chmod %04o %q: %w", perm, dir, err)
	}
	return nil
}
