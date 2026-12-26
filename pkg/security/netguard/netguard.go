package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultMaxRedirects  = 5
	defaultDialTimeout   = 10 * time.Second
	defaultClientTimeout = 30 * time.Second
)

// Structured block reason identifiers for BlockedError.Reason.
const (
	ReasonLoopback               = "loopback"
	ReasonPrivateRFC1918         = "private_rfc1918"
	ReasonLinkLocalMetadata      = "link_local_metadata"
	ReasonIPv6ULA                = "ipv6_ula"
	ReasonCGNAT                  = "cgnat"
	ReasonUnspecifiedOrMulticast = "unspecified_or_multicast"
	ReasonSchemeDenied           = "scheme_denied"
	ReasonHostNotAllowed         = "host_not_allowed"
	ReasonRedirectLimit          = "redirect_limit"
)

// ErrSSRFBlocked is the sentinel error wrapped by every BlockedError.
var ErrSSRFBlocked = errors.New("ssrf blocked")

// BlockedError carries structured context explaining why an outbound request or
// socket dial was rejected by netguard.
type BlockedError struct {
	Host     string
	Addr     string
	Consumer string
	Reason   string
	Detail   string
}

func (e *BlockedError) Error() string {
	var b strings.Builder
	b.WriteString(ErrSSRFBlocked.Error())
	b.WriteString(" (reason=")
	b.WriteString(e.Reason)
	if e.Consumer != "" {
		b.WriteString(", consumer=")
		b.WriteString(e.Consumer)
	}
	if e.Host != "" {
		b.WriteString(", host=")
		b.WriteString(e.Host)
	}
	if e.Addr != "" {
		b.WriteString(", addr=")
		b.WriteString(e.Addr)
	}
	if e.Detail != "" {
		b.WriteString(", detail=")
		b.WriteString(e.Detail)
	}
	b.WriteByte(')')
	return b.String()
}

// Unwrap returns ErrSSRFBlocked so callers can use errors.Is(err, ErrSSRFBlocked).
func (e *BlockedError) Unwrap() error {
	return ErrSSRFBlocked
}

// HostResolver resolves hostnames to IP addresses. *net.Resolver satisfies this interface.
type HostResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DecisionEvent captures an allow or block decision for observability and audit hooks.
type DecisionEvent struct {
	Consumer string
	Host     string
	Addr     string
	Allowed  bool
	Reason   string
}

// Policy governs outbound URL validation, DNS resolution, and dial-time SSRF enforcement.
type Policy struct {
	// Consumer optionally identifies the caller namespace (e.g. "web_fetch", "agmem")
	// for diagnostics and OnDecision telemetry.
	Consumer string

	// AllowLoopback permits dialing 127.0.0.0/8 and ::1 on any port (default false).
	AllowLoopback bool

	// AllowedLoopbackPorts permits dialing loopback only on these specific TCP/UDP ports
	// (e.g., 8377 for a local daemon) while keeping all other loopback ports blocked.
	AllowedLoopbackPorts []uint16

	// AllowedCIDRs explicitly exempts matching IP prefixes from default SSRF blocks.
	AllowedCIDRs []netip.Prefix

	// AllowedHosts restricts outbound destinations to exact hostnames or single-level
	// wildcards ("*.example.com"). Empty means any non-blocked destination is permitted.
	AllowedHosts []string

	// RequireHTTPS rejects http:// URLs and permits only https://.
	RequireHTTPS bool

	// MaxRedirects limits HTTP redirect hops (default 5 when 0; negative disallows redirects).
	MaxRedirects int

	// DialTimeout sets the TCP/UDP dial timeout (default 10s when <= 0).
	DialTimeout time.Duration

	// Resolver overrides DNS lookup (defaults to net.DefaultResolver when nil).
	Resolver HostResolver

	// OnDecision is optionally invoked on allowlist/block decisions for metrics and audit.
	OnDecision func(DecisionEvent)
}

var (
	// Cloud metadata endpoints across major clouds.
	prefixCloudMetaAWS    = netip.PrefixFrom(netip.AddrFrom4([4]byte{169, 254, 169, 254}), 32)
	prefixCloudMetaAliyun = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 100, 100, 200}), 32)
	prefixCloudMetaAWSv6  = netip.MustParsePrefix("fd00:ec2::254/128")

	// Link-local ranges.
	prefixLinkLocalV4 = netip.PrefixFrom(netip.AddrFrom4([4]byte{169, 254, 0, 0}), 16)
	prefixLinkLocalV6 = netip.MustParsePrefix("fe80::/10")

	// RFC 1918 private ranges (constructed from byte arrays to keep source hygiene clean).
	prefixRFC1918ClassA = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 8)
	prefixRFC1918ClassB = netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, 0, 0}), 12)
	prefixRFC1918ClassC = netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, 0, 0}), 16)

	// RFC 6598 CGNAT and RFC 4193 IPv6 Unique Local.
	prefixCGNAT   = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10)
	prefixIPv6ULA = netip.MustParsePrefix("fc00::/7")

	// Unspecified, current network, broadcast, and NAT64 well-known prefix.
	prefixCurrentNetV4 = netip.PrefixFrom(netip.AddrFrom4([4]byte{0, 0, 0, 0}), 8)
	prefixBroadcastV4  = netip.PrefixFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), 32)
	prefixNAT64WellKn  = netip.MustParsePrefix("64:ff9b::/96")
)

func (p Policy) emitDecision(allowed bool, host, addr, reason string) {
	if p.OnDecision != nil {
		p.OnDecision(DecisionEvent{
			Consumer: p.Consumer,
			Host:     host,
			Addr:     addr,
			Allowed:  allowed,
			Reason:   reason,
		})
	}
}

func (p Policy) effectiveMaxRedirects() int {
	if p.MaxRedirects == 0 {
		return defaultMaxRedirects
	}
	if p.MaxRedirects < 0 {
		return 0
	}
	return p.MaxRedirects
}

func (p Policy) effectiveDialTimeout() time.Duration {
	if p.DialTimeout <= 0 {
		return defaultDialTimeout
	}
	return p.DialTimeout
}

func (p Policy) effectiveResolver() HostResolver {
	if p.Resolver != nil {
		return p.Resolver
	}
	return net.DefaultResolver
}

func (p Policy) isAllowedByCIDR(addr netip.Addr) bool {
	for _, prefix := range p.AllowedCIDRs {
		if !prefix.IsValid() {
			continue
		}
		normPrefix := normalizePrefix(prefix)
		if normPrefix.Contains(addr) {
			return true
		}
	}
	return false
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	a := p.Addr()
	if a.Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			bits = 0
		}
		return netip.PrefixFrom(a.Unmap(), bits)
	}
	return netip.PrefixFrom(a.WithZone(""), p.Bits())
}

func (p Policy) isLoopbackPortAllowed(port uint16) bool {
	for _, allowed := range p.AllowedLoopbackPorts {
		if allowed == port {
			return true
		}
	}
	return false
}

// IsBlockedAddr checks whether addr is blocked under policy. It always unmaps
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
// and strips IPv6 zones before evaluating allowlists and blocked ranges.
func IsBlockedAddr(addr netip.Addr, policy Policy) (bool, string) {
	if !addr.IsValid() {
		return true, ReasonUnspecifiedOrMulticast
	}
	addr = addr.Unmap().WithZone("")

	if policy.isAllowedByCIDR(addr) {
		return false, ""
	}

	if addr.IsLoopback() {
		if policy.AllowLoopback {
			return false, ""
		}
		return true, ReasonLoopback
	}

	// Cloud metadata endpoints take precedence so callers always see link_local_metadata.
	if prefixCloudMetaAWS.Contains(addr) || prefixCloudMetaAliyun.Contains(addr) || prefixCloudMetaAWSv6.Contains(addr) {
		return true, ReasonLinkLocalMetadata
	}

	// Unspecified, current network (0.0.0.0/8, ::), multicast, and broadcast.
	if addr.IsUnspecified() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsLinkLocalMulticast() ||
		prefixCurrentNetV4.Contains(addr) ||
		prefixBroadcastV4.Contains(addr) {
		return true, ReasonUnspecifiedOrMulticast
	}

	// Link-local (169.254.0.0/16, fe80::/10).
	if addr.IsLinkLocalUnicast() || prefixLinkLocalV4.Contains(addr) || prefixLinkLocalV6.Contains(addr) {
		return true, ReasonLinkLocalMetadata
	}

	// RFC 1918 private networks.
	if prefixRFC1918ClassA.Contains(addr) || prefixRFC1918ClassB.Contains(addr) || prefixRFC1918ClassC.Contains(addr) {
		return true, ReasonPrivateRFC1918
	}

	// RFC 6598 CGNAT (100.64.0.0/10).
	if prefixCGNAT.Contains(addr) {
		return true, ReasonCGNAT
	}

	// RFC 4193 IPv6 Unique Local (fc00::/7).
	if prefixIPv6ULA.Contains(addr) {
		return true, ReasonIPv6ULA
	}

	// NAT64 well-known prefix (64:ff9b::/96): inspect the embedded IPv4 address.
	if prefixNAT64WellKn.Contains(addr) {
		b := addr.As16()
		embeddedV4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return IsBlockedAddr(embeddedV4, policy)
	}

	return false, ""
}

// IsBlockedAddrPort evaluates IsBlockedAddr with port-aware AllowedLoopbackPorts exemptions.
func IsBlockedAddrPort(ap netip.AddrPort, policy Policy) (bool, string) {
	if !ap.IsValid() {
		return true, ReasonUnspecifiedOrMulticast
	}
	addr := ap.Addr().Unmap().WithZone("")
	if addr.IsLoopback() && (policy.AllowLoopback || policy.isLoopbackPortAllowed(ap.Port())) {
		return false, ""
	}
	return IsBlockedAddr(addr, policy)
}

func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func hostMatchesPattern(host, pattern string) bool {
	h := normalizeHost(host)
	pat := normalizeHost(pattern)
	if h == "" || pat == "" {
		return false
	}
	if strings.HasPrefix(pat, "*.") {
		suffix := pat[1:] // ".domain"
		if !strings.HasSuffix(h, suffix) {
			return false
		}
		prefix := h[:len(h)-len(suffix)]
		// Single-level wildcard: prefix must be a single non-empty DNS label (no dots).
		return prefix != "" && !strings.ContainsRune(prefix, '.')
	}
	return h == pat
}

func (p Policy) isHostAllowed(host string) bool {
	if len(p.AllowedHosts) == 0 {
		return true
	}
	for _, pat := range p.AllowedHosts {
		if hostMatchesPattern(host, pat) {
			return true
		}
	}
	return false
}

// ValidateURL validates scheme, host allowlist, port syntax, and literal IP
// restrictions for rawURL under policy p.
func (p Policy) ValidateURL(rawURL string) error {
	if rawURL == "" {
		return &BlockedError{
			Consumer: p.Consumer,
			Reason:   ReasonSchemeDenied,
			Detail:   "empty URL",
		}
	}
	for i := 0; i < len(rawURL); i++ {
		if rawURL[i] < 0x20 || rawURL[i] == 0x7f {
			return &BlockedError{
				Consumer: p.Consumer,
				Reason:   ReasonSchemeDenied,
				Detail:   "URL contains control character",
			}
		}
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return &BlockedError{
			Consumer: p.Consumer,
			Reason:   ReasonSchemeDenied,
			Detail:   "malformed URL: " + err.Error(),
		}
	}

	scheme := strings.ToLower(u.Scheme)
	if p.RequireHTTPS {
		if scheme != "https" {
			bErr := &BlockedError{
				Host:     u.Hostname(),
				Consumer: p.Consumer,
				Reason:   ReasonSchemeDenied,
				Detail:   "https required, got " + scheme,
			}
			p.emitDecision(false, bErr.Host, "", bErr.Reason)
			return bErr
		}
	} else if scheme != "http" && scheme != "https" {
		bErr := &BlockedError{
			Host:     u.Hostname(),
			Consumer: p.Consumer,
			Reason:   ReasonSchemeDenied,
			Detail:   "unsupported scheme: " + scheme,
		}
		p.emitDecision(false, bErr.Host, "", bErr.Reason)
		return bErr
	}

	host := u.Hostname()
	if host == "" {
		bErr := &BlockedError{
			Consumer: p.Consumer,
			Reason:   ReasonHostNotAllowed,
			Detail:   "missing host",
		}
		p.emitDecision(false, "", "", bErr.Reason)
		return bErr
	}

	if !p.isHostAllowed(host) {
		bErr := &BlockedError{
			Host:     host,
			Consumer: p.Consumer,
			Reason:   ReasonHostNotAllowed,
		}
		p.emitDecision(false, host, "", bErr.Reason)
		return bErr
	}

	port, err := resolveURLPort(scheme, u.Port())
	if err != nil {
		return &BlockedError{
			Host:     host,
			Consumer: p.Consumer,
			Reason:   ReasonSchemeDenied,
			Detail:   err.Error(),
		}
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		ap := netip.AddrPortFrom(addr.Unmap(), port)
		if blocked, reason := IsBlockedAddrPort(ap, p); blocked {
			bErr := &BlockedError{
				Host:     host,
				Addr:     addr.Unmap().String(),
				Consumer: p.Consumer,
				Reason:   reason,
			}
			p.emitDecision(false, host, ap.String(), reason)
			return bErr
		}
	}

	return nil
}

func resolveURLPort(scheme, portStr string) (uint16, error) {
	if portStr == "" {
		if scheme == "https" {
			return 443, nil
		}
		return 80, nil
	}
	v, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || v == 0 {
		return 0, fmt.Errorf("invalid port %q", portStr)
	}
	return uint16(v), nil
}

func parsePort(network, portStr string) (uint16, error) {
	if v, err := strconv.ParseUint(portStr, 10, 16); err == nil && v > 0 {
		return uint16(v), nil
	}
	p, err := net.LookupPort(network, portStr)
	if err != nil || p <= 0 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", portStr)
	}
	return uint16(p), nil
}

func (p Policy) controlForHost(host string) func(network, address string, c syscall.RawConn) error {
	return func(_ string, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			bErr := &BlockedError{
				Host:     host,
				Addr:     address,
				Consumer: p.Consumer,
				Reason:   ReasonUnspecifiedOrMulticast,
				Detail:   "invalid socket address",
			}
			p.emitDecision(false, host, address, bErr.Reason)
			return bErr
		}
		if blocked, reason := IsBlockedAddrPort(ap, p); blocked {
			bErr := &BlockedError{
				Host:     host,
				Addr:     ap.Addr().Unmap().String(),
				Consumer: p.Consumer,
				Reason:   reason,
			}
			p.emitDecision(false, host, ap.String(), reason)
			return bErr
		}
		p.emitDecision(true, host, ap.String(), "")
		return nil
	}
}

// NewDialer constructs a *net.Dialer whose Control hook validates the kernel-level
// resolved socket address immediately before connect(2).
func NewDialer(policy Policy) *net.Dialer {
	return &net.Dialer{
		Timeout:   policy.effectiveDialTimeout(),
		KeepAlive: 30 * time.Second,
		Control:   policy.controlForHost(""),
	}
}

// DialContext resolves address via Policy.Resolver (or net.DefaultResolver),
// validates EVERY resolved IP under Policy, and dials the validated IP directly
// with a net.Dialer.Control hook re-validating the target socket address before
// connect(2) to eliminate TOCTOU DNS Rebinding.
func (p Policy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, &BlockedError{
			Host:     address,
			Consumer: p.Consumer,
			Reason:   ReasonHostNotAllowed,
			Detail:   err.Error(),
		}
	}

	if !p.isHostAllowed(host) {
		bErr := &BlockedError{
			Host:     host,
			Consumer: p.Consumer,
			Reason:   ReasonHostNotAllowed,
		}
		p.emitDecision(false, host, "", bErr.Reason)
		return nil, bErr
	}

	port, err := parsePort(network, portStr)
	if err != nil {
		return nil, &BlockedError{
			Host:     host,
			Consumer: p.Consumer,
			Reason:   ReasonHostNotAllowed,
			Detail:   err.Error(),
		}
	}

	var resolved []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		resolved = []netip.Addr{literal}
	} else {
		ipNet := "ip"
		switch network {
		case "tcp4", "udp4":
			ipNet = "ip4"
		case "tcp6", "udp6":
			ipNet = "ip6"
		}
		addrs, err := p.effectiveResolver().LookupNetIP(ctx, ipNet, host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		resolved = addrs
	}

	// Fail closed if ANY resolved IP for the hostname is blocked.
	for _, addr := range resolved {
		ap := netip.AddrPortFrom(addr.Unmap(), port)
		if blocked, reason := IsBlockedAddrPort(ap, p); blocked {
			bErr := &BlockedError{
				Host:     host,
				Addr:     addr.Unmap().String(),
				Consumer: p.Consumer,
				Reason:   reason,
			}
			p.emitDecision(false, host, ap.String(), reason)
			return nil, bErr
		}
	}

	dialer := &net.Dialer{
		Timeout:   p.effectiveDialTimeout(),
		KeepAlive: 30 * time.Second,
		Control:   p.controlForHost(host),
	}

	var firstErr error
	for _, addr := range resolved {
		target := net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(int(port)))
		conn, dialErr := dialer.DialContext(ctx, network, target)
		if dialErr == nil {
			return conn, nil
		}
		if errors.Is(dialErr, ErrSSRFBlocked) {
			return nil, dialErr
		}
		if firstErr == nil {
			firstErr = dialErr
		}
	}
	return nil, firstErr
}

// NewTransport constructs an *http.Transport wired with policy.DialContext and
// without implicit environment proxy bypasses.
func NewTransport(policy Policy) *http.Transport {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = nil
	base.DialContext = policy.DialContext
	return base
}

type guardRoundTripper struct {
	base   *http.Transport
	policy Policy
}

func (g *guardRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, &BlockedError{
			Consumer: g.policy.Consumer,
			Reason:   ReasonSchemeDenied,
			Detail:   "nil request or URL",
		}
	}
	if err := g.policy.ValidateURL(req.URL.String()); err != nil {
		return nil, err
	}
	return g.base.RoundTrip(req)
}

func (g *guardRoundTripper) CloseIdleConnections() {
	g.base.CloseIdleConnections()
}

// NewHTTPClient constructs an *http.Client enforcing policy on the initial request,
// every redirect hop (scheme, host allowlist, redirect count), and every dial via
// net.Dialer.Control.
func NewHTTPClient(policy Policy, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	maxRedir := policy.effectiveMaxRedirects()
	transport := NewTransport(policy)

	return &http.Client{
		Timeout: timeout,
		Transport: &guardRoundTripper{
			base:   transport,
			policy: policy,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedir {
				bErr := &BlockedError{
					Host:     req.URL.Hostname(),
					Consumer: policy.Consumer,
					Reason:   ReasonRedirectLimit,
					Detail:   fmt.Sprintf("exceeded max redirects (%d)", maxRedir),
				}
				policy.emitDecision(false, bErr.Host, "", bErr.Reason)
				return bErr
			}
			return policy.ValidateURL(req.URL.String())
		},
	}
}
