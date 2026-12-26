package netguard_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
)

type sequenceResolver struct {
	mu      sync.Mutex
	answers map[string][][]netip.Addr
	calls   map[string]int
}

func (r *sequenceResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = make(map[string]int)
	}
	seq := r.answers[host]
	idx := r.calls[host]
	r.calls[host] = idx + 1
	if len(seq) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if idx >= len(seq) {
		return seq[len(seq)-1], nil
	}
	return seq[idx], nil
}

func serverPort(t *testing.T, srv *httptest.Server) uint16 {
	t.Helper()
	_, pStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	p, err := strconv.ParseUint(pStr, 10, 16)
	if err != nil {
		t.Fatalf("ParseUint: %v", err)
	}
	return uint16(p)
}

// TC-GAG-SEC-005: Full SSRF IP/CIDR block matrix, IPv4-mapped IPv6 unmapping, host/scheme allowlists, and HTTP redirect checks.
func TestNetguardSSRFBlockMatrixAndRedirectValidation(t *testing.T) {
	defaultPolicy := netguard.Policy{}

	blockedCases := []struct {
		name   string
		addr   netip.Addr
		reason string
	}{
		{"invalid_addr", netip.Addr{}, netguard.ReasonUnspecifiedOrMulticast},
		{"loopback_v4", netip.MustParseAddr("127.0.0.1"), netguard.ReasonLoopback},
		{"loopback_v4_high", netip.MustParseAddr("127.255.255.254"), netguard.ReasonLoopback},
		{"loopback_v6", netip.MustParseAddr("::1"), netguard.ReasonLoopback},
		{"v4mapped_loopback", netip.MustParseAddr("::ffff:127.0.0.1"), netguard.ReasonLoopback},
		{"metadata_aws", netip.MustParseAddr("169.254.169.254"), netguard.ReasonLinkLocalMetadata},
		{"v4mapped_metadata", netip.MustParseAddr("::ffff:169.254.169.254"), netguard.ReasonLinkLocalMetadata},
		{"metadata_aliyun", netip.MustParseAddr("100.100.100.200"), netguard.ReasonLinkLocalMetadata},
		{"metadata_aws_v6", netip.MustParseAddr("fd00:ec2::254"), netguard.ReasonLinkLocalMetadata},
		{"link_local_v4", netip.MustParseAddr("169.254.42.7"), netguard.ReasonLinkLocalMetadata},
		{"link_local_v6", netip.MustParseAddr("fe80::1"), netguard.ReasonLinkLocalMetadata},
		{"link_local_v6_zone", netip.MustParseAddr("fe80::1%eth0"), netguard.ReasonLinkLocalMetadata},
		{"rfc1918_class_a_start", netip.AddrFrom4([4]byte{10, 0, 0, 1}), netguard.ReasonPrivateRFC1918},
		{"rfc1918_class_a", netip.MustParseAddr("10.1.2.3"), netguard.ReasonPrivateRFC1918},
		{"v4mapped_rfc1918", netip.MustParseAddr("::ffff:10.1.2.3"), netguard.ReasonPrivateRFC1918},
		{"rfc1918_class_b_low", netip.MustParseAddr("172.16.0.1"), netguard.ReasonPrivateRFC1918},
		{"rfc1918_class_b_high", netip.MustParseAddr("172.31.255.254"), netguard.ReasonPrivateRFC1918},
		{"rfc1918_class_c", netip.MustParseAddr("192.168.1.10"), netguard.ReasonPrivateRFC1918},
		{"cgnat_low", netip.MustParseAddr("100.64.0.1"), netguard.ReasonCGNAT},
		{"cgnat_high", netip.MustParseAddr("100.127.255.254"), netguard.ReasonCGNAT},
		{"ipv6_ula_fc", netip.MustParseAddr("fc00::1"), netguard.ReasonIPv6ULA},
		{"ipv6_ula_fd", netip.MustParseAddr("fd12:3456:789a::1"), netguard.ReasonIPv6ULA},
		{"unspecified_v4", netip.MustParseAddr("0.0.0.0"), netguard.ReasonUnspecifiedOrMulticast},
		{"current_net_v4", netip.MustParseAddr("0.1.2.3"), netguard.ReasonUnspecifiedOrMulticast},
		{"unspecified_v6", netip.MustParseAddr("::"), netguard.ReasonUnspecifiedOrMulticast},
		{"multicast_v4", netip.MustParseAddr("224.0.0.1"), netguard.ReasonUnspecifiedOrMulticast},
		{"multicast_v6", netip.MustParseAddr("ff02::1"), netguard.ReasonUnspecifiedOrMulticast},
		{"broadcast_v4", netip.MustParseAddr("255.255.255.255"), netguard.ReasonUnspecifiedOrMulticast},
		{"nat64_metadata", netip.MustParseAddr("64:ff9b::a9fe:a9fe"), netguard.ReasonLinkLocalMetadata},
		{"nat64_loopback", netip.MustParseAddr("64:ff9b::7f00:1"), netguard.ReasonLoopback},
	}

	for _, tc := range blockedCases {
		t.Run("blocked/"+tc.name, func(t *testing.T) {
			blocked, reason := netguard.IsBlockedAddr(tc.addr, defaultPolicy)
			if !blocked || reason != tc.reason {
				t.Fatalf("IsBlockedAddr(%s) = (%v, %q), want (true, %q)", tc.addr, blocked, reason, tc.reason)
			}
		})
	}

	allowedAddrs := []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("172.32.0.1"),
		netip.MustParseAddr("100.128.0.1"),
		netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"),
	}
	for _, addr := range allowedAddrs {
		if blocked, reason := netguard.IsBlockedAddr(addr, defaultPolicy); blocked {
			t.Errorf("public addr %s unexpectedly blocked: %s", addr, reason)
		}
	}

	// Explicit AllowLoopback & AllowedCIDRs exemptions (including v4-mapped CIDR).
	if blocked, _ := netguard.IsBlockedAddr(netip.MustParseAddr("127.0.0.1"), netguard.Policy{AllowLoopback: true}); blocked {
		t.Fatalf("AllowLoopback should allow 127.0.0.1")
	}
	cidrPolicy := netguard.Policy{
		AllowedCIDRs: []netip.Prefix{
			netip.Prefix{}, // invalid prefix ignored safely
			netip.MustParsePrefix("192.168.50.0/24"),
			netip.MustParsePrefix("::ffff:172.20.0.0/112"),
		},
	}
	if blocked, _ := netguard.IsBlockedAddr(netip.MustParseAddr("192.168.50.9"), cidrPolicy); blocked {
		t.Fatalf("AllowedCIDRs should exempt 192.168.50.9")
	}
	if blocked, _ := netguard.IsBlockedAddr(netip.MustParseAddr("172.20.1.5"), cidrPolicy); blocked {
		t.Fatalf("v4-mapped AllowedCIDRs should exempt 172.20.1.5")
	}
	if blocked, reason := netguard.IsBlockedAddrPort(netip.AddrPort{}, defaultPolicy); !blocked || reason != netguard.ReasonUnspecifiedOrMulticast {
		t.Fatalf("invalid AddrPort = (%v, %q), want blocked", blocked, reason)
	}

	// ValidateURL: schemes, RequireHTTPS, AllowedHosts exact & single-level wildcard, bad ports, control chars.
	hostPolicy := netguard.Policy{
		Consumer:     "web_fetch",
		RequireHTTPS: true,
		AllowedHosts: []string{"api.example.com", "*.trusted.test"},
	}
	for _, okURL := range []string{
		"https://api.example.com/v1",
		"https://sub.trusted.test:8443/data",
		"https://SUB.TRUSTED.TEST./data",
	} {
		if err := hostPolicy.ValidateURL(okURL); err != nil {
			t.Errorf("ValidateURL(%q) unexpected error: %v", okURL, err)
		}
	}

	badURLs := []struct {
		raw    string
		reason string
	}{
		{"", netguard.ReasonSchemeDenied},
		{"https://api.example.com/\r\n", netguard.ReasonSchemeDenied},
		{"://bad", netguard.ReasonSchemeDenied},
		{"http://api.example.com/v1", netguard.ReasonSchemeDenied},
		{"file:///etc/passwd", netguard.ReasonSchemeDenied},
		{"https:///nohost", netguard.ReasonHostNotAllowed},
		{"https://trusted.test/apex-disallowed", netguard.ReasonHostNotAllowed},
		{"https://a.b.trusted.test/multi-level-disallowed", netguard.ReasonHostNotAllowed},
		{"https://evil-trusted.test/suffix-spoof", netguard.ReasonHostNotAllowed},
		{"https://api.example.com:0/bad-port", netguard.ReasonSchemeDenied},
	}
	for _, tc := range badURLs {
		err := hostPolicy.ValidateURL(tc.raw)
		var bErr *netguard.BlockedError
		if !errors.As(err, &bErr) || !errors.Is(err, netguard.ErrSSRFBlocked) {
			t.Errorf("ValidateURL(%q) err = %v, want *BlockedError wrapping ErrSSRFBlocked", tc.raw, err)
			continue
		}
		if bErr.Reason != tc.reason {
			t.Errorf("ValidateURL(%q) reason = %q, want %q", tc.raw, bErr.Reason, tc.reason)
		}
		if !strings.Contains(bErr.Error(), tc.reason) {
			t.Errorf("BlockedError.Error() = %q missing reason %q", bErr.Error(), tc.reason)
		}
	}

	// HTTP 302 redirect validation matrix (100% offline with local httptest servers).
	var secretHits atomic.Int32
	secretTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secretHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer secretTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-loopback":
			http.Redirect(w, r, secretTarget.URL+"/secret", http.StatusFound)
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/to-file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		case "/to-gopher":
			http.Redirect(w, r, "gopher://example.com/1", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer redirector.Close()

	redirPort := serverPort(t, redirector)
	client := netguard.NewHTTPClient(netguard.Policy{
		Consumer:             "web_fetch",
		AllowedLoopbackPorts: []uint16{redirPort}, // Only the redirector port is reachable; secretTarget port is blocked!
		MaxRedirects:         3,
	}, 3*time.Second)
	defer client.CloseIdleConnections()

	redirCases := []struct {
		path   string
		reason string
	}{
		{"/to-loopback", netguard.ReasonLoopback},
		{"/to-metadata", netguard.ReasonLinkLocalMetadata},
		{"/to-file", netguard.ReasonSchemeDenied},
		{"/to-gopher", netguard.ReasonSchemeDenied},
		{"/loop", netguard.ReasonRedirectLimit},
	}
	for _, tc := range redirCases {
		t.Run("redirect"+tc.path, func(t *testing.T) {
			resp, err := client.Get(redirector.URL + tc.path)
			if resp != nil {
				_ = resp.Body.Close()
			}
			var bErr *netguard.BlockedError
			if !errors.As(err, &bErr) || !errors.Is(err, netguard.ErrSSRFBlocked) {
				t.Fatalf("GET %s err = %v, want *BlockedError", tc.path, err)
			}
			if bErr.Reason != tc.reason {
				t.Fatalf("GET %s reason = %q, want %q", tc.path, bErr.Reason, tc.reason)
			}
		})
	}
	if secretHits.Load() != 0 {
		t.Fatalf("secretTarget received %d requests, want 0", secretHits.Load())
	}

	// Negative MaxRedirects blocks even a single redirect; direct disallowed scheme fails before dial.
	noRedirClient := netguard.NewHTTPClient(netguard.Policy{
		AllowedLoopbackPorts: []uint16{redirPort},
		MaxRedirects:         -1,
	}, 0)
	if resp, err := noRedirClient.Get(redirector.URL + "/loop"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected redirect to be blocked when MaxRedirects < 0")
	}
	if resp, err := noRedirClient.Get("gopher://example.com/"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("expected gopher scheme to be blocked, got %v", err)
	}
}

// TC-GAG-SEC-006: TOCTOU DNS Rebinding defense, net.Dialer.Control enforcement, and per-consumer loopback port allowlist.
func TestNetguardDialControlDNSRebindingAndScopedAllowlist(t *testing.T) {
	// 1. TOCTOU DNS Rebinding: lookup #1 returns public IP, lookup #2 returns cloud metadata 169.254.169.254.
	rebindResolver := &sequenceResolver{
		answers: map[string][][]netip.Addr{
			"rebind.example.test": {
				{netip.MustParseAddr("203.0.113.10")},
				{netip.MustParseAddr("169.254.169.254")},
			},
			"dual-record.example.test": {
				{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")},
			},
			"empty.example.test": {
				{},
			},
		},
	}
	rebindPolicy := netguard.Policy{
		Consumer:    "web_fetch",
		DialTimeout: 2 * time.Second,
		Resolver:    rebindResolver,
	}

	// Preflight lookup #1 gets public IP (would fool a naive pre-check).
	firstAddrs, err := rebindResolver.LookupNetIP(context.Background(), "ip", "rebind.example.test")
	if err != nil || len(firstAddrs) != 1 {
		t.Fatalf("first lookup failed: %v", err)
	}
	if blocked, _ := netguard.IsBlockedAddr(firstAddrs[0], rebindPolicy); blocked {
		t.Fatalf("first lookup public IP should not be blocked")
	}

	// Actual dial triggers lookup #2 -> 169.254.169.254 -> blocked immediately!
	conn, err := rebindPolicy.DialContext(context.Background(), "tcp", "rebind.example.test:80")
	if conn != nil {
		_ = conn.Close()
	}
	var bErr *netguard.BlockedError
	if !errors.As(err, &bErr) || !errors.Is(err, netguard.ErrSSRFBlocked) || bErr.Reason != netguard.ReasonLinkLocalMetadata {
		t.Fatalf("TOCTOU DNS rebinding dial err = %v, want BlockedError(link_local_metadata)", err)
	}

	// Multi-A-record response containing one public IP + one metadata IP must fail closed.
	conn, err = rebindPolicy.DialContext(context.Background(), "tcp", "dual-record.example.test:80")
	if conn != nil {
		_ = conn.Close()
	}
	if !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("dual-record mixed DNS should fail closed, got %v", err)
	}

	// Empty DNS response returns DNSError; invalid host/port/disallowed host return BlockedError.
	if _, err := rebindPolicy.DialContext(context.Background(), "tcp", "empty.example.test:80"); err == nil {
		t.Fatalf("empty DNS response should error")
	}
	if _, err := rebindPolicy.DialContext(context.Background(), "tcp", "missing-port"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("missing port should fail with BlockedError, got %v", err)
	}
	if _, err := rebindPolicy.DialContext(context.Background(), "tcp", "example.com:notaport"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("bad port should fail with BlockedError, got %v", err)
	}
	restrictedHostPolicy := netguard.Policy{AllowedHosts: []string{"allowed.test"}, Resolver: rebindResolver}
	if _, err := restrictedHostPolicy.DialContext(context.Background(), "tcp", "other.test:80"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("disallowed host in DialContext should fail with BlockedError, got %v", err)
	}

	// 2. Direct net.Dialer.Control verification before connect(2) against a live local server.
	var daemonHits atomic.Int32
	localDaemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		daemonHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("daemon-ok"))
	}))
	defer localDaemon.Close()

	daemonPort := serverPort(t, localDaemon)
	daemonAddr := localDaemon.Listener.Addr().String()

	// Raw NewDialer with default policy blocks inside Control before connect(2).
	rawDialer := netguard.NewDialer(netguard.Policy{Consumer: "raw_dialer"})
	if c, err := rawDialer.DialContext(context.Background(), "tcp", daemonAddr); !errors.Is(err, netguard.ErrSSRFBlocked) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("NewDialer Control should block loopback dial, got %v", err)
	}
	if daemonHits.Load() != 0 {
		t.Fatalf("blocked dial must send 0 requests, got %d", daemonHits.Load())
	}

	// 3. Per-consumer scoped loopback port allowlist:
	// "agmem" consumer can reach its local daemon port, while "web_fetch" is blocked.
	var decisionsMu sync.Mutex
	var decisions []netguard.DecisionEvent
	recordDecision := func(ev netguard.DecisionEvent) {
		decisionsMu.Lock()
		decisions = append(decisions, ev)
		decisionsMu.Unlock()
	}

	agmemClient := netguard.NewHTTPClient(netguard.Policy{
		Consumer:             "agmem",
		AllowedLoopbackPorts: []uint16{daemonPort},
		OnDecision:           recordDecision,
	}, 3*time.Second)
	defer agmemClient.CloseIdleConnections()

	webFetchClient := netguard.NewHTTPClient(netguard.Policy{
		Consumer:   "web_fetch",
		OnDecision: recordDecision,
	}, 3*time.Second)
	defer webFetchClient.CloseIdleConnections()

	// agmem succeeds on allowed loopback port.
	resp, err := agmemClient.Get(localDaemon.URL + "/health")
	if err != nil {
		t.Fatalf("agmem consumer should reach allowed loopback port %d: %v", daemonPort, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "daemon-ok" {
		t.Fatalf("unexpected agmem response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// agmem accessing a DIFFERENT loopback port is still blocked.
	otherPort := daemonPort + 1
	if otherPort == 0 {
		otherPort = daemonPort - 1
	}
	if r2, err := agmemClient.Get(fmt.Sprintf("http://127.0.0.1:%d/", otherPort)); !errors.Is(err, netguard.ErrSSRFBlocked) {
		if r2 != nil {
			_ = r2.Body.Close()
		}
		t.Fatalf("agmem accessing non-allowlisted loopback port should fail, got %v", err)
	}

	// web_fetch accessing the SAME daemon port is strictly blocked.
	if r3, err := webFetchClient.Get(localDaemon.URL + "/health"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		if r3 != nil {
			_ = r3.Body.Close()
		}
		t.Fatalf("web_fetch accessing loopback daemon should fail, got %v", err)
	}

	if daemonHits.Load() != 1 {
		t.Fatalf("daemonHits = %d, want exactly 1 (agmem only)", daemonHits.Load())
	}

	// Verify resolver-backed allowed loopback dial via hostname + tcp4/tcp6 dispatch,
	// named service port lookup, literal blocked IP dial, and nil RoundTrip guard.
	localHostResolver := &sequenceResolver{
		answers: map[string][][]netip.Addr{
			"local-daemon.test": {{netip.MustParseAddr("127.0.0.1")}},
			"v6-meta.test":      {{netip.MustParseAddr("fd00:ec2::254")}},
		},
	}
	agmemHostPolicy := netguard.Policy{
		Consumer:             "agmem",
		AllowedLoopbackPorts: []uint16{daemonPort},
		Resolver:             localHostResolver,
	}
	c, err := agmemHostPolicy.DialContext(context.Background(), "tcp4", fmt.Sprintf("local-daemon.test:%d", daemonPort))
	if err != nil {
		t.Fatalf("hostname dial to allowed loopback port failed: %v", err)
	}
	_ = c.Close()

	// tcp6 network branch + named service port ("http").
	if c6, err := agmemHostPolicy.DialContext(context.Background(), "tcp6", "v6-meta.test:http"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		if c6 != nil {
			_ = c6.Close()
		}
		t.Fatalf("tcp6 metadata dial should fail closed, got %v", err)
	}

	// Default Resolver (nil) + default DialTimeout (0) + AllowLoopback dialing localhost literal.
	defaultDialPolicy := netguard.Policy{AllowLoopback: true}
	if cDef, err := defaultDialPolicy.DialContext(context.Background(), "tcp", daemonAddr); err != nil {
		t.Fatalf("AllowLoopback default dial failed: %v", err)
	} else {
		_ = cDef.Close()
	}

	// Literal blocked IP directly via DialContext.
	if cLit, err := (netguard.Policy{}).DialContext(context.Background(), "tcp", "169.254.169.254:80"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		if cLit != nil {
			_ = cLit.Close()
		}
		t.Fatalf("literal metadata dial should be blocked, got %v", err)
	}

	// Guard RoundTrip rejects nil request cleanly.
	if _, err := agmemClient.Transport.RoundTrip(nil); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("RoundTrip(nil) should return BlockedError, got %v", err)
	}

	decisionsMu.Lock()
	defer decisionsMu.Unlock()
	var sawAllow, sawBlock bool
	for _, ev := range decisions {
		if ev.Allowed && ev.Consumer == "agmem" {
			sawAllow = true
		}
		if !ev.Allowed && ev.Consumer == "web_fetch" {
			sawBlock = true
		}
	}
	if !sawAllow || !sawBlock {
		t.Fatalf("expected both allow and block decision events, got %+v", decisions)
	}
}

// TC-GAG-SEC-007 (Netguard concurrency leg): 32 concurrent goroutines mixing allowed & blocked requests under -race.
func TestSecurityPipelineHighThroughputConcurrencyRegression(t *testing.T) {
	var okHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		okHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	port := serverPort(t, srv)
	allowedClient := netguard.NewHTTPClient(netguard.Policy{
		Consumer:             "agmem",
		AllowedLoopbackPorts: []uint16{port},
	}, 3*time.Second)
	defer allowedClient.CloseIdleConnections()

	blockedClient := netguard.NewHTTPClient(netguard.Policy{
		Consumer: "web_fetch",
	}, 3*time.Second)
	defer blockedClient.CloseIdleConnections()

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				resp, err := allowedClient.Get(srv.URL)
				if err != nil {
					t.Errorf("goroutine %d allowed GET failed: %v", id, err)
					return
				}
				_ = resp.Body.Close()
			} else {
				target := srv.URL
				if id%4 == 3 {
					target = "http://169.254.169.254/latest/meta-data/"
				}
				resp, err := blockedClient.Get(target)
				if resp != nil {
					_ = resp.Body.Close()
				}
				if !errors.Is(err, netguard.ErrSSRFBlocked) {
					t.Errorf("goroutine %d expected ErrSSRFBlocked for %s, got %v", id, target, err)
				}
			}
		}(g)
	}
	wg.Wait()

	if okHits.Load() != 16 {
		t.Fatalf("okHits = %d, want 16", okHits.Load())
	}
}
