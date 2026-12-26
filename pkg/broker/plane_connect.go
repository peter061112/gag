package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/security/netguard"
)

// handleConnect enforces Plane 4 — Restricted HTTP CONNECT Allowlist Tunnel:
//  1. Allows ONLY port 443.
//  2. Anti-L7-Bypass Guard: refuses CONNECT for ANY host managed by Planes 1-3.
//  3. Requires exact match in AllowedConnectHosts.
//  4. Dials upstream exclusively through netguard (blocking cloud metadata,
//     RFC 1918 private networks, loopback, CGNAT, ULA, and DNS rebinding).
func (b *Broker) handleConnect(w http.ResponseWriter, r *http.Request) {
	authority := strings.TrimSpace(r.Host)
	if authority == "" && r.URL != nil {
		authority = strings.TrimSpace(r.URL.Host)
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil || host == "" || port == "" {
		b.recordDeny(r.Context(), "connect_invalid_authority", "connect", r.Method, authority)
		writeBrokerError(w, http.StatusForbidden, "connect_denied")
		return
	}
	if port != "443" {
		b.recordDeny(r.Context(), "connect_port_denied", "connect", r.Method, authority)
		writeBrokerError(w, http.StatusForbidden, "connect_port_denied")
		return
	}

	normHost := normalizeHostname(host)

	// Anti-L7-Bypass Guard: never tunnel any host managed by Planes 1-3.
	if _, managed := b.managedL7Hosts[normHost]; managed {
		b.recordDeny(r.Context(), "connect_l7_bypass_denied", "connect", r.Method, authority)
		writeBrokerError(w, http.StatusForbidden, "connect_l7_bypass_denied")
		return
	}

	// Exact host allowlist check.
	if _, allowed := b.connectAllowHosts[normHost]; !allowed {
		b.recordDeny(r.Context(), "connect_host_denied", "connect", r.Method, authority)
		writeBrokerError(w, http.StatusForbidden, "connect_host_denied")
		return
	}

	target := net.JoinHostPort(normHost, port)
	upstreamConn, err := b.dialConnectUpstream(r.Context(), normHost, target)
	if err != nil {
		if errors.Is(err, netguard.ErrSSRFBlocked) {
			b.recordDeny(r.Context(), "ssrf_blocked", "connect", r.Method, target)
			writeBrokerError(w, http.StatusForbidden, "ssrf_blocked")
			return
		}
		b.recordDeny(r.Context(), "connect_dial_failed", "connect", r.Method, target)
		writeBrokerError(w, http.StatusBadGateway, "upstream_unavailable")
		return
	}
	defer upstreamConn.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		b.recordDeny(r.Context(), "connect_hijack_unsupported", "connect", r.Method, target)
		writeBrokerError(w, http.StatusNotImplemented, "hijack_unsupported")
		return
	}

	clientConn, brw, err := hj.Hijack()
	if err != nil {
		b.recordDeny(r.Context(), "connect_hijack_failed", "connect", r.Method, target)
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	b.recordConnectAllow(r.Context(), target)

	// Flush any bytes already buffered in the HTTP reader before entering raw splice.
	if brw != nil && brw.Reader.Buffered() > 0 {
		buffered := make([]byte, brw.Reader.Buffered())
		if n, readErr := io.ReadFull(brw.Reader, buffered); n > 0 && readErr == nil {
			if _, wErr := upstreamConn.Write(buffered); wErr != nil {
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstreamConn, clientConn)
		closeWrite(upstreamConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstreamConn)
		closeWrite(clientConn)
	}()
	wg.Wait()
}

func (b *Broker) dialConnectUpstream(ctx context.Context, normHost, target string) (net.Conn, error) {
	if err := b.netguardPolicy.ValidateURL("https://" + target); err != nil {
		return nil, err
	}
	if b.connectDialHook == nil {
		return b.transport.DialContext(ctx, "tcp", target)
	}
	// When the test hook is configured, still perform full DNS resolution and
	// netguard IP policy validation so SSRF rules are exercised identically.
	if err := b.validateResolvedHostPort(ctx, normHost, 443); err != nil {
		return nil, err
	}
	return b.connectDialHook(ctx, "tcp", target)
}

func (b *Broker) validateResolvedHostPort(ctx context.Context, host string, port uint16) error {
	if literal, err := netip.ParseAddr(host); err == nil {
		if blocked, reason := netguard.IsBlockedAddrPort(netip.AddrPortFrom(literal.Unmap(), port), b.netguardPolicy); blocked {
			return &netguard.BlockedError{
				Host:     host,
				Addr:     literal.Unmap().String(),
				Consumer: b.netguardPolicy.Consumer,
				Reason:   reason,
			}
		}
		return nil
	}
	resolver := b.netguardPolicy.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return err
	}
	for _, addr := range addrs {
		if blocked, reason := netguard.IsBlockedAddrPort(netip.AddrPortFrom(addr.Unmap(), port), b.netguardPolicy); blocked {
			return &netguard.BlockedError{
				Host:     host,
				Addr:     addr.Unmap().String(),
				Consumer: b.netguardPolicy.Consumer,
				Reason:   reason,
			}
		}
	}
	return nil
}

func (b *Broker) recordConnectAllow(ctx context.Context, target string) {
	if b.auditSink == nil {
		return
	}
	summary := fmt.Sprintf("plane=%s method=CONNECT target=%s", PlaneConnectTunnel, target)
	redacted, _ := b.redactor.RedactString(summary)
	ev := audit.Event{
		EventType:           "broker.connect.allowed",
		RedactedArgsSummary: redacted,
	}
	attachAuditContext(ctx, &ev)
	_ = b.auditSink.Record(ctx, ev, false)
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// FormatConnectPort returns the canonical port string for CONNECT validation.
func FormatConnectPort(port uint16) string {
	return strconv.Itoa(int(port))
}
