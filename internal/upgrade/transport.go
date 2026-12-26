package upgrade

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
)

const (
	defaultHTTPTimeout    = 30 * time.Second
	defaultMaxRedirects   = 5
	defaultMaxMetadataLen = 4 * 1024 * 1024   // 4 MiB for manifests/checksums/sigs
	defaultMaxArchiveLen  = 256 * 1024 * 1024 // 256 MiB for release archives
)

// ValidateHTTPSURL strictly enforces Gate 2 (Mandatory HTTPS).
// Any non-HTTPS scheme (including http://), malformed URL, missing host, or
// control characters are rejected with ErrInsecureTransport.
func ValidateHTTPSURL(rawURL string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrInsecureTransport)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return nil, fmt.Errorf("%w: URL contains control characters", ErrInsecureTransport)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL %q: %v", ErrInsecureTransport, trimmed, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: scheme %q rejected for %q", ErrInsecureTransport, u.Scheme, trimmed)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("%w: missing host in %q", ErrInsecureTransport, trimmed)
	}
	return u, nil
}

// NewSafeHTTPClient builds the production upgrade HTTP client using netguard
// with mandatory HTTPS and SSRF dial-time protection.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	policy := netguard.Policy{
		Consumer:     "upgrade",
		RequireHTTPS: true,
		MaxRedirects: defaultMaxRedirects,
	}
	client := netguard.NewHTTPClient(policy, timeout)
	return wrapHTTPSOnlyClient(client, defaultMaxRedirects)
}

// NewNetguardTLSClient builds a netguard-protected HTTPS client with a custom
// TLS configuration (and optional loopback allowance for local TLS test servers).
func NewNetguardTLSClient(tlsCfg *tls.Config, allowLoopback bool, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	policy := netguard.Policy{
		Consumer:      "upgrade",
		RequireHTTPS:  true,
		AllowLoopback: allowLoopback,
		MaxRedirects:  defaultMaxRedirects,
	}
	transport := netguard.NewTransport(policy)
	if tlsCfg != nil {
		transport.TLSClientConfig = tlsCfg.Clone()
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			return policy.ValidateURL(req.URL.String())
		},
	}
	return wrapHTTPSOnlyClient(client, defaultMaxRedirects)
}

// wrapHTTPSOnlyClient returns a shallow clone of client whose CheckRedirect
// strictly forbids any HTTP downgrade redirect regardless of the underlying client.
func wrapHTTPSOnlyClient(base *http.Client, maxRedirects int) *http.Client {
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedirects
	}
	cloned := *base
	prevCheck := base.CheckRedirect
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req == nil || req.URL == nil {
			return fmt.Errorf("%w: nil redirect target", ErrInsecureTransport)
		}
		if _, err := ValidateHTTPSURL(req.URL.String()); err != nil {
			return fmt.Errorf("%w: redirect downgrade blocked (%v)", ErrInsecureTransport, err)
		}
		if len(via) > maxRedirects {
			return fmt.Errorf("upgrade: exceeded max redirects (%d)", maxRedirects)
		}
		if prevCheck != nil {
			if err := prevCheck(req, via); err != nil {
				var blocked *netguard.BlockedError
				if errors.As(err, &blocked) && blocked.Reason == netguard.ReasonSchemeDenied {
					return fmt.Errorf("%w: %v", ErrInsecureTransport, err)
				}
				return err
			}
		}
		return nil
	}
	return &cloned
}

func fetchHTTPSBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	if _, err := ValidateHTTPSURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("upgrade: build request for %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", "gag-upgrader")

	resp, err := client.Do(req)
	if err != nil {
		return nil, classifyTransportError(err)
	}
	defer resp.Body.Close()

	// Belt-and-suspenders check on final response URL after any redirects.
	if resp.Request != nil && resp.Request.URL != nil {
		if _, uErr := ValidateHTTPSURL(resp.Request.URL.String()); uErr != nil {
			return nil, uErr
		}
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: HTTP 404 for %s", ErrVersionNotFound, rawURL)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upgrade: unexpected HTTP %d for %s", resp.StatusCode, rawURL)
	}

	limited := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("upgrade: read response %s: %w", rawURL, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("upgrade: response from %s exceeds limit of %d bytes", rawURL, maxBytes)
	}
	return data, nil
}

func fetchHTTPSToWriter(ctx context.Context, client *http.Client, rawURL string, dst io.Writer, maxBytes int64) (int64, error) {
	if _, err := ValidateHTTPSURL(rawURL); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, fmt.Errorf("upgrade: build request for %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", "gag-upgrader")

	resp, err := client.Do(req)
	if err != nil {
		return 0, classifyTransportError(err)
	}
	defer resp.Body.Close()

	if resp.Request != nil && resp.Request.URL != nil {
		if _, uErr := ValidateHTTPSURL(resp.Request.URL.String()); uErr != nil {
			return 0, uErr
		}
	}

	if resp.StatusCode == http.StatusNotFound {
		return 0, fmt.Errorf("%w: HTTP 404 for %s", ErrVersionNotFound, rawURL)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("upgrade: unexpected HTTP %d for %s", resp.StatusCode, rawURL)
	}

	n, err := io.Copy(dst, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return n, fmt.Errorf("upgrade: download %s: %w", rawURL, err)
	}
	if n > maxBytes {
		return n, fmt.Errorf("upgrade: download %s exceeds limit of %d bytes", rawURL, maxBytes)
	}
	return n, nil
}

func classifyTransportError(err error) error {
	if errors.Is(err, ErrInsecureTransport) {
		return err
	}
	var blocked *netguard.BlockedError
	if errors.As(err, &blocked) && blocked.Reason == netguard.ReasonSchemeDenied {
		return fmt.Errorf("%w: %v", ErrInsecureTransport, err)
	}
	return err
}
