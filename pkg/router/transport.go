package router

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
)

// Enterprise transport and TLS security sentinel errors (FUN-131 §2.5).
var (
	ErrInvalidCABundle        = errors.New("router: invalid or unreadable CA bundle")
	ErrInsecureKeyPermissions = errors.New("router: mTLS private key file permissions are looser than 0600")
	ErrInvalidMTLSConfig      = errors.New("router: invalid mTLS client certificate configuration")
	ErrUnsafeTLSConfig        = errors.New("router: InsecureSkipVerify forbidden without explicit AllowUnsafeSkipVerify opt-in")
	ErrInvalidProxyURL        = errors.New("router: invalid proxy URL")
	ErrPlaintextHTTPForbidden = errors.New("router: plaintext http:// is forbidden for non-loopback endpoints")
)

// TransportConfig configures enterprise proxy, custom CA appending, mTLS client certs,
// and optional netguard SSRF dialing.
type TransportConfig struct {
	// Proxy overrides proxy selection: "" inherits global/env, "direct" forces bypass,
	// or an explicit proxy URL (e.g. "http://proxy.example.com:8080").
	Proxy      string
	HTTPProxy  string
	HTTPSProxy string
	NoProxy    string

	// Custom CA sources (appended to cloned x509.SystemCertPool, never replacing system roots).
	CABundlePath string
	CADirPath    string
	CAPEM        []byte
	IgnoreEnvCA  bool // when false, also honors SSL_CERT_FILE / SSL_CERT_DIR if explicit fields are empty

	// Optional mTLS client certificate and private key (key file must be <= 0600).
	ClientCertFile string
	ClientKeyFile  string

	// TLS safety guard: silent InsecureSkipVerify is strictly forbidden.
	// UnsafeSkipVerify ONLY takes effect when AllowUnsafeSkipVerify is also true
	// and no custom CA bundle is configured.
	UnsafeSkipVerify      bool
	AllowUnsafeSkipVerify bool
	OnSecurityWarning     func(msg string)

	// Optional SSRF netguard policy for dialing.
	NetGuardPolicy *netguard.Policy
}

// BuildHTTPTransport builds a hardened *http.Transport respecting enterprise proxy
// overrides (with automatic loopback bypass), appended custom CA roots, 0600-guarded
// mTLS client certificates, and strict prohibition of silent InsecureSkipVerify.
func BuildHTTPTransport(cfg TransportConfig) (*http.Transport, error) {
	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	proxyFn, err := buildProxyFunc(cfg)
	if err != nil {
		return nil, err
	}

	var base *http.Transport
	if cfg.NetGuardPolicy != nil {
		base = netguard.NewTransport(*cfg.NetGuardPolicy)
	} else {
		base = http.DefaultTransport.(*http.Transport).Clone()
		base.DialContext = (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}
	base.TLSClientConfig = tlsCfg
	base.Proxy = proxyFn
	return base, nil
}

func buildTLSConfig(cfg TransportConfig) (*tls.Config, error) {
	hasCustomCA := strings.TrimSpace(cfg.CABundlePath) != "" ||
		strings.TrimSpace(cfg.CADirPath) != "" ||
		len(cfg.CAPEM) > 0

	if cfg.UnsafeSkipVerify {
		if !cfg.AllowUnsafeSkipVerify {
			return nil, fmt.Errorf("%w: set AllowUnsafeSkipVerify explicitly to acknowledge risk", ErrUnsafeTLSConfig)
		}
		if hasCustomCA {
			return nil, fmt.Errorf("%w: conflicting UnsafeSkipVerify and custom CA bundle", ErrUnsafeTLSConfig)
		}
		if cfg.OnSecurityWarning != nil {
			cfg.OnSecurityWarning("TLS certificate verification explicitly disabled via AllowUnsafeSkipVerify")
		}
	}

	// Clone system roots (never replace them with an empty pool).
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}

	caBundle := strings.TrimSpace(cfg.CABundlePath)
	if caBundle == "" && !cfg.IgnoreEnvCA {
		caBundle = strings.TrimSpace(os.Getenv("SSL_CERT_FILE"))
	}
	if caBundle != "" {
		pemBytes, readErr := os.ReadFile(caBundle)
		if readErr != nil {
			return nil, fmt.Errorf("%w: read %q: %v", ErrInvalidCABundle, caBundle, readErr)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("%w: no valid PEM certificates in %q", ErrInvalidCABundle, caBundle)
		}
	}

	caDir := strings.TrimSpace(cfg.CADirPath)
	if caDir == "" && !cfg.IgnoreEnvCA {
		caDir = strings.TrimSpace(os.Getenv("SSL_CERT_DIR"))
	}
	if caDir != "" {
		entries, readErr := os.ReadDir(caDir)
		if readErr != nil {
			return nil, fmt.Errorf("%w: read dir %q: %v", ErrInvalidCABundle, caDir, readErr)
		}
		loaded := 0
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if ext != ".pem" && ext != ".crt" && ext != ".cer" {
				continue
			}
			fpath := filepath.Join(caDir, entry.Name())
			pemBytes, fileErr := os.ReadFile(fpath)
			if fileErr != nil {
				return nil, fmt.Errorf("%w: read %q: %v", ErrInvalidCABundle, fpath, fileErr)
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("%w: invalid PEM in %q", ErrInvalidCABundle, fpath)
			}
			loaded++
		}
		if loaded == 0 && strings.TrimSpace(cfg.CADirPath) != "" {
			return nil, fmt.Errorf("%w: no PEM certificates found in %q", ErrInvalidCABundle, caDir)
		}
	}

	if len(cfg.CAPEM) > 0 {
		if !pool.AppendCertsFromPEM(cfg.CAPEM) {
			return nil, fmt.Errorf("%w: invalid inline CAPEM bytes", ErrInvalidCABundle)
		}
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		RootCAs:            pool,
		InsecureSkipVerify: cfg.UnsafeSkipVerify && cfg.AllowUnsafeSkipVerify,
	}

	certFile := strings.TrimSpace(cfg.ClientCertFile)
	keyFile := strings.TrimSpace(cfg.ClientKeyFile)
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, fmt.Errorf("%w: both ClientCertFile and ClientKeyFile must be set", ErrInvalidMTLSConfig)
		}
		if err := validatePrivateKeyMode(keyFile); err != nil {
			return nil, err
		}
		cert, pairErr := tls.LoadX509KeyPair(certFile, keyFile)
		if pairErr != nil {
			return nil, fmt.Errorf("%w: load keypair: %v", ErrInvalidMTLSConfig, pairErr)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}

func validatePrivateKeyMode(keyFile string) error {
	info, err := os.Stat(keyFile)
	if err != nil {
		return fmt.Errorf("%w: stat key file %q: %v", ErrInvalidMTLSConfig, keyFile, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: key file %q is not a regular file", ErrInvalidMTLSConfig, keyFile)
	}
	perm := info.Mode().Perm()
	// Reject any group/other bits or owner execute bit (must be <= 0600, e.g., 0600 or 0400).
	if perm&0o177 != 0 {
		return fmt.Errorf("%w: %q has mode %04o (require <= 0600)", ErrInsecureKeyPermissions, keyFile, perm)
	}
	return nil
}

func buildProxyFunc(cfg TransportConfig) (func(*http.Request) (*url.URL, error), error) {
	proxyOverride := strings.TrimSpace(cfg.Proxy)
	if strings.EqualFold(proxyOverride, "direct") {
		return func(*http.Request) (*url.URL, error) {
			return nil, nil
		}, nil
	}

	var explicitProxy *url.URL
	if proxyOverride != "" {
		u, err := parseProxyURL(proxyOverride)
		if err != nil {
			return nil, err
		}
		explicitProxy = u
	}

	var cfgHTTPProxy, cfgHTTPSProxy *url.URL
	rawHTTP := strings.TrimSpace(cfg.HTTPProxy)
	if rawHTTP == "" {
		rawHTTP = firstEnv("HTTP_PROXY", "http_proxy")
	}
	if rawHTTP != "" {
		u, err := parseProxyURL(rawHTTP)
		if err != nil {
			return nil, err
		}
		cfgHTTPProxy = u
	}

	rawHTTPS := strings.TrimSpace(cfg.HTTPSProxy)
	if rawHTTPS == "" {
		rawHTTPS = firstEnv("HTTPS_PROXY", "https_proxy")
	}
	if rawHTTPS != "" {
		u, err := parseProxyURL(rawHTTPS)
		if err != nil {
			return nil, err
		}
		cfgHTTPSProxy = u
	}

	rawNoProxy := strings.TrimSpace(cfg.NoProxy)
	if rawNoProxy == "" {
		rawNoProxy = firstEnv("NO_PROXY", "no_proxy")
	}
	noProxyList := parseNoProxyList(rawNoProxy)

	return func(req *http.Request) (*url.URL, error) {
		if req == nil || req.URL == nil {
			return nil, nil
		}
		// Loopback endpoints ALWAYS bypass enterprise proxies so local Ollama/vLLM never breaks.
		if IsLoopbackHost(req.URL.Hostname()) {
			return nil, nil
		}
		if explicitProxy != nil {
			return explicitProxy, nil
		}
		if cfgHTTPProxy != nil || cfgHTTPSProxy != nil {
			if matchesNoProxy(req.URL.Hostname(), req.URL.Port(), noProxyList) {
				return nil, nil
			}
			if strings.EqualFold(req.URL.Scheme, "https") {
				if cfgHTTPSProxy != nil {
					return cfgHTTPSProxy, nil
				}
				return cfgHTTPProxy, nil
			}
			return cfgHTTPProxy, nil
		}
		return nil, nil
	}, nil
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func parseProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: %q", ErrInvalidProxyURL, raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return u, nil
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidProxyURL, u.Scheme)
	}
}

func parseNoProxyList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.ToLower(strings.TrimSpace(p))
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func matchesNoProxy(host, port string, list []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	for _, entry := range list {
		if entry == "*" {
			return true
		}
		eHost, ePort, hasPort := strings.Cut(entry, ":")
		if hasPort && ePort != port {
			continue
		}
		if strings.HasPrefix(eHost, ".") {
			if strings.HasSuffix(h, eHost) || h == eHost[1:] {
				return true
			}
		} else if h == eHost || strings.HasSuffix(h, "."+eHost) {
			return true
		}
	}
	return false
}

// IsLoopbackHost reports whether host is localhost, 127.0.0.0/8, or ::1.
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	if h == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

// ValidateEndpointURL enforces HTTPS for non-loopback endpoints while permitting
// plaintext http:// for local loopback inference servers (127.0.0.1, localhost, ::1).
func ValidateEndpointURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return fmt.Errorf("%w: invalid endpoint URL %q", ErrPlaintextHTTPForbidden, rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return nil
	case "http":
		if IsLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("%w: host %q must use https://", ErrPlaintextHTTPForbidden, u.Hostname())
	default:
		return fmt.Errorf("%w: unsupported scheme %q", ErrPlaintextHTTPForbidden, scheme)
	}
}

// TransportPool caches and reuses *http.Transport connection pools keyed by
// canonical (proxy_profile, tls_profile) fingerprints (FUN-131 §3).
type TransportPool struct {
	mu         sync.Mutex
	transports map[string]*http.Transport
}

// NewTransportPool constructs an empty TransportPool.
func NewTransportPool() *TransportPool {
	return &TransportPool{
		transports: make(map[string]*http.Transport),
	}
}

// Get returns a pooled *http.Transport matching cfg, constructing it on first use.
func (p *TransportPool) Get(cfg TransportConfig) (*http.Transport, error) {
	key := transportProfileKey(cfg)
	p.mu.Lock()
	if tr, ok := p.transports[key]; ok {
		p.mu.Unlock()
		return tr, nil
	}
	p.mu.Unlock()

	tr, err := BuildHTTPTransport(cfg)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if existing, ok := p.transports[key]; ok {
		p.mu.Unlock()
		tr.CloseIdleConnections()
		return existing, nil
	}
	p.transports[key] = tr
	p.mu.Unlock()
	return tr, nil
}

// Size returns the number of distinct pooled transports.
func (p *TransportPool) Size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.transports)
}

func transportProfileKey(cfg TransportConfig) string {
	h := sha256.New()
	write := func(s string) {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	write(cfg.Proxy)
	write(cfg.HTTPProxy)
	write(cfg.HTTPSProxy)
	write(cfg.NoProxy)
	write(cfg.CABundlePath)
	write(cfg.CADirPath)
	h.Write(cfg.CAPEM)
	h.Write([]byte{0})
	write(cfg.ClientCertFile)
	write(cfg.ClientKeyFile)
	if cfg.IgnoreEnvCA {
		write("ignore_env_ca=1")
	}
	if cfg.UnsafeSkipVerify && cfg.AllowUnsafeSkipVerify {
		write("unsafe_skip=1")
	}
	return hex.EncodeToString(h.Sum(nil))
}
