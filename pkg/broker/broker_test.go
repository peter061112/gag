package broker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

type staticTestResolver struct {
	records map[string][]netip.Addr
}

func (r staticTestResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if addrs, ok := r.records[strings.ToLower(host)]; ok {
		return addrs, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func loopbackPortPolicy(rawURL string) netguard.Policy {
	u, err := url.Parse(rawURL)
	if err != nil {
		return netguard.Policy{}
	}
	p, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		return netguard.Policy{}
	}
	return netguard.Policy{
		AllowedLoopbackPorts: []uint16{uint16(p)},
	}
}

func buildGitReceivePackBody(oldOID, newOID, refName string) []byte {
	line := fmt.Sprintf("%s %s %s\x00report-status\n", oldOID, newOID, refName)
	pkt := fmt.Sprintf("%04x%s0000PACK-DATA", len(line)+4, line)
	return []byte(pkt)
}

// TC-GAG-TENANT-005 (G-05):
// Verifies Plane 1 ReadOnly HTTP/API (GET/HEAD/OPTIONS allowed, non-read methods 405,
// built-in + custom credential-issuance path denylist 403, RPC Action & query allowlist
// with HPP defense, server-side AuthHeaders + pluggable vendor-neutral CloudSigner,
// 100% stripping of Set-Cookie / Proxy-* / RFC hop-by-hop headers on ingress & egress,
// standalone 0600 UDS + TCP Server, and redacted zero-secret audit logging).
func TestL7BrokerReadOnlyPlaneSignerAndHeaderStrip(t *testing.T) {
	t.Parallel()

	const injectedAuthVal = "Bearer demo-cred-aaaa1111"
	const signerSigVal = "sig-demo-aaaa1111"

	var sawAuth atomic.Value
	var sawSig atomic.Value
	var sawClientCookie atomic.Value
	var sawClientHop atomic.Value

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth.Store(r.Header.Get("Authorization"))
		sawSig.Store(r.Header.Get("X-Cloud-Signature"))
		sawClientCookie.Store(r.Header.Get("Cookie"))
		sawClientHop.Store(r.Header.Get("X-Client-Hop"))

		// Return headers that MUST be 100% stripped before reaching the Agent container.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "upstream_sid=demo-sess-aaaa; HttpOnly; Secure")
		w.Header().Set("Proxy-Authenticate", "Basic realm=internal")
		w.Header().Set("Proxy-Authorization", "Basic ZGVtbzpkZW1v")
		w.Header().Set("Connection", "X-Upstream-Hop, Keep-Alive")
		w.Header().Set("X-Upstream-Hop", "must-be-stripped")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("Te", "trailers")
		w.Header().Set("Trailers", "X-Trailer")
		w.Header().Set("Upgrade", "h2c")
		w.Header().Set("X-Safe-Header", "preserved")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"items":["cluster-a"]}`))
		}
	}))
	defer upstream.Close()

	auditSink := audit.NewMemSink()
	red := redactor.New()
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}

	b, err := New(Config{
		Routes: []RouteRule{
			{
				Name:             "cloud-ro",
				Plane:            PlaneReadOnlyHTTP,
				PathPrefix:       "/cloud",
				StripPrefix:      true,
				UpstreamURL:      upstream.URL,
				AuthHeaders:      map[string]string{"Authorization": injectedAuthVal},
				Signer:           CloudSignerFunc(func(req *http.Request) error { req.Header.Set("X-Cloud-Signature", signerSigVal); return nil }),
				ExtraDeniedPaths: []string{"/internal/mint"},
				AllowedActions:   []string{"Describe*", "Get*", "List*"},
				AllowedQueryParams: []string{
					"Action", "region",
				},
			},
		},
		NetGuardPolicy: loopbackPortPolicy(upstream.URL),
		AuditSink:      auditSink,
		Redactor:       red,
		Metrics:        metrics,
	})
	if err != nil {
		t.Fatalf("New broker: %v", err)
	}
	defer b.Close()

	// 1. Valid GET / HEAD / OPTIONS forwarded with injected auth + CloudSigner, response headers stripped.
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		req := httptest.NewRequest(method, "/cloud/v1/clusters?Action=DescribeClusters&region=us-east", nil)
		// Attempt to smuggle client headers that must be stripped on ingress.
		req.Header.Set("Authorization", "Bearer agent-smuggled-val")
		req.Header.Set("Cookie", "agent_cookie=bad")
		req.Header.Set("Proxy-Authorization", "Basic bad")
		req.Header.Set("Connection", "X-Client-Hop")
		req.Header.Set("X-Client-Hop", "should-not-reach-upstream")

		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d want 200 body=%s", method, rec.Code, rec.Body.String())
		}
		if got, _ := sawAuth.Load().(string); got != injectedAuthVal {
			t.Fatalf("upstream Authorization=%q want %q", got, injectedAuthVal)
		}
		if got, _ := sawSig.Load().(string); got != signerSigVal {
			t.Fatalf("upstream CloudSigner header=%q want %q", got, signerSigVal)
		}
		if got, _ := sawClientCookie.Load().(string); got != "" {
			t.Fatalf("ingress Cookie was not stripped: %q", got)
		}
		if got, _ := sawClientHop.Load().(string); got != "" {
			t.Fatalf("ingress Connection-nominated header was not stripped: %q", got)
		}

		// Egress header stripping verification.
		for _, banned := range []string{
			"Set-Cookie", "Proxy-Authenticate", "Proxy-Authorization",
			"Connection", "X-Upstream-Hop", "Keep-Alive", "Te", "Trailers", "Transfer-Encoding", "Upgrade",
		} {
			if v := rec.Header().Get(banned); v != "" {
				t.Fatalf("egress forbidden header %q leaked to agent: %q", banned, v)
			}
		}
		if rec.Header().Get("X-Safe-Header") != "preserved" {
			t.Fatalf("safe header missing: %+v", rec.Header())
		}
	}

	// 2. Non-read methods return 405 Method Not Allowed.
	for _, mutMethod := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req := httptest.NewRequest(mutMethod, "/cloud/v1/clusters?Action=DescribeClusters", strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s expected 405, got %d %s", mutMethod, rec.Code, rec.Body.String())
		}
	}

	// 3. Built-in + extensible credential-issuance paths denied with 403 even on GET.
	for _, deniedPath := range []string{
		"/cloud/sts",
		"/cloud/v1/oauth/token",
		"/cloud/api/token/issue",
		"/cloud/v2/credentials",
		"/cloud/keys/private-key",
		"/cloud/secret/rotate",
		"/cloud/internal/mint",
		"/cloud/v1/../sts",
	} {
		req := httptest.NewRequest(http.MethodGet, deniedPath, nil)
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("denied path %s expected 403, got %d %s", deniedPath, rec.Code, rec.Body.String())
		}
	}

	// 4. Disallowed RPC Actions, HPP duplicate Action bypass, and unapproved query params return 403.
	for _, badQuery := range []string{
		"/cloud/v1/clusters?Action=DeleteCluster",
		"/cloud/v1/clusters?Action=DescribeClusters&Action=DeleteCluster",
		"/cloud/v1/clusters?Action=DescribeClusters&evil_param=1",
	} {
		req := httptest.NewRequest(http.MethodGet, badQuery, nil)
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("bad query %s expected 403, got %d %s", badQuery, rec.Code, rec.Body.String())
		}
	}

	// 5. Verify standalone 0600 UDS Server mode end-to-end.
	udsDir := t.TempDir()
	sockPath := filepath.Join(udsDir, "broker.sock")
	udsSrv, err := NewServer(b, ServerConfig{Addr: "unix://" + sockPath})
	if err != nil {
		t.Fatalf("NewServer UDS: %v", err)
	}
	if err := udsSrv.Start(); err != nil {
		t.Fatalf("udsSrv.Start: %v", err)
	}
	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("lstat uds socket: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("UDS permissions=%o, want 0600", perm)
	}
	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	udsResp, err := udsClient.Get("http://unix/cloud/v1/clusters?Action=GetCluster")
	if err != nil {
		t.Fatalf("UDS GET: %v", err)
	}
	udsBody, _ := io.ReadAll(udsResp.Body)
	udsResp.Body.Close()
	if udsResp.StatusCode != http.StatusOK || !strings.Contains(string(udsBody), "cluster-a") {
		t.Fatalf("UDS response mismatch: status=%d body=%s", udsResp.StatusCode, udsBody)
	}
	if err := udsSrv.Shutdown(context.Background()); err != nil {
		t.Fatalf("udsSrv.Shutdown: %v", err)
	}
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("UDS socket should be removed on shutdown, got err=%v", err)
	}

	// 6. Verify symlink UDS path is rejected Fail-Closed.
	symPath := filepath.Join(udsDir, "link.sock")
	_ = os.Symlink(filepath.Join(udsDir, "target"), symPath)
	symSrv, err := NewServer(b, ServerConfig{Network: "unix", Addr: symPath})
	if err != nil {
		t.Fatalf("NewServer symlink: %v", err)
	}
	if err := symSrv.Start(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected symlink UDS Start to fail with ErrInvalidConfig, got %v", err)
	}

	// 7. Audit log verification: zero plaintext upstream credentials ever logged.
	events := auditSink.Events()
	if len(events) == 0 {
		t.Fatalf("expected broker audit events")
	}
	for _, ev := range events {
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), "demo-cred-aaaa1111") || strings.Contains(string(raw), signerSigVal) {
			t.Fatalf("broker audit event leaked credential: %s", raw)
		}
	}
}

// TC-GAG-TENANT-006 (G-06):
// Verifies Fail-Closed config validation, Plane 2 Scoped JSON Body Write (hard DELETE ban,
// streaming 4 MiB cap -> 413, strict JSON syntax/depth/duplicate-key validation -> 400,
// dual path + JSON body target-prefix checks -> 403), Plane 3 Single-Repo Git Smart-HTTP
// (traversal & foreign repo 403, 32 MiB cap -> 413, upload-pack vs receive-pack default OFF
// + branch/ref allowlist), Plane 4 Restricted HTTP CONNECT (port 443 only, exact host allowlist,
// Anti-L7-Bypass guard, netguard SSRF blocking, and valid CONNECT tunnel), plus per-hop
// redirect SSRF protection via netguard.
func TestL7BrokerScopedWriteGitSmartHTTPAndConnectGuard(t *testing.T) {
	t.Parallel()

	// 1. Fail-Closed config validation checks.
	invalidConfigs := []struct {
		name string
		cfg  Config
		want error
	}{
		{"empty_config", Config{}, ErrInvalidConfig},
		{"unknown_plane", Config{Routes: []RouteRule{{Name: "r1", Plane: PlaneType("transparent"), UpstreamURL: "https://api.example.com"}}}, ErrInvalidConfig},
		{"duplicate_route_name", Config{Routes: []RouteRule{
			{Name: "dup", Plane: PlaneReadOnlyHTTP, PathPrefix: "/a", UpstreamURL: "https://api.example.com"},
			{Name: "dup", Plane: PlaneReadOnlyHTTP, PathPrefix: "/b", UpstreamURL: "https://api.example.com"},
		}}, ErrConfigConflict},
		{"conflicting_route_key", Config{Routes: []RouteRule{
			{Name: "r1", Plane: PlaneReadOnlyHTTP, PathPrefix: "/api", UpstreamURL: "https://api.example.com"},
			{Name: "r2", Plane: PlaneReadOnlyHTTP, PathPrefix: "/api", UpstreamURL: "https://api2.example.com"},
		}}, ErrConfigConflict},
		{"plane2_delete_banned", Config{Routes: []RouteRule{
			{Name: "w1", Plane: PlaneScopedJSONWrite, UpstreamURL: "https://wiki.example.com", AllowedMethods: []string{"POST", "DELETE"}, AllowedPathPrefixes: []string{"/docs"}, AllowedBodyTargetPrefixes: []string{"kb/"}},
		}}, ErrInvalidConfig},
		{"plane2_cap_over_4mib", Config{Routes: []RouteRule{
			{Name: "w1", Plane: PlaneScopedJSONWrite, UpstreamURL: "https://wiki.example.com", MaxBodyBytes: MaxScopedWriteBodyBytes + 1, AllowedPathPrefixes: []string{"/docs"}, AllowedBodyTargetPrefixes: []string{"kb/"}},
		}}, ErrInvalidConfig},
		{"plane3_cap_over_32mib", Config{Routes: []RouteRule{
			{Name: "g1", Plane: PlaneGitSmartHTTP, UpstreamURL: "https://git.example.com", AllowedRepoPath: "/org/app.git", MaxBodyBytes: MaxGitBodyBytes + 1},
		}}, ErrInvalidConfig},
		{"plane3_push_without_refs", Config{Routes: []RouteRule{
			{Name: "g1", Plane: PlaneGitSmartHTTP, UpstreamURL: "https://git.example.com", AllowedRepoPath: "/org/app.git", AllowReceivePack: true},
		}}, ErrInvalidConfig},
		{"plane3_traversal_repo", Config{Routes: []RouteRule{
			{Name: "g1", Plane: PlaneGitSmartHTTP, UpstreamURL: "https://git.example.com", AllowedRepoPath: "/org/../app.git"},
		}}, ErrInvalidConfig},
		{"connect_l7_bypass_conflict", Config{
			Routes:              []RouteRule{{Name: "ro", Plane: PlaneReadOnlyHTTP, MatchHost: "api.example.com", UpstreamURL: "https://api.example.com"}},
			AllowedConnectHosts: []string{"api.example.com"},
		}, ErrConfigConflict},
		{"connect_wildcard_rejected", Config{
			AllowedConnectHosts: []string{"*.example.com"},
		}, ErrInvalidConfig},
	}
	for _, tc := range invalidConfigs {
		if _, err := New(tc.cfg); !errors.Is(err, tc.want) {
			t.Fatalf("config case %s: expected %v, got %v", tc.name, tc.want, err)
		}
	}

	// Start local mock upstream handling Plane 1 redirect SSRF, Plane 2 writes, and Plane 3 Git.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/redirect-meta":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		case r.URL.Path == "/redirect-cross-origin":
			http.Redirect(w, r, "https://other.example.com/steal", http.StatusFound)
			return
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"upstream_ok":true}`))
		}
	}))
	defer upstream.Close()

	uParsed, _ := url.Parse(upstream.URL)
	uPort, _ := strconv.ParseUint(uParsed.Port(), 10, 16)

	ngPolicy := netguard.Policy{
		AllowedLoopbackPorts: []uint16{uint16(uPort)},
		Resolver: staticTestResolver{
			records: map[string][]netip.Addr{
				"tunnel-ok.example.com":       {netip.MustParseAddr("93.184.216.34")},
				"meta-rebind.example.com":     {netip.MustParseAddr("169.254.169.254")},
				"rfc1918-rebind.example.com":  {netip.MustParseAddr("192.168.1.10")},
				"loopback-rebind.example.com": {netip.MustParseAddr("127.0.0.1")},
				"other.example.com":           {netip.MustParseAddr("93.184.216.35")},
			},
		},
	}

	auditSink := audit.NewMemSink()
	b, err := New(Config{
		Routes: []RouteRule{
			{
				Name:        "ro-redir",
				Plane:       PlaneReadOnlyHTTP,
				MatchHost:   "api.example.com",
				PathPrefix:  "/",
				UpstreamURL: upstream.URL,
			},
			{
				Name:                      "wiki-write",
				Plane:                     PlaneScopedJSONWrite,
				PathPrefix:                "/wiki",
				StripPrefix:               true,
				UpstreamURL:               upstream.URL,
				MaxJSONDepth:              4,
				AllowedPathPrefixes:       []string{"/spaces/docs"},
				BodyTargetFields:          []string{"meta.space", "target"},
				AllowedBodyTargetPrefixes: []string{"kb-public/notes"},
			},
			{
				Name:            "git-ro",
				Plane:           PlaneGitSmartHTTP,
				PathPrefix:      "/git-ro",
				StripPrefix:     true,
				UpstreamURL:     upstream.URL,
				AllowedRepoPath: "/acme/service.git",
			},
			{
				Name:             "git-push-scoped",
				Plane:            PlaneGitSmartHTTP,
				PathPrefix:       "/git-rw",
				StripPrefix:      true,
				UpstreamURL:      upstream.URL,
				AllowedRepoPath:  "/acme/service.git",
				AllowReceivePack: true,
				AllowedPushRefs:  []string{"refs/heads/agent/*"},
			},
			{
				Name:                "connect-allow",
				Plane:               PlaneConnectTunnel,
				AllowedConnectHosts: []string{"tunnel-ok.example.com", "meta-rebind.example.com", "rfc1918-rebind.example.com", "loopback-rebind.example.com"},
			},
		},
		NetGuardPolicy: ngPolicy,
		AuditSink:      auditSink,
	})
	if err != nil {
		t.Fatalf("New broker: %v", err)
	}
	defer b.Close()

	// 2. Per-hop redirect SSRF protection via netguard.
	for _, redirPath := range []string{"/redirect-meta", "/redirect-cross-origin"} {
		req := httptest.NewRequest(http.MethodGet, "http://api.example.com"+redirPath, nil)
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "ssrf_blocked") {
			t.Fatalf("redirect %s expected 403 ssrf_blocked, got %d %s", redirPath, rec.Code, rec.Body.String())
		}
	}

	// 3. Plane 2: Scoped JSON Body Write checks.
	// 3a. DELETE hard banned.
	reqDel := httptest.NewRequest(http.MethodDelete, "/wiki/spaces/docs/page1", strings.NewReader(`{"target":"kb-public/notes/p1"}`))
	recDel := httptest.NewRecorder()
	b.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Plane 2 DELETE expected 405, got %d", recDel.Code)
	}

	// 3b. Streaming > 4 MiB payload -> 413 Request Entity Too Large (even with unknown ContentLength = -1).
	oversized := bytes.Repeat([]byte("a"), int(MaxScopedWriteBodyBytes)+512*1024)
	reqBig := httptest.NewRequest(http.MethodPost, "/wiki/spaces/docs/page1", bytes.NewReader(oversized))
	reqBig.ContentLength = -1
	recBig := httptest.NewRecorder()
	b.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Plane 2 4.5MiB expected 413, got %d %s", recBig.Code, recBig.Body.String())
	}

	// 3c. Invalid JSON, trailing garbage, duplicate key smuggling, excessive nesting depth -> 400.
	badJSONs := []string{
		`{not-json`,
		`["array-not-object"]`,
		`{"target":"kb-public/notes/p1"} trailing`,
		`{"target":"kb-public/notes/p1","target":"kb-secret/admin"}`,
		`{"target":"kb-public/notes/p1","a":{"b":{"c":{"d":{"e":1}}}}}`, // depth 6 > maxDepth 4
	}
	for _, body := range badJSONs {
		req := httptest.NewRequest(http.MethodPost, "/wiki/spaces/docs/page1", strings.NewReader(body))
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("Plane 2 bad JSON %q expected 400, got %d %s", body, rec.Code, rec.Body.String())
		}
	}

	// 3d. Out-of-scope path or out-of-scope body target prefix -> 403.
	outOfScope := []struct {
		path string
		body string
	}{
		{"/wiki/spaces/docs-evil/page1", `{"target":"kb-public/notes/p1"}`},
		{"/wiki/spaces/admin/page1", `{"target":"kb-public/notes/p1"}`},
		{"/wiki/spaces/docs/../admin/page1", `{"target":"kb-public/notes/p1"}`},
		{"/wiki/spaces/docs/page1", `{"target":"kb-public/notes-evil/p1"}`},
		{"/wiki/spaces/docs/page1", `{"target":"kb-public/notes/../secret/p1"}`},
		{"/wiki/spaces/docs/page1", `{"other":"no-target-field"}`},
	}
	for _, tc := range outOfScope {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Plane 2 out-of-scope (%s, %s) expected 403, got %d %s", tc.path, tc.body, rec.Code, rec.Body.String())
		}
	}

	// 3e. Authorized path + authorized dotted JSON body target -> 200 OK.
	reqWriteOK := httptest.NewRequest(http.MethodPost, "/wiki/spaces/docs/page1", strings.NewReader(`{"meta":{"space":"kb-public/notes/runbook"},"body":"updated"}`))
	recWriteOK := httptest.NewRecorder()
	b.ServeHTTP(recWriteOK, reqWriteOK)
	if recWriteOK.Code != http.StatusOK {
		t.Fatalf("Plane 2 valid write expected 200, got %d %s", recWriteOK.Code, recWriteOK.Body.String())
	}

	// 4. Plane 3: Single-Repo Git Smart-HTTP checks.
	gitDenied := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/git-ro/acme/other.git/info/refs?service=git-upload-pack"},
		{http.MethodGet, "/git-ro/acme/service.git/../other.git/info/refs?service=git-upload-pack"},
		{http.MethodGet, "/git-ro/acme/service.git/%2e%2e/other.git/info/refs?service=git-upload-pack"},
		{http.MethodGet, "/git-ro/acme//service.git/info/refs?service=git-upload-pack"},
		{http.MethodGet, "/git-ro/acme/service.git/config"},
		{http.MethodGet, "/git-ro/acme/service.git/info/refs?service=git-receive-pack"},
		{http.MethodGet, "/git-ro/acme/service.git/info/refs?service=git-upload-pack&service=git-receive-pack"},
		{http.MethodPost, "/git-ro/acme/service.git/git-receive-pack"},
	}
	for _, tc := range gitDenied {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("0000"))
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Plane 3 denied (%s %s) expected 403, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 4a. Streaming > 32 MiB git-upload-pack -> 413.
	overGit := make([]byte, int(MaxGitBodyBytes)+1024*1024)
	reqBigGit := httptest.NewRequest(http.MethodPost, "/git-ro/acme/service.git/git-upload-pack", bytes.NewReader(overGit))
	reqBigGit.ContentLength = -1
	recBigGit := httptest.NewRecorder()
	b.ServeHTTP(recBigGit, reqBigGit)
	if recBigGit.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Plane 3 33MiB expected 413, got %d %s", recBigGit.Code, recBigGit.Body.String())
	}

	// 4b. Authorized git-upload-pack (GET info/refs + POST git-upload-pack) -> 200 OK.
	reqInfoOK := httptest.NewRequest(http.MethodGet, "/git-ro/acme/service.git/info/refs?service=git-upload-pack", nil)
	recInfoOK := httptest.NewRecorder()
	b.ServeHTTP(recInfoOK, reqInfoOK)
	if recInfoOK.Code != http.StatusOK {
		t.Fatalf("Plane 3 git-upload-pack info/refs expected 200, got %d %s", recInfoOK.Code, recInfoOK.Body.String())
	}
	reqUploadOK := httptest.NewRequest(http.MethodPost, "/git-ro/acme/service.git/git-upload-pack", strings.NewReader("0000"))
	recUploadOK := httptest.NewRecorder()
	b.ServeHTTP(recUploadOK, reqUploadOK)
	if recUploadOK.Code != http.StatusOK {
		t.Fatalf("Plane 3 POST git-upload-pack expected 200, got %d %s", recUploadOK.Code, recUploadOK.Body.String())
	}

	// 4c. Scoped git-receive-pack with ref allowlist: agent/* allowed, main & ref-deletion denied.
	oidOld := strings.Repeat("a", 40)
	oidNew := strings.Repeat("b", 40)
	reqPushOK := httptest.NewRequest(http.MethodPost, "/git-rw/acme/service.git/git-receive-pack",
		bytes.NewReader(buildGitReceivePackBody(oidOld, oidNew, "refs/heads/agent/fix-1")))
	recPushOK := httptest.NewRecorder()
	b.ServeHTTP(recPushOK, reqPushOK)
	if recPushOK.Code != http.StatusOK {
		t.Fatalf("Plane 3 allowed push ref expected 200, got %d %s", recPushOK.Code, recPushOK.Body.String())
	}

	for _, badBody := range [][]byte{
		buildGitReceivePackBody(oidOld, oidNew, "refs/heads/main"),
		buildGitReceivePackBody(oidOld, zeroGitOID, "refs/heads/agent/fix-1"),
		[]byte("malformed-pkt-line"),
	} {
		req := httptest.NewRequest(http.MethodPost, "/git-rw/acme/service.git/git-receive-pack", bytes.NewReader(badBody))
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Plane 3 forbidden push expected 403, got %d %s", rec.Code, rec.Body.String())
		}
	}

	// 5. Plane 4: Restricted HTTP CONNECT checks + real hijacked tunnel test.
	// Prepare an echo backend for the validated port-443 tunnel test.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	b.connectDialHook = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, echoLn.Addr().String())
	}

	connectDenied := []struct {
		name string
		host string
		code string
	}{
		{"non_443_port_80", "tunnel-ok.example.com:80", "connect_port_denied"},
		{"non_443_port_8443", "tunnel-ok.example.com:8443", "connect_port_denied"},
		{"unlisted_host", "evil.example.com:443", "connect_host_denied"},
		{"l7_managed_bypass", "api.example.com:443", "connect_l7_bypass_denied"},
		{"ssrf_metadata_rebind", "meta-rebind.example.com:443", "ssrf_blocked"},
		{"ssrf_rfc1918_rebind", "rfc1918-rebind.example.com:443", "ssrf_blocked"},
		{"ssrf_loopback_rebind", "loopback-rebind.example.com:443", "ssrf_blocked"},
	}
	for _, tc := range connectDenied {
		req := httptest.NewRequest(http.MethodConnect, "http://"+tc.host, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), tc.code) {
			t.Fatalf("CONNECT %s (%s) expected 403 %s, got %d %s", tc.name, tc.host, tc.code, rec.Code, rec.Body.String())
		}
	}

	// Full live TCP Server CONNECT tunnel test (HTTP/1.1 200 Connection Established + bidirectional echo).
	tcpSrv, err := NewServer(b, ServerConfig{Addr: "tcp://127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer TCP: %v", err)
	}
	if err := tcpSrv.Start(); err != nil {
		t.Fatalf("tcpSrv.Start: %v", err)
	}
	defer tcpSrv.Shutdown(context.Background())

	rawConn, err := net.DialTimeout("tcp", tcpSrv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial broker TCP: %v", err)
	}
	_, _ = io.WriteString(rawConn, "CONNECT tunnel-ok.example.com:443 HTTP/1.1\r\nHost: tunnel-ok.example.com:443\r\n\r\n")
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200 Connection Established") {
		rawConn.Close()
		t.Fatalf("CONNECT expected 200 Connection Established, got %q err=%v", statusLine, err)
	}
	// Consume blank line ending HTTP response headers.
	if blank, err := br.ReadString('\n'); err != nil || blank != "\r\n" {
		rawConn.Close()
		t.Fatalf("expected blank header terminator, got %q err=%v", blank, err)
	}
	const tunnelMsg = "hello-over-443-tunnel\n"
	if _, err := io.WriteString(rawConn, tunnelMsg); err != nil {
		rawConn.Close()
		t.Fatalf("write tunnel payload: %v", err)
	}
	echoed, err := br.ReadString('\n')
	if err != nil || echoed != tunnelMsg {
		rawConn.Close()
		t.Fatalf("tunnel echo=%q want %q err=%v", echoed, tunnelMsg, err)
	}
	rawConn.Close()

	// Wait briefly for server goroutine to decrement activeConns back to 0.
	deadline := time.Now().Add(2 * time.Second)
	for b.ActiveConnections() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if b.ActiveConnections() != 0 {
		t.Fatalf("expected ActiveConnections==0 after tunnel close, got %d", b.ActiveConnections())
	}
}

// TC-GAG-TENANT-007 (G-07):
// 16-client -race concurrency regression combining multi-tenant same-session_id
// steer/cancel isolation, multi-role RBAC + Cookie/PAT/CSRF/cookieOnly HTTP middleware,
// and concurrent traffic across all 4 gag-ro-broker planes, asserting zero data races,
// zero cross-tenant pollution, zero credential leakage, and zero leaked Run/connection slots.
func TestMultiTenantAndL7BrokerConcurrencyRegression(t *testing.T) {
	t.Parallel()

	const brokerCred = "Bearer broker-secret-aaaa1111"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "upstream_secret=cookie-val-aaaa1111")
		w.Header().Set("Connection", "X-Hop-Secret")
		w.Header().Set("X-Hop-Secret", "drop-me")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"path":%q,"ok":true}`, r.URL.Path)
	}))
	defer upstream.Close()

	uParsed, _ := url.Parse(upstream.URL)
	uPort, _ := strconv.ParseUint(uParsed.Port(), 10, 16)

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	auditSink := audit.NewMemSink()
	red := redactor.New()
	reg := telemetry.NewRegistry()
	metrics, _ := telemetry.NewStandardMetrics(reg)

	b, err := New(Config{
		Routes: []RouteRule{
			{
				Name:           "ro-api",
				Plane:          PlaneReadOnlyHTTP,
				PathPrefix:     "/ro",
				StripPrefix:    true,
				UpstreamURL:    upstream.URL,
				AuthHeaders:    map[string]string{"Authorization": brokerCred},
				Signer:         CloudSignerFunc(func(req *http.Request) error { req.Header.Set("X-Sig", "ok"); return nil }),
				AllowedActions: []string{"Describe*", "List*"},
			},
			{
				Name:                      "scoped-write",
				Plane:                     PlaneScopedJSONWrite,
				PathPrefix:                "/write",
				StripPrefix:               true,
				UpstreamURL:               upstream.URL,
				AllowedPathPrefixes:       []string{"/kb"},
				AllowedBodyTargetPrefixes: []string{"team/docs"},
			},
			{
				Name:            "git-plane",
				Plane:           PlaneGitSmartHTTP,
				PathPrefix:      "/git",
				StripPrefix:     true,
				UpstreamURL:     upstream.URL,
				AllowedRepoPath: "/org/repo.git",
			},
			{
				Name:                "connect-plane",
				Plane:               PlaneConnectTunnel,
				AllowedConnectHosts: []string{"safe-tunnel.example.com"},
			},
		},
		NetGuardPolicy: netguard.Policy{
			AllowedLoopbackPorts: []uint16{uint16(uPort)},
			Resolver: staticTestResolver{
				records: map[string][]netip.Addr{
					"safe-tunnel.example.com": {netip.MustParseAddr("93.184.216.34")},
				},
			},
		},
		AuditSink: auditSink,
		Redactor:  red,
		Metrics:   metrics,
	})
	if err != nil {
		t.Fatalf("New broker: %v", err)
	}
	defer b.Close()
	b.connectDialHook = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, echoLn.Addr().String())
	}

	tcpSrv, err := NewServer(b, ServerConfig{Addr: "tcp://127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := tcpSrv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer tcpSrv.Shutdown(context.Background())

	ctrl := tenant.NewRunController()
	visGuard := tenant.NewVisibilityGuard(tenant.VisibilityGuardConfig{AuditSink: auditSink, Metrics: metrics})

	const csrfToken = "csrf-conc-aaaa1111"
	mw := tenant.NewMiddleware(tenant.MiddlewareConfig{
		ResolvePrincipal: func(r *http.Request) (spi.Principal, error) {
			return tenant.RequirePrincipal(r.Context())
		},
		ResolveCSRFToken: func(_ *http.Request, _ spi.Principal) (string, error) {
			return csrfToken, nil
		},
		AllowedOrigins: []string{"https://console.example.com"},
		AuditSink:      auditSink,
		Metrics:        metrics,
	})
	protectedMutate := mw.Protect(tenant.RoutePolicy{
		Action:        tenant.ActionWriteOwn,
		Mutating:      true,
		RequiredScope: "runs:write",
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := tenant.RequirePrincipal(r.Context())
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"owner":%q}`, p.OwnerID())
	}))

	const clients = 16
	var wg sync.WaitGroup
	errCh := make(chan error, clients*4)

	for i := 0; i < clients; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			tenantID := fmt.Sprintf("tenant-%d", i%4)
			subj := fmt.Sprintf("user-%d", i)

			role := spi.RoleUser
			authType := spi.AuthTypeCookie
			scopes := []string{"runs:read", "runs:write"}
			vis := spi.VisibilityDefault
			switch i % 4 {
			case 1:
				authType = spi.AuthTypePAT
			case 2:
				role = spi.RoleGlobalReadOnly
				authType = spi.AuthTypeOIDCJWT
			case 3:
				vis = spi.VisibilityRestricted
			}

			p := spi.Principal{
				Subject:    subj,
				TenantID:   tenantID,
				Roles:      []spi.Role{role},
				Scopes:     scopes,
				AuthType:   authType,
				AppScope:   "gag-app",
				Visibility: vis,
			}
			ctx, err := tenant.AttachPrincipal(context.Background(), p)
			if err != nil {
				errCh <- fmt.Errorf("client %d attach: %w", i, err)
				return
			}

			// A. Multi-tenant RunKey isolation with identical session_id="shared-id".
			if !p.IsReadOnly() {
				run, release, err := ctrl.Start(ctx, "shared-id")
				if err != nil {
					errCh <- fmt.Errorf("client %d Start: %w", i, err)
					return
				}
				steerMsg := "steer-" + p.OwnerID()
				if err := ctrl.Steer(ctx, "shared-id", steerMsg); err != nil {
					release()
					errCh <- fmt.Errorf("client %d Steer: %w", i, err)
					return
				}
				if i%2 == 0 {
					_ = ctrl.Cancel(ctx, "shared-id")
				}
				steers := run.Steers()
				if len(steers) != 1 || steers[0] != steerMsg {
					release()
					errCh <- fmt.Errorf("client %d cross-tenant steer pollution: got=%v want=%s", i, steers, steerMsg)
					return
				}
				release()
			}

			// B. VisibilityRestricted leak check.
			if p.IsRestricted() {
				if err := visGuard.AllowAGMemSync(ctx, spi.VisibilityDefault); !errors.Is(err, tenant.ErrVisibilityRestricted) {
					errCh <- fmt.Errorf("client %d restricted AGMem not blocked", i)
					return
				}
			}

			// C. HTTP Middleware check (Cookie+CSRF vs PAT vs ReadOnly).
			req := httptest.NewRequest(http.MethodPost, "/api/runs", nil).WithContext(ctx)
			if authType == spi.AuthTypeCookie {
				req.Header.Set(tenant.DefaultCSRFHeader, csrfToken)
				req.Header.Set("Origin", "https://console.example.com")
			}
			rec := httptest.NewRecorder()
			protectedMutate.ServeHTTP(rec, req)
			if p.IsReadOnly() {
				if rec.Code != http.StatusForbidden {
					errCh <- fmt.Errorf("client %d readonly expected 403 got %d", i, rec.Code)
					return
				}
			} else if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), p.OwnerID()) {
				errCh <- fmt.Errorf("client %d middleware got %d %s", i, rec.Code, rec.Body.String())
				return
			}

			// D. Concurrent hits across all 4 gag-ro-broker planes.
			switch i % 4 {
			case 0: // Plane 1 ReadOnly
				r1 := httptest.NewRequest(http.MethodGet, "/ro/v1/nodes?Action=DescribeNodes", nil).WithContext(ctx)
				w1 := httptest.NewRecorder()
				b.ServeHTTP(w1, r1)
				if w1.Code != http.StatusOK || w1.Header().Get("Set-Cookie") != "" || strings.Contains(w1.Body.String(), "broker-secret") {
					errCh <- fmt.Errorf("client %d plane1 failed: %d %s", i, w1.Code, w1.Body.String())
					return
				}
			case 1: // Plane 2 Scoped JSON Write
				r2 := httptest.NewRequest(http.MethodPost, "/write/kb/item", strings.NewReader(`{"target":"team/docs/a"}`)).WithContext(ctx)
				w2 := httptest.NewRecorder()
				b.ServeHTTP(w2, r2)
				if w2.Code != http.StatusOK || w2.Header().Get("Set-Cookie") != "" {
					errCh <- fmt.Errorf("client %d plane2 failed: %d %s", i, w2.Code, w2.Body.String())
					return
				}
			case 2: // Plane 3 Git Smart-HTTP
				r3 := httptest.NewRequest(http.MethodGet, "/git/org/repo.git/info/refs?service=git-upload-pack", nil).WithContext(ctx)
				w3 := httptest.NewRecorder()
				b.ServeHTTP(w3, r3)
				if w3.Code != http.StatusOK || w3.Header().Get("Set-Cookie") != "" {
					errCh <- fmt.Errorf("client %d plane3 failed: %d %s", i, w3.Code, w3.Body.String())
					return
				}
			case 3: // Plane 4 CONNECT Tunnel
				conn, err := net.DialTimeout("tcp", tcpSrv.Addr(), 2*time.Second)
				if err != nil {
					errCh <- fmt.Errorf("client %d connect dial: %w", i, err)
					return
				}
				_, _ = io.WriteString(conn, "CONNECT safe-tunnel.example.com:443 HTTP/1.1\r\nHost: safe-tunnel.example.com:443\r\n\r\n")
				br := bufio.NewReader(conn)
				line, err := br.ReadString('\n')
				if err != nil || !strings.Contains(line, "200") {
					conn.Close()
					errCh <- fmt.Errorf("client %d connect status=%q err=%v", i, line, err)
					return
				}
				_, _ = br.ReadString('\n')
				msg := fmt.Sprintf("ping-%d\n", i)
				_, _ = io.WriteString(conn, msg)
				got, err := br.ReadString('\n')
				conn.Close()
				if err != nil || got != msg {
					errCh <- fmt.Errorf("client %d tunnel echo=%q want %q err=%v", i, got, msg, err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify zero active Run slots and zero active broker connections after teardown.
	if ctrl.ActiveCount() != 0 {
		t.Fatalf("leaked active runs: %d", ctrl.ActiveCount())
	}
	deadline := time.Now().Add(2 * time.Second)
	for b.ActiveConnections() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if b.ActiveConnections() != 0 {
		t.Fatalf("leaked active broker connections: %d", b.ActiveConnections())
	}

	// Verify ZERO credential leakage across every recorded audit event.
	for _, ev := range auditSink.Events() {
		raw, _ := json.Marshal(ev)
		s := string(raw)
		if strings.Contains(s, "broker-secret-aaaa1111") || strings.Contains(s, "cookie-val-aaaa1111") {
			t.Fatalf("credential leaked into audit log: %s", s)
		}
	}
}

func TestBrokerAdditionalEdgeCases(t *testing.T) {
	t.Parallel()

	// StripForbiddenHeaders helper test.
	h := http.Header{}
	h.Set("Set-Cookie", "sid=123")
	h.Set("Connection", "X-Custom-Drop")
	h.Set("X-Custom-Drop", "secret")
	h.Set("Keep-Alive", "timeout=5")
	h.Set("X-Keep", "ok")
	StripForbiddenHeaders(h)
	if h.Get("Set-Cookie") != "" || h.Get("X-Custom-Drop") != "" || h.Get("Keep-Alive") != "" || h.Get("X-Keep") != "ok" {
		t.Fatalf("StripForbiddenHeaders unexpected result: %+v", h)
	}

	// Signer failure returns 502 Bad Gateway.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b, err := New(Config{
		Routes: []RouteRule{
			{
				Name:               "signer-err",
				Plane:              PlaneReadOnlyHTTP,
				PathPrefix:         "/fail-sign",
				UpstreamURL:        upstream.URL,
				RequireActionParam: true,
				AllowedActions:     []string{"Get*"},
				Signer: CloudSignerFunc(func(_ *http.Request) error {
					return errors.New("mock signer error")
				}),
			},
		},
		NetGuardPolicy: loopbackPortPolicy(upstream.URL),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer b.Close()

	// Missing required Action param -> 403.
	recNoAct := httptest.NewRecorder()
	b.ServeHTTP(recNoAct, httptest.NewRequest(http.MethodGet, "/fail-sign/item", nil))
	if recNoAct.Code != http.StatusForbidden {
		t.Fatalf("missing required Action expected 403, got %d", recNoAct.Code)
	}

	// Valid Action but Signer fails -> 502.
	recSignErr := httptest.NewRecorder()
	b.ServeHTTP(recSignErr, httptest.NewRequest(http.MethodGet, "/fail-sign/item?Action=GetItem", nil))
	if recSignErr.Code != http.StatusBadGateway {
		t.Fatalf("signer error expected 502, got %d", recSignErr.Code)
	}

	// Unknown route & disallowed scheme -> 403.
	recNoRoute := httptest.NewRecorder()
	b.ServeHTTP(recNoRoute, httptest.NewRequest(http.MethodGet, "/unknown", nil))
	if recNoRoute.Code != http.StatusForbidden {
		t.Fatalf("unmatched route expected 403, got %d", recNoRoute.Code)
	}
	reqBadScheme := httptest.NewRequest(http.MethodGet, "http://example.com/x", nil)
	reqBadScheme.URL.Scheme = "file"
	recBadScheme := httptest.NewRecorder()
	b.ServeHTTP(recBadScheme, reqBadScheme)
	if recBadScheme.Code != http.StatusForbidden {
		t.Fatalf("file scheme expected 403, got %d", recBadScheme.Code)
	}

	// Server error branches.
	if _, err := NewServer(nil, ServerConfig{Addr: "127.0.0.1:0"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil broker expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewServer(b, ServerConfig{Network: "udp", Addr: "127.0.0.1:0"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("udp network expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewServer(b, ServerConfig{Network: "tcp", Addr: ""}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty addr expected ErrInvalidConfig, got %v", err)
	}

	// Server Close on unstarted server is a safe no-op, and Start twice fails.
	srv, err := NewServer(b, ServerConfig{Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if srv.Addr() != "" {
		t.Fatalf("unstarted Addr should be empty")
	}
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("unstarted Shutdown: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("unstarted Close: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := srv.Start(); err == nil {
		t.Fatalf("double Start must fail")
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Stale UDS socket cleanup & non-socket regular file rejection.
	udsTmp := t.TempDir()
	staleSock := filepath.Join(udsTmp, "stale.sock")
	staleLn, err := net.Listen("unix", staleSock)
	if err != nil {
		t.Fatalf("create stale sock: %v", err)
	}
	// Close without removing? Go's UnixListener unlinks on Close by default unless SetUnlinkOnClose(false).
	if ul, ok := staleLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = staleLn.Close()
	staleSrv, err := NewServer(b, ServerConfig{Network: "unix", Addr: staleSock})
	if err != nil {
		t.Fatalf("NewServer stale: %v", err)
	}
	if err := staleSrv.Start(); err != nil {
		t.Fatalf("Start should clean up stale socket: %v", err)
	}
	if err := staleSrv.Shutdown(nil); err != nil {
		t.Fatalf("Shutdown(nil): %v", err)
	}

	regFile := filepath.Join(udsTmp, "regular.file")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	regSrv, _ := NewServer(b, ServerConfig{Network: "unix", Addr: regFile})
	if err := regSrv.Start(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("regular file UDS expected ErrInvalidConfig, got %v", err)
	}

	// Exhaustive config validation error branches.
	extraInvalidCfgs := []Config{
		{Routes: []RouteRule{{Name: "", Plane: PlaneReadOnlyHTTP, UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "c", Plane: PlaneConnectTunnel}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, UpstreamURL: ""}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, UpstreamURL: "https://a.example.com/\x01"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, UpstreamURL: "ftp://a.example.com"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, UpstreamURL: "https://"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, UpstreamURL: "https://user:pw@a.example.com"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, UpstreamURL: "https://a.example.com?q=1"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, PathPrefix: "no-slash", UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, PathPrefix: "/a/../b", UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, MatchHost: "bad/*.com", UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, MatchHost: ":8080", UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, ExtraDeniedPaths: []string{""}, UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "r", Plane: PlaneReadOnlyHTTP, AllowedActions: []string{""}, UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "w", Plane: PlaneScopedJSONWrite, AllowedMethods: []string{"GET"}, AllowedPathPrefixes: []string{"/a"}, AllowedBodyTargetPrefixes: []string{"t"}, UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "w", Plane: PlaneScopedJSONWrite, MaxJSONDepth: MaxAllowedJSONDepth + 1, AllowedPathPrefixes: []string{"/a"}, AllowedBodyTargetPrefixes: []string{"t"}, UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "w", Plane: PlaneScopedJSONWrite, AllowedBodyTargetPrefixes: []string{"t"}, UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "w", Plane: PlaneScopedJSONWrite, AllowedPathPrefixes: []string{"bad"}, AllowedBodyTargetPrefixes: []string{"t"}, UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "w", Plane: PlaneScopedJSONWrite, AllowedPathPrefixes: []string{"/a"}, UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "w", Plane: PlaneScopedJSONWrite, AllowedPathPrefixes: []string{"/a"}, AllowedBodyTargetPrefixes: []string{"../evil"}, UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "g", Plane: PlaneGitSmartHTTP, AllowedRepoPath: "/", UpstreamURL: "https://a.example.com"}}},
		{Routes: []RouteRule{{Name: "g", Plane: PlaneGitSmartHTTP, AllowedRepoPath: "/org/app.git", AllowReceivePack: true, AllowedPushRefs: []string{"main"}, UpstreamURL: "https://a.example.com"}}},
		{AllowedConnectHosts: []string{""}},
		{AllowedConnectHosts: []string{"dup.example.com", "dup.example.com"}},
	}
	for idx, cfg := range extraInvalidCfgs {
		if _, err := New(cfg); err == nil {
			t.Fatalf("extraInvalidCfgs[%d] expected error, got nil", idx)
		}
	}

	// Detailed Plane 1/2/3/4 runtime edge branches.
	var redirHops atomic.Int32
	edgeUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/base/loop" {
			redirHops.Add(1)
			http.Redirect(w, r, "/base/loop", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer edgeUpstream.Close()

	euParsed, _ := url.Parse(edgeUpstream.URL)
	euPort, _ := strconv.ParseUint(euParsed.Port(), 10, 16)
	edgeAudit := audit.NewMemSink()

	edgeBroker, err := New(Config{
		Routes: []RouteRule{
			{
				Name:             "ro-hostport",
				Plane:            PlaneReadOnlyHTTP,
				MatchHost:        "api.example.com:8443",
				PathPrefix:       "/v1",
				StripPrefix:      true,
				UpstreamURL:      edgeUpstream.URL + "/base",
				ExtraDeniedPaths: []string{"secret-mint"},
				AllowedActions:   []string{"Get*Cluster*Status", "ExactAction"},
			},
			{
				Name:        "ro-short",
				Plane:       PlaneReadOnlyHTTP,
				PathPrefix:  "/a",
				UpstreamURL: edgeUpstream.URL + "/base",
			},
			{
				Name:        "ro-long",
				Plane:       PlaneReadOnlyHTTP,
				PathPrefix:  "/a/b",
				UpstreamURL: edgeUpstream.URL + "/base",
			},
			{
				Name:                      "w-arrays",
				Plane:                     PlaneScopedJSONWrite,
				PathPrefix:                "/arr",
				StripPrefix:               true,
				UpstreamURL:               edgeUpstream.URL + "/base",
				AllowedMethods:            []string{"POST", "PATCH"},
				MaxBodyBytes:              1024,
				MaxJSONDepth:              4,
				AllowedPathPrefixes:       []string{"/docs"},
				AllowedBodyTargetPrefixes: []string{"kb/team"},
			},
			{
				Name:             "g-rw",
				Plane:            PlaneGitSmartHTTP,
				PathPrefix:       "/grw",
				StripPrefix:      true,
				UpstreamURL:      edgeUpstream.URL,
				AllowedRepoPath:  "/org/repo.git",
				MaxBodyBytes:     1024,
				AllowReceivePack: true,
				AllowedPushRefs:  []string{"refs/heads/agent/*"},
			},
		},
		AllowedConnectHosts: []string{"direct-meta.example.com", "no-hijack.example.com", "dial-fail.example.com"},
		NetGuardPolicy: netguard.Policy{
			AllowedLoopbackPorts: []uint16{uint16(euPort)},
			MaxRedirects:         -1,
			Resolver: staticTestResolver{
				records: map[string][]netip.Addr{
					"direct-meta.example.com": {netip.MustParseAddr("169.254.169.254")},
					"no-hijack.example.com":   {netip.MustParseAddr("93.184.216.34")},
					"dial-fail.example.com":   {netip.MustParseAddr("93.184.216.34")},
				},
			},
		},
		AuditSink: edgeAudit,
	})
	if err != nil {
		t.Fatalf("New edgeBroker: %v", err)
	}
	defer edgeBroker.Close()

	// Context with Principal + TraceContext for audit enrichment.
	pCtx, _ := tenant.AttachPrincipal(context.Background(), spi.Principal{
		Subject: "u1", TenantID: "t1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeOIDCJWT,
	})
	pCtx = telemetry.ContextWithTrace(pCtx, telemetry.TraceContext{
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", Flags: 1,
	})

	// Host:port match + multi-wildcard glob + base.Path joining.
	reqHP := httptest.NewRequest(http.MethodGet, "http://api.example.com:8443/v1/ok?Action=GetMyClusterNowStatus", nil).WithContext(pCtx)
	recHP := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recHP, reqHP)
	if recHP.Code != http.StatusOK {
		t.Fatalf("host:port multi-glob expected 200, got %d %s", recHP.Code, recHP.Body.String())
	}
	// Exact glob match & mismatch.
	recExact := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recExact, httptest.NewRequest(http.MethodGet, "http://api.example.com:8443/v1/ok?Action=ExactAction", nil))
	if recExact.Code != http.StatusOK {
		t.Fatalf("exact action expected 200, got %d", recExact.Code)
	}
	recNoMatch := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recNoMatch, httptest.NewRequest(http.MethodGet, "http://api.example.com:8443/v1/ok?Action=GetOther", nil))
	if recNoMatch.Code != http.StatusForbidden {
		t.Fatalf("non-matching glob expected 403, got %d", recNoMatch.Code)
	}
	// Extra denied path without leading slash.
	recExtra := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recExtra, httptest.NewRequest(http.MethodGet, "http://api.example.com:8443/v1/secret-mint", nil))
	if recExtra.Code != http.StatusForbidden {
		t.Fatalf("extra denied path expected 403, got %d", recExtra.Code)
	}
	// Redirect limit exceeded (MaxRedirects: -1 -> 0) -> 403 ssrf_blocked.
	recLoop := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recLoop, httptest.NewRequest(http.MethodGet, "http://api.example.com:8443/v1/loop", nil))
	if recLoop.Code != http.StatusForbidden {
		t.Fatalf("redirect limit exceeded expected 403, got %d %s", recLoop.Code, recLoop.Body.String())
	}

	// Plane 2: valid JSON with arrays, deep array overflow, fast-path ContentLength > limit, disallowed method (GET), empty body, nil body, non-string target.
	recArrOK := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recArrOK, httptest.NewRequest(http.MethodPatch, "/arr/docs/item", strings.NewReader(`{"target":"kb/team/a","tags":["x",{"k":[1,2]}]}`)))
	if recArrOK.Code != http.StatusOK {
		t.Fatalf("Plane 2 nested arrays expected 200, got %d %s", recArrOK.Code, recArrOK.Body.String())
	}
	recArrDeep := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recArrDeep, httptest.NewRequest(http.MethodPost, "/arr/docs/item", strings.NewReader(`{"target":"kb/team/a","deep":[[[[1]]]]}`)))
	if recArrDeep.Code != http.StatusBadRequest {
		t.Fatalf("Plane 2 deep array expected 400, got %d %s", recArrDeep.Code, recArrDeep.Body.String())
	}
	reqFastBig := httptest.NewRequest(http.MethodPost, "/arr/docs/item", strings.NewReader(strings.Repeat("x", 2048)))
	recFastBig := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recFastBig, reqFastBig)
	if recFastBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Plane 2 fast-path ContentLength expected 413, got %d", recFastBig.Code)
	}
	recGetW := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recGetW, httptest.NewRequest(http.MethodGet, "/arr/docs/item", nil))
	if recGetW.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Plane 2 GET expected 405, got %d", recGetW.Code)
	}
	recEmptyBody := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recEmptyBody, httptest.NewRequest(http.MethodPost, "/arr/docs/item", strings.NewReader("   ")))
	if recEmptyBody.Code != http.StatusBadRequest {
		t.Fatalf("Plane 2 empty body expected 400, got %d", recEmptyBody.Code)
	}
	reqNilBody := httptest.NewRequest(http.MethodPost, "/arr/docs/item", nil)
	reqNilBody.Body = nil
	recNilBody := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recNilBody, reqNilBody)
	if recNilBody.Code != http.StatusBadRequest {
		t.Fatalf("Plane 2 nil body expected 400, got %d", recNilBody.Code)
	}
	recNonStr := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recNonStr, httptest.NewRequest(http.MethodPost, "/arr/docs/item", strings.NewReader(`{"target":12345}`)))
	if recNonStr.Code != http.StatusForbidden {
		t.Fatalf("Plane 2 non-string target expected 403, got %d", recNonStr.Code)
	}

	// Plane 3: wrong methods, missing/unknown service, receive-pack info/refs allowed, fast-path 413, malformed pkt-lines.
	recInfoPost := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recInfoPost, httptest.NewRequest(http.MethodPost, "/grw/org/repo.git/info/refs?service=git-upload-pack", nil))
	if recInfoPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Plane 3 POST info/refs expected 405, got %d", recInfoPost.Code)
	}
	recInfoNoSvc := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recInfoNoSvc, httptest.NewRequest(http.MethodGet, "/grw/org/repo.git/info/refs", nil))
	if recInfoNoSvc.Code != http.StatusForbidden {
		t.Fatalf("Plane 3 missing service expected 403, got %d", recInfoNoSvc.Code)
	}
	recInfoBadSvc := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recInfoBadSvc, httptest.NewRequest(http.MethodGet, "/grw/org/repo.git/info/refs?service=git-evil", nil))
	if recInfoBadSvc.Code != http.StatusForbidden {
		t.Fatalf("Plane 3 bad service expected 403, got %d", recInfoBadSvc.Code)
	}
	recInfoRecvOK := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recInfoRecvOK, httptest.NewRequest(http.MethodGet, "/grw/org/repo.git/info/refs?service=git-receive-pack", nil))
	if recInfoRecvOK.Code != http.StatusOK {
		t.Fatalf("Plane 3 allowed receive-pack info/refs expected 200, got %d", recInfoRecvOK.Code)
	}
	recUpGet := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recUpGet, httptest.NewRequest(http.MethodGet, "/grw/org/repo.git/git-upload-pack", nil))
	if recUpGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Plane 3 GET git-upload-pack expected 405, got %d", recUpGet.Code)
	}
	recRecvGet := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recRecvGet, httptest.NewRequest(http.MethodGet, "/grw/org/repo.git/git-receive-pack", nil))
	if recRecvGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Plane 3 GET git-receive-pack expected 405, got %d", recRecvGet.Code)
	}
	recGitFastBig := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recGitFastBig, httptest.NewRequest(http.MethodPost, "/grw/org/repo.git/git-upload-pack", strings.NewReader(strings.Repeat("x", 2048))))
	if recGitFastBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Plane 3 fast-path ContentLength expected 413, got %d", recGitFastBig.Code)
	}
	// Malformed pkt-lines: invalid OID, bad parts, missing flush-pkt.
	for _, badPkt := range []string{
		"0010bad-parts\n0000",
		"0060zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz " + strings.Repeat("a", 40) + " refs/heads/agent/x\n0000",
		"0008abcd",
	} {
		recBadPkt := httptest.NewRecorder()
		edgeBroker.ServeHTTP(recBadPkt, httptest.NewRequest(http.MethodPost, "/grw/org/repo.git/git-receive-pack", strings.NewReader(badPkt)))
		if recBadPkt.Code != http.StatusForbidden {
			t.Fatalf("bad pkt %q expected 403, got %d", badPkt, recBadPkt.Code)
		}
	}

	// Plane 4: invalid authority, real transport.DialContext SSRF block (no connectDialHook!), dial failure -> 502, non-hijacker -> 501.
	reqBadAuth := httptest.NewRequest(http.MethodConnect, "http://no-port", nil)
	reqBadAuth.Host = "no-port"
	recBadAuth := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recBadAuth, reqBadAuth)
	if recBadAuth.Code != http.StatusForbidden {
		t.Fatalf("CONNECT without port expected 403, got %d", recBadAuth.Code)
	}
	// Real netguard.NewTransport.DialContext (connectDialHook == nil) blocking metadata IP.
	reqRealMeta := httptest.NewRequest(http.MethodConnect, "http://direct-meta.example.com:443", nil)
	reqRealMeta.Host = "direct-meta.example.com:443"
	recRealMeta := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recRealMeta, reqRealMeta)
	if recRealMeta.Code != http.StatusForbidden || !strings.Contains(recRealMeta.Body.String(), "ssrf_blocked") {
		t.Fatalf("real netguard CONNECT metadata expected 403 ssrf_blocked, got %d %s", recRealMeta.Code, recRealMeta.Body.String())
	}
	// Dial failure -> 502.
	edgeBroker.connectDialHook = func(_ context.Context, _, _ string) (net.Conn, error) {
		return nil, errors.New("dial refused")
	}
	reqDialFail := httptest.NewRequest(http.MethodConnect, "http://dial-fail.example.com:443", nil)
	reqDialFail.Host = "dial-fail.example.com:443"
	recDialFail := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recDialFail, reqDialFail)
	if recDialFail.Code != http.StatusBadGateway {
		t.Fatalf("CONNECT dial failure expected 502, got %d", recDialFail.Code)
	}
	// Non-hijacker ResponseRecorder -> 501.
	c1, c2 := net.Pipe()
	defer c2.Close()
	edgeBroker.connectDialHook = func(_ context.Context, _, _ string) (net.Conn, error) {
		return c1, nil
	}
	reqNoHijack := httptest.NewRequest(http.MethodConnect, "http://no-hijack.example.com:443", nil)
	reqNoHijack.Host = "no-hijack.example.com:443"
	recNoHijack := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recNoHijack, reqNoHijack)
	if recNoHijack.Code != http.StatusNotImplemented {
		t.Fatalf("CONNECT non-hijacker expected 501, got %d", recNoHijack.Code)
	}

	// Upstream unreachable -> 502.
	edgeUpstream.Close()
	recDown := httptest.NewRecorder()
	edgeBroker.ServeHTTP(recDown, httptest.NewRequest(http.MethodGet, "/a/b/ping", nil))
	if recDown.Code != http.StatusBadGateway {
		t.Fatalf("closed upstream expected 502, got %d", recDown.Code)
	}

	if FormatConnectPort(443) != "443" {
		t.Fatalf("unexpected FormatConnectPort")
	}
}
