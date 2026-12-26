package sandbox

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/tls"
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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

func TestHardening_C5_HTTPApplyBlocksCallerOutputDirAndBaseDir(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	wsDir := filepath.Join(root, "ws")
	sbDir := filepath.Join(root, "sb")
	stateDir := filepath.Join(root, "state")
	evilOutDir := filepath.Join(root, "evil-out")
	mustWriteFile(t, filepath.Join(wsDir, "a.txt"), []byte("hello\n"), 0o644)
	mustWriteFile(t, filepath.Join(sbDir, "a.txt"), []byte("hello hardened\n"), 0o644)

	diff, err := ComputeDiff(wsDir, sbDir)
	if err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry()
	iso := &stubOSIsolator{probeRes: spi.ProbeResult{Available: true}, diffResult: diff}
	_ = reg.SetBackend(BackendLocalOS, func() (spi.SandboxBackend, error) { return NewLocalOSBackend(iso), nil })

	mgr := NewManager(reg, Config{
		Backend:  BackendLocalOS,
		StateDir: stateDir,
	})
	h, err := mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "c5-lease",
		SessionID:     "sess-c5",
		OwnerID:       "alice",
		WorkspaceDir:  wsDir,
		NetworkPolicy: spi.NetworkPolicyNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.leases[h.LeaseID].handle.WorkspacePath = sbDir
	mgr.mu.Unlock()

	handler := mgr.RESTHandler(func(r *http.Request) string { return r.Header.Get("X-Owner") })
	doPost := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/sessions/sess-c5/sandboxes/c5-lease/apply", strings.NewReader(body))
		req.Header.Set("X-Owner", "alice")
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Supplying output_dir over HTTP MUST return 400 and create ZERO files in evilOutDir!
	recOut := doPost(fmt.Sprintf(`{"mode":"patch_export","output_dir":%q}`, evilOutDir))
	if recOut.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when HTTP client supplies output_dir, got %d body=%s", recOut.Code, recOut.Body.String())
	}
	if _, err := os.Stat(evilOutDir); !os.IsNotExist(err) {
		t.Fatalf("evilOutDir %q MUST NOT be created", evilOutDir)
	}

	// 2. Supplying base_dir="/etc" over HTTP MUST return 400!
	recBase := doPost(`{"mode":"merge_back","base_dir":"/etc"}`)
	if recBase.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when HTTP client supplies base_dir, got %d body=%s", recBase.Code, recBase.Body.String())
	}

	// 3. Direct ApplyDiff with caller-supplied OutputDir / BaseDir also fails closed.
	if _, err := mgr.ApplyDiff(ctx, "alice", "sess-c5", "c5-lease", ApplyDiffRequest{
		Mode:      DiffModePatchExport,
		OutputDir: evilOutDir,
	}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected spi.ErrInvalidArgument for ApplyDiff OutputDir, got %v", err)
	}
	if _, err := mgr.ApplyDiff(ctx, "alice", "sess-c5", "c5-lease", ApplyDiffRequest{
		Mode:    DiffModeMergeBack,
		BaseDir: "/etc",
	}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected spi.ErrInvalidArgument for ApplyDiff BaseDir, got %v", err)
	}

	// 4. ApplyDiffRequest struct itself has json:"-" on OutputDir and BaseDir.
	var decoded ApplyDiffRequest
	if err := json.Unmarshal([]byte(`{"mode":"patch_export","output_dir":"/tmp/evil","base_dir":"/etc"}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.OutputDir != "" || decoded.BaseDir != "" {
		t.Fatalf("ApplyDiffRequest json:\"-\" failed: got OutputDir=%q BaseDir=%q", decoded.OutputDir, decoded.BaseDir)
	}

	// 5. Legitimate HTTP patch_export writes strictly inside server-owned lease-scoped StateDir!
	recOK := doPost(`{"mode":"patch_export"}`)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on legitimate patch_export, got %d body=%s", recOK.Code, recOK.Body.String())
	}
	var res ApplyDiffResult
	if err := json.NewDecoder(recOK.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	wantPrefix := filepath.Join(stateDir, "patches", "sess-c5", "c5-lease") + string(filepath.Separator)
	if res.Patch == nil || !strings.HasPrefix(res.Patch.PatchPath, wantPrefix) {
		t.Fatalf("expected server-owned lease-scoped patch path under %q, got %+v", wantPrefix, res.Patch)
	}

	// 6. PatchExport rejects malicious ArtifactID traversal.
	if _, err := PatchExport(diff, PatchExportOptions{
		ArtifactID: "../evil",
		OutputDir:  filepath.Join(root, "patches"),
	}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("PatchExport malicious ArtifactID expected ErrInvalidArgument, got %v", err)
	}
	if sanitizeStatePathSegment("") != "default" || sanitizeStatePathSegment("a/b:c") != "a_b_c" {
		t.Fatalf("sanitizeStatePathSegment unexpected")
	}
}

func TestHardening_M9_MergeSelectBlocksSmuggledSymlinkTarget(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	parentDir := filepath.Join(root, "parent")
	sandboxDir := filepath.Join(root, "sandbox")
	mustWriteFile(t, filepath.Join(parentDir, "safe.txt"), []byte("safe\n"), 0o644)
	mustWriteFile(t, filepath.Join(sandboxDir, "safe.txt"), []byte("safe\n"), 0o644)
	if err := os.Symlink("safe.txt", filepath.Join(sandboxDir, "link")); err != nil {
		t.Fatal(err)
	}

	// Case 1: Benign symlink on disk ("safe.txt"), but caller smuggles malicious f.SymlinkTarget ("/etc/passwd") in diff struct!
	smuggledDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{
			Path:          "link",
			FileKind:      spi.DiffFileAdded,
			ModeNew:       symlinkGitMode,
			IsSymlink:     true,
			SymlinkTarget: "/etc/passwd",
		}},
	}
	if _, err := MergeSelect(ctx, parentDir, sandboxDir, smuggledDiff, Selection{All: true}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected spi.ErrSymlinkEscape for smuggled /etc/passwd symlink target, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(parentDir, "link")); !os.IsNotExist(err) {
		t.Fatalf("link must not be created in parentDir")
	}

	// Case 2: Both targets look relative/safe, but f.SymlinkTarget != readlinkTarget on disk -> mismatch rejected!
	mismatchDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{
			Path:          "link",
			FileKind:      spi.DiffFileAdded,
			ModeNew:       symlinkGitMode,
			IsSymlink:     true,
			SymlinkTarget: "other.txt",
		}},
	}
	if _, err := MergeSelect(ctx, parentDir, sandboxDir, mismatchDiff, Selection{All: true}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected spi.ErrSymlinkEscape on symlink target mismatch, got %v", err)
	}

	// Case 3: Sandbox path is a regular file while diff claims IsSymlink=true -> rejected!
	nonSymDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{
			Path:          "safe.txt",
			FileKind:      spi.DiffFileModified,
			ModeNew:       symlinkGitMode,
			IsSymlink:     true,
			SymlinkTarget: "safe.txt",
		}},
	}
	if _, err := MergeSelect(ctx, parentDir, sandboxDir, nonSymDiff, Selection{All: true}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected spi.ErrSymlinkEscape when sandbox path is not a symlink, got %v", err)
	}

	// Case 4: Matching validated safe symlink succeeds.
	validDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{
			Path:          "link",
			FileKind:      spi.DiffFileAdded,
			ModeNew:       symlinkGitMode,
			IsSymlink:     true,
			SymlinkTarget: "safe.txt",
		}},
	}
	if _, err := MergeSelect(ctx, parentDir, sandboxDir, validDiff, Selection{All: true}); err != nil {
		t.Fatalf("valid matching symlink should succeed, got %v", err)
	}
}

func TestHardening_M10_ContainerMountSymlinkLeaseIDAndCredentialEnvStrip(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	sshDir := filepath.Join(fakeHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. ValidateContainerMount resolves symlinks before checking forbidden paths.
	symToSSH := filepath.Join(root, "work-link-ssh")
	if err := os.Symlink(sshDir, symToSSH); err != nil {
		t.Fatal(err)
	}
	if err := ValidateContainerMount(symToSSH, fakeHome); !errors.Is(err, ErrForbiddenMount) {
		t.Fatalf("expected ErrForbiddenMount for symlink to ~/.ssh, got %v", err)
	}

	symToHome := filepath.Join(root, "work-link-home")
	if err := os.Symlink(fakeHome, symToHome); err != nil {
		t.Fatal(err)
	}
	if err := ValidateContainerMount(filepath.Join(symToHome, ".aws", "credentials"), fakeHome); !errors.Is(err, ErrForbiddenMount) {
		t.Fatalf("expected ErrForbiddenMount for ancestor symlink into ~/.aws, got %v", err)
	}

	symToDocker := filepath.Join(root, "sneaky-sock")
	if err := os.Symlink("/var/run/docker.sock", symToDocker); err != nil {
		t.Fatal(err)
	}
	if err := ValidateContainerMount(symToDocker, fakeHome); !errors.Is(err, ErrForbiddenMount) {
		t.Fatalf("expected ErrForbiddenMount for symlink to docker.sock, got %v", err)
	}

	if err := ValidateContainerMount("bad\x00path", fakeHome); !errors.Is(err, ErrForbiddenMount) {
		t.Fatalf("expected ErrForbiddenMount for NUL path, got %v", err)
	}

	// 2. LeaseID validation rejects traversal / separators / empty.
	for _, bad := range []string{"", ".", "..", "../escape", "a/b", `a\b`, "bad..id", "with space"} {
		if err := ValidateLeaseID(bad); !errors.Is(err, spi.ErrInvalidArgument) {
			t.Fatalf("ValidateLeaseID(%q) expected ErrInvalidArgument, got %v", bad, err)
		}
	}
	if err := ValidateLeaseID("lease_01.ok-2"); err != nil {
		t.Fatalf("ValidateLeaseID valid id rejected: %v", err)
	}

	runner := &mockCommandRunner{
		infoOut: `{"host":{"security":{"rootless":true}}}`,
	}
	cBE := NewContainerBackend(ContainerConfig{
		Runtime:     "podman",
		StateDir:    filepath.Join(root, "cstate"),
		HostHomeDir: fakeHome,
		Runner:      runner,
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
	})
	if _, err := cBE.Provision(ctx, spi.SandboxSpec{LeaseID: "../escape"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("ContainerBackend.Provision bad leaseID expected ErrInvalidArgument, got %v", err)
	}

	reg := NewRegistry()
	_ = reg.SetBackend(BackendContainer, func() (spi.SandboxBackend, error) { return cBE, nil })
	mgr := NewManager(reg, Config{Backend: BackendContainer, StateDir: filepath.Join(root, "mstate")})
	if _, err := mgr.Provision(ctx, spi.SandboxSpec{LeaseID: "../escape"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("Manager.Provision bad leaseID expected ErrInvalidArgument, got %v", err)
	}

	// 3. sanitizeEnvAllowlist actively denies ALL credential-like env keys in LocalOS and Container Exec!
	dirtyEnv := map[string]string{
		"SAFE_VAR":                       "keep-me",
		"GOFLAGS":                        "-v",
		"MY_TOKEN":                       "tok",
		"APP_SECRET":                     "sec",
		"DB_PASSWORD":                    "pw",
		"USER_PASSWD":                    "pw2",
		"SERVICE_API_KEY":                "k1",
		"SERVICE_APIKEY":                 "k2",
		"SSH_PRIVATE_KEY":                "k3",
		"S3_ACCESS_KEY":                  "k4",
		"HTTP_AUTH":                      "k5",
		"CLOUD_CREDENTIAL":               "k6",
		"SESSION_COOKIE":                 "k7",
		"AWS_SECRET_ACCESS_KEY":          "k8",
		"OPENAI_API_KEY":                 "k9",
		"ANTHROPIC_API_KEY":              "k10",
		"GH_TOKEN":                       "k11",
		"GITHUB_TOKEN":                   "k12",
		"GITLAB_TOKEN":                   "k13",
		"AZURE_CLIENT_SECRET":            "k14",
		"GCP_KEY":                        "k15",
		"GOOGLE_APPLICATION_CREDENTIALS": "/tmp/sa.json",
		"BAD=KEY":                        "val",
	}
	clean := sanitizeEnvAllowlist(dirtyEnv)
	if len(clean) != 2 || clean["SAFE_VAR"] != "keep-me" || clean["GOFLAGS"] != "-v" {
		t.Fatalf("sanitizeEnvAllowlist failed to strip credential keys: got %+v", clean)
	}
	if sanitizeEnvAllowlist(map[string]string{"OPENAI_API_KEY": "x"}) != nil {
		t.Fatalf("expected nil when all env keys stripped")
	}

	// Verify ContainerBackend.Exec strips credential env keys before passing -e flags.
	execRunner := &mockCommandRunner{
		infoOut: `{"rootless":true}`,
		execOut: "ok",
	}
	cBE2 := NewContainerBackend(ContainerConfig{
		Runtime:     "podman",
		StateDir:    filepath.Join(root, "cstate2"),
		HostHomeDir: fakeHome,
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Runner:      execRunner,
	})
	ch, err := cBE2.Provision(ctx, spi.SandboxSpec{LeaseID: "c-env-check"})
	if err != nil {
		t.Fatal(err)
	}
	defer cBE2.Teardown(ctx, ch)

	if _, err := cBE2.Exec(ctx, ch, spi.ExecRequest{
		Command:      []string{"/bin/true"},
		EnvAllowlist: dirtyEnv,
	}); err != nil {
		t.Fatal(err)
	}
	var capturedExecArgs []string
	execRunner.mu.Lock()
	for _, call := range execRunner.calls {
		if len(call) > 1 && call[1] == "exec" {
			capturedExecArgs = append([]string(nil), call[1:]...)
		}
	}
	execRunner.mu.Unlock()
	joined := strings.Join(capturedExecArgs, " ")
	if !strings.Contains(joined, "SAFE_VAR=keep-me") {
		t.Fatalf("expected SAFE_VAR in container exec args: %v", capturedExecArgs)
	}
	for _, banned := range []string{"OPENAI_API_KEY", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "GOOGLE_APPLICATION_CREDENTIALS", "DB_PASSWORD"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("credential env key %q leaked into container exec args: %v", banned, capturedExecArgs)
		}
	}
}

func TestHardening_M13_ZlibBombBoundedDecode(t *testing.T) {
	// Construct a highly compressible 256 KiB payload compressed to a tiny zlib stream.
	bigZeros := make([]byte, 256*1024)
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	_, _ = zw.Write(bigZeros)
	_ = zw.Close()

	// Encode compressed bytes into Git base85 lines.
	zbytes := compressed.Bytes()
	var lines []string
	for off := 0; off < len(zbytes); off += 52 {
		end := off + 52
		if end > len(zbytes) {
			end = len(zbytes)
		}
		chunk := zbytes[off:end]
		var b strings.Builder
		n := len(chunk)
		if n <= 26 {
			b.WriteByte(byte('A' + n - 1))
		} else {
			b.WriteByte(byte('a' + n - 27))
		}
		encodeGitBase85Chunk(&b, chunk)
		lines = append(lines, b.String())
	}

	// Lying expectedSize = 16 with 256 KiB decompressed bomb -> rejected immediately via io.LimitReader!
	if _, err := decodeGitBinaryLiteral(16, lines); err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Fatalf("expected bounded zlib bomb error, got %v", err)
	}
	// Negative and > 64 MiB declared sizes rejected before decompression.
	if _, err := decodeGitBinaryLiteral(-1, lines); err == nil {
		t.Fatalf("expected error for negative expectedSize")
	}
	if _, err := decodeGitBinaryLiteral(maxGitBinaryLiteralBytes+1, lines); err == nil {
		t.Fatalf("expected error for expectedSize > 64 MiB")
	}

	// Valid payload still round-trips identically.
	want := []byte{0x00, 0x01, 0x02, 0xff, 'g', 'a', 'g'}
	encoded := encodeGitBinaryLiteral(want)
	encLines := strings.Split(strings.TrimPrefix(encoded, fmt.Sprintf("literal %d\n", len(want))), "\n")
	got, err := decodeGitBinaryLiteral(len(want), encLines)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("valid binary literal decode failed: got=%x err=%v", got, err)
	}
}

type hardeningResolver struct {
	addrs map[string][]netip.Addr
}

func (r *hardeningResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ips, ok := r.addrs[host]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestHardening_L4_L7_ProxyUDS0700DirAndAuthenticatedBridge(t *testing.T) {
	// 1. Pre-create proxy parent dir with 0755; NewAllowlistProxy must tighten it to 0700 (L-4).
	udsDir, err := os.MkdirTemp("", "sbx-uds-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	if err := os.Chmod(udsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var sawUpstreamProxyAuth atomic.Bool
	httpUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			sawUpstreamProxyAuth.Store(true)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("bridge-http-ok"))
	}))
	defer httpUp.Close()
	httpUpAddr := strings.TrimPrefix(httpUp.URL, "http://")

	tlsUp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("bridge-tls-ok"))
	}))
	defer tlsUp.Close()
	tlsUpAddr := strings.TrimPrefix(tlsUp.URL, "https://")

	sockPath := filepath.Join(udsDir, "auth-proxy.sock")
	proxy, err := NewAllowlistProxy(ProxyConfig{
		SandboxID:    "sbox-auth",
		SessionID:    "sess-auth",
		SocketPath:   sockPath,
		AllowDomains: []string{"ok.example.test"},
		Resolver: &hardeningResolver{addrs: map[string][]netip.Addr{
			"ok.example.test": {netip.MustParseAddr("93.184.216.34")},
		}},
		DialValidated: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			if strings.HasSuffix(addr, ":443") {
				return d.DialContext(ctx, network, tlsUpAddr)
			}
			return d.DialContext(ctx, network, httpUpAddr)
		},
	})
	if err != nil {
		t.Fatalf("NewAllowlistProxy: %v", err)
	}
	defer proxy.Close()

	dfi, err := os.Stat(udsDir)
	if err != nil || dfi.Mode().Perm() != 0o700 {
		t.Fatalf("expected UDS parent dir tightened to 0700, got %04o err=%v", dfi.Mode().Perm(), err)
	}

	// 2. Start authenticated UDSTCPBridge (L-7).
	bridge, err := StartAuthenticatedUDSTCPBridge(sockPath)
	if err != nil {
		t.Fatalf("StartAuthenticatedUDSTCPBridge: %v", err)
	}
	defer bridge.Close()

	if !bridge.RequireAuth() || len(bridge.AuthToken()) < 32 {
		t.Fatalf("expected RequireAuth=true and strong ephemeral AuthToken, got require=%t len=%d", bridge.RequireAuth(), len(bridge.AuthToken()))
	}
	if !strings.Contains(bridge.ProxyURL(), "gag:"+bridge.AuthToken()+"@") {
		t.Fatalf("expected credentials in authenticated ProxyURL, got %q", bridge.ProxyURL())
	}

	// 2a. Unauthenticated plain HTTP and CONNECT requests MUST receive 407 Proxy Authentication Required!
	for _, rawReq := range []string{
		"GET http://ok.example.test/ HTTP/1.1\r\nHost: ok.example.test\r\n\r\n",
		"CONNECT ok.example.test:443 HTTP/1.1\r\nHost: ok.example.test:443\r\n\r\n",
		"GET http://ok.example.test/ HTTP/1.1\r\nHost: ok.example.test\r\nProxy-Authorization: Basic d3Jvbmc6d3Jvbmc=\r\n\r\n",
		"GET http://ok.example.test/ HTTP/1.1\r\nHost: ok.example.test\r\nProxy-Authorization: Bearer wrong-token\r\n\r\n",
		"GET http://ok.example.test/ HTTP/1.1\r\nHost: ok.example.test\r\nProxy-Authorization: Digest foo=bar\r\n\r\n",
	} {
		conn, cerr := net.DialTimeout("tcp", bridge.Addr(), time.Second)
		if cerr != nil {
			t.Fatal(cerr)
		}
		_, _ = conn.Write([]byte(rawReq))
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		conn.Close()
		if !strings.Contains(string(buf[:n]), "407 Proxy Authentication Required") {
			t.Fatalf("expected 407 for unauthenticated/wrong request %q, got %q", rawReq, string(buf[:n]))
		}
	}

	// 2b. Authenticated HTTP & HTTPS CONNECT via bridge.ProxyURL() succeed cleanly, stripping Proxy-Authorization!
	pURL, err := url.Parse(bridge.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get("http://ok.example.test/ping")
	if err != nil {
		t.Fatalf("authenticated HTTP request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "bridge-http-ok" {
		t.Fatalf("unexpected HTTP response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if sawUpstreamProxyAuth.Load() {
		t.Fatalf("bridge Proxy-Authorization token leaked to upstream!")
	}

	tlsResp, err := client.Get("https://ok.example.test/tls")
	if err != nil {
		t.Fatalf("authenticated HTTPS CONNECT request failed: %v", err)
	}
	tlsBody, _ := io.ReadAll(tlsResp.Body)
	tlsResp.Body.Close()
	if tlsResp.StatusCode != http.StatusOK || string(tlsBody) != "bridge-tls-ok" {
		t.Fatalf("unexpected HTTPS response: status=%d body=%q", tlsResp.StatusCode, string(tlsBody))
	}

	// 2c. Custom explicit token + Bearer auth header succeeds.
	brCustom, err := StartUDSTCPBridge(sockPath, WithBridgeAuthToken("custom-secret-token-123"))
	if err != nil {
		t.Fatal(err)
	}
	defer brCustom.Close()
	conn, err := net.DialTimeout("tcp", brCustom.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "GET http://ok.example.test/bearer HTTP/1.1\r\nHost: ok.example.test\r\nProxy-Authorization: Bearer custom-secret-token-123\r\n\r\n")
	rawResp, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.Contains(string(rawResp), "200 OK") || !strings.Contains(string(rawResp), "bridge-http-ok") {
		t.Fatalf("expected 200 OK for valid Bearer token, got %q", string(rawResp))
	}
}
