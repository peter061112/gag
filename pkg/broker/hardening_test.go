package broker

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
)

func TestHardening_M11_H7_ScopedWriteCaseInsensitiveAndMultiTarget(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer upstream.Close()

	b, err := New(Config{
		NetGuardPolicy: netguard.Policy{AllowLoopback: true},
		Routes: []RouteRule{{
			Name:                      "scoped-write-hardened",
			Plane:                     PlaneScopedJSONWrite,
			PathPrefix:                "/api/write",
			UpstreamURL:               upstream.URL,
			AllowedPathPrefixes:       []string{"/api/write/items"},
			AllowedBodyTargetPrefixes: []string{"allowed"},
		}},
	})
	if err != nil {
		t.Fatalf("New broker: %v", err)
	}
	defer b.Close()

	postJSON := func(payload string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/write/items", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		b.ServeHTTP(rec, req)
		return rec
	}

	// 1. Auditor 2 H-7: {"target":"allowed","Dir":"unauthorized"} MUST be blocked (403)!
	if rec := postJSON(`{"target":"allowed","Dir":"unauthorized"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mixed target+Dir out-of-scope, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Auditor 2 H-7: {"dir":"allowed","namespace":"forbidden"} MUST be blocked (403)!
	if rec := postJSON(`{"dir":"allowed","namespace":"forbidden"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mixed dir+namespace out-of-scope, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. M-11: {"target":"allowed","path":"forbidden"} MUST be blocked (403)!
	if rec := postJSON(`{"target":"allowed","path":"forbidden"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mixed target+path out-of-scope, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Auditor 2 H-7: Case-insensitive duplicate JSON keys {"dir":"allowed","Dir":"unauthorized"} MUST be rejected (400 invalid_json)!
	if rec := postJSON(`{"dir":"allowed","Dir":"unauthorized"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_json for case-insensitive duplicate keys, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Non-string or empty secondary target field MUST fail closed (403)!
	if rec := postJSON(`{"target":"allowed","Path":123}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-string Path field, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(`{"target":"allowed","PATH":"  "}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for empty PATH field, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 6. All present target fields (case-insensitive) within allowed prefix -> 200 OK!
	if rec := postJSON(`{"TARGET":"allowed/sub","Dir":"allowed/other"}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when all target fields are within allowed prefix, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHardening_M11_ReadOnlyCaseInsensitiveQueryAndGitSHA256ZeroOIDAndUDS0700(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	b, err := New(Config{
		NetGuardPolicy: netguard.Policy{AllowLoopback: true},
		Routes: []RouteRule{
			{
				Name:               "ro-ci",
				Plane:              PlaneReadOnlyHTTP,
				PathPrefix:         "/cloud",
				StripPrefix:        true,
				UpstreamURL:        upstream.URL,
				AllowedActions:     []string{"Describe*", "List*"},
				AllowedQueryParams: []string{"Action", "Region"},
				RequireActionParam: true,
			},
			{
				Name:             "git-sha256-nodel",
				Plane:            PlaneGitSmartHTTP,
				PathPrefix:       "/git",
				StripPrefix:      true,
				UpstreamURL:      upstream.URL,
				AllowedRepoPath:  "/org/repo.git",
				AllowReceivePack: true,
				AllowedPushRefs:  []string{"refs/heads/feature/*"},
				AllowRefDeletion: false,
			},
			{
				Name:             "git-sha256-allowdel",
				Plane:            PlaneGitSmartHTTP,
				PathPrefix:       "/gitdel",
				StripPrefix:      true,
				UpstreamURL:      upstream.URL,
				AllowedRepoPath:  "/org/repo.git",
				AllowReceivePack: true,
				AllowedPushRefs:  []string{"refs/heads/feature/*"},
				AllowRefDeletion: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("New broker: %v", err)
	}
	defer b.Close()

	// 1. ReadOnly case-insensitive query/action matching (?ACTION=DeleteInstances -> 403, HPP mixed case -> 403, valid case variant -> 200).
	for _, tc := range []struct {
		url      string
		wantCode int
	}{
		{"/cloud/api?ACTION=DeleteInstances", http.StatusForbidden},
		{"/cloud/api?Action=DescribeInstances&ACTION=DeleteInstances", http.StatusForbidden},
		{"/cloud/api?action=DeleteInstances", http.StatusForbidden},
		{"/cloud/api?ACTION=DescribeInstances&region=us-east-1", http.StatusOK},
		{"/cloud/api?aCtIoN=ListBuckets&REGION=cn-bj", http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		b.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Fatalf("GET %s: got %d want %d body=%s", tc.url, rec.Code, tc.wantCode, rec.Body.String())
		}
	}

	// 2. Git Smart-HTTP SHA-256 64-zero OID ref deletion guard!
	pktLine := func(s string) []byte {
		return []byte(fmt.Sprintf("%04x%s", len(s)+4, s))
	}
	makeReceivePack := func(oldOID, newOID, ref string) []byte {
		var buf bytes.Buffer
		buf.Write(pktLine(oldOID + " " + newOID + " " + ref + "\n"))
		buf.WriteString("0000")
		return buf.Bytes()
	}

	sha256NonZero := strings.Repeat("a", 64)
	sha256New := strings.Repeat("b", 64)
	sha1NonZero := strings.Repeat("c", 40)

	// 2a. 64-zero SHA-256 deletion MUST be blocked when AllowRefDeletion=false!
	del256Body := makeReceivePack(sha256NonZero, zeroGitOIDSHA256, "refs/heads/feature/test")
	recDel256 := httptest.NewRecorder()
	b.ServeHTTP(recDel256, httptest.NewRequest(http.MethodPost, "/git/org/repo.git/git-receive-pack", bytes.NewReader(del256Body)))
	if recDel256.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SHA-256 64-zero ref deletion, got %d body=%s", recDel256.Code, recDel256.Body.String())
	}

	// 2b. 40-zero SHA-1 deletion MUST also be blocked when AllowRefDeletion=false!
	del160Body := makeReceivePack(sha1NonZero, zeroGitOIDSHA1, "refs/heads/feature/test")
	recDel160 := httptest.NewRecorder()
	b.ServeHTTP(recDel160, httptest.NewRequest(http.MethodPost, "/git/org/repo.git/git-receive-pack", bytes.NewReader(del160Body)))
	if recDel160.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SHA-1 40-zero ref deletion, got %d body=%s", recDel160.Code, recDel160.Body.String())
	}

	// 2c. Non-zero SHA-256 push to allowed ref succeeds (200 OK).
	push256Body := makeReceivePack(sha256NonZero, sha256New, "refs/heads/feature/test")
	recPush256 := httptest.NewRecorder()
	b.ServeHTTP(recPush256, httptest.NewRequest(http.MethodPost, "/git/org/repo.git/git-receive-pack", bytes.NewReader(push256Body)))
	if recPush256.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid SHA-256 push, got %d body=%s", recPush256.Code, recPush256.Body.String())
	}

	// 2d. 64-zero SHA-256 deletion succeeds when AllowRefDeletion=true.
	recAllowDel := httptest.NewRecorder()
	b.ServeHTTP(recAllowDel, httptest.NewRequest(http.MethodPost, "/gitdel/org/repo.git/git-receive-pack", bytes.NewReader(del256Body)))
	if recAllowDel.Code != http.StatusOK {
		t.Fatalf("expected 200 for SHA-256 deletion when AllowRefDeletion=true, got %d body=%s", recAllowDel.Code, recAllowDel.Body.String())
	}

	// 3. Server listenSecureUDS tightens pre-existing 0755 UDS parent dir to 0700 (L-4) & rejects symlink parent dir!
	udsDir, err := os.MkdirTemp("", "brk-uds-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	if err := os.Chmod(udsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(udsDir, "broker.sock")
	srv, err := NewServer(b, ServerConfig{Network: "unix", Addr: sockPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start UDS: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	dfi, err := os.Stat(udsDir)
	if err != nil || dfi.Mode().Perm() != 0o700 {
		t.Fatalf("expected broker UDS parent dir tightened to 0700, got %04o err=%v", dfi.Mode().Perm(), err)
	}
	sfi, err := os.Stat(sockPath)
	if err != nil || sfi.Mode().Perm() != 0o600 {
		t.Fatalf("expected broker UDS socket mode 0600, got %04o err=%v", sfi.Mode().Perm(), err)
	}

	// Symlink parent dir must be rejected!
	symParent := filepath.Join(t.TempDir(), "sym-parent")
	if err := os.Symlink(udsDir, symParent); err != nil {
		t.Fatal(err)
	}
	symSrv, err := NewServer(b, ServerConfig{Network: "unix", Addr: filepath.Join(symParent, "x.sock")})
	if err != nil {
		t.Fatal(err)
	}
	if err := symSrv.Start(); err == nil {
		_ = symSrv.Close()
		t.Fatalf("expected error starting UDS server inside symlink parent dir")
	}
}
