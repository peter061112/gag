package blob_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/blob"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
	"github.com/peter061112/gag/pkg/store/sqlite"
	"github.com/peter061112/gag/pkg/telemetry"
)

func testKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i*5+3)
	}
	return k
}

// Synthetic secret payloads built dynamically so static scanners never false-positive.
func synthPEMText() []byte {
	hdr := "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
	ftr := "-----END " + "RSA PRIVATE" + " KEY-----"
	return []byte("config:\n" + hdr + "\nMIIEowIBAAKCAQEA0123456789ABCDEF\n" + ftr + "\n")
}

func synthAPIKeyText() []byte {
	tok := "sk-proj-" + "SyntheticBlob" + "TestKey0123456789"
	return []byte("Authorization: Bearer " + tok + "\nhello world\n")
}

func synthPEBinary() []byte {
	buf := make([]byte, 0x88)
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 0x80)
	copy(buf[0x80:0x84], []byte{'P', 'E', 0x00, 0x00})
	return buf
}

func synthCompactPE() []byte {
	return append([]byte{'M', 'Z', 0x90, 0x00, 0x03, 0x00}, []byte{'P', 'E', 0x00, 0x00}...)
}

func synthPNG() []byte {
	return []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}
}

// In-memory TLS S3 mock server verifying AWS SigV4 Authorization headers.
func startMockS3TLSServer(t *testing.T) (*httptest.Server, *sync.Map, *int) {
	t.Helper()
	objects := &sync.Map{}
	var mu sync.Mutex
	sigV4Count := 0

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
			mu.Lock()
			sigV4Count++
			mu.Unlock()
		}
		key := r.URL.Path
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			objects.Store(key, body)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			v, ok := objects.Load(key)
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(v.([]byte))
		case http.MethodDelete:
			objects.Delete(key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, objects, &sigV4Count
}

// TC-GAG-STORE-005 (G-05): Dual pre-write security gate across all 3 backends
// (local-fs, encrypted-db, s3 TLS mock): ELF/PE/Mach-O magic rejection ignoring filename/MIME,
// text credential reject & redact policies, 0700/0600 atomic local-fs permissions,
// AEAD tamper detection, and Sandbox HTTP download CSP/nosniff/no-store + anti-enum 404.
func TestBlobStoreMagicRejectExecutableSecretScanAndSandboxCSP(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Verify standalone executable magic detection across all required formats.
	machOMagics := [][]byte{
		{0xFE, 0xED, 0xFA, 0xCE, 0x00, 0x00},
		{0xFE, 0xED, 0xFA, 0xCF, 0x00, 0x00},
		{0xCE, 0xFA, 0xED, 0xFE, 0x00, 0x00},
		{0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00},
		{0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00},
		{0xBE, 0xBA, 0xFE, 0xCA, 0x00, 0x00},
		{0xCA, 0xFE, 0xBA, 0xBF, 0x00, 0x00},
	}
	for i, m := range machOMagics {
		if err := blob.CheckExecutableMagic(m); !errors.Is(err, spi.ErrForbiddenExecutableBlob) {
			t.Fatalf("Mach-O variant %d err = %v, want ErrForbiddenExecutableBlob", i, err)
		}
	}
	if blob.DetectExecutableMagic([]byte("MZ plain text without PE header")) != blob.ExecNone {
		t.Fatalf("benign MZ text falsely flagged as PE")
	}
	if blob.DetectExecutableMagic(synthCompactPE()) != blob.ExecPE {
		t.Fatalf("compact PE stub not detected")
	}

	// Prepare all 3 backends.
	fsRoot := filepath.Join(tmp, "blobs-fs")
	fsBackend, err := blob.NewLocalFSBackend(fsRoot)
	if err != nil {
		t.Fatalf("NewLocalFSBackend: %v", err)
	}

	kr, err := store.NewKeyRing("bk-v1", map[string][]byte{"bk-v1": testKey(0x41)})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	sqlStore, err := sqlite.OpenSQLite(ctx, filepath.Join(tmp, "blobs.db"), sqlite.OpenOptions{KeyRing: kr})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer sqlStore.Close()
	if _, err := sqlStore.CreateSession(ctx, spi.SessionRecord{ID: "sess-b", OwnerID: "owner-a", Title: "Blob Session"}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	dbBackend, err := blob.NewEncryptedDBBackend(sqlStore.DB(), sqlStore.Dialect())
	if err != nil {
		t.Fatalf("NewEncryptedDBBackend: %v", err)
	}

	// Verify S3 strictly rejects non-TLS http:// endpoints.
	if _, err := blob.NewS3Backend(blob.S3Config{Endpoint: "http://insecure.example", Bucket: "b"}); !errors.Is(err, blob.ErrInsecureS3Endpoint) {
		t.Fatalf("http S3 endpoint err = %v, want ErrInsecureS3Endpoint", err)
	}
	s3Srv, s3Objects, sigV4Count := startMockS3TLSServer(t)
	s3Backend, err := blob.NewS3Backend(blob.S3Config{
		Endpoint:   s3Srv.URL,
		Bucket:     "gag-blobs",
		Prefix:     "v1",
		Region:     "us-west-2",
		AccessKey:  "AKTESTKEY0000001",
		SecretKey:  "TestSecret" + "ValueForSigV4Only",
		HTTPClient: s3Srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	type backendCase struct {
		name     string
		backend  blob.Backend
		sqlStore *store.SQLStore
		keyring  *store.KeyRing
	}
	cases := []backendCase{
		{name: "local-fs", backend: fsBackend, keyring: kr},
		{name: "encrypted-db", backend: dbBackend, sqlStore: sqlStore, keyring: kr},
		{name: "s3", backend: s3Backend, keyring: kr},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := telemetry.NewRegistry()
			var secEvents []blob.SecurityEvent
			bs, err := blob.NewBlobStore(blob.BlobStoreConfig{
				Backend:      tc.backend,
				SQLStore:     tc.sqlStore,
				KeyRing:      tc.keyring,
				SecretPolicy: blob.SecretPolicyReject,
				MaxBlobBytes: 1024 * 1024,
				Registry:     reg,
				OnSecurityEvent: func(ev blob.SecurityEvent) {
					secEvents = append(secEvents, ev)
				},
			})
			if err != nil {
				t.Fatalf("NewBlobStore(%s): %v", tc.name, err)
			}

			// 1. Disguised ELF, PE, and Mach-O executables must ALL fail with ErrForbiddenExecutableBlob!
			execFixtures := []struct {
				label string
				fname string
				mime  string
				data  []byte
			}{
				{"ELF", "avatar.png", "image/png", append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 32)...)},
				{"PE", "notes.txt", "text/plain", synthPEBinary()},
				{"Mach-O", "photo.jpg", "image/jpeg", append([]byte{0xCF, 0xFA, 0xED, 0xFE}, make([]byte, 32)...)},
			}
			for _, fx := range execFixtures {
				_, err := bs.Put(ctx, blob.PutRequest{
					OwnerID:     "owner-a",
					SessionID:   "sess-b",
					Filename:    fx.fname,
					ContentType: fx.mime,
					Data:        fx.data,
				})
				if !errors.Is(err, spi.ErrForbiddenExecutableBlob) {
					t.Fatalf("%s disguised as %s err = %v, want ErrForbiddenExecutableBlob", fx.label, fx.fname, err)
				}
			}

			// 2. Credential text rejected under SecretPolicyReject.
			for _, secPayload := range [][]byte{synthPEMText(), synthAPIKeyText()} {
				_, err := bs.Put(ctx, blob.PutRequest{
					OwnerID:     "owner-a",
					SessionID:   "sess-b",
					Filename:    "deploy.log",
					ContentType: "text/plain",
					Data:        secPayload,
				})
				if !errors.Is(err, blob.ErrSecretDetected) {
					t.Fatalf("expected ErrSecretDetected, got %v", err)
				}
			}

			// Verify Prometheus rejection metric emitted cleanly.
			metricsText := reg.GatherText()
			if !strings.Contains(metricsText, `gag_blob_rejected_total{reason="executable"} 3`) {
				t.Fatalf("missing executable reject metric:\n%s", metricsText)
			}
			if !strings.Contains(metricsText, `gag_blob_rejected_total{reason="secret_detected"} 2`) {
				t.Fatalf("missing secret_detected reject metric:\n%s", metricsText)
			}
			if len(secEvents) != 5 {
				t.Fatalf("expected 5 security events, got %d", len(secEvents))
			}

			// 3. Valid HTML/SVG & PNG uploads succeed and round-trip cleanly.
			htmlPayload := []byte("<html><script>alert(1)</script><body>hello</body></html>")
			metaHTML, err := bs.Put(ctx, blob.PutRequest{
				OwnerID:     "owner-a",
				SessionID:   "sess-b",
				TurnSeq:     1,
				Filename:    "../evil/report.html",
				ContentType: "text/html",
				Data:        htmlPayload,
			})
			if err != nil {
				t.Fatalf("Put valid html: %v", err)
			}
			if metaHTML.Filename != "report.html" || metaHTML.KeyID != "bk-v1" {
				t.Fatalf("unexpected metaHTML: %+v", metaHTML)
			}

			metaPNG, err := bs.Put(ctx, blob.PutRequest{
				OwnerID:     "owner-a",
				SessionID:   "sess-b",
				TurnSeq:     1,
				Filename:    "chart.png",
				ContentType: "image/png",
				Data:        synthPNG(),
			})
			if err != nil {
				t.Fatalf("Put valid png: %v", err)
			}

			// Verify local-fs strict 0700 dir / 0600 file permissions & zero leftover .tmp files & encrypted on disk!
			if tc.name == "local-fs" {
				diskPath, err := fsBackend.ResolvePath(metaHTML.StorageKey)
				if err != nil {
					t.Fatalf("ResolvePath: %v", err)
				}
				fi, err := os.Stat(diskPath)
				if err != nil {
					t.Fatalf("Stat blob file: %v", err)
				}
				if fi.Mode().Perm() != 0o600 {
					t.Fatalf("blob file perm = %o, want 0600", fi.Mode().Perm())
				}
				di, err := os.Stat(filepath.Dir(diskPath))
				if err != nil || di.Mode().Perm() != 0o700 {
					t.Fatalf("blob dir perm = %o (err=%v), want 0700", di.Mode().Perm(), err)
				}
				rawDisk, _ := os.ReadFile(diskPath)
				if bytes.Contains(rawDisk, []byte("<script>")) {
					t.Fatalf("local-fs encrypted blob leaked plaintext on disk")
				}
				// Ensure no .tmp files remain.
				dirEntries, _ := os.ReadDir(filepath.Dir(diskPath))
				for _, de := range dirEntries {
					if strings.HasSuffix(de.Name(), ".tmp") {
						t.Fatalf("stale .tmp file left behind: %s", de.Name())
					}
				}
			}

			// 4. Sandbox HTTP Download Handler verification!
			handler := blob.SandboxDownloadHandler(bs, blob.DownloadHandlerOpts{})

			// (a) Valid owner GET -> 200 + CSP: sandbox + nosniff + private, no-store!
			req := httptest.NewRequest(http.MethodGet, "/blobs/"+metaHTML.ID, nil)
			req = req.WithContext(spi.ContextWithPrincipal(req.Context(), spi.Principal{Subject: "owner-a"}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET valid blob status = %d, want 200", rec.Code)
			}
			if got := rec.Header().Get("Content-Security-Policy"); got != "sandbox" {
				t.Fatalf("CSP = %q, want sandbox", got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "private, no-store" {
				t.Fatalf("Cache-Control = %q, want private, no-store", got)
			}
			if !bytes.Equal(rec.Body.Bytes(), htmlPayload) {
				t.Fatalf("downloaded body mismatch")
			}

			// (b) HEAD request returns headers with empty body.
			reqHead := httptest.NewRequest(http.MethodHead, "/blobs/"+metaPNG.ID, nil)
			reqHead = reqHead.WithContext(spi.ContextWithPrincipal(reqHead.Context(), spi.Principal{Subject: "owner-a"}))
			recHead := httptest.NewRecorder()
			handler.ServeHTTP(recHead, reqHead)
			if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
				t.Fatalf("HEAD status=%d bodyLen=%d", recHead.Code, recHead.Body.Len())
			}

			// (c) Foreign owner & missing blob BOTH receive identical anti-enumeration 404!
			reqForeign := httptest.NewRequest(http.MethodGet, "/blobs/"+metaHTML.ID, nil)
			reqForeign = reqForeign.WithContext(spi.ContextWithPrincipal(reqForeign.Context(), spi.Principal{Subject: "owner-b"}))
			recForeign := httptest.NewRecorder()
			handler.ServeHTTP(recForeign, reqForeign)

			reqMissing := httptest.NewRequest(http.MethodGet, "/blobs/blob_does_not_exist", nil)
			reqMissing = reqMissing.WithContext(spi.ContextWithPrincipal(reqMissing.Context(), spi.Principal{Subject: "owner-a"}))
			recMissing := httptest.NewRecorder()
			handler.ServeHTTP(recMissing, reqMissing)

			if recForeign.Code != http.StatusNotFound || recMissing.Code != http.StatusNotFound {
				t.Fatalf("foreign=%d missing=%d, want both 404", recForeign.Code, recMissing.Code)
			}
			if recForeign.Body.String() != recMissing.Body.String() {
				t.Fatalf("anti-enum mismatch: foreign=%q vs missing=%q", recForeign.Body.String(), recMissing.Body.String())
			}

			// (d) Unauthenticated -> 401; POST -> 405.
			recUnauth := httptest.NewRecorder()
			handler.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/blobs/"+metaHTML.ID, nil))
			if recUnauth.Code != http.StatusUnauthorized {
				t.Fatalf("unauthenticated status = %d, want 401", recUnauth.Code)
			}
			recPost := httptest.NewRecorder()
			handler.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/blobs/"+metaHTML.ID, nil))
			if recPost.Code != http.StatusMethodNotAllowed {
				t.Fatalf("POST status = %d, want 405", recPost.Code)
			}

			// 5. Key rotation across backend + AEAD tamper check!
			if err := kr.AddKey("bk-v2", testKey(0x88), true); err != nil {
				t.Fatalf("AddKey bk-v2: %v", err)
			}
			rotated, err := bs.RotateKeys(ctx, 1)
			if err != nil || rotated < 2 {
				t.Fatalf("BlobStore.RotateKeys(%s) = (%d, %v), want >=2", tc.name, rotated, err)
			}
			_, roundTrip, err := bs.Get(ctx, "owner-a", metaHTML.ID)
			if err != nil || !bytes.Equal(roundTrip, htmlPayload) {
				t.Fatalf("post-rotate Get failed: %v", err)
			}
			// Reset active key back to bk-v1 for next subtest.
			_ = kr.SetActiveKey("bk-v1")

			// Tamper ciphertext on backend -> ErrCiphertextIntegrityFailed!
			rawCipher, err := tc.backend.Get(ctx, metaPNG.StorageKey)
			if err != nil {
				t.Fatalf("backend.Get: %v", err)
			}
			rawCipher[len(rawCipher)-1] ^= 0x55
			if err := tc.backend.Put(ctx, metaPNG.StorageKey, rawCipher); err != nil {
				t.Fatalf("backend.Put tampered: %v", err)
			}
			if _, _, err := bs.Get(ctx, "owner-a", metaPNG.ID); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
				t.Fatalf("tampered blob err = %v, want ErrCiphertextIntegrityFailed", err)
			}
		})
	}

	// Verify S3 SigV4 signing actually executed and objects stored in mock S3.
	if *sigV4Count == 0 {
		t.Fatalf("expected S3 SigV4 signed requests > 0")
	}
	_ = s3Objects

	// Verify SecretPolicyRedact sanitizes secrets in-place rather than rejecting.
	bsRedact, err := blob.NewBlobStore(blob.BlobStoreConfig{
		Backend:      fsBackend,
		SecretPolicy: blob.SecretPolicyRedact,
	})
	if err != nil {
		t.Fatalf("NewBlobStore redact: %v", err)
	}
	redMeta, err := bsRedact.Put(ctx, blob.PutRequest{
		OwnerID:     "owner-r",
		SessionID:   "sess-r",
		Filename:    "trace.log",
		ContentType: "text/plain",
		Data:        synthAPIKeyText(),
	})
	if err != nil {
		t.Fatalf("Put under SecretPolicyRedact: %v", err)
	}
	if !redMeta.Redacted || redMeta.RedactionCount == 0 {
		t.Fatalf("expected Redacted=true, got %+v", redMeta)
	}
	_, storedRed, err := bsRedact.Get(ctx, "owner-r", redMeta.ID)
	if err != nil {
		t.Fatalf("Get redacted blob: %v", err)
	}
	if strings.Contains(string(storedRed), "SyntheticBlob") || !strings.Contains(string(storedRed), "[REDACTED:") {
		t.Fatalf("redacted payload still contains secret or missing marker: %q", string(storedRed))
	}
}

// TC-GAG-STORE-006 (G-06): End-to-end AutoArchive (dry_run + pinned exemption),
// soft-delete ref-counted cascade Blob GC (shared blob survives!), TTL expiry, and Pure-LRU eviction.
func TestSoftDeleteBlobGCAutoArchivePinnedExemptAndPureLRU(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	curNow := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	clk := func() time.Time { return curNow }

	reg := telemetry.NewRegistry()
	storeMetrics, err := store.RegisterMetrics(reg)
	if err != nil {
		t.Fatalf("store.RegisterMetrics: %v", err)
	}
	blobMetrics, err := blob.RegisterMetrics(reg, storeMetrics.GCReclaimedTotal)
	if err != nil {
		t.Fatalf("blob.RegisterMetrics: %v", err)
	}

	st, err := sqlite.OpenSQLite(ctx, filepath.Join(tmp, "lifecycle.db"), sqlite.OpenOptions{
		Clock:   clk,
		Metrics: storeMetrics,
	})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	fsBackend, err := blob.NewLocalFSBackend(filepath.Join(tmp, "blobs"))
	if err != nil {
		t.Fatalf("NewLocalFSBackend: %v", err)
	}
	bs, err := blob.NewBlobStore(blob.BlobStoreConfig{
		Backend:  fsBackend,
		SQLStore: st,
		Clock:    clk,
		Metrics:  blobMetrics,
	})
	if err != nil {
		t.Fatalf("NewBlobStore: %v", err)
	}

	// 1. AutoArchive with 12 active sessions (2 expired pinned=true sessions strictly exempt).
	for i := 0; i < 12; i++ {
		ts := curNow.Add(-time.Duration(45-i*3) * 24 * time.Hour)
		if _, err := st.CreateSession(ctx, spi.SessionRecord{
			ID:           fmt.Sprintf("lc-s-%02d", i),
			OwnerID:      "user-gc",
			Title:        fmt.Sprintf("Lifecycle %d", i),
			Pinned:       i < 2,
			CreatedAt:    ts,
			UpdatedAt:    ts,
			LastActiveAt: ts,
		}); err != nil {
			t.Fatalf("CreateSession %d: %v", i, err)
		}
	}

	dry, err := st.RunAutoArchive(ctx, "user-gc", spi.AutoArchiveOpts{
		MaxActiveCount: 6,
		InactiveDays:   30,
		DryRun:         true,
		Now:            curNow,
	})
	if err != nil || !dry.DryRun || dry.Count != 6 {
		t.Fatalf("dry_run = (%+v, %v), want count=6", dry, err)
	}
	if slices.Contains(dry.ArchivedIDs, "lc-s-00") || slices.Contains(dry.ArchivedIDs, "lc-s-01") {
		t.Fatalf("pinned sessions leaked into AutoArchive plan: %v", dry.ArchivedIDs)
	}
	realRun, err := st.RunAutoArchive(ctx, "user-gc", spi.AutoArchiveOpts{
		MaxActiveCount: 6,
		InactiveDays:   30,
		DryRun:         false,
		Now:            curNow,
	})
	if err != nil || !slices.Equal(realRun.ArchivedIDs, dry.ArchivedIDs) {
		t.Fatalf("real AutoArchive mismatch: %+v vs %+v", realRun, dry)
	}

	// 2. Soft-delete cascade Blob GC: exclusive blob deleted, shared blob preserved!
	bExclusive, err := bs.Put(ctx, blob.PutRequest{
		ID:        "blob_exclusive",
		OwnerID:   "user-gc",
		SessionID: "lc-s-10",
		TurnSeq:   1,
		Filename:  "only-s10.txt",
		Data:      bytes.Repeat([]byte("e"), 100),
	})
	if err != nil {
		t.Fatalf("Put exclusive: %v", err)
	}
	bShared, err := bs.Put(ctx, blob.PutRequest{
		ID:        "blob_shared",
		OwnerID:   "user-gc",
		SessionID: "lc-s-10",
		TurnSeq:   1,
		Filename:  "shared.txt",
		Data:      bytes.Repeat([]byte("s"), 100),
	})
	if err != nil {
		t.Fatalf("Put shared: %v", err)
	}
	// Attach bShared to active session lc-s-11 -> ref_count = 2.
	if err := bs.AttachToSession(ctx, "user-gc", "lc-s-11", bShared.ID, 1); err != nil {
		t.Fatalf("AttachToSession: %v", err)
	}
	// Cross-owner AttachToSession rejected with ErrNotFound.
	if err := bs.AttachToSession(ctx, "other-owner", "lc-s-11", bShared.ID, 1); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("cross-owner AttachToSession err = %v, want ErrNotFound", err)
	}

	// Soft-delete lc-s-10, advance clock beyond retention (7d), and run PurgeSoftDeleted.
	if err := st.SoftDeleteSession(ctx, "user-gc", "lc-s-10"); err != nil {
		t.Fatalf("SoftDeleteSession: %v", err)
	}
	// Before retention expires: nothing purged.
	earlyPurge, err := st.PurgeSoftDeleted(ctx, 7*24*time.Hour, curNow.Add(24*time.Hour))
	if err != nil || len(earlyPurge.PurgedSessionIDs) != 0 {
		t.Fatalf("early purge should skip retained session: %+v (%v)", earlyPurge, err)
	}

	curNow = curNow.Add(8 * 24 * time.Hour)
	purgeRes, err := st.PurgeSoftDeleted(ctx, 7*24*time.Hour, curNow)
	if err != nil {
		t.Fatalf("PurgeSoftDeleted: %v", err)
	}
	if !slices.Equal(purgeRes.PurgedSessionIDs, []string{"lc-s-10"}) ||
		!slices.Equal(purgeRes.ReclaimedBlobIDs, []string{bExclusive.ID}) ||
		!slices.Equal(purgeRes.ProtectedSharedBlobIDs, []string{bShared.ID}) {
		t.Fatalf("unexpected PurgeResult: %+v", purgeRes)
	}
	// Exclusive blob file is physically gone from disk AND inaccessible; shared blob still intact!
	if _, _, err := bs.Get(ctx, "user-gc", bExclusive.ID); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("exclusive blob survived purge: %v", err)
	}
	exclPath, _ := fsBackend.ResolvePath(bExclusive.StorageKey)
	if _, err := os.Stat(exclPath); !os.IsNotExist(err) {
		t.Fatalf("exclusive blob still exists on disk")
	}
	sharedMeta, sharedBytes, err := bs.Get(ctx, "user-gc", bShared.ID)
	if err != nil || len(sharedBytes) != 100 || sharedMeta.RefCount != 1 {
		t.Fatalf("shared blob damaged after cascade GC: meta=%+v len=%d err=%v", sharedMeta, len(sharedBytes), err)
	}

	// 3. TTL expiry GC.
	bTTL, err := bs.Put(ctx, blob.PutRequest{
		ID:        "blob_ttl_temp",
		OwnerID:   "user-gc",
		SessionID: "lc-s-11",
		TurnSeq:   2,
		Filename:  "ephemeral.txt",
		Data:      bytes.Repeat([]byte("t"), 150),
		TTL:       2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Put TTL blob: %v", err)
	}
	curNow = curNow.Add(3 * time.Hour)
	// Expired blob is immediately invisible on Stat/Get.
	if _, err := bs.Stat(ctx, "user-gc", bTTL.ID); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expired Stat = %v, want ErrNotFound", err)
	}
	ttlRes, err := bs.RunTTLGC(ctx, curNow)
	if err != nil || !slices.Equal(ttlRes.ReclaimedBlobIDs, []string{bTTL.ID}) || ttlRes.ReclaimedBytes != 150 {
		t.Fatalf("RunTTLGC = (%+v, %v)", ttlRes, err)
	}

	// 4. Pure-LRU capacity eviction strictly following last_accessed_at ASC!
	// Clear bShared first via CascadeDeleteSessionBlobs so LRU math is crystal clear.
	if _, err := bs.CascadeDeleteSessionBlobs(ctx, "user-gc", "lc-s-11"); err != nil {
		t.Fatalf("CascadeDeleteSessionBlobs: %v", err)
	}

	// Create 4 blobs of 200 bytes each (total = 800 bytes), plus 1 protected blob of 200 bytes (total = 1000 bytes).
	for idx, id := range []string{"lru_a", "lru_b", "lru_c", "lru_d", "lru_prot"} {
		curNow = curNow.Add(time.Minute)
		if _, err := bs.Put(ctx, blob.PutRequest{
			ID:        id,
			OwnerID:   "user-gc",
			SessionID: "lc-s-11",
			TurnSeq:   int64(idx + 1),
			Filename:  id + ".bin",
			Data:      bytes.Repeat([]byte{'x'}, 200),
			Protected: id == "lru_prot",
		}); err != nil {
			t.Fatalf("Put %s: %v", id, err)
		}
	}
	// Touch lru_a AFTER lru_b and lru_c so access recency order becomes:
	// oldest -> lru_b, lru_c, lru_d, lru_a <- newest (lru_prot is protected!).
	curNow = curNow.Add(10 * time.Minute)
	if _, _, err := bs.Get(ctx, "user-gc", "lru_a"); err != nil {
		t.Fatalf("Get lru_a touch: %v", err)
	}

	// Max 900 bytes, low watermark 500 bytes -> must evict lru_b, lru_c, lru_d in EXACT order (leaving 400 bytes: lru_a + lru_prot)!
	lruRes, err := bs.RunPureLRUGC(ctx, 900, 500)
	if err != nil {
		t.Fatalf("RunPureLRUGC: %v", err)
	}
	wantEvicted := []string{"lru_b", "lru_c", "lru_d"}
	if !slices.Equal(lruRes.EvictedBlobIDs, wantEvicted) || lruRes.TotalBefore != 1000 || lruRes.TotalAfter != 400 {
		t.Fatalf("RunPureLRUGC = %+v, want evicted=%v after=400", lruRes, wantEvicted)
	}
	// Verify lru_a (touched recently) and lru_prot (protected) survived!
	for _, alive := range []string{"lru_a", "lru_prot"} {
		if _, err := bs.Stat(ctx, "user-gc", alive); err != nil {
			t.Fatalf("expected %s to survive Pure-LRU: %v", alive, err)
		}
	}

	// Also exercise standalone in-memory BlobStore lifecycle (Cascade, TTL, Pure-LRU) for 100% coverage of memBlobMetaStore!
	memFS, err := blob.NewLocalFSBackend(filepath.Join(tmp, "mem-blobs"))
	if err != nil {
		t.Fatalf("NewLocalFSBackend mem: %v", err)
	}
	memBS, err := blob.NewBlobStore(blob.BlobStoreConfig{Backend: memFS, Clock: clk})
	if err != nil {
		t.Fatalf("NewBlobStore mem: %v", err)
	}
	if _, err := memBS.Put(ctx, blob.PutRequest{ID: "m1", OwnerID: "o1", SessionID: "s1", TurnSeq: 2, Filename: "b.txt", Data: bytes.Repeat([]byte("a"), 100)}); err != nil {
		t.Fatalf("mem Put m1: %v", err)
	}
	curNow = curNow.Add(time.Second)
	if _, err := memBS.Put(ctx, blob.PutRequest{ID: "m2", OwnerID: "o1", SessionID: "s1", TurnSeq: 1, Filename: "a.txt", Data: bytes.Repeat([]byte("b"), 100), TTL: time.Minute}); err != nil {
		t.Fatalf("mem Put m2: %v", err)
	}
	if err := memBS.AttachToSession(ctx, "o1", "s2", "m1", 1); err != nil {
		t.Fatalf("mem AttachToSession: %v", err)
	}
	ordered, err := memBS.ListSessionBlobsOrdered(ctx, "o1", "s1")
	if err != nil || len(ordered) != 2 || ordered[0].ID != "m2" || ordered[1].ID != "m1" {
		t.Fatalf("mem ordered = %+v (err=%v)", ordered, err)
	}
	cRes, err := memBS.CascadeDeleteSessionBlobs(ctx, "o1", "s1")
	if err != nil || !slices.Equal(cRes.ReclaimedBlobIDs, []string{"m2"}) || !slices.Equal(cRes.ProtectedBlobIDs, []string{"m1"}) {
		t.Fatalf("mem Cascade = %+v (%v)", cRes, err)
	}
	curNow = curNow.Add(5 * time.Minute)
	if _, err := memBS.Put(ctx, blob.PutRequest{ID: "m3", OwnerID: "o1", SessionID: "s2", TurnSeq: 2, Filename: "c.txt", Data: bytes.Repeat([]byte("c"), 100), TTL: time.Second}); err != nil {
		t.Fatalf("mem Put m3: %v", err)
	}
	curNow = curNow.Add(time.Minute)
	if tRes, err := memBS.RunTTLGC(ctx, curNow); err != nil || len(tRes.ReclaimedBlobIDs) != 1 {
		t.Fatalf("mem RunTTLGC = %+v (%v)", tRes, err)
	}
	if lRes, err := memBS.RunPureLRUGC(ctx, 50, 0); err != nil || len(lRes.EvictedBlobIDs) != 1 {
		t.Fatalf("mem RunPureLRUGC = %+v (%v)", lRes, err)
	}
}

// TC-GAG-STORE-007 (G-07): 5-turn multi-attachment ascending replay (turn_seq ASC, created_at ASC, blob_id ASC)
// with zero KV-Cache prefix hash drift, PLUS high-concurrency SQLite WAL + FTS5 + Blob -race regression.
func TestAttachmentAscReplayKVStabilityAndWALRaceRegression(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	base := time.Date(2026, 9, 1, 9, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	cur := base
	clk := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		cur = cur.Add(time.Millisecond)
		return cur
	}

	st, err := sqlite.OpenSQLite(ctx, filepath.Join(tmp, "wal-race.db"), sqlite.OpenOptions{
		BusyTimeoutMS: 5000,
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	fsBackend, err := blob.NewLocalFSBackend(filepath.Join(tmp, "wal-blobs"))
	if err != nil {
		t.Fatalf("NewLocalFSBackend: %v", err)
	}
	bs, err := blob.NewBlobStore(blob.BlobStoreConfig{
		Backend:  fsBackend,
		SQLStore: st,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("NewBlobStore: %v", err)
	}

	sess, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:      "sess-kv-5turns",
		OwnerID: "owner-kv",
		Title:   "KV Prefix Stability 配置迁移",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// 1. Five turns appending multiple attachments per turn; verify strict ascending order & prefix hash invariance!
	var prevRendered string
	var prevPrefixHash string
	var prevCount int

	for turn := int64(1); turn <= 5; turn++ {
		for sub := 0; sub < 2; sub++ {
			id := fmt.Sprintf("att_t%d_%d", turn, sub)
			if _, err := bs.Put(ctx, blob.PutRequest{
				ID:          id,
				OwnerID:     "owner-kv",
				SessionID:   sess.ID,
				TurnSeq:     turn,
				Filename:    fmt.Sprintf("turn-%d-file-%d.txt", turn, sub),
				ContentType: "text/plain",
				Data:        []byte(fmt.Sprintf("turn %d attachment %d content", turn, sub)),
			}); err != nil {
				t.Fatalf("Put turn %d sub %d: %v", turn, sub, err)
			}
		}

		ordered, err := bs.ListSessionBlobsOrdered(ctx, "owner-kv", sess.ID)
		if err != nil {
			t.Fatalf("ListSessionBlobsOrdered turn %d: %v", turn, err)
		}
		if len(ordered) != int(turn*2) {
			t.Fatalf("turn %d blob count = %d, want %d", turn, len(ordered), turn*2)
		}
		// Verify strict monotonic (turn_seq ASC, created_at ASC, id ASC).
		for i := 1; i < len(ordered); i++ {
			a, b := ordered[i-1], ordered[i]
			if a.TurnSeq > b.TurnSeq ||
				(a.TurnSeq == b.TurnSeq && a.CreatedAt.After(b.CreatedAt)) ||
				(a.TurnSeq == b.TurnSeq && a.CreatedAt.Equal(b.CreatedAt) && a.ID > b.ID) {
				t.Fatalf("ordering violated at idx %d: %+v before %+v", i, a, b)
			}
		}

		curRendered := blob.RenderReplayAttachments(ordered)
		if prevCount > 0 {
			if !strings.HasPrefix(curRendered, prevRendered) {
				t.Fatalf("turn %d replay drifted from turn %d prefix!\nprev:\n%s\ncur:\n%s", turn, turn-1, prevRendered, curRendered)
			}
			// Hash of the historical prefix slice MUST equal turn k-1's full hash!
			histHash := blob.ReplayPrefixHash(ordered[:prevCount])
			if histHash != prevPrefixHash {
				t.Fatalf("KV-Cache prefix hash drift at turn %d: got %s want %s", turn, histHash, prevPrefixHash)
			}
		}
		prevRendered = curRendered
		prevPrefixHash = blob.ReplayPrefixHash(ordered)
		prevCount = len(ordered)
	}

	// 2. Concurrent SQLite WAL writes + FTS5 search + event_seq + attachment replay under -race!
	const workers = 6
	const iters = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)

	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			sid := fmt.Sprintf("race-sess-%d", w)
			sr, err := st.CreateSession(ctx, spi.SessionRecord{
				ID:      sid,
				OwnerID: "owner-kv",
				Title:   fmt.Sprintf("并发WAL会话-%d ErrLeaseLost", w),
			})
			if err != nil {
				errCh <- fmt.Errorf("worker %d CreateSession: %w", w, err)
				return
			}
			rev := sr.ContentRev
			for i := 0; i < iters; i++ {
				updated, err := st.AppendMessage(ctx, "owner-kv", sid, rev, spi.MessageRecord{
					ID:      fmt.Sprintf("w%d-m%d", w, i),
					Role:    "user",
					Content: fmt.Sprintf("并发写入 #%d 配置迁移 http.Handler snake_case", i),
				})
				if err != nil {
					errCh <- fmt.Errorf("worker %d AppendMessage %d: %w", w, i, err)
					return
				}
				rev = updated.ContentRev

				if _, err := st.NextEventSeq(ctx, "owner-kv", sid); err != nil {
					errCh <- fmt.Errorf("worker %d NextEventSeq: %w", w, err)
					return
				}
				if hits, err := st.Search(ctx, "owner-kv", "配置迁移", 20); err != nil || len(hits) == 0 {
					errCh <- fmt.Errorf("worker %d Search: hits=%d err=%v", w, len(hits), err)
					return
				}
				if _, err := bs.ListSessionBlobsOrdered(ctx, "owner-kv", sess.ID); err != nil {
					errCh <- fmt.Errorf("worker %d ListSessionBlobsOrdered: %w", w, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("WAL concurrent race test failed: %v", e)
	}
}

func TestBlobStoreErrorAndValidationPaths(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	if _, err := blob.NewBlobStore(blob.BlobStoreConfig{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("nil backend err = %v", err)
	}
	if _, err := blob.NewLocalFSBackend(""); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("empty rootDir err = %v", err)
	}
	fsB, err := blob.NewLocalFSBackend(filepath.Join(tmp, "v"))
	if err != nil {
		t.Fatalf("NewLocalFSBackend: %v", err)
	}
	if fsB.Root() == "" {
		t.Fatalf("empty Root()")
	}
	if _, err := fsB.ResolvePath("../escape"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("path traversal err = %v", err)
	}
	if _, err := fsB.Get(ctx, "missing_key"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("Get missing err = %v", err)
	}
	if err := fsB.Delete(ctx, "missing_key"); err != nil {
		t.Fatalf("Delete missing should be idempotent, got %v", err)
	}

	if _, err := blob.NewEncryptedDBBackend(nil, store.DialectSQLite); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("nil db err = %v", err)
	}
	st, err := sqlite.OpenSQLite(ctx, ":memory:", sqlite.OpenOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	dbB, err := blob.NewEncryptedDBBackend(st.DB(), store.DialectSQLite)
	if err != nil {
		t.Fatalf("NewEncryptedDBBackend: %v", err)
	}
	// encrypted-db requires KeyRing.
	if _, err := blob.NewBlobStore(blob.BlobStoreConfig{Backend: dbB, SQLStore: st}); !errors.Is(err, blob.ErrEncryptionRequired) {
		t.Fatalf("encrypted-db without keyring err = %v, want ErrEncryptionRequired", err)
	}
	kr, _ := store.NewKeyRing("k1", map[string][]byte{"k1": testKey(1)})
	if _, err := blob.NewBlobStore(blob.BlobStoreConfig{Backend: dbB, KeyRing: kr}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("encrypted-db without SQLStore err = %v", err)
	}
	if _, err := blob.NewBlobStore(blob.BlobStoreConfig{Backend: fsB, SecretPolicy: "unknown"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("invalid SecretPolicy err = %v", err)
	}

	// Size limit rejection & S3 validation paths.
	bsSmall, err := blob.NewBlobStore(blob.BlobStoreConfig{Backend: fsB, MaxBlobBytes: 16})
	if err != nil {
		t.Fatalf("NewBlobStore small: %v", err)
	}
	if bsSmall.Backend() != fsB || bsSmall.KeyRing() != nil {
		t.Fatalf("unexpected accessors")
	}
	if _, err := bsSmall.Put(ctx, blob.PutRequest{OwnerID: "o", SessionID: "s", Data: bytes.Repeat([]byte("a"), 32)}); !errors.Is(err, blob.ErrBlobTooLarge) {
		t.Fatalf("oversize Put err = %v, want ErrBlobTooLarge", err)
	}
	if _, err := bsSmall.Put(ctx, blob.PutRequest{OwnerID: "", SessionID: "s", Data: []byte("a")}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("empty owner Put err = %v", err)
	}
	if _, err := bsSmall.RunPureLRUGC(ctx, 0, 0); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("RunPureLRUGC(0) err = %v", err)
	}
	if _, err := bsSmall.RotateKeys(ctx, 10); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("RotateKeys without keyring err = %v", err)
	}
	if _, err := blob.NewS3Backend(blob.S3Config{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("S3 empty endpoint err = %v", err)
	}
	if _, err := blob.NewS3Backend(blob.S3Config{Endpoint: "https://s3.example.com"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("S3 empty bucket err = %v", err)
	}
	if blob.RenderReplayAttachments(nil) != "" {
		t.Fatalf("RenderReplayAttachments(nil) should be empty")
	}

	// Additional thorough edge cases for >90% coverage across all backends, HTTP, security, and metrics.
	nilMetrics, err := blob.RegisterMetrics(nil)
	if err != nil || nilMetrics != nil {
		t.Fatalf("RegisterMetrics(nil) = (%v, %v)", nilMetrics, err)
	}
	nilMetrics.IncRejected("x")
	nilMetrics.AddGCReclaimed("x", 1)

	// Security helpers edge cases.
	if blob.DetectExecutableMagic([]byte{1, 2}) != blob.ExecNone {
		t.Fatalf("short slice flagged as exec")
	}
	if err := blob.CheckExecutableMagic(synthPNG()); err != nil {
		t.Fatalf("benign PNG rejected: %v", err)
	}
	// Binary with NUL byte but declared application/json or .env extension is still scanned!
	nulSecret := append([]byte{0x00, 0x01}, synthAPIKeyText()...)
	if _, _, err := blob.ScanAndSanitizeText(nil, blob.SecretPolicyReject, "x.bin", "application/json", nulSecret); !errors.Is(err, blob.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for application/json with NUL, got %v", err)
	}
	if _, _, err := blob.ScanAndSanitizeText(nil, blob.SecretPolicyReject, "secrets.env", "application/octet-stream", nulSecret); !errors.Is(err, blob.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for .env extension, got %v", err)
	}
	if out, hits, err := blob.ScanAndSanitizeText(nil, blob.SecretPolicyReject, "empty.txt", "text/plain", nil); err != nil || hits != 0 || len(out) != 0 {
		t.Fatalf("empty scan = (%v, %d, %v)", out, hits, err)
	}

	// LocalFSBackend short key, canceled ctx, Delete, and invalid key paths.
	if err := fsB.Put(ctx, "a", []byte("hi")); err != nil {
		t.Fatalf("short key Put: %v", err)
	}
	if got, err := fsB.Get(ctx, "a"); err != nil || string(got) != "hi" {
		t.Fatalf("short key Get = (%q, %v)", string(got), err)
	}
	if err := fsB.Delete(ctx, "a"); err != nil {
		t.Fatalf("short key Delete: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := fsB.Put(canceled, "k", []byte("x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("LocalFS Put canceled = %v", err)
	}
	if _, err := fsB.Get(canceled, "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("LocalFS Get canceled = %v", err)
	}
	if err := fsB.Delete(canceled, "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("LocalFS Delete canceled = %v", err)
	}
	if err := fsB.Put(ctx, "../bad", []byte("x")); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("LocalFS bad key Put = %v", err)
	}
	if _, err := fsB.Get(ctx, "../bad"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("LocalFS bad key Get = %v", err)
	}
	if err := fsB.Delete(ctx, "../bad"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("LocalFS bad key Delete = %v", err)
	}

	// EncryptedDBBackend Delete, missing Get, bad dialect, invalid key, canceled ctx.
	if _, err := blob.NewEncryptedDBBackend(st.DB(), "bad"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("EncryptedDB bad dialect = %v", err)
	}
	if _, err := dbB.Get(nil, "missing_blob"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("EncryptedDB Get missing = %v", err)
	}
	if err := dbB.Delete(nil, "missing_blob"); err != nil {
		t.Fatalf("EncryptedDB Delete = %v", err)
	}
	if err := dbB.Put(canceled, "k", []byte("x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("EncryptedDB Put canceled = %v", err)
	}
	if _, err := dbB.Get(canceled, "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("EncryptedDB Get canceled = %v", err)
	}
	if err := dbB.Delete(canceled, "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("EncryptedDB Delete canceled = %v", err)
	}
	if err := dbB.Put(ctx, "../bad", []byte("x")); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("EncryptedDB Put bad key = %v", err)
	}
	if _, err := dbB.Get(ctx, "../bad"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("EncryptedDB Get bad key = %v", err)
	}
	if err := dbB.Delete(ctx, "../bad"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("EncryptedDB Delete bad key = %v", err)
	}

	// S3Backend Delete, 404, 500 error responses, unsigned requests, and default client/region.
	s3ErrSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/ok_key"):
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if r.Method == http.MethodPut {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case strings.HasSuffix(r.URL.Path, "/missing_key"):
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer s3ErrSrv.Close()
	s3Unsigned, err := blob.NewS3Backend(blob.S3Config{
		Endpoint:   s3ErrSrv.URL + "/base",
		Bucket:     "bkt",
		HTTPClient: s3ErrSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewS3Backend unsigned: %v", err)
	}
	if err := s3Unsigned.Put(nil, "ok_key", []byte("ok")); err != nil {
		t.Fatalf("s3 Put ok: %v", err)
	}
	if got, err := s3Unsigned.Get(nil, "ok_key"); err != nil || string(got) != "ok" {
		t.Fatalf("s3 Get ok = (%q, %v)", string(got), err)
	}
	if err := s3Unsigned.Delete(nil, "ok_key"); err != nil {
		t.Fatalf("s3 Delete ok: %v", err)
	}
	if err := s3Unsigned.Delete(ctx, "missing_key"); err != nil {
		t.Fatalf("s3 Delete 404 should succeed: %v", err)
	}
	if _, err := s3Unsigned.Get(ctx, "missing_key"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("s3 Get 404 = %v, want ErrNotFound", err)
	}
	if err := s3Unsigned.Put(ctx, "boom_key", []byte("x")); err == nil {
		t.Fatalf("expected s3 Put 500 error")
	}
	if _, err := s3Unsigned.Get(ctx, "boom_key"); err == nil {
		t.Fatalf("expected s3 Get 500 error")
	}
	if err := s3Unsigned.Delete(ctx, "boom_key"); err == nil {
		t.Fatalf("expected s3 Delete 500 error")
	}
	if _, err := blob.NewS3Backend(blob.S3Config{Endpoint: "https://s3.example.com", Bucket: "bkt"}); err != nil {
		t.Fatalf("S3 default HTTPClient failed: %v", err)
	}

	// BlobStore canceled ctx, duplicate ID, Explicit ExpiresAt, no-op LRU, watermark clamping, and HTTP edge cases.
	if _, err := bsSmall.Put(canceled, blob.PutRequest{OwnerID: "o", SessionID: "s", Data: []byte("a")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put canceled = %v", err)
	}
	if _, _, err := bsSmall.Get(canceled, "o", "b"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get canceled = %v", err)
	}
	if _, err := bsSmall.Stat(canceled, "o", "b"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Stat canceled = %v", err)
	}
	if err := bsSmall.AttachToSession(canceled, "o", "s", "b", 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("Attach canceled = %v", err)
	}
	if err := bsSmall.AttachToSession(ctx, "", "s", "b", 1); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("Attach empty owner = %v", err)
	}
	if _, err := bsSmall.ListSessionBlobsOrdered(canceled, "o", "s"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListSessionBlobsOrdered canceled = %v", err)
	}
	if _, err := bsSmall.CascadeDeleteSessionBlobs(canceled, "o", "s"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Cascade canceled = %v", err)
	}
	if _, err := bsSmall.RunTTLGC(canceled, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunTTLGC canceled = %v", err)
	}
	if _, err := bsSmall.RunPureLRUGC(canceled, 100, 50); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunPureLRUGC canceled = %v", err)
	}
	if _, err := bsSmall.RotateKeys(canceled, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("RotateKeys canceled = %v", err)
	}

	exp := time.Now().UTC().Add(time.Hour)
	m1, err := bsSmall.Put(nil, blob.PutRequest{ID: "dup_id", OwnerID: "o1", SessionID: "s1", Filename: ".", Data: []byte("hello"), ExpiresAt: &exp})
	if err != nil || m1.Filename != "attachment.bin" {
		t.Fatalf("Put explicit ExpiresAt = (%+v, %v)", m1, err)
	}
	if _, err := bsSmall.Put(ctx, blob.PutRequest{ID: "dup_id", OwnerID: "o1", SessionID: "s1", Data: []byte("hello")}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("dup Put = %v, want ErrConflict", err)
	}
	// No-op LRU when total <= maxTotalBytes, plus lowWatermark > max and < 0 clamping.
	if r, err := bsSmall.RunPureLRUGC(nil, 1024, 2048); err != nil || len(r.EvictedBlobIDs) != 0 {
		t.Fatalf("no-op LRU = (%+v, %v)", r, err)
	}
	if r, err := bsSmall.RunPureLRUGC(ctx, 2, -10); err != nil || len(r.EvictedBlobIDs) != 1 {
		t.Fatalf("clamped LRU = (%+v, %v)", r, err)
	}
	if _, err := bsSmall.RunTTLGC(nil, time.Time{}); err != nil {
		t.Fatalf("RunTTLGC zero time: %v", err)
	}

	// HTTP handler query param ?id=, empty path 404, and 500 on integrity failure.
	h := blob.SandboxDownloadHandler(bsSmall, blob.DownloadHandlerOpts{})
	reqEmpty := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(spi.ContextWithPrincipal(ctx, spi.Principal{Subject: "o1"}))
	recEmpty := httptest.NewRecorder()
	h.ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusNotFound {
		t.Fatalf("empty path status = %d, want 404", recEmpty.Code)
	}
	reqQuery := httptest.NewRequest(http.MethodGet, "/download?id=missing", nil).WithContext(spi.ContextWithPrincipal(ctx, spi.Principal{Subject: "o1"}))
	recQuery := httptest.NewRecorder()
	h.ServeHTTP(recQuery, reqQuery)
	if recQuery.Code != http.StatusNotFound {
		t.Fatalf("query param missing status = %d, want 404", recQuery.Code)
	}

	// HTTP PathValue("id") + custom extractors + 500 on AEAD integrity failure.
	reqPV := httptest.NewRequest(http.MethodGet, "/v1/blobs/x", nil).WithContext(spi.ContextWithPrincipal(ctx, spi.Principal{Subject: "o1"}))
	reqPV.SetPathValue("id", "missing_pv")
	recPV := httptest.NewRecorder()
	h.ServeHTTP(recPV, reqPV)
	if recPV.Code != http.StatusNotFound {
		t.Fatalf("PathValue missing status = %d, want 404", recPV.Code)
	}

	encFS, _ := blob.NewLocalFSBackend(filepath.Join(tmp, "http-500"))
	bs500, _ := blob.NewBlobStore(blob.BlobStoreConfig{Backend: encFS, KeyRing: kr})
	m500, err := bs500.Put(ctx, blob.PutRequest{ID: "b500", OwnerID: "o1", SessionID: "s1", Data: []byte("secret")})
	if err != nil {
		t.Fatalf("Put b500: %v", err)
	}
	// Corrupt file on disk so Get triggers ErrCiphertextIntegrityFailed -> HTTP 500.
	_ = encFS.Put(ctx, m500.StorageKey, []byte("corrupted-ciphertext"))
	h500 := blob.SandboxDownloadHandler(bs500, blob.DownloadHandlerOpts{
		OwnerExtractor:  func(*http.Request) (string, bool) { return "o1", true },
		BlobIDExtractor: func(*http.Request) string { return m500.ID },
	})
	rec500 := httptest.NewRecorder()
	h500.ServeHTTP(rec500, httptest.NewRequest(http.MethodGet, "/dl", nil))
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("corrupted ciphertext HTTP status = %d, want 500", rec500.Code)
	}

	// Exercise tie-breakers in memBlobMetaStore (ListSessionBlobsOrdered, DeleteExpired, ListLRUCandidates)
	// and SQLBlobMetaStore (duplicate ID conflict, expired blob filtered from ListSessionBlobsOrdered, RotateKeys default batch).
	tieNow := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	tieFS, _ := blob.NewLocalFSBackend(filepath.Join(tmp, "tie-fs"))
	tieBS, _ := blob.NewBlobStore(blob.BlobStoreConfig{Backend: tieFS, Clock: func() time.Time { return tieNow }})
	exp1 := tieNow.Add(-2 * time.Minute)
	exp2 := tieNow.Add(-1 * time.Minute)
	_, _ = tieBS.Put(ctx, blob.PutRequest{ID: "tb_c", OwnerID: "o", SessionID: "s", TurnSeq: 1, Data: []byte("1111"), ExpiresAt: &exp2})
	_, _ = tieBS.Put(ctx, blob.PutRequest{ID: "tb_a", OwnerID: "o", SessionID: "s", TurnSeq: 1, Data: []byte("2222"), ExpiresAt: &exp1})
	_, _ = tieBS.Put(ctx, blob.PutRequest{ID: "tb_b", OwnerID: "o", SessionID: "s", TurnSeq: 1, Data: []byte("3333")})
	_, _ = tieBS.Put(ctx, blob.PutRequest{ID: "tb_d", OwnerID: "o", SessionID: "s", TurnSeq: 1, Data: []byte("4444")})
	_, _ = tieBS.Put(ctx, blob.PutRequest{ID: "tb_e", OwnerID: "o", SessionID: "s", TurnSeq: 2, Data: []byte("5555")})
	if ord, err := tieBS.ListSessionBlobsOrdered(ctx, "o", "s"); err != nil || len(ord) != 3 || ord[0].ID != "tb_b" || ord[1].ID != "tb_d" || ord[2].ID != "tb_e" {
		t.Fatalf("tie-breaker ordered = %+v (err=%v)", ord, err)
	}
	if ttl, err := tieBS.RunTTLGC(ctx, tieNow); err != nil || !slices.Equal(ttl.ReclaimedBlobIDs, []string{"tb_a", "tb_c"}) {
		t.Fatalf("tie-breaker TTL = %+v (err=%v)", ttl, err)
	}
	if lru, err := tieBS.RunPureLRUGC(ctx, 8, 4); err != nil || len(lru.EvictedBlobIDs) != 2 {
		t.Fatalf("tie-breaker LRU = %+v (err=%v)", lru, err)
	}

	// SQLBlobMetaStore duplicate ID + expired skip in ListSessionBlobsOrdered + RotateKeys batchSize<=0.
	sqlTieSt, _ := sqlite.OpenSQLite(ctx, ":memory:", sqlite.OpenOptions{KeyRing: kr, Clock: func() time.Time { return tieNow }})
	defer sqlTieSt.Close()
	_, _ = sqlTieSt.CreateSession(ctx, spi.SessionRecord{ID: "ss1", OwnerID: "o", Title: "T"})
	sqlTieFS, _ := blob.NewLocalFSBackend(filepath.Join(tmp, "sql-tie-fs"))
	sqlTieBS, _ := blob.NewBlobStore(blob.BlobStoreConfig{Backend: sqlTieFS, SQLStore: sqlTieSt, Clock: func() time.Time { return tieNow }})
	_, _ = sqlTieBS.Put(ctx, blob.PutRequest{ID: "sb1", OwnerID: "o", SessionID: "ss1", TurnSeq: 1, Data: []byte("alive")})
	if _, err := sqlTieBS.Put(ctx, blob.PutRequest{ID: "sb1", OwnerID: "o", SessionID: "ss1", TurnSeq: 1, Data: []byte("dup")}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("SQL duplicate blob ID = %v, want ErrConflict", err)
	}
	_, _ = sqlTieBS.Put(ctx, blob.PutRequest{ID: "sb_exp", OwnerID: "o", SessionID: "ss1", TurnSeq: 1, Data: []byte("old"), ExpiresAt: &exp1})
	if ord, err := sqlTieBS.ListSessionBlobsOrdered(ctx, "o", "ss1"); err != nil || len(ord) != 1 || ord[0].ID != "sb1" {
		t.Fatalf("SQL ordered skipping expired = %+v (err=%v)", ord, err)
	}
	if rotN, err := sqlTieBS.RotateKeys(nil, 0); err != nil || rotN != 0 {
		t.Fatalf("SQL RotateKeys no-op = (%d, %v)", rotN, err)
	}

	// Additional error-branch coverage for LocalFS, S3, EncryptedDB, and BlobStore.
	if _, err := blob.NewLocalFSBackend("/dev/null/impossible-root"); err == nil {
		t.Fatalf("expected LocalFSBackend mkdir error")
	}
	// Block shard dir with a regular file to hit ensureDir0700 error.
	blockedRoot := filepath.Join(tmp, "blocked-fs")
	blockedFS, _ := blob.NewLocalFSBackend(blockedRoot)
	_ = os.WriteFile(filepath.Join(blockedRoot, "ab"), []byte("blocker"), 0o600)
	if err := blockedFS.Put(ctx, "abcd_key", []byte("x")); err == nil {
		t.Fatalf("expected LocalFS shard dir blocked error")
	}
	// Overly long storage key (>128 chars).
	if err := blockedFS.Put(ctx, strings.Repeat("k", 130), []byte("x")); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("long storage key err = %v, want ErrInvalidArgument", err)
	}

	// S3 invalid key & transport error paths.
	if err := s3Unsigned.Put(ctx, "../bad", []byte("x")); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("s3 bad key Put = %v", err)
	}
	if _, err := s3Unsigned.Get(ctx, "../bad"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("s3 bad key Get = %v", err)
	}
	if err := s3Unsigned.Delete(ctx, "../bad"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("s3 bad key Delete = %v", err)
	}
	closedSrv := httptest.NewTLSServer(http.NotFoundHandler())
	closedURL := closedSrv.URL
	closedClient := closedSrv.Client()
	closedSrv.Close()
	s3Down, _ := blob.NewS3Backend(blob.S3Config{Endpoint: closedURL, Bucket: "b", HTTPClient: closedClient})
	if err := s3Down.Put(ctx, "k1", []byte("x")); err == nil {
		t.Fatalf("expected s3Down Put transport error")
	}
	if _, err := s3Down.Get(ctx, "k1"); err == nil {
		t.Fatalf("expected s3Down Get transport error")
	}
	if err := s3Down.Delete(ctx, "k1"); err == nil {
		t.Fatalf("expected s3Down Delete transport error")
	}

	// Duplicate RegisterMetrics error path on BlobStore.
	dupReg := telemetry.NewRegistry()
	if _, err := blob.RegisterMetrics(dupReg); err != nil {
		t.Fatalf("first blob.RegisterMetrics: %v", err)
	}
	if _, err := blob.NewBlobStore(blob.BlobStoreConfig{Backend: fsB, Registry: dupReg}); !errors.Is(err, telemetry.ErrDuplicateMetric) {
		t.Fatalf("dup blob metrics err = %v", err)
	}

	// SQL CascadeDeleteSessionBlobs preserving a shared blob while reclaiming an exclusive blob,
	// plus missing Stat/Get/Attach & closed DB error paths.
	_, _ = sqlTieSt.CreateSession(ctx, spi.SessionRecord{ID: "ss2", OwnerID: "o", Title: "T2"})
	_, _ = sqlTieBS.Put(ctx, blob.PutRequest{ID: "sb_sh", OwnerID: "o", SessionID: "ss1", TurnSeq: 2, Data: []byte("shared")})
	_ = sqlTieBS.AttachToSession(nil, "o", "ss2", "sb_sh", 1)
	if _, err := sqlTieBS.Stat(nil, "o", "missing_blob"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("SQL Stat missing = %v", err)
	}
	if err := sqlTieBS.AttachToSession(ctx, "o", "ss2", "missing_blob", 1); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("SQL Attach missing = %v", err)
	}
	if _, err := sqlTieBS.ListSessionBlobsOrdered(nil, "o", "ss1"); err != nil {
		t.Fatalf("SQL ListSessionBlobsOrdered(nil): %v", err)
	}
	casc, err := sqlTieBS.CascadeDeleteSessionBlobs(nil, "o", "ss1")
	if err != nil || !slices.Equal(casc.ProtectedBlobIDs, []string{"sb_sh"}) || len(casc.ReclaimedBlobIDs) < 1 {
		t.Fatalf("SQL CascadeDeleteSessionBlobs = (%+v, %v)", casc, err)
	}

	// Exercise RotateKeys decrypt failure & backend.Get missing file error.
	_ = sqlTieFS.Delete(ctx, "sb_sh")
	if _, _, err := sqlTieBS.Get(ctx, "o", "sb_sh"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("Get missing backing file = %v", err)
	}
	if err := kr.AddKey("rk_next", testKey(0x99), true); err != nil {
		t.Fatalf("AddKey rk_next: %v", err)
	}
	if _, err := sqlTieBS.RotateKeys(ctx, 10); err == nil {
		t.Fatalf("expected RotateKeys error for missing backing file")
	}

	// Closed DB errors for EncryptedDBBackend & sqlBlobMetaStore.
	closedSt, _ := sqlite.OpenSQLite(ctx, ":memory:", sqlite.OpenOptions{})
	closedDBB, _ := blob.NewEncryptedDBBackend(closedSt.DB(), store.DialectSQLite)
	closedBS, _ := blob.NewBlobStore(blob.BlobStoreConfig{Backend: fsB, SQLStore: closedSt})
	_ = closedSt.Close()
	if err := closedDBB.Put(ctx, "k1", []byte("x")); err == nil {
		t.Fatalf("expected closed EncryptedDB Put error")
	}
	if _, err := closedDBB.Get(ctx, "k1"); err == nil {
		t.Fatalf("expected closed EncryptedDB Get error")
	}
	if err := closedDBB.Delete(ctx, "k1"); err == nil {
		t.Fatalf("expected closed EncryptedDB Delete error")
	}
	if _, err := closedBS.Put(ctx, blob.PutRequest{ID: "k1", OwnerID: "o", SessionID: "s", Data: []byte("ok")}); err == nil {
		t.Fatalf("expected closed sqlMeta Put error")
	}
	if _, err := closedBS.RunTTLGC(ctx, time.Now()); err == nil {
		t.Fatalf("expected closed sqlMeta RunTTLGC error")
	}
	if _, err := closedBS.RunPureLRUGC(ctx, 100, 50); err == nil {
		t.Fatalf("expected closed sqlMeta RunPureLRUGC error")
	}
	if _, err := closedBS.CascadeDeleteSessionBlobs(ctx, "o", "s"); err == nil {
		t.Fatalf("expected closed sqlMeta Cascade error")
	}
	if _, err := closedBS.ListSessionBlobsOrdered(ctx, "o", "s"); err == nil {
		t.Fatalf("expected closed sqlMeta List error")
	}

	// MemBlobStore LRU comparator full branches (distinct LastAccessedAt + distinct CreatedAt + distinct ID).
	memT := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	memLRUFS, _ := blob.NewLocalFSBackend(filepath.Join(tmp, "mem-lru-cmp"))
	memLRUBS, _ := blob.NewBlobStore(blob.BlobStoreConfig{Backend: memLRUFS, Clock: func() time.Time { return memT }})
	_, _ = memLRUBS.Put(ctx, blob.PutRequest{ID: "z_id", OwnerID: "o", SessionID: "s", TurnSeq: 1, Data: []byte("12345")})
	_, _ = memLRUBS.Put(ctx, blob.PutRequest{ID: "a_id", OwnerID: "o", SessionID: "s", TurnSeq: 1, Data: []byte("12345")})
	memT = memT.Add(time.Second)
	_, _ = memLRUBS.Put(ctx, blob.PutRequest{ID: "m_id", OwnerID: "o", SessionID: "s", TurnSeq: 1, Data: []byte("12345")})
	memT = memT.Add(time.Second)
	_, _, _ = memLRUBS.Get(ctx, "o", "a_id") // touch a_id so LastAccessedAt is newest
	if lres, err := memLRUBS.RunPureLRUGC(ctx, 10, 5); err != nil || !slices.Equal(lres.EvictedBlobIDs, []string{"z_id", "m_id"}) {
		t.Fatalf("mem LRU comparator = (%+v, %v)", lres, err)
	}
}
