package uiembed

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

type failingReadFS struct {
	fstest.MapFS
	failRead string
}

func (f failingReadFS) Open(name string) (fs.File, error) {
	if name == f.failRead {
		return nil, errors.New("simulated read error")
	}
	return f.MapFS.Open(name)
}

func (f failingReadFS) ReadFile(name string) ([]byte, error) {
	if name == f.failRead {
		return nil, errors.New("simulated read error")
	}
	return f.MapFS.ReadFile(name)
}

func (f failingReadFS) Stat(name string) (fs.FileInfo, error) {
	return f.MapFS.Stat(name)
}

func quotedSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func TestBuildVariantMetadataAndDist(t *testing.T) {
	if Embedded() {
		if got := Variant(); got != "full" {
			t.Fatalf("Variant() = %q, want %q", got, "full")
		}
		dist := Dist()
		if dist == nil {
			t.Fatal("Dist() = nil in full variant")
		}
		h := NewStaticHandler(dist, StaticOptions{AppVersion: "0.2.0-test"})

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("GET / Cache-Control = %q, want no-cache", got)
		}

		entries, err := fs.ReadDir(dist, "assets")
		if err != nil {
			t.Fatalf("fs.ReadDir(dist, assets) error = %v", err)
		}
		var jsAsset string
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if strings.HasSuffix(name, ".js") {
				jsAsset = name
				break
			}
		}
		if jsAsset == "" {
			t.Fatal("no built .js asset found in embedded dist/assets")
		}
		if jsAsset == "app-w0a1b2c3.js" {
			t.Fatalf("stale Wave-0 placeholder asset %q must not remain in dist/assets", jsAsset)
		}

		assetPath := "/assets/" + jsAsset
		assetRec := httptest.NewRecorder()
		h.ServeHTTP(assetRec, httptest.NewRequest(http.MethodGet, assetPath, nil))
		if assetRec.Code != http.StatusOK {
			t.Fatalf("GET embedded asset %s status = %d, want 200", assetPath, assetRec.Code)
		}
		if got := assetRec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Fatalf("GET embedded asset %s Cache-Control = %q, want immutable", assetPath, got)
		}

		// Verify precompressed .gz negotiation on real embedded asset.
		gzReq := httptest.NewRequest(http.MethodGet, assetPath, nil)
		gzReq.Header.Set("Accept-Encoding", "gzip")
		gzRec := httptest.NewRecorder()
		h.ServeHTTP(gzRec, gzReq)
		if gzRec.Code != http.StatusOK {
			t.Fatalf("GET embedded asset %s (gzip) status = %d, want 200", assetPath, gzRec.Code)
		}
		if got := gzRec.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("GET embedded asset %s Content-Encoding = %q, want gzip", assetPath, got)
		}
		return
	}

	if got := Variant(); got != "noembedui" {
		t.Fatalf("Variant() = %q, want %q", got, "noembedui")
	}
	if Dist() != nil {
		t.Fatal("Dist() != nil in noembedui variant")
	}
	h := NewStaticHandler(Dist(), StaticOptions{AppVersion: "0.2.0-test"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("headless GET / status = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("headless GET / Cache-Control = %q, want no-store", got)
	}
}

func TestStaticHandlerCachingETagAndNegotiation(t *testing.T) {
	indexHTML := []byte("<!doctype html><html><body>gag</body></html>")
	jsBody := []byte("export const ready = true;\n")
	jsGzip := []byte("fake-gzip-payload-for-test")
	jsZstd := []byte("fake-zstd-payload-for-test")
	relJS := []byte("export const releaseChunk = 1;\n")
	rawBlob := []byte("plain unknown extension payload")

	fsys := fstest.MapFS{
		"index.html":                                 {Data: indexHTML},
		"assets/app-w0a1b2c3.js":                     {Data: jsBody},
		"assets/app-w0a1b2c3.js.gz":                  {Data: jsGzip},
		"assets/app-w0a1b2c3.js.zst":                 {Data: jsZstd},
		"web/releases/deadbeef/assets/chunk-1234.js": {Data: relJS},
		"NOTICE":                                     {Data: rawBlob},
	}

	h := NewStaticHandler(fsys, StaticOptions{AppVersion: "0.2.0-dev"})

	t.Run("immutable asset cache, ETag caching, and 304 validation", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/assets/app-w0a1b2c3.js", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Fatalf("Cache-Control = %q, want immutable", got)
		}
		if got := rec.Header().Get("Vary"); got != "Accept-Encoding" {
			t.Fatalf("Vary = %q, want Accept-Encoding", got)
		}
		if got := rec.Header().Get("X-App-Version"); got != "0.2.0-dev" {
			t.Fatalf("X-App-Version = %q, want 0.2.0-dev", got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
		}
		wantETag := quotedSHA256(jsBody)
		if got := rec.Header().Get("ETag"); got != wantETag {
			t.Fatalf("ETag = %q, want %q", got, wantETag)
		}
		if rec.Body.String() != string(jsBody) {
			t.Fatalf("body = %q, want %q", rec.Body.String(), string(jsBody))
		}

		// Repeat GET hits sync.Map ETag cache and verifies HEAD == GET headers.
		headRec := httptest.NewRecorder()
		h.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/assets/app-w0a1b2c3.js", nil))
		if headRec.Code != http.StatusOK {
			t.Fatalf("HEAD status = %d, want 200", headRec.Code)
		}
		if headRec.Body.Len() != 0 {
			t.Fatalf("HEAD body len = %d, want 0", headRec.Body.Len())
		}
		for _, hdrName := range []string{"Content-Type", "Cache-Control", "ETag", "Content-Length", "Vary", "X-App-Version"} {
			if headRec.Header().Get(hdrName) != rec.Header().Get(hdrName) {
				t.Errorf("HEAD header %s = %q, GET = %q", hdrName, headRec.Header().Get(hdrName), rec.Header().Get(hdrName))
			}
		}

		// Strong, weak, list, and wildcard If-None-Match all yield 304.
		for _, inm := range []string{wantETag, "W/" + wantETag, `"other", ` + wantETag, "*"} {
			condReq := httptest.NewRequest(http.MethodGet, "/assets/app-w0a1b2c3.js", nil)
			condReq.Header.Set("If-None-Match", inm)
			condRec := httptest.NewRecorder()
			h.ServeHTTP(condRec, condReq)
			if condRec.Code != http.StatusNotModified {
				t.Errorf("If-None-Match %q status = %d, want 304", inm, condRec.Code)
			}
			if condRec.Body.Len() != 0 {
				t.Errorf("If-None-Match %q body len = %d, want 0", inm, condRec.Body.Len())
			}
			if condRec.Header().Get("ETag") != wantETag {
				t.Errorf("If-None-Match %q ETag = %q, want %q", inm, condRec.Header().Get("ETag"), wantETag)
			}
		}

		// Non-matching If-None-Match yields 200.
		missReq := httptest.NewRequest(http.MethodGet, "/assets/app-w0a1b2c3.js", nil)
		missReq.Header.Set("If-None-Match", `"different"`)
		missRec := httptest.NewRecorder()
		h.ServeHTTP(missRec, missReq)
		if missRec.Code != http.StatusOK {
			t.Fatalf("non-matching If-None-Match status = %d, want 200", missRec.Code)
		}
	})

	t.Run("versioned release asset path is immutable", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/web/releases/deadbeef/assets/chunk-1234.js", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Fatalf("Cache-Control = %q, want immutable", got)
		}
	})

	t.Run("missing assets return 404 with no-store and never fall back to index.html", func(t *testing.T) {
		for _, p := range []string{
			"/assets/missing.js",
			"/assets",
			"/assets/",
			"/web/releases/deadbeef/assets/missing.js",
			"/web/releases/deadbeef/assets",
		} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(method, p, nil))
				if rec.Code != http.StatusNotFound {
					t.Errorf("%s %s status = %d, want 404", method, p, rec.Code)
				}
				if got := rec.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("%s %s Cache-Control = %q, want no-store", method, p, got)
				}
				if strings.Contains(rec.Body.String(), "<!doctype html>") {
					t.Errorf("%s %s unexpectedly fell back to index.html", method, p)
				}
				if method == http.MethodHead && rec.Body.Len() != 0 {
					t.Errorf("HEAD %s body len = %d, want 0", p, rec.Body.Len())
				}
			}
		}
	})

	t.Run("index.html, SPA routes, and non-extension files use no-cache", func(t *testing.T) {
		for _, p := range []string{"/", "/index.html", "/sessions/abc-123"} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200", p, rec.Code)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
				t.Fatalf("GET %s Cache-Control = %q, want no-cache", p, got)
			}
			if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("GET %s Content-Type = %q, want text/html*", p, rec.Header().Get("Content-Type"))
			}
			if rec.Body.String() != string(indexHTML) {
				t.Fatalf("GET %s body mismatch", p)
			}
		}

		// File without extension uses http.DetectContentType fallback.
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/NOTICE", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /NOTICE status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("GET /NOTICE Cache-Control = %q, want no-cache", got)
		}
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
			t.Fatalf("GET /NOTICE Content-Type = %q, want text/plain*", rec.Header().Get("Content-Type"))
		}
	})

	t.Run("precompressed zstd and gzip negotiation with Vary", func(t *testing.T) {
		cases := []struct {
			name     string
			accept   string
			wantEnc  string
			wantBody []byte
		}{
			{
				name:     "prefers zstd when both accepted",
				accept:   "gzip, deflate, zstd",
				wantEnc:  "zstd",
				wantBody: jsZstd,
			},
			{
				name:     "uses gzip when zstd rejected with q=0",
				accept:   "zstd;q=0, gzip;q=0.8",
				wantEnc:  "gzip",
				wantBody: jsGzip,
			},
			{
				name:     "handles invalid q and extra params",
				accept:   " , zstd;q=invalid, gzip;level=9;q=1",
				wantEnc:  "gzip",
				wantBody: jsGzip,
			},
			{
				name:     "falls back to identity when encodings q=0",
				accept:   "zstd;q=0, gzip;q=0",
				wantEnc:  "",
				wantBody: jsBody,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "/assets/app-w0a1b2c3.js", nil)
				req.Header.Set("Accept-Encoding", tc.accept)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200", rec.Code)
				}
				if got := rec.Header().Get("Vary"); got != "Accept-Encoding" {
					t.Fatalf("Vary = %q, want Accept-Encoding", got)
				}
				if got := rec.Header().Get("Content-Encoding"); got != tc.wantEnc {
					t.Fatalf("Content-Encoding = %q, want %q", got, tc.wantEnc)
				}
				if !strings.Contains(rec.Header().Get("Content-Type"), "javascript") {
					t.Fatalf("Content-Type = %q, want javascript type preserved", rec.Header().Get("Content-Type"))
				}
				if got := rec.Header().Get("ETag"); got != quotedSHA256(tc.wantBody) {
					t.Fatalf("ETag = %q, want %q", got, quotedSHA256(tc.wantBody))
				}
				if rec.Body.String() != string(tc.wantBody) {
					t.Fatalf("body = %q, want %q", rec.Body.String(), string(tc.wantBody))
				}
			})
		}
	})

	t.Run("disallowed methods return 405 with no-store", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST / status = %d, want 405", rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
			t.Fatalf("Allow = %q, want GET, HEAD", got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", got)
		}
	})
}

func TestStaticHandlerMountPrefixAndEdgeCases(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html":             {Data: []byte("<html>ui</html>")},
		"assets/app-w0a1b2c3.js": {Data: []byte("console.log(1);")},
	}

	// Normalize prefix without leading slash and with trailing slash.
	h := NewStaticHandler(fsys, StaticOptions{MountPrefix: "ui/"})

	// No X-App-Version when unset.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ui", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /ui status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("X-App-Version"); got != "" {
		t.Fatalf("X-App-Version = %q, want empty", got)
	}

	assetRec := httptest.NewRecorder()
	h.ServeHTTP(assetRec, httptest.NewRequest(http.MethodGet, "/ui/assets/app-w0a1b2c3.js", nil))
	if assetRec.Code != http.StatusOK {
		t.Fatalf("GET /ui/assets/app-w0a1b2c3.js status = %d, want 200", assetRec.Code)
	}
	if got := assetRec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("Cache-Control = %q, want immutable", got)
	}

	outsideRec := httptest.NewRecorder()
	h.ServeHTTP(outsideRec, httptest.NewRequest(http.MethodGet, "/other", nil))
	if outsideRec.Code != http.StatusNotFound {
		t.Fatalf("GET /other status = %d, want 404", outsideRec.Code)
	}
	if got := outsideRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("GET /other Cache-Control = %q, want no-store", got)
	}

	// Prefix "/" normalizes to root.
	rootH := NewStaticHandler(fsys, StaticOptions{MountPrefix: "/"})
	rootRec := httptest.NewRecorder()
	rootH.ServeHTTP(rootRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rootRec.Code != http.StatusOK {
		t.Fatalf("GET / with prefix '/' status = %d, want 200", rootRec.Code)
	}

	// Empty FS (missing index.html) returns 404 no-store.
	emptyH := NewStaticHandler(fstest.MapFS{}, StaticOptions{})
	emptyRec := httptest.NewRecorder()
	emptyH.ServeHTTP(emptyRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if emptyRec.Code != http.StatusNotFound || emptyRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("empty FS got status=%d cc=%q, want 404 no-store", emptyRec.Code, emptyRec.Header().Get("Cache-Control"))
	}

	// Nil FS returns 404 no-store.
	nilH := NewStaticHandler(nil, StaticOptions{})
	nilRec := httptest.NewRecorder()
	nilH.ServeHTTP(nilRec, httptest.NewRequest(http.MethodGet, "/anything", nil))
	if nilRec.Code != http.StatusNotFound || nilRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("nil FS got status=%d cc=%q, want 404 no-store", nilRec.Code, nilRec.Header().Get("Cache-Control"))
	}

	// Direct readRegularFile coverage for invalid path and ReadFile failure after Stat.
	if _, ok := readRegularFile(fsys, "../escape"); ok {
		t.Fatal("readRegularFile accepted invalid path")
	}
	badFS := failingReadFS{MapFS: fsys, failRead: "index.html"}
	if _, ok := readRegularFile(badFS, "index.html"); ok {
		t.Fatal("readRegularFile unexpectedly succeeded on failing ReadFile")
	}
}
