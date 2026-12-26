package uiembed

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

const (
	cacheControlImmutable  = "public, max-age=31536000, immutable"
	cacheControlRevalidate = "no-cache"
	cacheControlNoStore    = "no-store"
)

// StaticOptions configures the embedded static asset HTTP handler.
type StaticOptions struct {
	// MountPrefix optionally restricts serving to a URL path prefix (e.g. "/ui").
	MountPrefix string
	// AppVersion optionally populates the X-App-Version response header.
	AppVersion string
}

type staticHandler struct {
	fsys        fs.FS
	mountPrefix string
	appVersion  string
	etags       sync.Map // map[string]string (served path -> quoted SHA-256 ETag)
}

// NewStaticHandler constructs an http.Handler for embedded static web assets
// enforcing content-hashed immutable caching, no-cache SPA shells, strong
// SHA-256 ETags with 304 validation, strict asset 404 no-store isolation,
// identical HEAD/GET headers, and precompressed .zst/.gz negotiation.
func NewStaticHandler(fsys fs.FS, opts StaticOptions) http.Handler {
	return &staticHandler{
		fsys:        fsys,
		mountPrefix: normalizeMountPrefix(opts.MountPrefix),
		appVersion:  opts.AppVersion,
	}
}

func (h *staticHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Frame-Options", "DENY")
	hdr.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	if h.appVersion != "" {
		hdr.Set("X-App-Version", h.appVersion)
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		hdr.Set("Allow", "GET, HEAD")
		writeStaticError(w, r, http.StatusMethodNotAllowed, "405 method not allowed\n")
		return
	}

	if h.fsys == nil {
		writeStaticError(w, r, http.StatusNotFound, "404 page not found\n")
		return
	}

	relURLPath, ok := stripMountPrefix(r.URL.Path, h.mountPrefix)
	if !ok {
		writeStaticError(w, r, http.StatusNotFound, "404 page not found\n")
		return
	}

	clean := strings.TrimPrefix(path.Clean("/"+relURLPath), "/")
	if clean == "" || clean == "." {
		clean = "index.html"
	}

	target := clean
	identityData, ok := readRegularFile(h.fsys, clean)
	if !ok {
		if isAssetPath(clean) {
			writeStaticError(w, r, http.StatusNotFound, "404 page not found\n")
			return
		}
		target = "index.html"
		identityData, ok = readRegularFile(h.fsys, target)
		if !ok {
			writeStaticError(w, r, http.StatusNotFound, "404 page not found\n")
			return
		}
	}

	servedPath, servedData, encoding := selectRepresentation(h.fsys, target, identityData, r.Header.Values("Accept-Encoding"))

	hdr.Set("Content-Type", detectContentType(target, identityData))
	hdr.Set("Cache-Control", cacheControlForPath(target))
	hdr.Set("Vary", "Accept-Encoding")
	if encoding != "" {
		hdr.Set("Content-Encoding", encoding)
	}

	etag := h.etagFor(servedPath, servedData)
	hdr.Set("ETag", etag)

	if ifNoneMatchHit(r.Header.Values("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	hdr.Set("Content-Length", strconv.Itoa(len(servedData)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(servedData)
}

func (h *staticHandler) etagFor(name string, data []byte) string {
	if cached, ok := h.etags.Load(name); ok {
		return cached.(string)
	}
	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	actual, _ := h.etags.LoadOrStore(name, etag)
	return actual.(string)
}

func normalizeMountPrefix(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || prefix == "/" {
		return ""
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	return strings.TrimRight(prefix, "/")
}

func stripMountPrefix(reqPath, prefix string) (string, bool) {
	if prefix == "" {
		return reqPath, true
	}
	if reqPath == prefix {
		return "/", true
	}
	if strings.HasPrefix(reqPath, prefix+"/") {
		return strings.TrimPrefix(reqPath, prefix), true
	}
	return "", false
}

func isAssetPath(clean string) bool {
	if clean == "assets" || strings.HasPrefix(clean, "assets/") {
		return true
	}
	if strings.HasPrefix(clean, "web/releases/") {
		rest := strings.TrimPrefix(clean, "web/releases/")
		releaseID, after, hasSlash := strings.Cut(rest, "/")
		if hasSlash && releaseID != "" && (after == "assets" || strings.HasPrefix(after, "assets/")) {
			return true
		}
	}
	return false
}

func cacheControlForPath(target string) string {
	if isAssetPath(target) {
		return cacheControlImmutable
	}
	return cacheControlRevalidate
}

func readRegularFile(fsys fs.FS, name string) ([]byte, bool) {
	if !fs.ValidPath(name) {
		return nil, false
	}
	info, err := fs.Stat(fsys, name)
	if err != nil || info.IsDir() {
		return nil, false
	}
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, false
	}
	return data, true
}

func selectRepresentation(fsys fs.FS, target string, identityData []byte, acceptValues []string) (string, []byte, string) {
	if acceptsEncoding(acceptValues, "zstd") {
		if data, ok := readRegularFile(fsys, target+".zst"); ok {
			return target + ".zst", data, "zstd"
		}
	}
	if acceptsEncoding(acceptValues, "gzip") {
		if data, ok := readRegularFile(fsys, target+".gz"); ok {
			return target + ".gz", data, "gzip"
		}
	}
	return target, identityData, ""
}

func acceptsEncoding(headerValues []string, want string) bool {
	want = strings.ToLower(want)
	matched := false
	allowed := false
	for _, value := range headerValues {
		for _, item := range strings.Split(value, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			encPart, params, _ := strings.Cut(item, ";")
			enc := strings.ToLower(strings.TrimSpace(encPart))
			if enc != want {
				continue
			}
			matched = true
			if qualityAllowed(params) {
				allowed = true
			}
		}
	}
	return matched && allowed
}

func qualityAllowed(params string) bool {
	for _, param := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return false
		}
		return q > 0
	}
	return true
}

func detectContentType(name string, data []byte) string {
	if name == "index.html" {
		return "text/html; charset=utf-8"
	}
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		return ct
	}
	return http.DetectContentType(data)
}

func ifNoneMatchHit(headerValues []string, etag string) bool {
	for _, value := range headerValues {
		for _, token := range strings.Split(value, ",") {
			token = strings.TrimSpace(token)
			if token == "*" || strings.TrimPrefix(token, "W/") == strings.TrimPrefix(etag, "W/") {
				return true
			}
		}
	}
	return false
}

func writeStaticError(w http.ResponseWriter, r *http.Request, status int, body string) {
	hdr := w.Header()
	hdr.Set("Cache-Control", cacheControlNoStore)
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(body))
}
