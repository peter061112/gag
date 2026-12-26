package blob

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// DownloadHandlerOpts customizes caller identity and blob ID extraction for
// the sandboxed HTTP download handler.
type DownloadHandlerOpts struct {
	// OwnerExtractor resolves the authenticated owner_id from req.
	// Defaults to extracting spi.PrincipalFromContext(req.Context()).OwnerID().
	OwnerExtractor func(r *http.Request) (string, bool)

	// BlobIDExtractor resolves the requested blob ID from req.
	// Defaults to r.PathValue("id"), falling back to "?id=" or final path segment.
	BlobIDExtractor func(r *http.Request) string
}

// SandboxDownloadHandler returns an http.Handler serving owner-scoped blobs
// with strict browser-sandbox isolation headers:
//   - Content-Security-Policy: sandbox
//   - X-Content-Type-Options: nosniff
//   - Cache-Control: private, no-store
//
// Foreign-owned and non-existent blobs both return an identical anti-enumeration 404.
func SandboxDownloadHandler(bs *BlobStore, opts DownloadHandlerOpts) http.Handler {
	ownerFn := opts.OwnerExtractor
	if ownerFn == nil {
		ownerFn = func(r *http.Request) (string, bool) {
			p, ok := spi.PrincipalFromContext(r.Context())
			if !ok {
				return "", false
			}
			id := p.OwnerID()
			return id, id != ""
		}
	}
	blobIDFn := opts.BlobIDExtractor
	if blobIDFn == nil {
		blobIDFn = defaultBlobIDExtractor
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Mandatory sandbox defense-in-depth headers on EVERY response.
		w.Header().Set("Content-Security-Policy", "sandbox")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, no-store")

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		ownerID, ok := ownerFn(r)
		if !ok || strings.TrimSpace(ownerID) == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		blobID := strings.TrimSpace(blobIDFn(r))
		if blobID == "" || bs == nil {
			writeAntiEnum404(w)
			return
		}

		meta, data, err := bs.Get(r.Context(), ownerID, blobID)
		if err != nil {
			if errors.Is(err, spi.ErrNotFound) || errors.Is(err, spi.ErrInvalidArgument) {
				writeAntiEnum404(w)
				return
			}
			http.Error(w, "internal storage error", http.StatusInternalServerError)
			return
		}

		ct := meta.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Content-Disposition", `attachment; filename="`+sanitizeMetaFilename(meta.Filename)+`"`)
		if meta.SHA256 != "" {
			w.Header().Set("ETag", `"`+meta.SHA256+`"`)
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})
}

func defaultBlobIDExtractor(r *http.Request) string {
	if id := r.PathValue("id"); id != "" {
		return id
	}
	if id := r.URL.Query().Get("id"); id != "" {
		return id
	}
	trimmed := strings.Trim(r.URL.Path, "/")
	if trimmed == "" {
		return ""
	}
	if idx := strings.LastIndex(trimmed, "/"); idx >= 0 {
		return trimmed[idx+1:]
	}
	return trimmed
}

func writeAntiEnum404(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"error":"not found"}` + "\n"))
}
