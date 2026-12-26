package ingest

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/spi"
)

// Default limits for multimodal document ingestion (FUN-135 §2.3).
const (
	DefaultMaxFileBytes              = 25 * 1024 * 1024 // 25 MiB
	DefaultMaxImageDim               = 2048
	DefaultMaxImageBytes             = 4 * 1024 * 1024 // 4 MiB
	DefaultMaxPDFPages               = 200
	DefaultMaxPDFDecompressedBytes   = 20 * 1024 * 1024 // 20 MiB
	DefaultOOXMLMaxEntries           = 500
	DefaultOOXMLMaxUncompressedBytes = 20 * 1024 * 1024 // 20 MiB
	DefaultOOXMLMaxRatio             = 100.0

	minRatioCheckBytes = 4096
)

// DocumentKind identifies a validated media or office document format.
type DocumentKind string

const (
	KindUnknown DocumentKind = "unknown"
	KindPNG     DocumentKind = "png"
	KindJPEG    DocumentKind = "jpeg"
	KindGIF     DocumentKind = "gif"
	KindWebP    DocumentKind = "webp"
	KindPDF     DocumentKind = "pdf"
	KindDOCX    DocumentKind = "docx"
	KindXLSX    DocumentKind = "xlsx"
	KindText    DocumentKind = "text"
)

// IsImage reports whether k is an image media kind.
func (k DocumentKind) IsImage() bool {
	switch k {
	case KindPNG, KindJPEG, KindGIF, KindWebP:
		return true
	default:
		return false
	}
}

// PDFMode selects pure-Go text extraction vs native PDF passthrough.
type PDFMode string

const (
	PDFModeAuto   PDFMode = "auto"
	PDFModeText   PDFMode = "text"
	PDFModeNative PDFMode = "native"
)

// ModelCapabilities captures active model multimodal support for upfront gating
// so unsupported attachments fail locally with zero upstream HTTP 400s.
type ModelCapabilities struct {
	SupportsVision    bool
	SupportsNativePDF bool
}

// IngestOptions configures multimodal document ingestion limits and gating.
type IngestOptions struct {
	Filename                  string
	MaxFileBytes              int64
	MaxImageDim               int
	MaxImageBytes             int
	PDFMode                   PDFMode
	MaxPDFPages               int
	MaxPDFDecompressedBytes   int64
	OOXMLMaxEntries           int
	OOXMLMaxUncompressedBytes int64
	OOXMLMaxRatio             float64
	ModelCaps                 *ModelCapabilities
	Metrics                   *Metrics
}

func (o IngestOptions) withDefaults() IngestOptions {
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxImageDim <= 0 {
		o.MaxImageDim = DefaultMaxImageDim
	}
	if o.MaxImageBytes <= 0 {
		o.MaxImageBytes = DefaultMaxImageBytes
	}
	if o.PDFMode == "" {
		o.PDFMode = PDFModeAuto
	}
	if o.MaxPDFPages <= 0 {
		o.MaxPDFPages = DefaultMaxPDFPages
	}
	if o.MaxPDFDecompressedBytes <= 0 {
		o.MaxPDFDecompressedBytes = DefaultMaxPDFDecompressedBytes
	}
	if o.OOXMLMaxEntries <= 0 {
		o.OOXMLMaxEntries = DefaultOOXMLMaxEntries
	}
	if o.OOXMLMaxUncompressedBytes <= 0 {
		o.OOXMLMaxUncompressedBytes = DefaultOOXMLMaxUncompressedBytes
	}
	if o.OOXMLMaxRatio <= 0 {
		o.OOXMLMaxRatio = DefaultOOXMLMaxRatio
	}
	return o
}

// PDFPage holds extracted text for a single PDF page.
type PDFPage struct {
	PageNumber int    `json:"page_number"`
	Text       string `json:"text"`
}

// SheetData holds extracted cell rows for a single XLSX worksheet.
type SheetData struct {
	Name string     `json:"name"`
	Rows [][]string `json:"rows"`
}

// IngestResult is the unified output of CLI -f, TUI clipboard paste, and Web UI upload.
type IngestResult struct {
	Kind             DocumentKind `json:"kind"`
	MediaType        string       `json:"media_type"`
	Filename         string       `json:"filename,omitempty"`
	Text             string       `json:"text,omitempty"`
	Pages            []PDFPage    `json:"pages,omitempty"`
	Sheets           []SheetData  `json:"sheets,omitempty"`
	Data             []byte       `json:"-"`
	NativeDocument   bool         `json:"native_document,omitempty"`
	Width            int          `json:"width,omitempty"`
	Height           int          `json:"height,omitempty"`
	OriginalWidth    int          `json:"original_width,omitempty"`
	OriginalHeight   int          `json:"original_height,omitempty"`
	Resized          bool         `json:"resized,omitempty"`
	MetadataStripped bool         `json:"metadata_stripped,omitempty"`
}

// DetectKind inspects real file magic bytes (never trusting file extensions alone).
func DetectKind(data []byte) DocumentKind {
	if len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return KindPNG
	}
	if len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		return KindJPEG
	}
	if len(data) >= 6 && (bytes.Equal(data[:6], []byte("GIF87a")) || bytes.Equal(data[:6], []byte("GIF89a"))) {
		return KindGIF
	}
	if len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		return KindWebP
	}
	if len(data) >= 5 && bytes.Equal(data[:5], []byte("%PDF-")) {
		return KindPDF
	}
	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && (data[2] == 0x03 || data[2] == 0x05 || data[2] == 0x07) {
		return detectOOXMLKind(data)
	}
	if len(data) > 0 && !bytes.ContainsRune(data[:min(len(data), 8192)], 0) && utf8.Valid(data) {
		return KindText
	}
	return KindUnknown
}

func detectOOXMLKind(data []byte) DocumentKind {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return KindUnknown
	}
	hasWord := false
	hasExcel := false
	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if name == "word/document.xml" {
			hasWord = true
		}
		if name == "xl/workbook.xml" || strings.HasPrefix(name, "xl/worksheets/") {
			hasExcel = true
		}
	}
	switch {
	case hasWord:
		return KindDOCX
	case hasExcel:
		return KindXLSX
	default:
		return KindUnknown
	}
}

func expectedKindFromExt(filename string) DocumentKind {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(filename))) {
	case ".png":
		return KindPNG
	case ".jpg", ".jpeg":
		return KindJPEG
	case ".gif":
		return KindGIF
	case ".webp":
		return KindWebP
	case ".pdf":
		return KindPDF
	case ".docx":
		return KindDOCX
	case ".xlsx":
		return KindXLSX
	default:
		return KindUnknown
	}
}

func recordIngest(opts IngestOptions, kind DocumentKind, status string) {
	if opts.Metrics != nil && opts.Metrics.IngestFilesTotal != nil {
		opts.Metrics.IngestFilesTotal.Inc(string(kind), status)
	}
}

// IngestFile reads a local file up to MaxFileBytes and runs the shared IngestBytes pipeline.
func IngestFile(ctx context.Context, path string, opts IngestOptions) (IngestResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return IngestResult{}, ctx.Err()
	}
	opts = opts.withDefaults()
	if opts.Filename == "" {
		opts.Filename = filepath.Base(path)
	}

	info, err := os.Stat(path)
	if err != nil {
		return IngestResult{}, err
	}
	if info.Size() > opts.MaxFileBytes {
		recordIngest(opts, KindUnknown, "too_large")
		return IngestResult{}, fmt.Errorf("%w: %d bytes > limit %d", ErrFileTooLarge, info.Size(), opts.MaxFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return IngestResult{}, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, opts.MaxFileBytes+1))
	if err != nil {
		return IngestResult{}, err
	}
	if int64(len(data)) > opts.MaxFileBytes {
		recordIngest(opts, KindUnknown, "too_large")
		return IngestResult{}, fmt.Errorf("%w: exceeded %d bytes", ErrFileTooLarge, opts.MaxFileBytes)
	}
	return IngestBytes(ctx, data, opts)
}

// IngestBytes validates magic bytes, enforces model modality gates, strips image
// EXIF metadata / resizes oversized images, and extracts pure-Go text from PDF,
// DOCX, and XLSX (with Triple ZIP-Bomb Guard).
func IngestBytes(ctx context.Context, data []byte, opts IngestOptions) (IngestResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return IngestResult{}, ctx.Err()
	}
	opts = opts.withDefaults()
	if len(data) == 0 {
		return IngestResult{}, fmt.Errorf("%w: empty input", spi.ErrInvalidArgument)
	}
	if int64(len(data)) > opts.MaxFileBytes {
		recordIngest(opts, KindUnknown, "too_large")
		return IngestResult{}, fmt.Errorf("%w: %d bytes > limit %d", ErrFileTooLarge, len(data), opts.MaxFileBytes)
	}

	// For ZIP archives claiming OOXML extensions, verify ZIP-bomb entry count BEFORE
	// scanning further so crafted archives cannot stall detection.
	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 {
		if zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err == nil {
			if len(zr.File) > opts.OOXMLMaxEntries {
				recordIngest(opts, KindUnknown, "zip_bomb")
				return IngestResult{}, fmt.Errorf("%w: archive has %d entries (max %d)", ErrZipBomb, len(zr.File), opts.OOXMLMaxEntries)
			}
		}
	}

	kind := DetectKind(data)
	if expected := expectedKindFromExt(opts.Filename); expected != KindUnknown && kind != expected {
		recordIngest(opts, expected, "magic_mismatch")
		return IngestResult{}, fmt.Errorf("%w: filename %q expects %s, detected %s", ErrMagicMismatch, opts.Filename, expected, kind)
	}
	if kind == KindUnknown {
		recordIngest(opts, kind, "unsupported")
		return IngestResult{}, fmt.Errorf("%w: unrecognized file magic bytes", ErrUnsupportedFormat)
	}

	// Upfront model modality gate (prevents wasted upstream HTTP 400s).
	if kind.IsImage() && opts.ModelCaps != nil && !opts.ModelCaps.SupportsVision {
		recordIngest(opts, kind, "modality_blocked")
		return IngestResult{}, fmt.Errorf("%w: image attachment (%s) requires a vision-capable model", ErrModalityUnsupported, kind)
	}

	var res IngestResult
	var err error
	switch kind {
	case KindPNG, KindJPEG, KindGIF:
		res, err = ingestStdImage(kind, data, opts)
	case KindWebP:
		res, err = ingestWebP(data, opts)
	case KindPDF:
		res, err = ingestPDF(data, opts)
	case KindDOCX:
		res, err = ingestDOCX(data, opts)
	case KindXLSX:
		res, err = ingestXLSX(data, opts)
	case KindText:
		res = IngestResult{
			Kind:      KindText,
			MediaType: "text/plain",
			Filename:  opts.Filename,
			Text:      string(data),
		}
	default:
		err = ErrUnsupportedFormat
	}

	if err != nil {
		status := "error"
		if isZipBombErr(err) {
			status = "zip_bomb"
		}
		recordIngest(opts, kind, status)
		return IngestResult{}, err
	}
	res.Filename = opts.Filename
	recordIngest(opts, kind, "ok")
	return res, nil
}

func isZipBombErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), ErrZipBomb.Error())
}

// HasEXIFMetadata reports whether raw PNG, JPEG, or WebP bytes contain EXIF/APP1 metadata.
func HasEXIFMetadata(data []byte) bool {
	kind := DetectKind(data)
	switch kind {
	case KindJPEG:
		return jpegHasEXIF(data)
	case KindPNG:
		return pngHasEXIFOrText(data)
	case KindWebP:
		return webpHasEXIF(data)
	default:
		return false
	}
}

func jpegHasEXIF(data []byte) bool {
	if len(data) < 4 || data[0] != 0xff || data[1] != 0xd8 {
		return false
	}
	i := 2
	for i+4 <= len(data) {
		if data[i] != 0xff {
			return false
		}
		for i < len(data) && data[i] == 0xff {
			i++
		}
		if i >= len(data) {
			return false
		}
		marker := data[i]
		i++
		// SOS (Start of Scan) or EOI: metadata ends here.
		if marker == 0xda || marker == 0xd9 {
			return false
		}
		// Standalone markers without length.
		if marker >= 0xd0 && marker <= 0xd7 || marker == 0x01 {
			continue
		}
		if i+2 > len(data) {
			return false
		}
		segLen := int(binary.BigEndian.Uint16(data[i : i+2]))
		if segLen < 2 || i+segLen > len(data) {
			return false
		}
		payload := data[i+2 : i+segLen]
		// APP1 (0xE1) carries EXIF/XMP; COM (0xFE) carries comments.
		if marker == 0xe1 && (bytes.HasPrefix(payload, []byte("Exif\x00\x00")) || bytes.Contains(payload, []byte("http://ns.adobe.com/xap"))) {
			return true
		}
		i += segLen
	}
	return false
}

func pngHasEXIFOrText(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	i := 8
	for i+12 <= len(data) {
		chunkLen := int(binary.BigEndian.Uint32(data[i : i+4]))
		chunkType := string(data[i+4 : i+8])
		if chunkLen < 0 || i+12+chunkLen > len(data) {
			return false
		}
		if chunkType == "eXIf" || chunkType == "tEXt" || chunkType == "iTXt" || chunkType == "zTXt" {
			return true
		}
		if chunkType == "IEND" {
			break
		}
		i += 12 + chunkLen
	}
	return false
}

func webpHasEXIF(data []byte) bool {
	if len(data) < 12 || !bytes.Equal(data[:4], []byte("RIFF")) || !bytes.Equal(data[8:12], []byte("WEBP")) {
		return false
	}
	i := 12
	for i+8 <= len(data) {
		fourCC := string(data[i : i+4])
		sz := int(binary.LittleEndian.Uint32(data[i+4 : i+8]))
		if fourCC == "EXIF" || fourCC == "XMP " {
			return true
		}
		pad := sz & 1
		next := i + 8 + sz + pad
		if next <= i || next > len(data) {
			break
		}
		i = next
	}
	return false
}

func ingestStdImage(kind DocumentKind, data []byte, opts IngestOptions) (IngestResult, error) {
	var img image.Image
	var err error
	var mediaType string

	switch kind {
	case KindPNG:
		img, err = png.Decode(bytes.NewReader(data))
		mediaType = "image/png"
	case KindJPEG:
		img, err = jpeg.Decode(bytes.NewReader(data))
		mediaType = "image/jpeg"
	case KindGIF:
		img, err = gif.Decode(bytes.NewReader(data))
		mediaType = "image/gif"
	default:
		return IngestResult{}, ErrUnsupportedFormat
	}
	if err != nil {
		return IngestResult{}, fmt.Errorf("%w: decode %s: %v", ErrMagicMismatch, kind, err)
	}

	bounds := img.Bounds()
	origW, origH := bounds.Dx(), bounds.Dy()
	if origW <= 0 || origH <= 0 {
		return IngestResult{}, fmt.Errorf("%w: zero-dimension image", ErrMagicMismatch)
	}

	cur := img
	resized := false
	w, h := origW, origH
	if w > opts.MaxImageDim || h > opts.MaxImageDim {
		newW, newH := fitDimensions(w, h, opts.MaxImageDim)
		cur = resizeBilinear(cur, newW, newH)
		w, h = newW, newH
		resized = true
	}

	// Re-encoding with stdlib encoders drops all EXIF/APP1/eXIf/tEXt/COM metadata cleanly.
	encoded, err := encodeCleanImage(kind, cur, 85)
	if err != nil {
		return IngestResult{}, err
	}

	// If encoded bytes still exceed MaxImageBytes, iteratively downscale / lower quality.
	quality := 75
	for len(encoded) > opts.MaxImageBytes && w > 32 && h > 32 {
		if kind == KindJPEG && quality >= 45 {
			encoded, err = encodeCleanImage(kind, cur, quality)
			if err != nil {
				return IngestResult{}, err
			}
			quality -= 15
			if len(encoded) <= opts.MaxImageBytes {
				break
			}
		}
		w = max(32, w*3/4)
		h = max(32, h*3/4)
		cur = resizeBilinear(cur, w, h)
		resized = true
		encoded, err = encodeCleanImage(kind, cur, 75)
		if err != nil {
			return IngestResult{}, err
		}
	}

	return IngestResult{
		Kind:             kind,
		MediaType:        mediaType,
		Data:             encoded,
		Width:            w,
		Height:           h,
		OriginalWidth:    origW,
		OriginalHeight:   origH,
		Resized:          resized,
		MetadataStripped: true,
	}, nil
}

func encodeCleanImage(kind DocumentKind, img image.Image, jpegQuality int) ([]byte, error) {
	var buf bytes.Buffer
	switch kind {
	case KindPNG:
		if err := png.Encode(&buf, img); err != nil {
			return nil, fmt.Errorf("encode png: %w", err)
		}
	case KindJPEG:
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: jpegQuality}); err != nil {
			return nil, fmt.Errorf("encode jpeg: %w", err)
		}
	case KindGIF:
		if err := gif.Encode(&buf, img, nil); err != nil {
			return nil, fmt.Errorf("encode gif: %w", err)
		}
	default:
		return nil, ErrUnsupportedFormat
	}
	return buf.Bytes(), nil
}

func fitDimensions(w, h, maxDim int) (int, int) {
	if w <= maxDim && h <= maxDim {
		return w, h
	}
	if w >= h {
		newW := maxDim
		newH := int(math.Round(float64(h) * float64(maxDim) / float64(w)))
		return max(1, newW), max(1, newH)
	}
	newH := maxDim
	newW := int(math.Round(float64(w) * float64(maxDim) / float64(h)))
	return max(1, newW), max(1, newH)
}

// resizeBilinear scales src to (dstW, dstH) using pure-Go bilinear interpolation
// with direct NRGBA pixel buffer access (zero per-pixel interface boxing).
func resizeBilinear(src image.Image, dstW, dstH int) *image.RGBA {
	sb := src.Bounds()
	srcW, srcH := sb.Dx(), sb.Dy()
	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))

	// Materialize src once into a contiguous RGBA buffer for fast zero-alloc sampling.
	srcRGBA, ok := src.(*image.RGBA)
	if !ok || sb.Min.X != 0 || sb.Min.Y != 0 {
		srcRGBA = image.NewRGBA(image.Rect(0, 0, srcW, srcH))
		for y := 0; y < srcH; y++ {
			for x := 0; x < srcW; x++ {
				srcRGBA.Set(x, y, src.At(sb.Min.X+x, sb.Min.Y+y))
			}
		}
	}

	if dstW == 1 || dstH == 1 || srcW == 1 || srcH == 1 {
		for y := 0; y < dstH; y++ {
			sy := y * srcH / dstH
			for x := 0; x < dstW; x++ {
				sx := x * srcW / dstW
				si := sy*srcRGBA.Stride + sx*4
				di := y*dst.Stride + x*4
				copy(dst.Pix[di:di+4], srcRGBA.Pix[si:si+4])
			}
		}
		return dst
	}

	xRatio := float64(srcW-1) / float64(dstW-1)
	yRatio := float64(srcH-1) / float64(dstH-1)
	sPix := srcRGBA.Pix
	sStride := srcRGBA.Stride
	dPix := dst.Pix
	dStride := dst.Stride

	for y := 0; y < dstH; y++ {
		gy := float64(y) * yRatio
		y0 := int(gy)
		y1 := min(y0+1, srcH-1)
		wy := gy - float64(y0)
		row0 := y0 * sStride
		row1 := y1 * sStride
		dRow := y * dStride
		for x := 0; x < dstW; x++ {
			gx := float64(x) * xRatio
			x0 := int(gx)
			x1 := min(x0+1, srcW-1)
			wx := gx - float64(x0)

			i00 := row0 + x0*4
			i10 := row0 + x1*4
			i01 := row1 + x0*4
			i11 := row1 + x1*4
			di := dRow + x*4

			dPix[di+0] = bilerp(sPix[i00+0], sPix[i10+0], sPix[i01+0], sPix[i11+0], wx, wy)
			dPix[di+1] = bilerp(sPix[i00+1], sPix[i10+1], sPix[i01+1], sPix[i11+1], wx, wy)
			dPix[di+2] = bilerp(sPix[i00+2], sPix[i10+2], sPix[i01+2], sPix[i11+2], wx, wy)
			dPix[di+3] = bilerp(sPix[i00+3], sPix[i10+3], sPix[i01+3], sPix[i11+3], wx, wy)
		}
	}
	return dst
}

func bilerp(c00, c10, c01, c11 uint8, wx, wy float64) uint8 {
	top := float64(c00)*(1-wx) + float64(c10)*wx
	bot := float64(c01)*(1-wx) + float64(c11)*wx
	v := top*(1-wy) + bot*wy
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(math.Round(v))
}

// ingestWebP validates RIFF/WEBP structure, parses dimensions, and strips EXIF/XMP chunks.
func ingestWebP(data []byte, opts IngestOptions) (IngestResult, error) {
	if len(data) < 20 || !bytes.Equal(data[:4], []byte("RIFF")) || !bytes.Equal(data[8:12], []byte("WEBP")) {
		return IngestResult{}, fmt.Errorf("%w: malformed WebP container", ErrMagicMismatch)
	}

	var out bytes.Buffer
	out.WriteString("RIFF")
	out.Write([]byte{0, 0, 0, 0}) // placeholder for RIFF payload length
	out.WriteString("WEBP")

	w, h := 0, 0
	stripped := false
	i := 12
	for i+8 <= len(data) {
		fourCC := string(data[i : i+4])
		sz := int(binary.LittleEndian.Uint32(data[i+4 : i+8]))
		if sz < 0 || i+8+sz > len(data) {
			return IngestResult{}, fmt.Errorf("%w: truncated WebP chunk %q", ErrMagicMismatch, fourCC)
		}
		payload := data[i+8 : i+8+sz]
		pad := sz & 1
		next := i + 8 + sz + pad
		if next > len(data) {
			next = i + 8 + sz
		}
		i = next

		if fourCC == "EXIF" || fourCC == "XMP " {
			stripped = true
			continue
		}

		// Extract dimensions and clear EXIF/XMP flags in VP8X if present.
		chunkData := payload
		switch fourCC {
		case "VP8X":
			if len(payload) >= 10 {
				cp := bytes.Clone(payload)
				if cp[0]&0x0c != 0 {
					cp[0] &^= 0x0c // clear EXIF (0x08) & XMP (0x04) bits
					stripped = true
				}
				chunkData = cp
				w = 1 + (int(cp[4]) | (int(cp[5]) << 8) | (int(cp[6]) << 16))
				h = 1 + (int(cp[7]) | (int(cp[8]) << 8) | (int(cp[9]) << 16))
			}
		case "VP8L":
			if w == 0 && h == 0 && len(payload) >= 5 && payload[0] == 0x2f {
				bits := binary.LittleEndian.Uint32(payload[1:5])
				w = int(bits&0x3fff) + 1
				h = int((bits>>14)&0x3fff) + 1
			}
		case "VP8 ":
			if w == 0 && h == 0 && len(payload) >= 10 && payload[3] == 0x9d && payload[4] == 0x01 && payload[5] == 0x2a {
				w = int(binary.LittleEndian.Uint16(payload[6:8]) & 0x3fff)
				h = int(binary.LittleEndian.Uint16(payload[8:10]) & 0x3fff)
			}
		}

		out.WriteString(fourCC)
		var szBuf [4]byte
		binary.LittleEndian.PutUint32(szBuf[:], uint32(len(chunkData)))
		out.Write(szBuf[:])
		out.Write(chunkData)
		if len(chunkData)&1 == 1 {
			out.WriteByte(0)
		}
	}

	cleaned := out.Bytes()
	binary.LittleEndian.PutUint32(cleaned[4:8], uint32(len(cleaned)-8))

	return IngestResult{
		Kind:             KindWebP,
		MediaType:        "image/webp",
		Data:             cleaned,
		Width:            w,
		Height:           h,
		OriginalWidth:    w,
		OriginalHeight:   h,
		MetadataStripped: stripped || !HasEXIFMetadata(cleaned),
	}, nil
}

// --- Pure-Go PDF Text Stream Extractor ---

var (
	rePDFObjHeader   = regexp.MustCompile(`(?m)(\d+)\s+(\d+)\s+obj\b`)
	rePDFPageType    = regexp.MustCompile(`/Type\s*/Page\b`)
	rePDFPagesType   = regexp.MustCompile(`/Type\s*/Pages\b`)
	rePDFContentsRef = regexp.MustCompile(`/Contents\s+(?:\[([^\]]+)\]|(\d+)\s+\d+\s+R)`)
	rePDFIndirectRef = regexp.MustCompile(`(\d+)\s+\d+\s+R`)
)

type pdfObject struct {
	num    int
	dict   string
	stream []byte
	hasStr bool
}

func ingestPDF(data []byte, opts IngestOptions) (IngestResult, error) {
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return IngestResult{}, fmt.Errorf("%w: invalid PDF header", ErrMagicMismatch)
	}

	useNative := opts.PDFMode == PDFModeNative ||
		(opts.PDFMode == PDFModeAuto && opts.ModelCaps != nil && opts.ModelCaps.SupportsNativePDF)
	if useNative {
		return IngestResult{
			Kind:           KindPDF,
			MediaType:      "application/pdf",
			Data:           bytes.Clone(data),
			NativeDocument: true,
		}, nil
	}

	pages, err := extractPDFPages(data, opts.MaxPDFPages, opts.MaxPDFDecompressedBytes)
	if err != nil {
		return IngestResult{}, err
	}

	var b strings.Builder
	for i, pg := range pages {
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(fmt.Sprintf("--- Page %d ---\n", pg.PageNumber))
		b.WriteString(pg.Text)
	}
	return IngestResult{
		Kind:      KindPDF,
		MediaType: "application/pdf",
		Text:      strings.TrimSpace(b.String()),
		Pages:     pages,
	}, nil
}

func extractPDFPages(data []byte, maxPages int, maxDecompressed int64) ([]PDFPage, error) {
	objs, order := parsePDFObjects(data)
	remaining := maxDecompressed

	decodeObjStream := func(o *pdfObject) (string, error) {
		if o == nil || !o.hasStr {
			return "", nil
		}
		if strings.Contains(o.dict, "/Subtype /Image") || strings.Contains(o.dict, "/Subtype/Image") {
			return "", nil
		}
		raw := o.stream
		if strings.Contains(o.dict, "FlateDecode") {
			if remaining <= 0 {
				return "", fmt.Errorf("%w: PDF decompressed byte cap exceeded", ErrFileTooLarge)
			}
			zr, err := zlib.NewReader(bytes.NewReader(raw))
			if err != nil {
				return "", nil
			}
			inflated, err := io.ReadAll(io.LimitReader(zr, remaining+1))
			_ = zr.Close()
			if err != nil && len(inflated) == 0 {
				return "", nil
			}
			if int64(len(inflated)) > remaining {
				return "", fmt.Errorf("%w: PDF FlateDecode stream exceeded %d byte safety cap", ErrFileTooLarge, maxDecompressed)
			}
			remaining -= int64(len(inflated))
			raw = inflated
		}
		return extractTextFromPDFStream(raw), nil
	}

	// Pass 1: discover /Type /Page objects and follow their /Contents references.
	var pages []PDFPage
	for _, num := range order {
		if len(pages) >= maxPages {
			break
		}
		o := objs[num]
		if !rePDFPageType.MatchString(o.dict) || rePDFPagesType.MatchString(o.dict) {
			continue
		}
		m := rePDFContentsRef.FindStringSubmatch(o.dict)
		if m == nil {
			continue
		}
		var contentNums []int
		if m[2] != "" {
			if n, err := strconv.Atoi(m[2]); err == nil {
				contentNums = append(contentNums, n)
			}
		} else if m[1] != "" {
			for _, ref := range rePDFIndirectRef.FindAllStringSubmatch(m[1], -1) {
				if n, err := strconv.Atoi(ref[1]); err == nil {
					contentNums = append(contentNums, n)
				}
			}
		}
		var pageBuf strings.Builder
		for _, cNum := range contentNums {
			txt, err := decodeObjStream(objs[cNum])
			if err != nil {
				return nil, err
			}
			if txt != "" {
				if pageBuf.Len() > 0 {
					pageBuf.WriteByte('\n')
				}
				pageBuf.WriteString(txt)
			}
		}
		pages = append(pages, PDFPage{
			PageNumber: len(pages) + 1,
			Text:       strings.TrimSpace(pageBuf.String()),
		})
	}

	// Pass 2: fallback when PDF lacks explicit /Page -> /Contents references.
	if len(pages) == 0 {
		for _, num := range order {
			if len(pages) >= maxPages {
				break
			}
			o := objs[num]
			if !o.hasStr {
				continue
			}
			txt, err := decodeObjStream(o)
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(txt) != "" {
				pages = append(pages, PDFPage{
					PageNumber: len(pages) + 1,
					Text:       strings.TrimSpace(txt),
				})
			}
		}
	}

	return pages, nil
}

func parsePDFObjects(data []byte) (map[int]*pdfObject, []int) {
	locs := rePDFObjHeader.FindAllSubmatchIndex(data, -1)
	objs := make(map[int]*pdfObject, len(locs))
	order := make([]int, 0, len(locs))

	for idx, loc := range locs {
		num, err := strconv.Atoi(string(data[loc[2]:loc[3]]))
		if err != nil {
			continue
		}
		bodyStart := loc[1]
		bodyEnd := len(data)
		if idx+1 < len(locs) {
			bodyEnd = locs[idx+1][0]
		}
		chunk := data[bodyStart:bodyEnd]
		if eo := bytes.Index(chunk, []byte("endobj")); eo >= 0 {
			chunk = chunk[:eo]
		}

		obj := &pdfObject{num: num}
		if st := bytes.Index(chunk, []byte("stream")); st >= 0 {
			obj.dict = string(chunk[:st])
			streamStart := st + len("stream")
			if streamStart < len(chunk) && chunk[streamStart] == '\r' {
				streamStart++
			}
			if streamStart < len(chunk) && chunk[streamStart] == '\n' {
				streamStart++
			}
			streamBody := chunk[streamStart:]
			if es := bytes.LastIndex(streamBody, []byte("endstream")); es >= 0 {
				streamBody = streamBody[:es]
			}
			streamBody = bytes.TrimRight(streamBody, "\r\n")
			obj.stream = streamBody
			obj.hasStr = true
		} else {
			obj.dict = string(chunk)
		}

		if _, exists := objs[num]; !exists {
			order = append(order, num)
		}
		objs[num] = obj
	}
	return objs, order
}

type pdfTokenKind int

const (
	pdfTokOp pdfTokenKind = iota
	pdfTokStr
	pdfTokNum
	pdfTokArray
)

type pdfToken struct {
	kind  pdfTokenKind
	str   string
	num   float64
	items []pdfToken
}

func extractTextFromPDFStream(stream []byte) string {
	tokens := tokenizePDFContent(stream)
	var out strings.Builder
	var operands []pdfToken

	writeText := func(s string) {
		if s == "" {
			return
		}
		out.WriteString(s)
	}
	writeNewline := func() {
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
			out.WriteByte('\n')
		}
	}

	for _, tok := range tokens {
		if tok.kind != pdfTokOp {
			operands = append(operands, tok)
			continue
		}
		switch tok.str {
		case "Tj":
			if len(operands) >= 1 && operands[len(operands)-1].kind == pdfTokStr {
				writeText(operands[len(operands)-1].str)
			}
		case "'":
			writeNewline()
			if len(operands) >= 1 && operands[len(operands)-1].kind == pdfTokStr {
				writeText(operands[len(operands)-1].str)
			}
		case "\"":
			writeNewline()
			if len(operands) >= 1 && operands[len(operands)-1].kind == pdfTokStr {
				writeText(operands[len(operands)-1].str)
			}
		case "TJ":
			if len(operands) >= 1 && operands[len(operands)-1].kind == pdfTokArray {
				for _, item := range operands[len(operands)-1].items {
					switch item.kind {
					case pdfTokStr:
						writeText(item.str)
					case pdfTokNum:
						// Large negative kerning offsets in PDF TJ arrays represent word spaces.
						if item.num <= -120 && out.Len() > 0 && !strings.HasSuffix(out.String(), " ") {
							out.WriteByte(' ')
						}
					}
				}
			}
		case "T*":
			writeNewline()
		case "Td", "TD":
			if len(operands) >= 2 && operands[len(operands)-1].kind == pdfTokNum && operands[len(operands)-1].num != 0 {
				writeNewline()
			}
		case "ET":
			writeNewline()
		}
		operands = operands[:0]
	}

	return strings.TrimSpace(out.String())
}

func tokenizePDFContent(data []byte) []pdfToken {
	var tokens []pdfToken
	n := len(data)
	i := 0
	for i < n {
		// Skip whitespace and comments.
		for i < n && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n' || data[i] == '\f' || data[i] == 0) {
			i++
		}
		if i >= n {
			break
		}
		if data[i] == '%' {
			for i < n && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}

		switch data[i] {
		case '(':
			str, next := readPDFLiteralString(data, i)
			tokens = append(tokens, pdfToken{kind: pdfTokStr, str: str})
			i = next
		case '<':
			if i+1 < n && data[i+1] == '<' {
				// Dictionary delimiter << ... >>; skip marker.
				i += 2
				continue
			}
			str, next := readPDFHexString(data, i)
			tokens = append(tokens, pdfToken{kind: pdfTokStr, str: str})
			i = next
		case '>':
			if i+1 < n && data[i+1] == '>' {
				i += 2
			} else {
				i++
			}
		case '[':
			arr, next := readPDFArray(data, i)
			tokens = append(tokens, pdfToken{kind: pdfTokArray, items: arr})
			i = next
		case ']':
			i++
		default:
			start := i
			for i < n && !isPDFDelim(data[i]) {
				i++
			}
			word := string(data[start:i])
			if word == "" {
				i++
				continue
			}
			if f, err := strconv.ParseFloat(word, 64); err == nil {
				tokens = append(tokens, pdfToken{kind: pdfTokNum, num: f})
			} else {
				tokens = append(tokens, pdfToken{kind: pdfTokOp, str: word})
			}
		}
	}
	return tokens
}

func isPDFDelim(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '\f', 0, '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	default:
		return false
	}
}

func readPDFLiteralString(data []byte, start int) (string, int) {
	var b bytes.Buffer
	depth := 0
	i := start
	for i < len(data) {
		ch := data[i]
		if ch == '(' {
			if depth > 0 {
				b.WriteByte('(')
			}
			depth++
			i++
			continue
		}
		if ch == ')' {
			depth--
			i++
			if depth <= 0 {
				break
			}
			b.WriteByte(')')
			continue
		}
		if ch == '\\' && i+1 < len(data) {
			i++
			esc := data[i]
			switch esc {
			case 'n':
				b.WriteByte('\n')
				i++
			case 'r':
				b.WriteByte('\r')
				i++
			case 't':
				b.WriteByte('\t')
				i++
			case 'b':
				b.WriteByte('\b')
				i++
			case 'f':
				b.WriteByte('\f')
				i++
			case '(', ')', '\\':
				b.WriteByte(esc)
				i++
			case '\r':
				i++
				if i < len(data) && data[i] == '\n' {
					i++
				}
			case '\n':
				i++
			default:
				if esc >= '0' && esc <= '7' {
					val := int(esc - '0')
					i++
					for k := 0; k < 2 && i < len(data) && data[i] >= '0' && data[i] <= '7'; k++ {
						val = val*8 + int(data[i]-'0')
						i++
					}
					b.WriteByte(byte(val & 0xff))
				} else {
					b.WriteByte(esc)
					i++
				}
			}
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return decodePDFStringBytes(b.Bytes()), i
}

func readPDFHexString(data []byte, start int) (string, int) {
	i := start + 1
	var hexDigits []byte
	for i < len(data) && data[i] != '>' {
		ch := data[i]
		if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') {
			hexDigits = append(hexDigits, ch)
		}
		i++
	}
	if i < len(data) && data[i] == '>' {
		i++
	}
	if len(hexDigits)%2 == 1 {
		hexDigits = append(hexDigits, '0')
	}
	raw, err := hex.DecodeString(string(hexDigits))
	if err != nil {
		return "", i
	}
	return decodePDFStringBytes(raw), i
}

func decodePDFStringBytes(raw []byte) string {
	// UTF-16BE BOM (0xFE 0xFF).
	if len(raw) >= 2 && raw[0] == 0xfe && raw[1] == 0xff {
		payload := raw[2:]
		u16 := make([]uint16, 0, len(payload)/2)
		for j := 0; j+1 < len(payload); j += 2 {
			u16 = append(u16, binary.BigEndian.Uint16(payload[j:j+2]))
		}
		return string(utf16.Decode(u16))
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	// Fallback: interpret bytes as ISO-8859-1.
	var b strings.Builder
	b.Grow(len(raw))
	for _, ch := range raw {
		b.WriteRune(rune(ch))
	}
	return b.String()
}

func readPDFArray(data []byte, start int) ([]pdfToken, int) {
	var items []pdfToken
	i := start + 1
	n := len(data)
	for i < n {
		for i < n && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		if data[i] == ']' {
			i++
			break
		}
		switch data[i] {
		case '(':
			str, next := readPDFLiteralString(data, i)
			items = append(items, pdfToken{kind: pdfTokStr, str: str})
			i = next
		case '<':
			str, next := readPDFHexString(data, i)
			items = append(items, pdfToken{kind: pdfTokStr, str: str})
			i = next
		default:
			tokStart := i
			for i < n && !isPDFDelim(data[i]) {
				i++
			}
			word := string(data[tokStart:i])
			if word == "" {
				i++
				continue
			}
			if f, err := strconv.ParseFloat(word, 64); err == nil {
				items = append(items, pdfToken{kind: pdfTokNum, num: f})
			}
		}
	}
	return items, i
}

// --- Pure-Go DOCX & XLSX Extractors with Triple ZIP-Bomb Guard ---

// safeReadZipEntries extracts entries from a ZIP archive while strictly enforcing
// the Triple ZIP-Bomb Guard:
//  1. Max archive entry count (default 500)
//  2. Max single and cumulative uncompressed bytes (default 20 MiB)
//  3. Max compression ratio (default 100:1) enforced on both headers and live streams
func safeReadZipEntries(data []byte, opts IngestOptions, want func(name string) bool) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid zip container: %v", ErrMagicMismatch, err)
	}

	// Guard 1: Entry count cap.
	if len(zr.File) > opts.OOXMLMaxEntries {
		return nil, fmt.Errorf("%w: entry count %d exceeds limit %d", ErrZipBomb, len(zr.File), opts.OOXMLMaxEntries)
	}

	var totalUncompressed int64
	out := make(map[string][]byte)

	for _, f := range zr.File {
		// Pre-check headers for ALL entries (even ones we don't parse) so a bomb
		// hidden in a decoy entry is still caught immediately.
		if f.UncompressedSize64 > uint64(opts.OOXMLMaxUncompressedBytes) {
			return nil, fmt.Errorf("%w: entry %q header size %d exceeds limit %d",
				ErrZipBomb, f.Name, f.UncompressedSize64, opts.OOXMLMaxUncompressedBytes)
		}
		if f.UncompressedSize64 > minRatioCheckBytes && f.CompressedSize64 > 0 {
			ratio := float64(f.UncompressedSize64) / float64(f.CompressedSize64)
			if ratio > opts.OOXMLMaxRatio {
				return nil, fmt.Errorf("%w: entry %q header compression ratio %.1f:1 exceeds limit %.1f:1",
					ErrZipBomb, f.Name, ratio, opts.OOXMLMaxRatio)
			}
		}

		// Stream-validate every non-directory entry (catching spoofed ZIP headers!).
		if f.FileInfo().IsDir() {
			continue
		}

		remaining := opts.OOXMLMaxUncompressedBytes - totalUncompressed
		if remaining < 0 {
			return nil, fmt.Errorf("%w: cumulative uncompressed bytes exceeded %d", ErrZipBomb, opts.OOXMLMaxUncompressedBytes)
		}

		entryCap := remaining
		if f.Method != zip.Store && f.CompressedSize64 > 0 {
			ratioCap := int64(math.Ceil(float64(f.CompressedSize64) * opts.OOXMLMaxRatio))
			if ratioCap < minRatioCheckBytes {
				ratioCap = minRatioCheckBytes
			}
			if ratioCap < entryCap {
				entryCap = ratioCap
			}
		}

		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open zip entry %q: %w", f.Name, err)
		}

		if want(f.Name) {
			buf, readErr := io.ReadAll(io.LimitReader(rc, entryCap+1))
			_ = rc.Close()
			if readErr != nil {
				return nil, fmt.Errorf("read zip entry %q: %w", f.Name, readErr)
			}
			if int64(len(buf)) > entryCap {
				return nil, fmt.Errorf("%w: entry %q decompressed stream exceeded safe cap %d bytes", ErrZipBomb, f.Name, entryCap)
			}
			totalUncompressed += int64(len(buf))
			if totalUncompressed > opts.OOXMLMaxUncompressedBytes {
				return nil, fmt.Errorf("%w: cumulative uncompressed bytes exceeded %d", ErrZipBomb, opts.OOXMLMaxUncompressedBytes)
			}
			out[f.Name] = buf
		} else {
			n, copyErr := io.Copy(io.Discard, io.LimitReader(rc, entryCap+1))
			_ = rc.Close()
			if copyErr != nil {
				return nil, fmt.Errorf("validate zip entry %q: %w", f.Name, copyErr)
			}
			if n > entryCap {
				return nil, fmt.Errorf("%w: entry %q decompressed stream exceeded safe cap %d bytes", ErrZipBomb, f.Name, entryCap)
			}
			totalUncompressed += n
			if totalUncompressed > opts.OOXMLMaxUncompressedBytes {
				return nil, fmt.Errorf("%w: cumulative uncompressed bytes exceeded %d", ErrZipBomb, opts.OOXMLMaxUncompressedBytes)
			}
		}
	}

	return out, nil
}

func ingestDOCX(data []byte, opts IngestOptions) (IngestResult, error) {
	entries, err := safeReadZipEntries(data, opts, func(name string) bool {
		return name == "word/document.xml"
	})
	if err != nil {
		return IngestResult{}, err
	}
	docXML, ok := entries["word/document.xml"]
	if !ok {
		return IngestResult{}, fmt.Errorf("%w: missing word/document.xml", ErrMagicMismatch)
	}
	text, err := parseDOCXDocumentXML(docXML)
	if err != nil {
		return IngestResult{}, err
	}
	return IngestResult{
		Kind:      KindDOCX,
		MediaType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		Text:      text,
	}, nil
}

func parseDOCXDocumentXML(raw []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var out strings.Builder
	var paraBuf strings.Builder
	inText := false
	inTableCell := false

	flushPara := func() {
		line := strings.TrimSpace(paraBuf.String())
		paraBuf.Reset()
		if line == "" {
			return
		}
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") && !strings.HasSuffix(out.String(), "\t") {
			out.WriteByte('\n')
		}
		out.WriteString(line)
		if !inTableCell {
			out.WriteByte('\n')
		}
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("parse docx xml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "t":
				inText = true
			case "tab":
				paraBuf.WriteByte('\t')
			case "br":
				paraBuf.WriteByte('\n')
			case "tc":
				inTableCell = true
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inText = false
			case "p":
				flushPara()
			case "tc":
				inTableCell = false
				out.WriteByte('\t')
			case "tr":
				cur := strings.TrimRight(out.String(), "\t")
				out.Reset()
				out.WriteString(cur)
				out.WriteByte('\n')
			}
		case xml.CharData:
			if inText {
				paraBuf.Write(t)
			}
		}
	}
	flushPara()
	return strings.TrimSpace(out.String()), nil
}

func ingestXLSX(data []byte, opts IngestOptions) (IngestResult, error) {
	entries, err := safeReadZipEntries(data, opts, func(name string) bool {
		return name == "xl/sharedStrings.xml" ||
			name == "xl/workbook.xml" ||
			(strings.HasPrefix(name, "xl/worksheets/") && strings.HasSuffix(name, ".xml"))
	})
	if err != nil {
		return IngestResult{}, err
	}

	var sharedStrings []string
	if ssRaw, ok := entries["xl/sharedStrings.xml"]; ok {
		sharedStrings, err = parseXLSXSharedStrings(ssRaw)
		if err != nil {
			return IngestResult{}, err
		}
	}

	sheetNames := parseXLSXWorkbookNames(entries["xl/workbook.xml"])

	var sheetFiles []string
	for name := range entries {
		if strings.HasPrefix(name, "xl/worksheets/") && strings.HasSuffix(name, ".xml") {
			sheetFiles = append(sheetFiles, name)
		}
	}
	slices.Sort(sheetFiles)
	if len(sheetFiles) == 0 {
		return IngestResult{}, fmt.Errorf("%w: no worksheets found in xlsx", ErrMagicMismatch)
	}

	sheets := make([]SheetData, 0, len(sheetFiles))
	var out strings.Builder
	for i, sf := range sheetFiles {
		rows, err := parseXLSXWorksheet(entries[sf], sharedStrings)
		if err != nil {
			return IngestResult{}, err
		}
		name := fmt.Sprintf("Sheet%d", i+1)
		if i < len(sheetNames) && sheetNames[i] != "" {
			name = sheetNames[i]
		}
		sheets = append(sheets, SheetData{Name: name, Rows: rows})

		if i > 0 {
			out.WriteString("\n\n")
		}
		out.WriteString("## ")
		out.WriteString(name)
		out.WriteByte('\n')
		for _, row := range rows {
			out.WriteString(strings.Join(row, "\t"))
			out.WriteByte('\n')
		}
	}

	return IngestResult{
		Kind:      KindXLSX,
		MediaType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		Text:      strings.TrimSpace(out.String()),
		Sheets:    sheets,
	}, nil
}

func parseXLSXSharedStrings(raw []byte) ([]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var out []string
	var cur strings.Builder
	inSI := false
	inT := false

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse xlsx sharedStrings: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "si":
				inSI = true
				cur.Reset()
			case "t":
				if inSI {
					inT = true
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inT = false
			case "si":
				out = append(out, cur.String())
				inSI = false
			}
		case xml.CharData:
			if inSI && inT {
				cur.Write(t)
			}
		}
	}
	return out, nil
}

func parseXLSXWorkbookNames(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var names []string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "sheet" {
			for _, attr := range se.Attr {
				if attr.Name.Local == "name" {
					names = append(names, attr.Value)
					break
				}
			}
		}
	}
	return names
}

func parseXLSXWorksheet(raw []byte, sharedStrings []string) ([][]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var rows [][]string
	var curRow []string
	var cellType string
	var cellVal strings.Builder
	inCell := false
	inV := false
	inT := false

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse xlsx worksheet: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "row":
				curRow = nil
			case "c":
				inCell = true
				cellType = ""
				cellVal.Reset()
				for _, attr := range t.Attr {
					if attr.Name.Local == "t" {
						cellType = attr.Value
					}
				}
			case "v":
				if inCell {
					inV = true
				}
			case "t":
				if inCell {
					inT = true
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v":
				inV = false
			case "t":
				inT = false
			case "c":
				val := cellVal.String()
				switch cellType {
				case "s":
					if idx, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && idx >= 0 && idx < len(sharedStrings) {
						val = sharedStrings[idx]
					}
				case "b":
					if strings.TrimSpace(val) == "1" {
						val = "TRUE"
					} else {
						val = "FALSE"
					}
				}
				curRow = append(curRow, val)
				inCell = false
			case "row":
				if len(curRow) > 0 {
					rows = append(rows, curRow)
				}
			}
		case xml.CharData:
			if inV || inT {
				cellVal.Write(t)
			}
		}
	}
	return rows, nil
}

// --- Clipboard Helper with Graceful Headless Degradation ---

// ClipboardConfig allows injecting OS/environment/command probes for deterministic testing.
type ClipboardConfig struct {
	GOOS       string
	Getenv     func(string) string
	LookPath   func(string) (string, error)
	RunCommand func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (c ClipboardConfig) withDefaults() ClipboardConfig {
	if c.GOOS == "" {
		c.GOOS = runtime.GOOS
	}
	if c.Getenv == nil {
		c.Getenv = os.Getenv
	}
	if c.LookPath == nil {
		c.LookPath = exec.LookPath
	}
	if c.RunCommand == nil {
		c.RunCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			return cmd.Output()
		}
	}
	return c
}

// ReadClipboardImage reads an image from the system clipboard and runs it through
// the shared IngestBytes pipeline. In headless/SSH environments (no DISPLAY /
// WAYLAND_DISPLAY on Linux) or when clipboard tools are missing, it degrades
// gracefully by returning ErrClipboardUnavailable and never panics.
func ReadClipboardImage(ctx context.Context, cfg ClipboardConfig, opts IngestOptions) (IngestResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg = cfg.withDefaults()

	var raw []byte
	var err error
	switch cfg.GOOS {
	case "darwin":
		if _, lpErr := cfg.LookPath("pngpaste"); lpErr == nil {
			raw, err = cfg.RunCommand(ctx, "pngpaste", "-")
		} else {
			return IngestResult{}, fmt.Errorf("%w: pngpaste not installed on macOS", ErrClipboardUnavailable)
		}
	case "linux":
		wayland := strings.TrimSpace(cfg.Getenv("WAYLAND_DISPLAY"))
		x11 := strings.TrimSpace(cfg.Getenv("DISPLAY"))
		if wayland == "" && x11 == "" {
			return IngestResult{}, fmt.Errorf("%w: headless environment (neither WAYLAND_DISPLAY nor DISPLAY is set)", ErrClipboardUnavailable)
		}
		if wayland != "" {
			if _, lpErr := cfg.LookPath("wl-paste"); lpErr == nil {
				raw, err = cfg.RunCommand(ctx, "wl-paste", "--no-newline", "--type", "image/png")
				break
			}
		}
		if x11 != "" {
			if _, lpErr := cfg.LookPath("xclip"); lpErr == nil {
				raw, err = cfg.RunCommand(ctx, "xclip", "-selection", "clipboard", "-t", "image/png", "-o")
				break
			}
		}
		return IngestResult{}, fmt.Errorf("%w: neither wl-paste nor xclip available", ErrClipboardUnavailable)
	default:
		return IngestResult{}, fmt.Errorf("%w: unsupported OS %q", ErrClipboardUnavailable, cfg.GOOS)
	}

	if err != nil {
		return IngestResult{}, fmt.Errorf("%w: %v", ErrClipboardUnavailable, err)
	}
	if len(raw) == 0 {
		return IngestResult{}, fmt.Errorf("%w: clipboard contains no image data", ErrClipboardUnavailable)
	}
	if opts.Filename == "" {
		opts.Filename = "clipboard.png"
	}
	return IngestBytes(ctx, raw, opts)
}
