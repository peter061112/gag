package llm

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"image/gif"
	"image/jpeg"
	"image/png"
	"strings"
)

const (
	// DefaultMaxImageBytes is the default per-image payload ceiling (20 MiB).
	DefaultMaxImageBytes = 20 * 1024 * 1024
	// DefaultMaxPDFBytes is the default per-PDF payload ceiling (32 MiB).
	DefaultMaxPDFBytes = 32 * 1024 * 1024
)

var (
	magicPNG   = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	magicJPEG  = []byte{0xff, 0xd8, 0xff}
	magicGIF87 = []byte("GIF87a")
	magicGIF89 = []byte("GIF89a")
	magicRIFF  = []byte("RIFF")
	magicWEBP  = []byte("WEBP")
	magicPDF   = []byte("%PDF-")
)

// DetectImageMIME inspects magic bytes and validates basic structural integrity
// for PNG, JPEG, GIF, and WebP images. Returns the verified MIME type or ErrInvalidMedia.
func DetectImageMIME(data []byte) (string, error) {
	if len(data) < 8 {
		return "", wrapValidationError(ErrInvalidMedia, "image payload too short (%d bytes)", len(data))
	}
	switch {
	case bytes.HasPrefix(data, magicPNG):
		if err := validatePNG(data); err != nil {
			return "", err
		}
		return "image/png", nil
	case bytes.HasPrefix(data, magicJPEG):
		if err := validateJPEG(data); err != nil {
			return "", err
		}
		return "image/jpeg", nil
	case bytes.HasPrefix(data, magicGIF87) || bytes.HasPrefix(data, magicGIF89):
		if err := validateGIF(data); err != nil {
			return "", err
		}
		return "image/gif", nil
	case len(data) >= 12 && bytes.HasPrefix(data, magicRIFF) && bytes.Equal(data[8:12], magicWEBP):
		if err := validateWebP(data); err != nil {
			return "", err
		}
		return "image/webp", nil
	default:
		return "", wrapValidationError(ErrInvalidMedia, "unrecognized image magic bytes")
	}
}

func validatePNG(data []byte) error {
	if _, err := png.DecodeConfig(bytes.NewReader(data)); err != nil {
		return wrapValidationError(ErrInvalidMedia, "corrupt PNG header: %v", err)
	}
	// Walk PNG chunks to verify no chunk is truncated and IEND is present.
	offset := len(magicPNG)
	sawIEND := false
	for offset+12 <= len(data) {
		chunkLen := int(binary.BigEndian.Uint32(data[offset : offset+4]))
		chunkType := string(data[offset+4 : offset+8])
		nextOffset := offset + 12 + chunkLen
		if chunkLen < 0 || nextOffset > len(data) {
			return wrapValidationError(ErrInvalidMedia, "truncated PNG chunk %q", chunkType)
		}
		offset = nextOffset
		if chunkType == "IEND" {
			sawIEND = true
			break
		}
	}
	if !sawIEND {
		return wrapValidationError(ErrInvalidMedia, "truncated PNG: missing IEND chunk")
	}
	return nil
}

func validateJPEG(data []byte) error {
	if _, err := jpeg.DecodeConfig(bytes.NewReader(data)); err != nil {
		return wrapValidationError(ErrInvalidMedia, "corrupt JPEG header: %v", err)
	}
	trimmed := bytes.TrimRight(data, "\x00 \t\r\n")
	if len(trimmed) < 4 || trimmed[len(trimmed)-2] != 0xff || trimmed[len(trimmed)-1] != 0xd9 {
		return wrapValidationError(ErrInvalidMedia, "truncated JPEG: missing EOI marker")
	}
	return nil
}

func validateGIF(data []byte) error {
	if _, err := gif.DecodeConfig(bytes.NewReader(data)); err != nil {
		return wrapValidationError(ErrInvalidMedia, "corrupt GIF header: %v", err)
	}
	trimmed := bytes.TrimRight(data, "\x00 \t\r\n")
	if len(trimmed) < 14 || trimmed[len(trimmed)-1] != 0x3b {
		return wrapValidationError(ErrInvalidMedia, "truncated GIF: missing trailer byte")
	}
	return nil
}

func validateWebP(data []byte) error {
	if len(data) < 20 {
		return wrapValidationError(ErrInvalidMedia, "truncated WebP payload")
	}
	riffSize := binary.LittleEndian.Uint32(data[4:8])
	if uint64(riffSize)+8 > uint64(len(data)) {
		return wrapValidationError(ErrInvalidMedia, "truncated WebP RIFF container (declared %d, got %d)", riffSize+8, len(data))
	}
	fourCC := string(data[12:16])
	switch fourCC {
	case "VP8 ", "VP8L", "VP8X":
		return nil
	default:
		return wrapValidationError(ErrInvalidMedia, "invalid WebP chunk header %q", fourCC)
	}
}

// ValidatePDFBytes validates that data starts with the %PDF- magic header and valid version.
func ValidatePDFBytes(data []byte) error {
	if len(data) < 8 || !bytes.HasPrefix(data, magicPDF) {
		return wrapValidationError(ErrInvalidMedia, "invalid PDF magic header (expected %%PDF-)")
	}
	ver := data[5]
	if ver < '0' || ver > '9' {
		return wrapValidationError(ErrInvalidMedia, "invalid PDF version byte %q", ver)
	}
	return nil
}

// DecodeAndValidateImage resolves a PartKindImage ContentPart (either Data or DataURL),
// enforces magic-byte verification, declared-MIME consistency, and maxBytes limit.
func DecodeAndValidateImage(part ContentPart, maxBytes int) (string, []byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxImageBytes
	}
	declaredMIME := normalizeMIME(part.MediaType)
	raw := part.Data

	if len(raw) == 0 && part.DataURL != "" {
		urlMIME, decoded, err := decodeDataURL(part.DataURL)
		if err != nil {
			return "", nil, err
		}
		if declaredMIME == "" {
			declaredMIME = urlMIME
		} else if urlMIME != "" && declaredMIME != urlMIME {
			return "", nil, wrapValidationError(ErrInvalidMedia, "declared MIME %q mismatches data URL MIME %q", declaredMIME, urlMIME)
		}
		raw = decoded
	}
	if len(raw) == 0 {
		return "", nil, wrapValidationError(ErrInvalidMedia, "empty image payload")
	}
	if len(raw) > maxBytes {
		return "", nil, wrapValidationError(ErrMediaTooLarge, "image size %d exceeds limit %d", len(raw), maxBytes)
	}
	detectedMIME, err := DetectImageMIME(raw)
	if err != nil {
		return "", nil, err
	}
	if declaredMIME != "" && declaredMIME != detectedMIME {
		return "", nil, wrapValidationError(ErrInvalidMedia, "forged image MIME: declared %q but detected %q", declaredMIME, detectedMIME)
	}
	return detectedMIME, raw, nil
}

// DecodeAndValidatePDF resolves a PartKindDocument ContentPart, enforces model modality
// support (when declared), %PDF- magic header, and maxBytes limit.
func DecodeAndValidatePDF(part ContentPart, caps ModelCapabilities) ([]byte, error) {
	if len(caps.InputModalities) > 0 && !supportsModality(caps.InputModalities, "pdf") {
		return nil, wrapValidationError(ErrInvalidMedia, "model does not declare pdf input modality")
	}
	maxBytes := caps.MaxPDFBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxPDFBytes
	}
	declaredMIME := normalizeMIME(part.MediaType)
	raw := part.Data

	if len(raw) == 0 && part.DataURL != "" {
		urlMIME, decoded, err := decodeDataURL(part.DataURL)
		if err != nil {
			return nil, err
		}
		if declaredMIME == "" {
			declaredMIME = urlMIME
		}
		raw = decoded
	}
	if len(raw) == 0 {
		return nil, wrapValidationError(ErrInvalidMedia, "empty document payload")
	}
	if declaredMIME != "" && declaredMIME != "application/pdf" {
		return nil, wrapValidationError(ErrInvalidMedia, "unsupported document MIME %q (only application/pdf supported)", declaredMIME)
	}
	if len(raw) > maxBytes {
		return nil, wrapValidationError(ErrMediaTooLarge, "PDF size %d exceeds limit %d", len(raw), maxBytes)
	}
	if err := ValidatePDFBytes(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func decodeDataURL(rawURL string) (string, []byte, error) {
	if !strings.HasPrefix(rawURL, "data:") {
		return "", nil, wrapValidationError(ErrInvalidMedia, "invalid data URL prefix")
	}
	rest := strings.TrimPrefix(rawURL, "data:")
	comma := strings.IndexByte(rest, ',')
	if comma < 0 {
		return "", nil, wrapValidationError(ErrInvalidMedia, "malformed data URL missing comma")
	}
	meta := rest[:comma]
	b64 := rest[comma+1:]
	if !strings.HasSuffix(strings.ToLower(meta), ";base64") {
		return "", nil, wrapValidationError(ErrInvalidMedia, "data URL must use base64 encoding")
	}
	mimeType := normalizeMIME(meta[:len(meta)-len(";base64")])
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", nil, wrapValidationError(ErrInvalidMedia, "invalid base64 in data URL: %v", err)
	}
	return mimeType, decoded, nil
}

func normalizeMIME(m string) string {
	s := strings.ToLower(strings.TrimSpace(m))
	if s == "image/jpg" {
		return "image/jpeg"
	}
	return s
}

func supportsModality(modalities []string, want string) bool {
	wantLower := strings.ToLower(strings.TrimSpace(want))
	for _, m := range modalities {
		if strings.ToLower(strings.TrimSpace(m)) == wantLower {
			return true
		}
	}
	return false
}
