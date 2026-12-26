package blob

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// ExecutableFormat names a detected forbidden binary format.
type ExecutableFormat string

const (
	ExecNone  ExecutableFormat = ""
	ExecELF   ExecutableFormat = "ELF"
	ExecPE    ExecutableFormat = "PE"
	ExecMachO ExecutableFormat = "Mach-O"
)

var (
	elfMagic = []byte{0x7f, 'E', 'L', 'F'}
	peSig    = []byte{'P', 'E', 0x00, 0x00}
)

// DetectExecutableMagic inspects raw header magic bytes (completely ignoring
// client-supplied filename and Content-Type) and returns the executable format
// if data matches ELF, PE (MZ + PE header), or Mach-O (32/64/Fat binaries).
func DetectExecutableMagic(data []byte) ExecutableFormat {
	if len(data) < 4 {
		return ExecNone
	}

	// 1. ELF: \x7fELF
	if bytes.Equal(data[:4], elfMagic) {
		return ExecELF
	}

	// 2. Mach-O (32-bit, 64-bit, swapped-endian, Universal/Fat 32 & 64-bit)
	magicBE := binary.BigEndian.Uint32(data[:4])
	switch magicBE {
	case 0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE,
		0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA:
		return ExecMachO
	}

	// 3. Windows PE: MZ header + PE\x00\x00 signature
	if data[0] == 'M' && data[1] == 'Z' {
		// Standard PE: uint32 LE e_lfanew at offset 0x3C pointing to "PE\x00\x00".
		if len(data) >= 0x40 {
			off := binary.LittleEndian.Uint32(data[0x3c:0x40])
			if uint64(off)+4 <= uint64(len(data)) && bytes.Equal(data[off:off+4], peSig) {
				return ExecPE
			}
		}
		// Fallback for compact/non-standard PE stubs containing PE\x00\x00 within header window.
		limit := len(data)
		if limit > 4096 {
			limit = 4096
		}
		if bytes.Contains(data[2:limit], peSig) {
			return ExecPE
		}
	}

	return ExecNone
}

// CheckExecutableMagic rejects ELF, PE, and Mach-O binaries with spi.ErrForbiddenExecutableBlob.
func CheckExecutableMagic(data []byte) error {
	if fmtKind := DetectExecutableMagic(data); fmtKind != ExecNone {
		return fmt.Errorf("%w: detected %s binary header", spi.ErrForbiddenExecutableBlob, fmtKind)
	}
	return nil
}

// isScannableText reports whether payload should undergo text credential scanning.
// Any UTF-8 payload without NUL bytes is scanned regardless of claimed Content-Type,
// and declared text/code/config MIME types or extensions are also scanned.
func isScannableText(filename, contentType string, data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if bytes.IndexByte(sample, 0x00) < 0 && utf8.Valid(sample) {
		return true
	}

	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.HasPrefix(ct, "text/") ||
		strings.Contains(ct, "json") ||
		strings.Contains(ct, "yaml") ||
		strings.Contains(ct, "xml") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "x-sh") ||
		strings.Contains(ct, "pem") {
		return true
	}

	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".txt", ".log", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".ini", ".env",
		".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".rs", ".java", ".c", ".h", ".cpp",
		".sh", ".bash", ".zsh", ".sql", ".md", ".html", ".htm", ".svg", ".xml", ".pem", ".key", ".conf", ".cfg":
		return true
	}
	return false
}

// ScanAndSanitizeText runs the credential redactor over scannable text payloads.
// Under SecretPolicyReject, any credential match returns ErrSecretDetected.
// Under SecretPolicyRedact, detected credentials are replaced with deterministic placeholders.
func ScanAndSanitizeText(
	red *redactor.Redactor,
	policy SecretScanPolicy,
	filename, contentType string,
	data []byte,
) (out []byte, hits int, err error) {
	if !isScannableText(filename, contentType, data) {
		return data, 0, nil
	}
	if red == nil {
		red = redactor.New()
	}
	redacted, n := red.RedactBytes(data)
	if n == 0 {
		return data, 0, nil
	}
	if policy == SecretPolicyRedact {
		return redacted, n, nil
	}
	return nil, n, fmt.Errorf("%w: %d credential pattern(s) matched", ErrSecretDetected, n)
}
