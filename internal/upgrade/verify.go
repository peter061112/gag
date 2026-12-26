package upgrade

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxExtractFileBytes  = 256 * 1024 * 1024 // 256 MiB
	maxArchiveScanEntries = 4096
)

// ReleasePublicKeyHex holds the hex-encoded 32-byte Ed25519 release verification
// public key injected at release build time via:
//
//	-ldflags="-X github.com/peter061112/gag/internal/upgrade.ReleasePublicKeyHex=<64-hex>"
//
// Intentionally empty in source so non-release builds fail closed unless callers
// supply an explicit verification key via Options.PublicKey / OfflineInstallOptions.PublicKey.
var ReleasePublicKeyHex = ""

// forbiddenTestPublicKeys lists publicly known Ed25519 test-vector keys (RFC 8032 Test Vector 1
// public key, RFC 8032 Test Vector 1 secret seed accidentally used as pubkey, and all-zero key)
// that MUST NEVER be trusted for release verification.
var forbiddenTestPublicKeys = [][ed25519.PublicKeySize]byte{
	// RFC 8032 Test Vector 1 public key (d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a)
	{
		0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
		0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
		0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
		0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
	},
	// RFC 8032 Test Vector 1 private seed (9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60)
	{
		0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
		0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
		0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
		0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
	},
	// All-zero invalid key
	{},
}

func isForbiddenTestPublicKey(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return true
	}
	for i := range forbiddenTestPublicKeys {
		if subtle.ConstantTimeCompare(pub, forbiddenTestPublicKeys[i][:]) == 1 {
			return true
		}
	}
	return false
}

// DefaultReleasePublicKey decodes ReleasePublicKeyHex when injected at release build time.
// Returns nil (fail closed) when unset, malformed, or equal to a forbidden known test-vector key.
func DefaultReleasePublicKey() ed25519.PublicKey {
	rawHex := strings.TrimSpace(ReleasePublicKeyHex)
	if rawHex == "" {
		return nil
	}
	decoded, err := hex.DecodeString(rawHex)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil
	}
	pub := ed25519.PublicKey(decoded)
	if isForbiddenTestPublicKey(pub) {
		return nil
	}
	return pub
}

// SignChecksums signs a SHA256SUMS payload with an Ed25519 private key and
// returns a canonical base64-encoded signature with a trailing newline.
func SignChecksums(priv ed25519.PrivateKey, checksums []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 private key size %d", ErrInvalidOptions, len(priv))
	}
	if len(checksums) == 0 {
		return nil, fmt.Errorf("%w: empty checksums payload", ErrInvalidOptions)
	}
	sig := ed25519.Sign(priv, checksums)
	encoded := base64.StdEncoding.EncodeToString(sig) + "\n"
	return []byte(encoded), nil
}

// VerifyChecksumsSignature verifies SHA256SUMS.sig against checksums using pub.
// It accepts base64-encoded (default), hex-encoded, or raw 64-byte signatures.
// Fails closed on empty/malformed keys or known RFC 8032 test-vector keys.
func VerifyChecksumsSignature(pub ed25519.PublicKey, checksums, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid Ed25519 public key length %d (release public key not configured)", ErrInvalidSignature, len(pub))
	}
	if isForbiddenTestPublicKey(pub) {
		return fmt.Errorf("%w: refused known RFC 8032 test-vector or weak Ed25519 public key", ErrInvalidSignature)
	}
	if len(checksums) == 0 {
		return fmt.Errorf("%w: empty checksums document", ErrInvalidSignature)
	}
	rawSig, err := decodeEd25519Signature(sig)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, checksums, rawSig) {
		return fmt.Errorf("%w: signature verification failed", ErrInvalidSignature)
	}
	return nil
}

func decodeEd25519Signature(sig []byte) ([]byte, error) {
	if len(sig) == ed25519.SignatureSize {
		return sig, nil
	}
	trimmed := strings.TrimSpace(string(sig))
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty signature", ErrInvalidSignature)
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == ed25519.SignatureSize {
		return decoded, nil
	}
	if len(trimmed) == ed25519.SignatureSize*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == ed25519.SignatureSize {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("%w: malformed Ed25519 signature encoding", ErrInvalidSignature)
}

// ParseChecksums parses a standard SHA256SUMS file (`<hex>  <filename>` or `<hex> *<filename>`).
func ParseChecksums(data []byte) (map[string]string, error) {
	result := make(map[string]string)
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for idx, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("upgrade: malformed SHA256SUMS line %d", idx+1)
		}
		digest := strings.ToLower(fields[0])
		if !isValidSHA256Hex(digest) {
			return nil, fmt.Errorf("upgrade: invalid SHA-256 digest on line %d", idx+1)
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
			return nil, fmt.Errorf("upgrade: unsafe filename %q on SHA256SUMS line %d", fields[1], idx+1)
		}
		if prev, exists := result[name]; exists && prev != digest {
			return nil, fmt.Errorf("upgrade: conflicting SHA256SUMS entries for %q", name)
		}
		result[name] = digest
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("upgrade: SHA256SUMS contains no entries")
	}
	return result, nil
}

// FormatChecksums formats filename->sha256hex entries in deterministic sorted order.
func FormatChecksums(entries map[string]string) ([]byte, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: empty checksums map", ErrInvalidOptions)
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
			return nil, fmt.Errorf("%w: invalid checksum filename %q", ErrInvalidOptions, name)
		}
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for _, name := range names {
		digest := strings.ToLower(strings.TrimSpace(entries[name]))
		if !isValidSHA256Hex(digest) {
			return nil, fmt.Errorf("%w: invalid SHA-256 digest for %q", ErrInvalidOptions, name)
		}
		fmt.Fprintf(&buf, "%s  %s\n", digest, name)
	}
	return buf.Bytes(), nil
}

// SHA256Bytes returns the lowercase hex SHA-256 digest of data.
func SHA256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SHA256File computes the lowercase hex SHA-256 digest of the file at filePath.
func SHA256File(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyFileSHA256 verifies that the file at filePath matches expectedHex.
func VerifyFileSHA256(filePath, expectedHex string) (string, error) {
	expected := strings.ToLower(strings.TrimSpace(expectedHex))
	if !isValidSHA256Hex(expected) {
		return "", fmt.Errorf("%w: invalid expected SHA-256 digest %q", ErrChecksumMismatch, expectedHex)
	}
	actual, err := SHA256File(filePath)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return actual, fmt.Errorf("%w: expected %s, got %s", ErrChecksumMismatch, expected, actual)
	}
	return actual, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// DetectBinaryTargets inspects an executable file using Go's stdlib debug/elf,
// debug/macho, and debug/pe parsers and returns its OS and supported CPU
// architectures (multiple architectures are returned for universal Mach-O binaries).
func DetectBinaryTargets(binPath string) (string, []string, error) {
	f, err := os.Open(binPath)
	if err != nil {
		return "", nil, err
	}
	var magic [4]byte
	n, readErr := io.ReadFull(f, magic[:])
	_ = f.Close()
	if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return "", nil, fmt.Errorf("%w: read binary header: %v", ErrArchMismatch, readErr)
	}
	if n < 2 {
		return "", nil, fmt.Errorf("%w: file too small to be a valid executable", ErrArchMismatch)
	}

	// 1. ELF (Linux)
	if n >= 4 && magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F' {
		ef, err := elf.Open(binPath)
		if err != nil {
			return "", nil, fmt.Errorf("%w: invalid ELF header: %v", ErrArchMismatch, err)
		}
		defer ef.Close()

		// Reject explicitly non-Linux ELF OSABIs (System V / NONE and GNU/Linux are Linux-compatible).
		switch ef.OSABI {
		case elf.ELFOSABI_NONE, elf.ELFOSABI_LINUX:
		default:
			return "", nil, fmt.Errorf("%w: unsupported ELF OSABI %v", ErrArchMismatch, ef.OSABI)
		}

		arch, err := elfMachineToGOARCH(ef.Class, ef.Machine)
		if err != nil {
			return "", nil, err
		}
		return "linux", []string{arch}, nil
	}

	// 2. Mach-O Universal Fat binary (macOS)
	if n >= 4 && (bytes.Equal(magic[:], []byte{0xca, 0xfe, 0xba, 0xbe}) || bytes.Equal(magic[:], []byte{0xbe, 0xba, 0xfe, 0xca})) {
		ff, err := macho.OpenFat(binPath)
		if err != nil {
			return "", nil, fmt.Errorf("%w: invalid Mach-O fat header: %v", ErrArchMismatch, err)
		}
		defer ff.Close()

		arches := make([]string, 0, len(ff.Arches))
		for _, slice := range ff.Arches {
			if arch, ok := machoCPUToGOARCH(slice.Cpu); ok {
				arches = append(arches, arch)
			}
		}
		if len(arches) == 0 {
			return "", nil, fmt.Errorf("%w: Mach-O fat binary contains no supported architectures", ErrArchMismatch)
		}
		return "darwin", arches, nil
	}

	// 3. Single-arch Mach-O (macOS)
	if n >= 4 && isMachOMagic(magic) {
		mf, err := macho.Open(binPath)
		if err != nil {
			return "", nil, fmt.Errorf("%w: invalid Mach-O header: %v", ErrArchMismatch, err)
		}
		defer mf.Close()

		arch, ok := machoCPUToGOARCH(mf.Cpu)
		if !ok {
			return "", nil, fmt.Errorf("%w: unsupported Mach-O CPU %v", ErrArchMismatch, mf.Cpu)
		}
		return "darwin", []string{arch}, nil
	}

	// 4. PE (Windows)
	if magic[0] == 'M' && magic[1] == 'Z' {
		pf, err := pe.Open(binPath)
		if err != nil {
			return "", nil, fmt.Errorf("%w: invalid PE header: %v", ErrArchMismatch, err)
		}
		defer pf.Close()

		arch, ok := peMachineToGOARCH(pf.Machine)
		if !ok {
			return "", nil, fmt.Errorf("%w: unsupported PE machine 0x%x", ErrArchMismatch, pf.Machine)
		}
		return "windows", []string{arch}, nil
	}

	return "", nil, fmt.Errorf("%w: unrecognized executable binary magic %x", ErrArchMismatch, magic[:n])
}

// VerifyBinaryArch enforces Gate 3c: parses the binary header and requires its
// OS and CPU architecture to match targetOS and targetArch strictly.
func VerifyBinaryArch(binPath, targetOS, targetArch string) error {
	wantOS := strings.ToLower(strings.TrimSpace(targetOS))
	wantArch := strings.ToLower(strings.TrimSpace(targetArch))
	if wantOS == "" || wantArch == "" {
		return fmt.Errorf("%w: empty target OS/arch (%q/%q)", ErrArchMismatch, targetOS, targetArch)
	}

	gotOS, gotArches, err := DetectBinaryTargets(binPath)
	if err != nil {
		return err
	}
	if gotOS != wantOS {
		return fmt.Errorf("%w: binary OS %q does not match target %q", ErrArchMismatch, gotOS, wantOS)
	}
	for _, a := range gotArches {
		if a == wantArch {
			return nil
		}
	}
	return fmt.Errorf(
		"%w: binary arch %v does not match target %s/%s",
		ErrArchMismatch,
		gotArches,
		wantOS,
		wantArch,
	)
}

func elfMachineToGOARCH(class elf.Class, machine elf.Machine) (string, error) {
	switch machine {
	case elf.EM_X86_64:
		if class != elf.ELFCLASS64 {
			return "", fmt.Errorf("%w: ELF x86_64 requires ELFCLASS64", ErrArchMismatch)
		}
		return "amd64", nil
	case elf.EM_AARCH64:
		if class != elf.ELFCLASS64 {
			return "", fmt.Errorf("%w: ELF aarch64 requires ELFCLASS64", ErrArchMismatch)
		}
		return "arm64", nil
	case elf.EM_386:
		return "386", nil
	case elf.EM_ARM:
		return "arm", nil
	case elf.EM_RISCV:
		if class == elf.ELFCLASS64 {
			return "riscv64", nil
		}
		return "", fmt.Errorf("%w: unsupported 32-bit RISC-V ELF", ErrArchMismatch)
	default:
		return "", fmt.Errorf("%w: unsupported ELF machine %v", ErrArchMismatch, machine)
	}
}

func isMachOMagic(m [4]byte) bool {
	return bytes.Equal(m[:], []byte{0xfe, 0xed, 0xfa, 0xce}) ||
		bytes.Equal(m[:], []byte{0xce, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(m[:], []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.Equal(m[:], []byte{0xcf, 0xfa, 0xed, 0xfe})
}

func machoCPUToGOARCH(cpu macho.Cpu) (string, bool) {
	switch cpu {
	case macho.CpuAmd64:
		return "amd64", true
	case macho.CpuArm64:
		return "arm64", true
	case macho.Cpu386:
		return "386", true
	case macho.CpuArm:
		return "arm", true
	default:
		return "", false
	}
}

func peMachineToGOARCH(machine uint16) (string, bool) {
	switch machine {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "amd64", true
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64", true
	case pe.IMAGE_FILE_MACHINE_I386:
		return "386", true
	case pe.IMAGE_FILE_MACHINE_ARMNT:
		return "arm", true
	default:
		return "", false
	}
}

// extractBinaryFromArchive extracts the target binary (gag / gag.exe) from a
// .tar.gz or .zip release archive into destDir with path-traversal and size checks.
func extractBinaryFromArchive(archivePath, destDir, binName string) (string, error) {
	lower := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		return extractBinaryFromTarGz(archivePath, destDir, binName)
	case strings.HasSuffix(lower, ".zip"):
		return extractBinaryFromZip(archivePath, destDir, binName)
	default:
		return "", fmt.Errorf("%w: unsupported archive format %q", ErrArchiveInvalid, filepath.Base(archivePath))
	}
}

func sanitizeArchiveEntryName(raw string) (string, error) {
	if strings.Contains(raw, "\\") {
		return "", fmt.Errorf("%w: backslash in archive entry %q", ErrArchiveInvalid, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: absolute path in archive entry %q", ErrArchiveInvalid, raw)
	}
	cleaned := path.Clean(raw)
	if cleaned == "." {
		return ".", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: path traversal in archive entry %q", ErrArchiveInvalid, raw)
	}
	return cleaned, nil
}

func isTargetBinaryEntry(cleanPath, binName string) bool {
	if cleanPath == binName {
		return true
	}
	// Support archives with a single top-level wrapper folder (e.g. gag_1.0.0_linux_amd64/gag).
	parts := strings.Split(cleanPath, "/")
	return len(parts) == 2 && parts[1] == binName
}

func extractBinaryFromTarGz(archivePath, destDir, binName string) (string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("%w: open gzip: %v", ErrArchiveInvalid, err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("%w: read tar: %v", ErrArchiveInvalid, err)
		}
		entries++
		if entries > maxArchiveScanEntries {
			return "", fmt.Errorf("%w: tar archive exceeds max entry count (%d)", ErrArchiveInvalid, maxArchiveScanEntries)
		}
		clean, err := sanitizeArchiveEntryName(hdr.Name)
		if err != nil {
			return "", err
		}
		if clean == "." {
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			if isTargetBinaryEntry(clean, binName) {
				return "", fmt.Errorf("%w: symlink/hardlink not allowed for binary %q", ErrArchiveInvalid, hdr.Name)
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if !isTargetBinaryEntry(clean, binName) {
			continue
		}
		if hdr.Size > maxExtractFileBytes {
			return "", fmt.Errorf("%w: binary entry exceeds max size", ErrArchiveInvalid)
		}

		outPath := filepath.Join(destDir, binName)
		if err := writeLimitedFile(outPath, tr, maxExtractFileBytes, 0o755); err != nil {
			return "", err
		}
		return outPath, nil
	}
	return "", fmt.Errorf("%w: binary %q not found in archive", ErrArchiveInvalid, binName)
}

func extractBinaryFromZip(archivePath, destDir, binName string) (string, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", fmt.Errorf("%w: open zip: %v", ErrArchiveInvalid, err)
	}
	defer zr.Close()

	if len(zr.File) > maxArchiveScanEntries {
		return "", fmt.Errorf("%w: zip archive exceeds max entry count (%d)", ErrArchiveInvalid, maxArchiveScanEntries)
	}
	for _, zf := range zr.File {
		clean, err := sanitizeArchiveEntryName(zf.Name)
		if err != nil {
			return "", err
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		if zf.Mode()&os.ModeSymlink != 0 {
			if isTargetBinaryEntry(clean, binName) {
				return "", fmt.Errorf("%w: symlink not allowed for binary %q", ErrArchiveInvalid, zf.Name)
			}
			continue
		}
		if !isTargetBinaryEntry(clean, binName) {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return "", fmt.Errorf("%w: open zip entry %q: %v", ErrArchiveInvalid, zf.Name, err)
		}
		outPath := filepath.Join(destDir, binName)
		writeErr := writeLimitedFile(outPath, rc, maxExtractFileBytes, 0o755)
		_ = rc.Close()
		if writeErr != nil {
			return "", writeErr
		}
		return outPath, nil
	}
	return "", fmt.Errorf("%w: binary %q not found in zip archive", ErrArchiveInvalid, binName)
}

func writeLimitedFile(dstPath string, r io.Reader, maxBytes int64, mode os.FileMode) error {
	_, err := writeLimitedFileCounted(dstPath, r, maxBytes, mode)
	return err
}

func writeLimitedFileCounted(dstPath string, r io.Reader, maxBytes int64, mode os.FileMode) (int64, error) {
	if maxBytes < 0 {
		return 0, fmt.Errorf("%w: extracted file exceeds remaining byte budget", ErrArchiveInvalid)
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(out, io.LimitReader(r, maxBytes+1))
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return 0, copyErr
	}
	if n > maxBytes {
		_ = os.Remove(dstPath)
		return 0, fmt.Errorf("%w: extracted file exceeds limit of %d bytes", ErrArchiveInvalid, maxBytes)
	}
	if syncErr != nil {
		_ = os.Remove(dstPath)
		return 0, syncErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return 0, closeErr
	}
	if err := os.Chmod(dstPath, mode); err != nil {
		return 0, err
	}
	return n, nil
}
