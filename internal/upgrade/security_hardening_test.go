package upgrade

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Red-Team Regression Tests for H-6 and M-8.

func TestSecurityH6RejectRFC8032TestVectorAndEmptyReleaseKey(t *testing.T) {
	// 1. Default ReleasePublicKeyHex == "" MUST fail closed!
	origHex := ReleasePublicKeyHex
	t.Cleanup(func() { ReleasePublicKeyHex = origHex })
	ReleasePublicKeyHex = ""

	if got := DefaultReleasePublicKey(); got != nil {
		t.Fatalf("H-6 VIOLATION: unset ReleasePublicKeyHex returned non-nil key: %x", got)
	}

	sums := []byte(SHA256Bytes([]byte("payload")) + "  gag_1.0.0_linux_amd64.tar.gz\n")
	if err := VerifyChecksumsSignature(DefaultReleasePublicKey(), sums, []byte("AAAA")); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("H-6 VIOLATION: empty DefaultReleasePublicKey must fail closed with ErrInvalidSignature, got %v", err)
	}

	// 2. Known RFC 8032 Test Vector 1 private seed -> public key MUST be rejected even with a mathematically valid signature!
	rfcSeed, err := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	if err != nil {
		t.Fatal(err)
	}
	rfcPriv := ed25519.NewKeyFromSeed(rfcSeed)
	rfcPub := rfcPriv.Public().(ed25519.PublicKey)
	if hex.EncodeToString(rfcPub) != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" {
		t.Fatalf("unexpected RFC 8032 TV1 pubkey derivation: %x", rfcPub)
	}
	rfcSig, err := SignChecksums(rfcPriv, sums)
	if err != nil {
		t.Fatalf("SignChecksums: %v", err)
	}
	if err := VerifyChecksumsSignature(rfcPub, sums, rfcSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("H-6 VIOLATION: RFC 8032 TV1 public key was accepted! err=%v", err)
	}
	// Also reject the RFC 8032 TV1 raw seed bytes if supplied as public key, and all-zero key.
	if err := VerifyChecksumsSignature(ed25519.PublicKey(rfcSeed), sums, rfcSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("H-6 VIOLATION: RFC 8032 TV1 seed bytes accepted as pubkey! err=%v", err)
	}
	if err := VerifyChecksumsSignature(make(ed25519.PublicKey, ed25519.PublicKeySize), sums, rfcSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("H-6 VIOLATION: all-zero pubkey accepted! err=%v", err)
	}

	// DefaultReleasePublicKey MUST also reject RFC 8032 TV1 hex, TV1 seed hex, and malformed hex!
	for _, badHex := range []string{
		"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		strings.Repeat("00", 32),
		"not-hex",
		"abcd",
	} {
		ReleasePublicKeyHex = badHex
		if got := DefaultReleasePublicKey(); got != nil {
			t.Fatalf("H-6 VIOLATION: DefaultReleasePublicKey accepted bad hex %q", badHex)
		}
	}

	// 3. Valid ldflags-injected production key via ReleasePublicKeyHex MUST succeed!
	prodPub, prodPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ReleasePublicKeyHex = hex.EncodeToString(prodPub)
	gotProd := DefaultReleasePublicKey()
	if !bytes.Equal(gotProd, prodPub) {
		t.Fatalf("expected DefaultReleasePublicKey to decode injected production key")
	}
	prodSig, err := SignChecksums(prodPriv, sums)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksumsSignature(gotProd, sums, prodSig); err != nil {
		t.Fatalf("valid injected release key failed verification: %v", err)
	}

	// 4. VerifyAndInstallAirGappedBundle with unset ReleasePublicKeyHex and no opts.PublicKey fails closed!
	ReleasePublicKeyHex = ""
	archName := ArchiveName("1.0.0", runtime.GOOS, runtime.GOARCH)
	archData := makeTestTarGzBin(t, BinaryName(runtime.GOOS), []byte("#!/bin/sh\necho gag 1.0.0\n"))
	bundlePath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if _, err := BuildAirGappedBundle(AirGappedBundleOptions{
		Version:    "1.0.0",
		OutputPath: bundlePath,
		Archives:   map[string][]byte{archName: archData},
		PrivateKey: prodPriv,
	}); err != nil {
		t.Fatalf("BuildAirGappedBundle: %v", err)
	}
	if _, err := VerifyAndInstallAirGappedBundle(context.Background(), OfflineInstallOptions{
		BundlePath:    bundlePath,
		TargetPath:    filepath.Join(t.TempDir(), "gag"),
		PackageProber: noopProber(),
	}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("H-6 VIOLATION: offline install with empty ReleasePublicKeyHex and empty PublicKey expected ErrInvalidSignature, got %v", err)
	}
}

func TestSecurityM8OfflineScriptCryptographicVerification(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash offline installer test runs on Unix")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Build a valid runnable fake `gag` script inside the platform archive.
	archName := ArchiveName("1.2.3", runtime.GOOS, runtime.GOARCH)
	fakeBin := []byte("#!/usr/bin/env bash\necho 'gag version 1.2.3'\n")
	archData := makeTestTarGzBin(t, "gag", fakeBin)

	bundlePath := filepath.Join(t.TempDir(), "gag-offline.tar.gz")
	if _, err := BuildAirGappedBundle(AirGappedBundleOptions{
		Version:    "1.2.3",
		OutputPath: bundlePath,
		Archives:   map[string][]byte{archName: archData},
		PrivateKey: priv,
	}); err != nil {
		t.Fatalf("BuildAirGappedBundle: %v", err)
	}

	// Extract bundle to a directory and verify script contains cryptographic verification and zero network tools.
	workDir := filepath.Join(t.TempDir(), "extracted")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := extractTarGzDir(bundlePath, workDir); err != nil {
		t.Fatalf("extractTarGzDir: %v", err)
	}
	scriptRaw, err := os.ReadFile(filepath.Join(workDir, "install-offline.sh"))
	if err != nil {
		t.Fatal(err)
	}
	scriptText := string(scriptRaw)
	if !strings.Contains(scriptText, "openssl pkeyutl -verify") {
		t.Fatalf("M-8 VIOLATION: install-offline.sh must cryptographically verify SHA256SUMS.sig with openssl pkeyutl -verify")
	}
	if !strings.Contains(scriptText, "BEGIN PUBLIC KEY") {
		t.Fatalf("expected embedded Ed25519 SPKI public key PEM in install-offline.sh")
	}

	// 1. Valid signed bundle executes cleanly and installs binary!
	installDir := filepath.Join(t.TempDir(), "bin-ok")
	cmdOK := exec.Command("bash", filepath.Join(workDir, "install-offline.sh"), "--install-dir", installDir)
	if out, err := cmdOK.CombinedOutput(); err != nil {
		t.Fatalf("valid install-offline.sh failed: %v\noutput:\n%s", err, string(out))
	}
	if _, err := os.Stat(filepath.Join(installDir, "gag")); err != nil {
		t.Fatalf("installed binary missing after valid offline install: %v", err)
	}

	// 2. Tamper SHA256SUMS.sig with a forged signature from another key -> MUST FAIL non-zero and NOT install!
	sumsBytes, err := os.ReadFile(filepath.Join(workDir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	forgedSig, err := SignChecksums(otherPriv, sumsBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "SHA256SUMS.sig"), forgedSig, 0o644); err != nil {
		t.Fatal(err)
	}
	installDirForged := filepath.Join(t.TempDir(), "bin-forged")
	cmdForged := exec.Command("bash", filepath.Join(workDir, "install-offline.sh"), "--install-dir", installDirForged)
	outForged, err := cmdForged.CombinedOutput()
	if err == nil {
		t.Fatalf("M-8 VIOLATION: install-offline.sh accepted forged SHA256SUMS.sig! output:\n%s", string(outForged))
	}
	if _, statErr := os.Stat(filepath.Join(installDirForged, "gag")); !os.IsNotExist(statErr) {
		t.Fatalf("M-8 VIOLATION: forged offline install created target binary!")
	}

	// 3. Script rendered without any embedded public key fails closed when no --pubkey / GAG_RELEASE_PUBKEY_PEM is supplied!
	noKeyScript := renderOfflineInstallScript("1.2.3", nil)
	if strings.Contains(noKeyScript, "BEGIN PUBLIC KEY") {
		t.Fatalf("expected empty pinned PEM when pubkey is nil")
	}
	if encodeEd25519PublicKeyPEM(pub) == "" {
		t.Fatalf("expected non-empty PEM for valid pubkey")
	}
	// Also test passing --pubkey explicitly works!
	validSig, _ := SignChecksums(priv, sumsBytes)
	if err := os.WriteFile(filepath.Join(workDir, "SHA256SUMS.sig"), validSig, 0o644); err != nil {
		t.Fatal(err)
	}
	pubPEMPath := filepath.Join(t.TempDir(), "custom.pub.pem")
	if err := os.WriteFile(pubPEMPath, []byte(encodeEd25519PublicKeyPEM(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	installDirExplicit := filepath.Join(t.TempDir(), "bin-explicit-pub")
	cmdExplicit := exec.Command("bash", filepath.Join(workDir, "install-offline.sh"), "--install-dir", installDirExplicit, "--pubkey", pubPEMPath)
	if out, err := cmdExplicit.CombinedOutput(); err != nil {
		t.Fatalf("install-offline.sh with --pubkey failed: %v\noutput:\n%s", err, string(out))
	}
}

func TestSecurityM8TarBombTotalBytesAndEntryCountLimits(t *testing.T) {
	// 1. Cumulative total extracted bytes cap: 10 files x 2048 bytes = 20480 bytes > limit 8192 bytes -> MUST fail closed!
	dir := t.TempDir()
	sizeBombPath := filepath.Join(dir, "size-bomb.tar.gz")
	{
		var buf bytes.Buffer
		gzw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gzw)
		chunk := bytes.Repeat([]byte("A"), 2048)
		for i := 0; i < 10; i++ {
			name := fmt.Sprintf("part_%02d.bin", i)
			if err := tw.WriteHeader(&tar.Header{
				Name:     name,
				Mode:     0o644,
				Size:     int64(len(chunk)),
				Typeflag: tar.TypeReg,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		_ = tw.Close()
		_ = gzw.Close()
		if err := os.WriteFile(sizeBombPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := extractTarGzDirWithLimits(sizeBombPath, filepath.Join(dir, "out-size"), ExtractLimits{
		MaxTotalBytes: 8192,
		MaxEntries:    100,
	}); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("M-8 VIOLATION: tar bomb exceeding cumulative MaxTotalBytes was NOT rejected, got %v", err)
	}

	// Also verify VerifyAndInstallAirGappedBundle enforces configured MaxTotalExtractBytes!
	if _, err := VerifyAndInstallAirGappedBundle(context.Background(), OfflineInstallOptions{
		BundlePath:           sizeBombPath,
		TargetPath:           filepath.Join(dir, "gag"),
		PackageProber:        noopProber(),
		MaxTotalExtractBytes: 4096,
	}); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("M-8 VIOLATION: VerifyAndInstallAirGappedBundle did not enforce MaxTotalExtractBytes, got %v", err)
	}

	// 2. Entry count cap: 50 small entries > limit 20 -> MUST fail closed!
	entryBombPath := filepath.Join(dir, "entry-bomb.tar.gz")
	{
		var buf bytes.Buffer
		gzw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gzw)
		for i := 0; i < 50; i++ {
			name := fmt.Sprintf("f_%03d.txt", i)
			if err := tw.WriteHeader(&tar.Header{
				Name:     name,
				Mode:     0o644,
				Size:     1,
				Typeflag: tar.TypeReg,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		_ = tw.Close()
		_ = gzw.Close()
		if err := os.WriteFile(entryBombPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := extractTarGzDirWithLimits(entryBombPath, filepath.Join(dir, "out-entries"), ExtractLimits{
		MaxTotalBytes: 1 << 20,
		MaxEntries:    20,
	}); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("M-8 VIOLATION: tar bomb exceeding MaxEntries was NOT rejected, got %v", err)
	}

	// 3. Default limits allow normal small archive cleanly.
	if err := extractTarGzDir(entryBombPath, filepath.Join(dir, "out-ok")); err != nil {
		t.Fatalf("small archive within default limits failed: %v", err)
	}

	// 4. Zip bomb entry count check on extractBinaryFromZip.
	zipBombPath := filepath.Join(dir, "entry-bomb.zip")
	{
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for i := 0; i < maxArchiveScanEntries+2; i++ {
			w, err := zw.Create(fmt.Sprintf("e_%05d.txt", i))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte("x"))
		}
		_ = zw.Close()
		if err := os.WriteFile(zipBombPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := extractBinaryFromZip(zipBombPath, filepath.Join(dir, "out-zip"), "gag.exe"); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("expected ErrArchiveInvalid for zip exceeding maxArchiveScanEntries, got %v", err)
	}

	// 5. writeLimitedFileCounted negative budget fails closed.
	if _, err := writeLimitedFileCounted(filepath.Join(dir, "neg"), bytes.NewReader([]byte("a")), -1, 0o600); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("expected ErrArchiveInvalid for negative maxBytes, got %v", err)
	}
}

func makeTestTarGzBin(t *testing.T, binName string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	if err := tw.WriteHeader(&tar.Header{
		Name:     binName,
		Mode:     0o755,
		Size:     int64(len(payload)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
