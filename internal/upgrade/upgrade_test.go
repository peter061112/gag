package upgrade

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- Synthetic & native executable builders for deterministic fast tests ---

// buildELF64Binary constructs a valid ELF64 binary. On linux/amd64 with
// elf.EM_X86_64 it emits real machine code that writes output to stdout and
// exits with exitCode via Linux syscalls (executes natively in <1ms).
func buildELF64Binary(machine elf.Machine, osabi elf.OSABI, output string, exitCode uint32) []byte {
	const (
		ehdrSize = 64
		phdrSize = 56
		baseAddr = uint64(0x400000)
		codeOff  = uint64(ehdrSize + phdrSize) // 0x78
	)

	var code []byte
	if machine == elf.EM_X86_64 {
		msg := []byte(output)
		code = make([]byte, 0, 36+len(msg))
		// mov eax, 1 (SYS_write)
		code = append(code, 0xb8, 0x01, 0x00, 0x00, 0x00)
		// mov edi, 1 (stdout)
		code = append(code, 0xbf, 0x01, 0x00, 0x00, 0x00)
		// lea rsi, [rip + 19] -> points to msg immediately after exit syscall
		code = append(code, 0x48, 0x8d, 0x35, 0x13, 0x00, 0x00, 0x00)
		// mov edx, len(msg)
		code = append(code, 0xba)
		code = binary.LittleEndian.AppendUint32(code, uint32(len(msg)))
		// syscall
		code = append(code, 0x0f, 0x05)
		// mov eax, 60 (SYS_exit)
		code = append(code, 0xb8, 0x3c, 0x00, 0x00, 0x00)
		// mov edi, exitCode
		code = append(code, 0xbf)
		code = binary.LittleEndian.AppendUint32(code, exitCode)
		// syscall
		code = append(code, 0x0f, 0x05)
		// message payload
		code = append(code, msg...)
	} else {
		code = append([]byte(output), 0x00)
	}

	totalSize := codeOff + uint64(len(code))
	buf := make([]byte, totalSize)

	// ELF64 header
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	buf[7] = byte(osabi)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[24:32], baseAddr+codeOff)
	binary.LittleEndian.PutUint64(buf[32:40], ehdrSize)
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[54:56], phdrSize)
	binary.LittleEndian.PutUint16(buf[56:58], 1)

	// Single PT_LOAD program header (PF_R | PF_X)
	ph := buf[ehdrSize : ehdrSize+phdrSize]
	binary.LittleEndian.PutUint32(ph[0:4], uint32(elf.PT_LOAD))
	binary.LittleEndian.PutUint32(ph[4:8], uint32(elf.PF_R|elf.PF_X))
	binary.LittleEndian.PutUint64(ph[8:16], 0)
	binary.LittleEndian.PutUint64(ph[16:24], baseAddr)
	binary.LittleEndian.PutUint64(ph[24:32], baseAddr)
	binary.LittleEndian.PutUint64(ph[32:40], totalSize)
	binary.LittleEndian.PutUint64(ph[40:48], totalSize)
	binary.LittleEndian.PutUint64(ph[48:56], 0x1000)

	copy(buf[codeOff:], code)
	return buf
}

func buildELF32Binary(machine elf.Machine) []byte {
	buf := make([]byte, 52)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS32)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	buf[7] = byte(elf.ELFOSABI_NONE)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(buf[40:42], 52)
	return buf
}

func buildMachOBinary(cpu macho.Cpu, is64 bool) []byte {
	if is64 {
		buf := make([]byte, 32)
		binary.LittleEndian.PutUint32(buf[0:4], macho.Magic64)
		binary.LittleEndian.PutUint32(buf[4:8], uint32(cpu))
		binary.LittleEndian.PutUint32(buf[8:12], 3)
		binary.LittleEndian.PutUint32(buf[12:16], uint32(macho.TypeExec))
		return buf
	}
	buf := make([]byte, 28)
	binary.LittleEndian.PutUint32(buf[0:4], macho.Magic32)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(cpu))
	binary.LittleEndian.PutUint32(buf[8:12], 3)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(macho.TypeExec))
	return buf
}

func buildMachOFatBinary(cpus ...macho.Cpu) []byte {
	slices := make([][]byte, len(cpus))
	for i, cpu := range cpus {
		slices[i] = buildMachOBinary(cpu, cpu == macho.CpuAmd64 || cpu == macho.CpuArm64)
	}
	headerLen := 8 + 20*len(cpus)
	offset := uint32((headerLen + 15) &^ 15)
	total := int(offset)
	for _, s := range slices {
		total += len(s)
	}
	buf := make([]byte, total)
	binary.BigEndian.PutUint32(buf[0:4], macho.MagicFat)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(cpus)))
	curOff := offset
	for i, cpu := range cpus {
		entry := buf[8+20*i : 8+20*(i+1)]
		binary.BigEndian.PutUint32(entry[0:4], uint32(cpu))
		binary.BigEndian.PutUint32(entry[4:8], 3)
		binary.BigEndian.PutUint32(entry[8:12], curOff)
		binary.BigEndian.PutUint32(entry[12:16], uint32(len(slices[i])))
		binary.BigEndian.PutUint32(entry[16:20], 4)
		copy(buf[curOff:], slices[i])
		curOff += uint32(len(slices[i]))
	}
	return buf
}

func buildPEBinary(machine uint16) []byte {
	const peOff = 0x80
	buf := make([]byte, peOff+4+20)
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], peOff)
	copy(buf[peOff:peOff+4], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[peOff+4:peOff+6], machine)
	binary.LittleEndian.PutUint16(buf[peOff+22:peOff+24], 0x0002)
	return buf
}

func buildTestBinaryForHost(version string, exitCode uint32) ([]byte, SelfTestRunner) {
	out := fmt.Sprintf("gag %s (commit=abc123def456 build_date=2026-12-25T00:00:00Z variant=full go=%s %s/%s)\n",
		NormalizeVersion(version), runtime.Version(), runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		// Real native Linux amd64 ELF binary executed directly via os/exec.
		return buildELF64Binary(elf.EM_X86_64, elf.ELFOSABI_NONE, out, exitCode), nil
	}
	// Fallback for non-linux/amd64 hosts: valid header + synthetic runner.
	var bin []byte
	switch runtime.GOOS {
	case "linux":
		bin = buildELF64Binary(elf.EM_AARCH64, elf.ELFOSABI_NONE, out, exitCode)
	case "darwin":
		if runtime.GOARCH == "arm64" {
			bin = buildMachOBinary(macho.CpuArm64, true)
		} else {
			bin = buildMachOBinary(macho.CpuAmd64, true)
		}
	default:
		bin = buildPEBinary(pe.IMAGE_FILE_MACHINE_AMD64)
	}
	runner := func(_ context.Context, _ string) (string, error) {
		if exitCode != 0 {
			return out, fmt.Errorf("exit status %d", exitCode)
		}
		return out, nil
	}
	return bin, runner
}

func generateTestKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 keypair: %v", err)
	}
	return pub, priv
}

func buildAllPlatformArchives(t *testing.T, version string, hostExitCode uint32) (map[string][]byte, []ReleaseArtifact, SelfTestRunner) {
	t.Helper()
	hostBin, hostRunner := buildTestBinaryForHost(version, hostExitCode)
	extra := map[string][]byte{
		"LICENSE":   []byte("0BSD License\n"),
		"README.md": []byte("# gag\n"),
	}

	archives := make(map[string][]byte, 5)
	artifacts := make([]ReleaseArtifact, 0, 5)
	for _, plat := range SupportedPlatforms() {
		var bin []byte
		switch {
		case plat.OS == runtime.GOOS && plat.Arch == runtime.GOARCH:
			bin = hostBin
		case plat.OS == "linux" && plat.Arch == "amd64":
			bin = buildELF64Binary(elf.EM_X86_64, elf.ELFOSABI_NONE, "gag "+NormalizeVersion(version)+"\n", 0)
		case plat.OS == "linux" && plat.Arch == "arm64":
			bin = buildELF64Binary(elf.EM_AARCH64, elf.ELFOSABI_NONE, "gag "+NormalizeVersion(version)+"\n", 0)
		case plat.OS == "darwin" && plat.Arch == "amd64":
			bin = buildMachOBinary(macho.CpuAmd64, true)
		case plat.OS == "darwin" && plat.Arch == "arm64":
			bin = buildMachOBinary(macho.CpuArm64, true)
		case plat.OS == "windows" && plat.Arch == "amd64":
			bin = buildPEBinary(pe.IMAGE_FILE_MACHINE_AMD64)
		}
		archData, err := BuildReleaseArchive(plat.OS, bin, extra)
		if err != nil {
			t.Fatalf("BuildReleaseArchive(%s): %v", plat, err)
		}
		name := ArchiveName(version, plat.OS, plat.Arch)
		archives[name] = archData
		artifacts = append(artifacts, ReleaseArtifact{
			Name:   name,
			OS:     plat.OS,
			Arch:   plat.Arch,
			SHA256: SHA256Bytes(archData),
			Size:   int64(len(archData)),
		})
	}
	return archives, artifacts, hostRunner
}

func noopProber() PackageProber {
	return PackageProberFunc(func(context.Context, string) (PackageManager, string, bool) {
		return "", "", false
	})
}

func assertNoStagingDirs(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".gag-upgrade-") ||
			strings.HasPrefix(e.Name(), ".gag-rollback-") ||
			strings.HasPrefix(e.Name(), ".gag-offline-") {
			t.Fatalf("leaked staging directory found in %s: %s", dir, e.Name())
		}
	}
}

func newTestTLSClientForServer(srv *httptest.Server) *http.Client {
	tr := srv.Client().Transport.(*http.Transport)
	return NewNetguardTLSClient(tr.TLSClientConfig, true, 5*time.Second)
}

// =============================================================================
// TC-GAG-DIST-005 (G-05): Supply-Chain Artifacts, Signed HTTPS Upgrade & Rollback
// =============================================================================

func TestSupplyChainArtifactsSignedUpgradeAndRollback(t *testing.T) {
	ctx := context.Background()
	pub, priv := generateTestKeypair(t)

	// 1. Build 5-platform deterministic release artifacts for v1.2.0 and v1.3.0-beta.1.
	archivesV12, artifactsV12, runnerV12 := buildAllPlatformArchives(t, "1.2.0", 0)
	archivesV13Beta, _, runnerV13Beta := buildAllPlatformArchives(t, "1.3.0-beta.1", 0)

	checksumMapV12 := make(map[string]string, len(archivesV12))
	for name, data := range archivesV12 {
		checksumMapV12[name] = SHA256Bytes(data)
	}
	sumsV12, err := FormatChecksums(checksumMapV12)
	if err != nil {
		t.Fatalf("FormatChecksums: %v", err)
	}
	sigV12, err := SignChecksums(priv, sumsV12)
	if err != nil {
		t.Fatalf("SignChecksums: %v", err)
	}
	if err := VerifyChecksumsSignature(pub, sumsV12, sigV12); err != nil {
		t.Fatalf("VerifyChecksumsSignature: %v", err)
	}

	checksumMapBeta := make(map[string]string, len(archivesV13Beta))
	for name, data := range archivesV13Beta {
		checksumMapBeta[name] = SHA256Bytes(data)
	}
	sumsBeta, err := FormatChecksums(checksumMapBeta)
	if err != nil {
		t.Fatalf("FormatChecksums beta: %v", err)
	}
	sigBeta, err := SignChecksums(priv, sumsBeta)
	if err != nil {
		t.Fatalf("SignChecksums beta: %v", err)
	}

	// 2. Generate & validate CycloneDX 1.5, SPDX 2.3, SLSA v1.0 JSONL, and Homebrew Formula.
	spec := ReleaseSpec{
		Name:      "gag",
		Version:   "v1.2.0",
		Commit:    "abc123def456",
		BuildDate: "2026-12-25T00:00:00Z",
		Artifacts: artifactsV12,
		Dependencies: []Dependency{
			{Name: "gopkg.in/yaml.v3", Version: "v3.0.1", License: "MIT"},
			{Name: "github.com/BurntSushi/toml", Version: "v1.6.0", License: "MIT", SHA256: SHA256Bytes([]byte("toml"))},
		},
		ChecksumsSHA: SHA256Bytes(sumsV12),
	}

	cdx1, err := GenerateCycloneDX(spec)
	if err != nil {
		t.Fatalf("GenerateCycloneDX: %v", err)
	}
	cdx2, err := GenerateCycloneDX(spec)
	if err != nil {
		t.Fatalf("GenerateCycloneDX second run: %v", err)
	}
	if !bytes.Equal(cdx1, cdx2) {
		t.Fatalf("CycloneDX output is not deterministic")
	}
	var cdxDoc map[string]any
	if err := json.Unmarshal(cdx1, &cdxDoc); err != nil {
		t.Fatalf("invalid CycloneDX JSON: %v", err)
	}
	if cdxDoc["bomFormat"] != "CycloneDX" || cdxDoc["specVersion"] != "1.5" {
		t.Fatalf("unexpected CycloneDX header: %+v", cdxDoc)
	}

	spdx1, err := GenerateSPDX(spec)
	if err != nil {
		t.Fatalf("GenerateSPDX: %v", err)
	}
	spdx2, err := GenerateSPDX(spec)
	if err != nil {
		t.Fatalf("GenerateSPDX second run: %v", err)
	}
	if !bytes.Equal(spdx1, spdx2) {
		t.Fatalf("SPDX output is not deterministic")
	}
	var spdxDoc map[string]any
	if err := json.Unmarshal(spdx1, &spdxDoc); err != nil {
		t.Fatalf("invalid SPDX JSON: %v", err)
	}
	if spdxDoc["spdxVersion"] != "SPDX-2.3" || spdxDoc["dataLicense"] != "CC0-1.0" {
		t.Fatalf("unexpected SPDX header: %+v", spdxDoc)
	}

	slsa1, err := GenerateSLSAProvenance(spec)
	if err != nil {
		t.Fatalf("GenerateSLSAProvenance: %v", err)
	}
	slsa2, err := GenerateSLSAProvenance(spec)
	if err != nil {
		t.Fatalf("GenerateSLSAProvenance second run: %v", err)
	}
	if !bytes.Equal(slsa1, slsa2) {
		t.Fatalf("SLSA provenance output is not deterministic")
	}
	if bytes.Count(slsa1, []byte("\n")) != 1 {
		t.Fatalf("SLSA JSONL must be a single line terminated by newline, got %d newlines", bytes.Count(slsa1, []byte("\n")))
	}
	var slsaStmt map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(slsa1), &slsaStmt); err != nil {
		t.Fatalf("invalid SLSA JSONL: %v", err)
	}
	if slsaStmt["_type"] != "https://in-toto.io/Statement/v1" || slsaStmt["predicateType"] != "https://slsa.dev/provenance/v1" {
		t.Fatalf("unexpected SLSA statement envelope: %+v", slsaStmt)
	}
	subjects, _ := slsaStmt["subject"].([]any)
	if len(subjects) != 5 {
		t.Fatalf("expected 5 platform subjects in SLSA provenance, got %d", len(subjects))
	}

	formula, err := GenerateHomebrewFormula(spec)
	if err != nil {
		t.Fatalf("GenerateHomebrewFormula: %v", err)
	}
	for _, want := range []string{
		"class Gag < Formula",
		`version "1.2.0"`,
		`license "0BSD"`,
		"on_macos do",
		"on_linux do",
		"on_arm do",
		"on_intel do",
		"https://github.com/peter061112/gag/releases/download/v1.2.0/gag_1.2.0_darwin_arm64.tar.gz",
		"https://github.com/peter061112/gag/releases/download/v1.2.0/gag_1.2.0_linux_amd64.tar.gz",
		`bin.install "gag"`,
		`shell_output("#{bin}/gag --version")`,
	} {
		if !strings.Contains(formula, want) {
			t.Fatalf("Homebrew formula missing %q:\n%s", want, formula)
		}
	}

	// 3. Spin up local HTTPS release server serving stable & beta channels.
	mux := http.NewServeMux()
	mux.HandleFunc("/channels/stable.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ChannelManifest{
			Version: "1.2.0",
			Channel: ChannelStable,
		})
	})
	mux.HandleFunc("/channels/beta.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ChannelManifest{
			Version:    "1.3.0-beta.1",
			Channel:    ChannelBeta,
			Prerelease: true,
		})
	})
	mux.HandleFunc("/v1.2.0/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(sumsV12)
	})
	mux.HandleFunc("/v1.2.0/SHA256SUMS.sig", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(sigV12)
	})
	for name, data := range archivesV12 {
		n, d := name, data
		mux.HandleFunc("/v1.2.0/"+n, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(d)
		})
	}
	mux.HandleFunc("/v1.3.0-beta.1/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(sumsBeta)
	})
	mux.HandleFunc("/v1.3.0-beta.1/SHA256SUMS.sig", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(sigBeta)
	})
	for name, data := range archivesV13Beta {
		n, d := name, data
		mux.HandleFunc("/v1.3.0-beta.1/"+n, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(d)
		})
	}

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	tlsClient := newTestTLSClientForServer(srv)

	// Install initial v1.0.0 binary into an isolated directory.
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, BinaryName(runtime.GOOS))
	v100Bin, _ := buildTestBinaryForHost("1.0.0", 0)
	if err := os.WriteFile(binPath, v100Bin, 0o755); err != nil {
		t.Fatalf("write initial binary: %v", err)
	}
	origSHA, err := SHA256File(binPath)
	if err != nil {
		t.Fatalf("hash initial binary: %v", err)
	}

	// 4. Run `--check` on stable channel (read-only).
	chkUpgrader, err := New(Options{
		BinaryPath:     binPath,
		CurrentVersion: "1.0.0",
		CheckOnly:      true,
		Channel:        ChannelStable,
		BaseURL:        srv.URL,
		PublicKey:      pub,
		HTTPClient:     tlsClient,
		PackageProber:  noopProber(),
	})
	if err != nil {
		t.Fatalf("New(check): %v", err)
	}
	runRes, err := chkUpgrader.Run(ctx)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if runRes.Mode != "check" || runRes.Check == nil {
		t.Fatalf("expected check result, got %+v", runRes)
	}
	if !runRes.Check.UpdateAvailable || runRes.Check.LatestVersion != "1.2.0" {
		t.Fatalf("unexpected check result: %+v", runRes.Check)
	}
	if curSHA, _ := SHA256File(binPath); curSHA != origSHA {
		t.Fatalf("--check modified binary on disk")
	}

	// 5. Run full signed HTTPS upgrade on stable channel (`v1.0.0` -> `v1.2.0`).
	up, err := New(Options{
		BinaryPath:     binPath,
		CurrentVersion: "1.0.0",
		Channel:        ChannelStable,
		BaseURL:        srv.URL,
		PublicKey:      pub,
		HTTPClient:     tlsClient,
		PackageProber:  noopProber(),
		SelfTestRunner: runnerV12,
	})
	if err != nil {
		t.Fatalf("New(upgrade): %v", err)
	}
	upgRun, err := up.Run(ctx)
	if err != nil {
		t.Fatalf("Upgrade failed: %v", err)
	}
	if upgRun.Mode != "upgrade" || upgRun.Upgrade == nil {
		t.Fatalf("expected upgrade result, got %+v", upgRun)
	}
	upg := upgRun.Upgrade
	if upg.TargetVersion != "1.2.0" || upg.PreviousSHA256 != origSHA || upg.NewSHA256 == origSHA {
		t.Fatalf("unexpected upgrade hashes/version: %+v", upg)
	}
	prevSHA, err := SHA256File(PrevBinaryPath(binPath))
	if err != nil {
		t.Fatalf("missing .gag.prev backup: %v", err)
	}
	if prevSHA != origSHA {
		t.Fatalf(".gag.prev SHA mismatch: want %s, got %s", origSHA, prevSHA)
	}
	if activeSHA, _ := SHA256File(binPath); activeSHA != upg.NewSHA256 {
		t.Fatalf("active binary SHA mismatch: want %s, got %s", upg.NewSHA256, activeSHA)
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		out, execErr := exec.CommandContext(ctx, binPath, "--version").CombinedOutput()
		if execErr != nil || !strings.Contains(string(out), "1.2.0") {
			t.Fatalf("upgraded binary --version failed: err=%v out=%q", execErr, string(out))
		}
	}
	assertNoStagingDirs(t, binDir)

	// 6. Run one-click rollback (`v1.2.0` -> `v1.0.0`).
	rbUpgrader, err := New(Options{
		BinaryPath:    binPath,
		Rollback:      true,
		PackageProber: noopProber(),
	})
	if err != nil {
		t.Fatalf("New(rollback): %v", err)
	}
	rbRun, err := rbUpgrader.Run(ctx)
	if err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if rbRun.Mode != "rollback" || rbRun.Rollback == nil {
		t.Fatalf("expected rollback result, got %+v", rbRun)
	}
	if rbRun.Rollback.RestoredVersion != "1.0.0" || rbRun.Rollback.RestoredSHA256 != origSHA {
		t.Fatalf("unexpected rollback result: %+v", rbRun.Rollback)
	}
	restoredSHA, _ := SHA256File(binPath)
	if restoredSHA != origSHA {
		t.Fatalf("active binary after rollback does not match original SHA: want %s, got %s", origSHA, restoredSHA)
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		out, execErr := exec.CommandContext(ctx, binPath, "--version").CombinedOutput()
		if execErr != nil || !strings.Contains(string(out), "1.0.0") {
			t.Fatalf("rolled-back binary --version failed: err=%v out=%q", execErr, string(out))
		}
	}
	assertNoStagingDirs(t, binDir)

	// 7. Upgrade with explicit `--channel beta` AND explicit `--version v1.2.0`.
	betaUp, err := New(Options{
		BinaryPath:     binPath,
		CurrentVersion: "1.0.0",
		Channel:        ChannelBeta,
		BaseURL:        srv.URL,
		PublicKey:      pub,
		HTTPClient:     tlsClient,
		PackageProber:  noopProber(),
		SelfTestRunner: runnerV13Beta,
	})
	if err != nil {
		t.Fatalf("New(beta): %v", err)
	}
	betaRes, err := betaUp.Upgrade(ctx)
	if err != nil {
		t.Fatalf("beta upgrade failed: %v", err)
	}
	if betaRes.TargetVersion != "1.3.0-beta.1" {
		t.Fatalf("expected beta version 1.3.0-beta.1, got %q", betaRes.TargetVersion)
	}

	pinnedUp, err := New(Options{
		BinaryPath:     binPath,
		CurrentVersion: "1.3.0-beta.1",
		Version:        "v1.2.0",
		BaseURL:        srv.URL,
		PublicKey:      pub,
		HTTPClient:     tlsClient,
		PackageProber:  noopProber(),
		SelfTestRunner: runnerV12,
	})
	if err != nil {
		t.Fatalf("New(pinned): %v", err)
	}
	pinnedRes, err := pinnedUp.Upgrade(ctx)
	if err != nil {
		t.Fatalf("pinned version upgrade failed: %v", err)
	}
	if pinnedRes.TargetVersion != "1.2.0" {
		t.Fatalf("expected pinned version 1.2.0, got %q", pinnedRes.TargetVersion)
	}
	assertNoStagingDirs(t, binDir)
}

// =============================================================================
// TC-GAG-DIST-006 (G-06): Reject All 5 Malicious/Corrupted Attacks
// =============================================================================

func TestUpgradeRejectsHttpBadSigChecksumArchAndFailedSelfTest(t *testing.T) {
	ctx := context.Background()
	pub, priv := generateTestKeypair(t)
	_, wrongPriv := generateTestKeypair(t)

	setupInitialBinary := func(t *testing.T) (string, string, string) {
		t.Helper()
		dir := t.TempDir()
		binPath := filepath.Join(dir, BinaryName(runtime.GOOS))
		v100, _ := buildTestBinaryForHost("1.0.0", 0)
		if err := os.WriteFile(binPath, v100, 0o755); err != nil {
			t.Fatalf("write initial bin: %v", err)
		}
		sha, err := SHA256File(binPath)
		if err != nil {
			t.Fatalf("hash initial bin: %v", err)
		}
		return dir, binPath, sha
	}

	assertUnchangedAndClean := func(t *testing.T, dir, binPath, origSHA string) {
		t.Helper()
		afterSHA, err := SHA256File(binPath)
		if err != nil {
			t.Fatalf("read original binary after rejected attack: %v", err)
		}
		if afterSHA != origSHA {
			t.Fatalf("original binary was mutated! want %s, got %s", origSHA, afterSHA)
		}
		if _, err := os.Stat(PrevBinaryPath(binPath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".gag.prev should not exist after rejected attack, stat err=%v", err)
		}
		assertNoStagingDirs(t, dir)
	}

	// Attack 1a: Plaintext http:// base URL
	t.Run("attack_1a_plaintext_http_base_url", func(t *testing.T) {
		dir, binPath, origSHA := setupInitialBinary(t)
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("should never be reached"))
		}))
		defer httpSrv.Close()

		u, err := New(Options{
			BinaryPath:    binPath,
			Version:       "1.2.0",
			BaseURL:       httpSrv.URL, // http://...
			PublicKey:     pub,
			HTTPClient:    httpSrv.Client(),
			PackageProber: noopProber(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		if !errors.Is(err, ErrInsecureTransport) {
			t.Fatalf("expected ErrInsecureTransport, got %v", err)
		}
		assertUnchangedAndClean(t, dir, binPath, origSHA)
	})

	// Attack 1b: HTTPS -> HTTP downgrade redirect
	t.Run("attack_1b_https_to_http_redirect_downgrade", func(t *testing.T) {
		dir, binPath, origSHA := setupInitialBinary(t)
		httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("downgraded"))
		}))
		defer httpTarget.Close()

		httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpTarget.URL+r.URL.Path, http.StatusFound)
		}))
		defer httpsSrv.Close()

		u, err := New(Options{
			BinaryPath:    binPath,
			Version:       "1.2.0",
			BaseURL:       httpsSrv.URL,
			PublicKey:     pub,
			HTTPClient:    newTestTLSClientForServer(httpsSrv),
			PackageProber: noopProber(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		if !errors.Is(err, ErrInsecureTransport) {
			t.Fatalf("expected ErrInsecureTransport on redirect downgrade, got %v", err)
		}
		assertUnchangedAndClean(t, dir, binPath, origSHA)
	})

	// Attack 2: Tampered SHA256SUMS.sig
	t.Run("attack_2_tampered_signature", func(t *testing.T) {
		dir, binPath, origSHA := setupInitialBinary(t)
		archives, _, _ := buildAllPlatformArchives(t, "1.2.0", 0)
		archName := ArchiveName("1.2.0", runtime.GOOS, runtime.GOARCH)
		sums, _ := FormatChecksums(map[string]string{archName: SHA256Bytes(archives[archName])})
		badSig, _ := SignChecksums(wrongPriv, sums)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1.2.0/SHA256SUMS":
				_, _ = w.Write(sums)
			case "/v1.2.0/SHA256SUMS.sig":
				_, _ = w.Write(badSig)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		u, err := New(Options{
			BinaryPath:    binPath,
			Version:       "1.2.0",
			BaseURL:       srv.URL,
			PublicKey:     pub,
			HTTPClient:    newTestTLSClientForServer(srv),
			PackageProber: noopProber(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature, got %v", err)
		}
		assertUnchangedAndClean(t, dir, binPath, origSHA)
	})

	// Attack 3: Archive SHA-256 checksum mismatch
	t.Run("attack_3_checksum_mismatch", func(t *testing.T) {
		dir, binPath, origSHA := setupInitialBinary(t)
		archives, _, _ := buildAllPlatformArchives(t, "1.2.0", 0)
		archName := ArchiveName("1.2.0", runtime.GOOS, runtime.GOARCH)
		sums, _ := FormatChecksums(map[string]string{archName: SHA256Bytes(archives[archName])})
		sig, _ := SignChecksums(priv, sums)
		corruptedArchive := append([]byte(nil), archives[archName]...)
		corruptedArchive[len(corruptedArchive)-1] ^= 0xff

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1.2.0/SHA256SUMS":
				_, _ = w.Write(sums)
			case "/v1.2.0/SHA256SUMS.sig":
				_, _ = w.Write(sig)
			case "/v1.2.0/" + archName:
				_, _ = w.Write(corruptedArchive)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		u, err := New(Options{
			BinaryPath:    binPath,
			Version:       "1.2.0",
			BaseURL:       srv.URL,
			PublicKey:     pub,
			HTTPClient:    newTestTLSClientForServer(srv),
			PackageProber: noopProber(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		if !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("expected ErrChecksumMismatch, got %v", err)
		}
		assertUnchangedAndClean(t, dir, binPath, origSHA)
	})

	// Attack 4a: Wrong CPU arch ELF (arm64 ELF delivered to amd64 target)
	t.Run("attack_4a_wrong_cpu_arch_elf", func(t *testing.T) {
		dir, binPath, origSHA := setupInitialBinary(t)
		wrongArch := elf.EM_AARCH64
		if runtime.GOARCH == "arm64" {
			wrongArch = elf.EM_X86_64
		}
		wrongBin := buildELF64Binary(wrongArch, elf.ELFOSABI_NONE, "gag 1.2.0\n", 0)
		badArchive, err := BuildReleaseArchive(runtime.GOOS, wrongBin, nil)
		if err != nil {
			t.Fatalf("BuildReleaseArchive: %v", err)
		}
		archName := ArchiveName("1.2.0", runtime.GOOS, runtime.GOARCH)
		sums, _ := FormatChecksums(map[string]string{archName: SHA256Bytes(badArchive)})
		sig, _ := SignChecksums(priv, sums)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1.2.0/SHA256SUMS":
				_, _ = w.Write(sums)
			case "/v1.2.0/SHA256SUMS.sig":
				_, _ = w.Write(sig)
			case "/v1.2.0/" + archName:
				_, _ = w.Write(badArchive)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		u, err := New(Options{
			BinaryPath:    binPath,
			Version:       "1.2.0",
			BaseURL:       srv.URL,
			PublicKey:     pub,
			HTTPClient:    newTestTLSClientForServer(srv),
			PackageProber: noopProber(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		if !errors.Is(err, ErrArchMismatch) {
			t.Fatalf("expected ErrArchMismatch for wrong-arch ELF, got %v", err)
		}
		assertUnchangedAndClean(t, dir, binPath, origSHA)
	})

	// Attack 4b: Wrong OS Mach-O binary delivered to Linux target
	t.Run("attack_4b_wrong_os_macho", func(t *testing.T) {
		dir, binPath, origSHA := setupInitialBinary(t)
		wrongBin := buildMachOBinary(macho.CpuArm64, true)
		if runtime.GOOS == "darwin" {
			wrongBin = buildELF64Binary(elf.EM_X86_64, elf.ELFOSABI_NONE, "gag 1.2.0\n", 0)
		}
		badArchive, err := BuildReleaseArchive(runtime.GOOS, wrongBin, nil)
		if err != nil {
			t.Fatalf("BuildReleaseArchive: %v", err)
		}
		archName := ArchiveName("1.2.0", runtime.GOOS, runtime.GOARCH)
		sums, _ := FormatChecksums(map[string]string{archName: SHA256Bytes(badArchive)})
		sig, _ := SignChecksums(priv, sums)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1.2.0/SHA256SUMS":
				_, _ = w.Write(sums)
			case "/v1.2.0/SHA256SUMS.sig":
				_, _ = w.Write(sig)
			case "/v1.2.0/" + archName:
				_, _ = w.Write(badArchive)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		u, err := New(Options{
			BinaryPath:    binPath,
			Version:       "1.2.0",
			BaseURL:       srv.URL,
			PublicKey:     pub,
			HTTPClient:    newTestTLSClientForServer(srv),
			PackageProber: noopProber(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		if !errors.Is(err, ErrArchMismatch) {
			t.Fatalf("expected ErrArchMismatch for wrong-OS binary, got %v", err)
		}
		assertUnchangedAndClean(t, dir, binPath, origSHA)
	})

	// Attack 5a: Valid arch binary whose `--version` exits non-zero
	t.Run("attack_5a_failing_version_selftest_exit_nonzero", func(t *testing.T) {
		dir, binPath, origSHA := setupInitialBinary(t)
		archives, _, runner := buildAllPlatformArchives(t, "1.2.0", 1)
		archName := ArchiveName("1.2.0", runtime.GOOS, runtime.GOARCH)
		sums, _ := FormatChecksums(map[string]string{archName: SHA256Bytes(archives[archName])})
		sig, _ := SignChecksums(priv, sums)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1.2.0/SHA256SUMS":
				_, _ = w.Write(sums)
			case "/v1.2.0/SHA256SUMS.sig":
				_, _ = w.Write(sig)
			case "/v1.2.0/" + archName:
				_, _ = w.Write(archives[archName])
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		u, err := New(Options{
			BinaryPath:     binPath,
			Version:        "1.2.0",
			BaseURL:        srv.URL,
			PublicKey:      pub,
			HTTPClient:     newTestTLSClientForServer(srv),
			PackageProber:  noopProber(),
			SelfTestRunner: runner,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		if !errors.Is(err, ErrSelfTestFailed) {
			t.Fatalf("expected ErrSelfTestFailed, got %v", err)
		}
		assertUnchangedAndClean(t, dir, binPath, origSHA)
	})

	// Attack 5b: Valid arch binary exits 0 but prints wrong version
	t.Run("attack_5b_version_mismatch_selftest", func(t *testing.T) {
		dir, binPath, origSHA := setupInitialBinary(t)
		wrongVerBin, runner := buildTestBinaryForHost("9.9.9", 0)
		archData, err := BuildReleaseArchive(runtime.GOOS, wrongVerBin, nil)
		if err != nil {
			t.Fatalf("BuildReleaseArchive: %v", err)
		}
		archName := ArchiveName("1.2.0", runtime.GOOS, runtime.GOARCH)
		sums, _ := FormatChecksums(map[string]string{archName: SHA256Bytes(archData)})
		sig, _ := SignChecksums(priv, sums)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1.2.0/SHA256SUMS":
				_, _ = w.Write(sums)
			case "/v1.2.0/SHA256SUMS.sig":
				_, _ = w.Write(sig)
			case "/v1.2.0/" + archName:
				_, _ = w.Write(archData)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		u, err := New(Options{
			BinaryPath:     binPath,
			Version:        "1.2.0",
			BaseURL:        srv.URL,
			PublicKey:      pub,
			HTTPClient:     newTestTLSClientForServer(srv),
			PackageProber:  noopProber(),
			SelfTestRunner: runner,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		if !errors.Is(err, ErrSelfTestFailed) {
			t.Fatalf("expected ErrSelfTestFailed on version mismatch, got %v", err)
		}
		assertUnchangedAndClean(t, dir, binPath, origSHA)
	})
}

// =============================================================================
// TC-GAG-DIST-007 (G-07): Package-Manager Guard (Homebrew / dpkg / rpm -> Exit 2)
// =============================================================================

func TestUpgradePackageManagerGuard(t *testing.T) {
	ctx := context.Background()

	t.Run("homebrew_cellar_path", func(t *testing.T) {
		cellarDir := filepath.Join(t.TempDir(), "Cellar", "gag", "1.0.0", "bin")
		if err := os.MkdirAll(cellarDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		binPath := filepath.Join(cellarDir, "gag")
		if err := os.WriteFile(binPath, []byte("homebrew-binary"), 0o755); err != nil {
			t.Fatalf("write: %v", err)
		}
		origSHA, _ := SHA256File(binPath)

		u, err := New(Options{
			BinaryPath:    binPath,
			Version:       "1.2.0",
			BaseURL:       "https://example.com/releases",
			PackageProber: noopProber(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		var mErr *ManagedPathError
		if !errors.As(err, &mErr) {
			t.Fatalf("expected *ManagedPathError, got %v", err)
		}
		if !errors.Is(err, ErrManagedPath) || mErr.ExitCode != 2 || ExitCodeForError(err) != 2 {
			t.Fatalf("expected ExitCode 2, got %+v", mErr)
		}
		if mErr.Manager != PackageManagerHomebrew || mErr.UpgradeCommand != "brew upgrade gag" {
			t.Fatalf("unexpected manager/cmd: %+v", mErr)
		}
		if !strings.Contains(mErr.Error(), "brew upgrade gag") {
			t.Fatalf("error message missing brew command: %s", mErr.Error())
		}
		if afterSHA, _ := SHA256File(binPath); afterSHA != origSHA {
			t.Fatalf("managed binary was modified")
		}
	})

	t.Run("homebrew_symlink_into_cellar_and_prefix_paths", func(t *testing.T) {
		root := t.TempDir()
		cellarBin := filepath.Join(root, "Cellar", "gag", "1.0.0", "bin", "gag")
		if err := os.MkdirAll(filepath.Dir(cellarBin), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(cellarBin, []byte("brew"), 0o755); err != nil {
			t.Fatalf("write: %v", err)
		}
		linkPath := filepath.Join(root, "bin", "gag")
		if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
			t.Fatalf("mkdir link dir: %v", err)
		}
		if err := os.Symlink(cellarBin, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}

		for _, candidate := range []string{
			linkPath,
			"/opt/homebrew/bin/gag",
			filepath.Join(root, "opt", "homebrew", "bin", "gag"),
			filepath.Join(root, "Caskroom", "gag", "1.0.0", "gag"),
			filepath.Join(root, "home", "linuxbrew", ".linuxbrew", "bin", "gag"),
		} {
			err := CheckManagedPath(ctx, candidate, noopProber())
			var mErr *ManagedPathError
			if !errors.As(err, &mErr) || mErr.ExitCode != 2 || mErr.UpgradeCommand != "brew upgrade gag" {
				t.Fatalf("candidate %s: expected homebrew ManagedPathError exit 2, got %v", candidate, err)
			}
		}
	})

	t.Run("dpkg_managed_via_system_prober", func(t *testing.T) {
		binPath := filepath.Join(t.TempDir(), "gag")
		if err := os.WriteFile(binPath, []byte("dpkg-bin"), 0o755); err != nil {
			t.Fatalf("write: %v", err)
		}

		prober := &SystemPackageProber{
			Timeout: time.Second,
			LookPath: func(file string) (string, error) {
				if file == "dpkg" {
					return "/usr/bin/dpkg", nil
				}
				return "", exec.ErrNotFound
			},
			RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "dpkg" && len(args) == 2 && args[0] == "-S" {
					return []byte("gag: " + args[1] + "\n"), nil
				}
				return nil, errors.New("not found")
			},
		}

		u, err := New(Options{
			BinaryPath:    binPath,
			Version:       "1.2.0",
			BaseURL:       "https://example.com/releases",
			PackageProber: prober,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		var mErr *ManagedPathError
		if !errors.As(err, &mErr) {
			t.Fatalf("expected *ManagedPathError for dpkg, got %v", err)
		}
		if mErr.ExitCode != 2 || mErr.Manager != PackageManagerDPKG || mErr.UpgradeCommand != "apt upgrade gag" {
			t.Fatalf("unexpected dpkg ManagedPathError: %+v", mErr)
		}

		// Rollback must also refuse managed binary.
		rb, _ := New(Options{BinaryPath: binPath, Rollback: true, PackageProber: prober})
		_, rbErr := rb.Rollback(ctx)
		if !errors.Is(rbErr, ErrManagedPath) || ExitCodeForError(rbErr) != 2 {
			t.Fatalf("expected rollback to reject dpkg-managed binary with exit 2, got %v", rbErr)
		}
	})

	t.Run("rpm_managed_via_system_prober", func(t *testing.T) {
		binPath := filepath.Join(t.TempDir(), "gag")
		if err := os.WriteFile(binPath, []byte("rpm-bin"), 0o755); err != nil {
			t.Fatalf("write: %v", err)
		}

		prober := &SystemPackageProber{
			Timeout: time.Second,
			LookPath: func(file string) (string, error) {
				if file == "rpm" {
					return "/usr/bin/rpm", nil
				}
				return "", exec.ErrNotFound
			},
			RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "rpm" && len(args) == 2 && args[0] == "-qf" {
					return []byte("gag-1.0.0-1.x86_64\n"), nil
				}
				return nil, errors.New("not owned")
			},
		}

		u, err := New(Options{
			BinaryPath:    binPath,
			Version:       "1.2.0",
			BaseURL:       "https://example.com/releases",
			PackageProber: prober,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = u.Upgrade(ctx)
		var mErr *ManagedPathError
		if !errors.As(err, &mErr) {
			t.Fatalf("expected *ManagedPathError for rpm, got %v", err)
		}
		if mErr.ExitCode != 2 || mErr.Manager != PackageManagerRPM || mErr.UpgradeCommand != "dnf upgrade gag" {
			t.Fatalf("unexpected rpm ManagedPathError: %+v", mErr)
		}
	})

	t.Run("check_reports_managed_hint", func(t *testing.T) {
		pub, priv := generateTestKeypair(t)
		archives, _, _ := buildAllPlatformArchives(t, "1.2.0", 0)
		archName := ArchiveName("1.2.0", runtime.GOOS, runtime.GOARCH)
		sums, _ := FormatChecksums(map[string]string{archName: SHA256Bytes(archives[archName])})
		sig, _ := SignChecksums(priv, sums)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1.2.0/SHA256SUMS":
				_, _ = w.Write(sums)
			case "/v1.2.0/SHA256SUMS.sig":
				_, _ = w.Write(sig)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		u, err := New(Options{
			BinaryPath:     "/opt/homebrew/bin/gag",
			CurrentVersion: "1.0.0",
			CheckOnly:      true,
			Version:        "1.2.0",
			BaseURL:        srv.URL,
			PublicKey:      pub,
			HTTPClient:     newTestTLSClientForServer(srv),
			PackageProber:  noopProber(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := u.Check(ctx)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if res.ManagedBy != "homebrew" || res.UpgradeHint != "brew upgrade gag" {
			t.Fatalf("expected managed hint in CheckResult, got %+v", res)
		}
	})
}

// =============================================================================
// TC-GAG-DIST-008 (G-08): Air-Gapped Offline Bundle Build + Zero-Network Install
// =============================================================================

func TestAirGappedBundleOfflineVerifyAndInstall(t *testing.T) {
	ctx := context.Background()
	pub, priv := generateTestKeypair(t)
	_, wrongPriv := generateTestKeypair(t)

	// Build v1.0.0 and v2.0.0 air-gapped bundles (deterministic).
	archivesV1, artifactsV1, runnerV1 := buildAllPlatformArchives(t, "1.0.0", 0)
	archivesV2, _, runnerV2 := buildAllPlatformArchives(t, "2.0.0", 0)

	cdxBytes, err := GenerateCycloneDX(ReleaseSpec{Version: "1.0.0", Artifacts: artifactsV1})
	if err != nil {
		t.Fatalf("GenerateCycloneDX: %v", err)
	}
	slsaBytes, err := GenerateSLSAProvenance(ReleaseSpec{Version: "1.0.0", Artifacts: artifactsV1})
	if err != nil {
		t.Fatalf("GenerateSLSAProvenance: %v", err)
	}

	outDir := t.TempDir()
	bundleV1A := filepath.Join(outDir, "gag_1.0.0_airgapped_a.tar.gz")
	bundleV1B := filepath.Join(outDir, "gag_1.0.0_airgapped_b.tar.gz")

	res1A, err := BuildAirGappedBundle(AirGappedBundleOptions{
		Version:    "1.0.0",
		OutputPath: bundleV1A,
		Archives:   archivesV1,
		PrivateKey: priv,
		ExtraFiles: map[string][]byte{
			"gag_1.0.0.cdx.json":     cdxBytes,
			"gag_1.0.0.intoto.jsonl": slsaBytes,
		},
	})
	if err != nil {
		t.Fatalf("BuildAirGappedBundle v1A: %v", err)
	}
	res1B, err := BuildAirGappedBundle(AirGappedBundleOptions{
		Version:    "1.0.0",
		OutputPath: bundleV1B,
		Archives:   archivesV1,
		PrivateKey: priv,
		ExtraFiles: map[string][]byte{
			"gag_1.0.0.cdx.json":     cdxBytes,
			"gag_1.0.0.intoto.jsonl": slsaBytes,
		},
	})
	if err != nil {
		t.Fatalf("BuildAirGappedBundle v1B: %v", err)
	}
	if res1A.BundleSHA256 != res1B.BundleSHA256 {
		t.Fatalf("air-gapped bundle is not deterministic: %s != %s", res1A.BundleSHA256, res1B.BundleSHA256)
	}

	// Verify bundle contains install-offline.sh with zero network tools.
	scriptBytes := readTarGzEntry(t, bundleV1A, "install-offline.sh")
	script := string(scriptBytes)
	for _, forbidden := range []string{"curl", "wget", "http://", "https://"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("offline installer script must not reference %q", forbidden)
		}
	}
	for _, required := range []string{"SHA256SUMS", "SHA256SUMS.sig", "--version"} {
		if !strings.Contains(script, required) {
			t.Fatalf("offline installer script missing %q", required)
		}
	}

	// 1. Fresh zero-network offline install (v1.0.0).
	installDir := filepath.Join(t.TempDir(), "bin")
	targetBin := filepath.Join(installDir, BinaryName(runtime.GOOS))

	inst1, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
		BundlePath:     bundleV1A,
		TargetPath:     targetBin,
		PublicKey:      pub,
		PackageProber:  noopProber(),
		SelfTestRunner: runnerV1,
	})
	if err != nil {
		t.Fatalf("VerifyAndInstallAirGappedBundle fresh install failed: %v", err)
	}
	if !inst1.Offline || inst1.TargetVersion != "1.0.0" || inst1.PrevBinaryPath != "" {
		t.Fatalf("unexpected fresh offline install result: %+v", inst1)
	}
	v1SHA, err := SHA256File(targetBin)
	if err != nil || v1SHA != inst1.NewSHA256 {
		t.Fatalf("installed v1 binary hash mismatch: err=%v sha=%s", err, v1SHA)
	}
	assertNoStagingDirs(t, installDir)

	// 2. Zero-network offline upgrade (v1.0.0 -> v2.0.0) using ArchivePaths input.
	archDir := t.TempDir()
	var archPaths []string
	for name, data := range archivesV2 {
		p := filepath.Join(archDir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatalf("write archive: %v", err)
		}
		archPaths = append(archPaths, p)
	}
	bundleV2 := filepath.Join(outDir, "gag_2.0.0_airgapped.tar.gz")
	if _, err := BuildAirGappedBundle(AirGappedBundleOptions{
		Version:      "2.0.0",
		OutputPath:   bundleV2,
		ArchivePaths: archPaths,
		PrivateKey:   priv,
	}); err != nil {
		t.Fatalf("BuildAirGappedBundle v2: %v", err)
	}

	inst2, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
		BundlePath:     bundleV2,
		TargetPath:     targetBin,
		Version:        "2.0.0",
		PublicKey:      pub,
		PackageProber:  noopProber(),
		SelfTestRunner: runnerV2,
	})
	if err != nil {
		t.Fatalf("offline upgrade v1 -> v2 failed: %v", err)
	}
	if inst2.TargetVersion != "2.0.0" || inst2.PreviousSHA256 != v1SHA || inst2.PrevBinaryPath != PrevBinaryPath(targetBin) {
		t.Fatalf("unexpected offline upgrade result: %+v", inst2)
	}
	assertNoStagingDirs(t, installDir)

	// 3. Rollback after offline upgrade restores v1.0.0 cleanly.
	rb, err := New(Options{BinaryPath: targetBin, Rollback: true, PackageProber: noopProber(), SelfTestRunner: runnerV1})
	if err != nil {
		t.Fatalf("New(rollback): %v", err)
	}
	rbRes, err := rb.Rollback(ctx)
	if err != nil {
		t.Fatalf("Rollback after offline upgrade failed: %v", err)
	}
	if rbRes.RestoredVersion != "1.0.0" || rbRes.RestoredSHA256 != v1SHA {
		t.Fatalf("unexpected rollback result: %+v", rbRes)
	}

	// 4. Tampered signature in offline bundle is rejected with zero disk mutation.
	badSigBundle := filepath.Join(outDir, "bad_sig_bundle.tar.gz")
	if _, err := BuildAirGappedBundle(AirGappedBundleOptions{
		Version:    "2.0.0",
		OutputPath: badSigBundle,
		Archives:   archivesV2,
		PrivateKey: wrongPriv,
	}); err != nil {
		t.Fatalf("BuildAirGappedBundle bad sig: %v", err)
	}
	_, err = VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
		BundlePath:    badSigBundle,
		TargetPath:    targetBin,
		PublicKey:     pub,
		PackageProber: noopProber(),
	})
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered offline bundle, got %v", err)
	}
	if curSHA, _ := SHA256File(targetBin); curSHA != v1SHA {
		t.Fatalf("binary mutated after rejected offline bundle")
	}
	assertNoStagingDirs(t, installDir)

	// 5. Offline bundle also enforces Gate 1 (managed path guard).
	_, err = VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
		BundlePath:    bundleV2,
		TargetPath:    "/opt/homebrew/bin/gag",
		PublicKey:     pub,
		PackageProber: noopProber(),
	})
	if !errors.Is(err, ErrManagedPath) || ExitCodeForError(err) != 2 {
		t.Fatalf("expected ManagedPathError exit 2 for offline install into Homebrew, got %v", err)
	}
}

// =============================================================================
// Additional Comprehensive Unit Tests (Binary Formats, Archives, SemVer, Flags,
// Transport, Signatures, Rollback Edge Cases, Concurrency/-race)
// =============================================================================

func TestVerifyBinaryArchAllFormats(t *testing.T) {
	dir := t.TempDir()
	writeBin := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o755); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	elfAmd64 := writeBin("elf_amd64", buildELF64Binary(elf.EM_X86_64, elf.ELFOSABI_LINUX, "ok", 0))
	elfArm64 := writeBin("elf_arm64", buildELF64Binary(elf.EM_AARCH64, elf.ELFOSABI_NONE, "ok", 0))
	elf386 := writeBin("elf_386", buildELF32Binary(elf.EM_386))
	elfArm := writeBin("elf_arm", buildELF32Binary(elf.EM_ARM))
	elfRiscv64 := writeBin("elf_riscv64", buildELF64Binary(elf.EM_RISCV, elf.ELFOSABI_NONE, "ok", 0))
	elfFreeBSD := writeBin("elf_freebsd", buildELF64Binary(elf.EM_X86_64, elf.ELFOSABI_FREEBSD, "ok", 0))
	machoAmd64 := writeBin("macho_amd64", buildMachOBinary(macho.CpuAmd64, true))
	machoArm64 := writeBin("macho_arm64", buildMachOBinary(macho.CpuArm64, true))
	macho386 := writeBin("macho_386", buildMachOBinary(macho.Cpu386, false))
	machoFat := writeBin("macho_fat", buildMachOFatBinary(macho.CpuAmd64, macho.CpuArm64))
	peAmd64 := writeBin("pe_amd64", buildPEBinary(pe.IMAGE_FILE_MACHINE_AMD64))
	peArm64 := writeBin("pe_arm64", buildPEBinary(pe.IMAGE_FILE_MACHINE_ARM64))
	pe386 := writeBin("pe_386", buildPEBinary(pe.IMAGE_FILE_MACHINE_I386))
	peArm := writeBin("pe_arm", buildPEBinary(pe.IMAGE_FILE_MACHINE_ARMNT))
	shellScript := writeBin("script", []byte("#!/bin/sh\necho gag 1.0.0\n"))
	tinyFile := writeBin("tiny", []byte("x"))

	validCases := []struct {
		path, os, arch string
	}{
		{elfAmd64, "linux", "amd64"},
		{elfArm64, "linux", "arm64"},
		{elf386, "linux", "386"},
		{elfArm, "linux", "arm"},
		{elfRiscv64, "linux", "riscv64"},
		{machoAmd64, "darwin", "amd64"},
		{machoArm64, "darwin", "arm64"},
		{macho386, "darwin", "386"},
		{machoFat, "darwin", "amd64"},
		{machoFat, "darwin", "arm64"},
		{peAmd64, "windows", "amd64"},
		{peArm64, "windows", "arm64"},
		{pe386, "windows", "386"},
		{peArm, "windows", "arm"},
	}
	for _, tc := range validCases {
		if err := VerifyBinaryArch(tc.path, tc.os, tc.arch); err != nil {
			t.Errorf("VerifyBinaryArch(%s, %s, %s) unexpected err: %v", filepath.Base(tc.path), tc.os, tc.arch, err)
		}
	}

	invalidCases := []struct {
		path, os, arch string
	}{
		{elfAmd64, "linux", "arm64"},
		{elfAmd64, "darwin", "amd64"},
		{elfFreeBSD, "linux", "amd64"},
		{machoArm64, "darwin", "amd64"},
		{machoFat, "darwin", "386"},
		{peAmd64, "windows", "arm64"},
		{peAmd64, "linux", "amd64"},
		{shellScript, "linux", "amd64"},
		{tinyFile, "linux", "amd64"},
		{elfAmd64, "", "amd64"},
	}
	for _, tc := range invalidCases {
		if err := VerifyBinaryArch(tc.path, tc.os, tc.arch); !errors.Is(err, ErrArchMismatch) {
			t.Errorf("VerifyBinaryArch(%s, %s, %s): want ErrArchMismatch, got %v", filepath.Base(tc.path), tc.os, tc.arch, err)
		}
	}
}

func TestArchiveExtractionAndSecurityGuards(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid Windows zip archive with top-level wrapper directory.
	peBin := buildPEBinary(pe.IMAGE_FILE_MACHINE_AMD64)
	zipPath := filepath.Join(dir, "gag_1.0.0_windows_amd64.zip")
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, err := zw.Create("gag_1.0.0_windows_amd64/gag.exe")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	_, _ = w.Write(peBin)
	_ = zw.Close()
	if err := os.WriteFile(zipPath, zipBuf.Bytes(), 0o644); err != nil {
		t.Fatalf("write zip: %v", err)
	}

	outDir := filepath.Join(dir, "out_zip")
	_ = os.MkdirAll(outDir, 0o755)
	extracted, err := extractBinaryFromArchive(zipPath, outDir, "gag.exe")
	if err != nil {
		t.Fatalf("extractBinaryFromArchive zip: %v", err)
	}
	if err := VerifyBinaryArch(extracted, "windows", "amd64"); err != nil {
		t.Fatalf("VerifyBinaryArch extracted PE: %v", err)
	}

	// 2. ZipSlip path traversal rejected in tar.gz and zip.
	badTarPath := filepath.Join(dir, "evil.tar.gz")
	writeCustomTarGz(t, badTarPath, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "../escape/gag", Mode: 0o755, Size: 3, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("bad"))
	})
	if _, err := extractBinaryFromArchive(badTarPath, outDir, "gag"); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("expected ErrArchiveInvalid for tar.gz path traversal, got %v", err)
	}

	// 3. Symlink binary entry rejected in tar.gz.
	symTarPath := filepath.Join(dir, "symlink.tar.gz")
	writeCustomTarGz(t, symTarPath, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "gag", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	})
	if _, err := extractBinaryFromArchive(symTarPath, outDir, "gag"); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("expected ErrArchiveInvalid for tar.gz symlink binary, got %v", err)
	}

	// 4. Bundle with symlink rejected by VerifyAndInstallAirGappedBundle.
	if err := extractTarGzDir(symTarPath, filepath.Join(dir, "bundle_out")); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("expected ErrArchiveInvalid for bundle symlink, got %v", err)
	}

	// 5. ZipSlip rejected in .zip.
	badZipPath := filepath.Join(dir, "evil.zip")
	var badZipBuf bytes.Buffer
	bzw := zip.NewWriter(&badZipBuf)
	bw, _ := bzw.Create("../../gag.exe")
	_, _ = bw.Write([]byte("bad"))
	_ = bzw.Close()
	_ = os.WriteFile(badZipPath, badZipBuf.Bytes(), 0o644)
	if _, err := extractBinaryFromArchive(badZipPath, outDir, "gag.exe"); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("expected ErrArchiveInvalid for zip traversal, got %v", err)
	}

	// 6. Unsupported archive extension.
	if _, err := extractBinaryFromArchive(filepath.Join(dir, "gag.rar"), outDir, "gag"); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("expected ErrArchiveInvalid for unsupported extension, got %v", err)
	}
}

func TestSignatureAndChecksumsEdgeCases(t *testing.T) {
	pub, priv := generateTestKeypair(t)
	sums := []byte(SHA256Bytes([]byte("hello")) + "  gag_1.0.0_linux_amd64.tar.gz\n")

	// Base64, hex, and raw 64-byte signature formats all verify cleanly.
	b64Sig, err := SignChecksums(priv, sums)
	if err != nil {
		t.Fatalf("SignChecksums: %v", err)
	}
	rawSig, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64Sig)))
	hexSig := []byte(hex.EncodeToString(rawSig) + "\n")

	for name, sig := range map[string][]byte{"base64": b64Sig, "hex": hexSig, "raw": rawSig} {
		if err := VerifyChecksumsSignature(pub, sums, sig); err != nil {
			t.Errorf("VerifyChecksumsSignature(%s) failed: %v", name, err)
		}
	}

	// Error cases
	if err := VerifyChecksumsSignature([]byte("short"), sums, b64Sig); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature for short key, got %v", err)
	}
	if err := VerifyChecksumsSignature(pub, nil, b64Sig); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature for empty checksums, got %v", err)
	}
	if err := VerifyChecksumsSignature(pub, sums, []byte("not-valid-sig")); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature for garbage sig, got %v", err)
	}
	if err := VerifyChecksumsSignature(pub, sums, nil); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature for empty sig, got %v", err)
	}
	if _, err := SignChecksums([]byte("bad"), sums); !errors.Is(err, ErrInvalidOptions) {
		t.Errorf("expected ErrInvalidOptions for bad priv key, got %v", err)
	}
	if _, err := SignChecksums(priv, nil); !errors.Is(err, ErrInvalidOptions) {
		t.Errorf("expected ErrInvalidOptions for empty checksums, got %v", err)
	}
	if DefaultReleasePublicKey() != nil {
		t.Errorf("DefaultReleasePublicKey must return nil (fail closed) when ReleasePublicKeyHex is unset")
	}

	// ParseChecksums edge cases (comments, binary mode '*' prefix, malformed, conflicting, traversal).
	validHash := SHA256Bytes([]byte("payload"))
	parsed, err := ParseChecksums([]byte("# comment\n\n" + validHash + " *gag_1.0.0_linux_amd64.tar.gz\n"))
	if err != nil || parsed["gag_1.0.0_linux_amd64.tar.gz"] != validHash {
		t.Fatalf("ParseChecksums binary mode failed: err=%v parsed=%v", err, parsed)
	}
	for _, bad := range []string{
		"",
		"not-a-valid-line",
		"1234  gag.tar.gz",
		validHash + "  ../evil.tar.gz",
		validHash + "  a.tar.gz\n" + SHA256Bytes([]byte("other")) + "  a.tar.gz\n",
	} {
		if _, err := ParseChecksums([]byte(bad)); err == nil {
			t.Errorf("expected ParseChecksums error for %q", bad)
		}
	}
}

func TestSemverParseFlagsAndTransportSecurity(t *testing.T) {
	// SemVer ordering checks
	order := []string{
		"0.1.0",
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"v1.0.0",
		"1.0.1",
		"1.2.0+build.99",
		"2.0.0",
	}
	for i := 0; i < len(order)-1; i++ {
		cmp, err := CompareSemver(order[i], order[i+1])
		if err != nil || cmp != -1 {
			t.Errorf("CompareSemver(%q, %q): want -1, got (%d, %v)", order[i], order[i+1], cmp, err)
		}
		rev, err := CompareSemver(order[i+1], order[i])
		if err != nil || rev != 1 {
			t.Errorf("CompareSemver(%q, %q): want 1, got (%d, %v)", order[i+1], order[i], rev, err)
		}
	}
	if cmp, err := CompareSemver("v1.2.0+a", "1.2.0+b"); err != nil || cmp != 0 {
		t.Errorf("build metadata must be ignored: got (%d, %v)", cmp, err)
	}
	for _, invalid := range []string{"", "1.2", "01.2.3", "1.2.3-", "1.2.3+", "abc.def.ghi"} {
		if _, err := ParseSemver(invalid); err == nil {
			t.Errorf("expected ParseSemver error for %q", invalid)
		}
	}

	// ParseFlags tests
	opts, err := ParseFlags([]string{"--check", "--channel", "beta", "--base-url", "https://example.com/releases"}, nil)
	if err != nil || !opts.CheckOnly || opts.Channel != ChannelBeta || opts.BaseURL != "https://example.com/releases" {
		t.Fatalf("ParseFlags valid failed: opts=%+v err=%v", opts, err)
	}
	if _, err := ParseFlags([]string{"--check", "--rollback"}, nil); !errors.Is(err, ErrInvalidOptions) || ExitCodeForError(err) != 2 {
		t.Fatalf("expected ErrInvalidOptions for --check + --rollback, got %v", err)
	}
	if _, err := ParseFlags([]string{"--rollback", "--version", "1.2.0"}, nil); !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("expected ErrInvalidOptions for --rollback + --version, got %v", err)
	}
	if _, err := ParseFlags([]string{"--channel", "nightly"}, nil); !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("expected ErrInvalidOptions for invalid channel, got %v", err)
	}
	if _, err := ParseFlags([]string{"--version", "not-semver"}, nil); !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("expected ErrInvalidOptions for invalid version, got %v", err)
	}
	if _, err := ParseFlags([]string{"extra-arg"}, nil); !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("expected ErrInvalidOptions for positional args, got %v", err)
	}
	if _, err := ParseFlags([]string{"-h"}, nil); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp, got %v", err)
	}

	// Transport & URL validation checks
	for _, badURL := range []string{"", "http://example.com/a", "ftp://example.com/a", "https:///nohost", "https://example.com/\x00bad"} {
		if _, err := ValidateHTTPSURL(badURL); !errors.Is(err, ErrInsecureTransport) {
			t.Errorf("ValidateHTTPSURL(%q): want ErrInsecureTransport, got %v", badURL, err)
		}
	}
	// Production safe HTTP client blocks loopback SSRF and plaintext http.
	prodClient := NewSafeHTTPClient(2 * time.Second)
	if _, err := fetchHTTPSBytes(context.Background(), prodClient, "https://127.0.0.1:1/test", 1024); err == nil {
		t.Errorf("expected production NewSafeHTTPClient to block loopback address")
	}

	// ExitCodeForError mapping
	if ExitCodeForError(nil) != 0 {
		t.Errorf("nil error must exit 0")
	}
	if ExitCodeForError(ErrChecksumMismatch) != 1 {
		t.Errorf("general error must exit 1")
	}
}

func TestRollbackEdgeCasesAndSupplyChainValidation(t *testing.T) {
	ctx := context.Background()

	// 1. Rollback missing .gag.prev
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, BinaryName(runtime.GOOS))
	v100, _ := buildTestBinaryForHost("1.0.0", 0)
	_ = os.WriteFile(binPath, v100, 0o755)

	u, err := New(Options{BinaryPath: binPath, Rollback: true, PackageProber: noopProber()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := u.Rollback(ctx); !errors.Is(err, ErrNoRollbackBinary) {
		t.Fatalf("expected ErrNoRollbackBinary, got %v", err)
	}

	// 2. Rollback with failing .gag.prev (--version exits 1) refuses swap!
	badPrev, badRunner := buildTestBinaryForHost("0.9.0", 1)
	_ = os.WriteFile(PrevBinaryPath(binPath), badPrev, 0o755)
	uFail, _ := New(Options{BinaryPath: binPath, Rollback: true, PackageProber: noopProber(), SelfTestRunner: badRunner})
	if _, err := uFail.Rollback(ctx); !errors.Is(err, ErrSelfTestFailed) {
		t.Fatalf("expected ErrSelfTestFailed on corrupt .gag.prev, got %v", err)
	}

	// 3. Rollback with wrong-arch .gag.prev refuses swap!
	wrongPrev := buildMachOBinary(macho.CpuArm64, true)
	if runtime.GOOS == "darwin" {
		wrongPrev = buildELF64Binary(elf.EM_X86_64, elf.ELFOSABI_NONE, "gag 0.9.0\n", 0)
	}
	_ = os.WriteFile(PrevBinaryPath(binPath), wrongPrev, 0o755)
	if _, err := u.Rollback(ctx); !errors.Is(err, ErrArchMismatch) {
		t.Fatalf("expected ErrArchMismatch on wrong-arch .gag.prev, got %v", err)
	}

	// 4. Supply-chain validation errors
	if _, err := GenerateSLSAProvenance(ReleaseSpec{Version: "1.0.0"}); !errors.Is(err, ErrInvalidOptions) {
		t.Errorf("expected error when SLSA has no artifacts, got %v", err)
	}
	if _, err := GenerateHomebrewFormula(ReleaseSpec{Version: "1.0.0"}); !errors.Is(err, ErrInvalidOptions) {
		t.Errorf("expected error when Homebrew formula missing platforms, got %v", err)
	}
	if _, err := GenerateHomebrewFormula(ReleaseSpec{
		Version: "1.0.0",
		Artifacts: []ReleaseArtifact{
			{Name: ArchiveName("1.0.0", "darwin", "arm64"), OS: "darwin", Arch: "arm64", SHA256: SHA256Bytes([]byte("a")), URL: "http://insecure.example/a.tar.gz"},
			{Name: ArchiveName("1.0.0", "darwin", "amd64"), OS: "darwin", Arch: "amd64", SHA256: SHA256Bytes([]byte("b"))},
			{Name: ArchiveName("1.0.0", "linux", "arm64"), OS: "linux", Arch: "arm64", SHA256: SHA256Bytes([]byte("c"))},
			{Name: ArchiveName("1.0.0", "linux", "amd64"), OS: "linux", Arch: "amd64", SHA256: SHA256Bytes([]byte("d"))},
		},
	}); !errors.Is(err, ErrInsecureTransport) {
		t.Errorf("expected ErrInsecureTransport for http:// URL in Homebrew formula, got %v", err)
	}
	if _, err := BuildAirGappedBundle(AirGappedBundleOptions{Version: "bad"}); !errors.Is(err, ErrInvalidOptions) {
		t.Errorf("expected ErrInvalidOptions for bad bundle version, got %v", err)
	}
	if _, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{}); !errors.Is(err, ErrInvalidOptions) {
		t.Errorf("expected ErrInvalidOptions for empty offline install options, got %v", err)
	}
}

func TestConcurrentChecksAndGeneratorsRaceFree(t *testing.T) {
	ctx := context.Background()
	pub, priv := generateTestKeypair(t)
	archives, artifacts, _ := buildAllPlatformArchives(t, "1.5.0", 0)
	archName := ArchiveName("1.5.0", runtime.GOOS, runtime.GOARCH)
	sums, _ := FormatChecksums(map[string]string{archName: SHA256Bytes(archives[archName])})
	sig, _ := SignChecksums(priv, sums)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/channels/stable.json":
			_ = json.NewEncoder(w).Encode(ChannelManifest{Version: "1.5.0", Channel: ChannelStable})
		case "/v1.5.0/SHA256SUMS":
			_, _ = w.Write(sums)
		case "/v1.5.0/SHA256SUMS.sig":
			_, _ = w.Write(sig)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tlsClient := newTestTLSClientForServer(srv)
	defer tlsClient.CloseIdleConnections()

	u, err := New(Options{
		BinaryPath:     filepath.Join(t.TempDir(), "gag"),
		CurrentVersion: "1.0.0",
		CheckOnly:      true,
		BaseURL:        srv.URL,
		PublicKey:      pub,
		HTTPClient:     tlsClient,
		PackageProber:  noopProber(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	spec := ReleaseSpec{Version: "1.5.0", Commit: "deadbeef1234", Artifacts: artifacts}
	var wg sync.WaitGroup
	errCh := make(chan error, 24)
	for i := 0; i < 6; i++ {
		wg.Add(4)
		go func() {
			defer wg.Done()
			if _, err := u.Check(ctx); err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := GenerateCycloneDX(spec); err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := GenerateSPDX(spec); err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := GenerateSLSAProvenance(spec); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent error: %v", err)
	}
}

func readTarGzEntry(t *testing.T, archivePath, wantName string) []byte {
	t.Helper()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatalf("open %s: %v", archivePath, err)
	}
	defer f.Close()
	gzr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, os.ErrNotExist) || err != nil {
			break
		}
		if hdr.Name == wantName {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(tr)
			return buf.Bytes()
		}
	}
	t.Fatalf("entry %q not found in %s", wantName, archivePath)
	return nil
}

func writeCustomTarGz(t *testing.T, path string, fn func(tw *tar.Writer)) {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	fn(tw)
	_ = tw.Close()
	_ = gzw.Close()
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write custom tar.gz: %v", err)
	}
}

func TestExtendedCoverageEdgeCases(t *testing.T) {
	ctx := context.Background()
	pub, priv := generateTestKeypair(t)

	// 1. DefaultPackageProber, ManagedPathError formatting, Platform.String, UpgradeCommandForManager
	t.Run("guard_and_errors_details", func(t *testing.T) {
		tmpBin := filepath.Join(t.TempDir(), "gag")
		_ = os.WriteFile(tmpBin, []byte("plain"), 0o755)
		if err := CheckManagedPath(ctx, tmpBin, nil); err != nil {
			t.Fatalf("expected non-managed temp file to pass DefaultPackageProber, got %v", err)
		}
		if err := CheckManagedPath(ctx, "", nil); err != nil {
			t.Fatalf("expected empty path to return nil, got %v", err)
		}
		var nilFn PackageProberFunc
		if _, _, ok := nilFn.Probe(ctx, tmpBin); ok {
			t.Fatalf("nil PackageProberFunc must return false")
		}
		sysProber := &SystemPackageProber{}
		if _, _, ok := sysProber.Probe(ctx, "   "); ok {
			t.Fatalf("empty path probe must return false")
		}
		if UpgradeCommandForManager("unknown") != "" {
			t.Fatalf("unknown package manager must return empty upgrade command")
		}
		// Prober returning empty command falls back to UpgradeCommandForManager.
		err := CheckManagedPath(ctx, tmpBin, PackageProberFunc(func(context.Context, string) (PackageManager, string, bool) {
			return PackageManagerDPKG, "", true
		}))
		var mErr *ManagedPathError
		if !errors.As(err, &mErr) || mErr.UpgradeCommand != "apt upgrade gag" {
			t.Fatalf("expected fallback apt command, got %v", err)
		}
		noDetailErr := &ManagedPathError{Path: "/a/gag", ResolvedPath: "/b/gag", Manager: PackageManagerRPM, UpgradeCommand: "dnf upgrade gag"}
		if !strings.Contains(noDetailErr.Error(), "/a/gag -> /b/gag") || ExitCodeForError(noDetailErr) != 2 {
			t.Fatalf("unexpected ManagedPathError formatting/exit: %s", noDetailErr.Error())
		}
		if (Platform{OS: "linux", Arch: "amd64"}).String() != "linux/amd64" {
			t.Fatalf("unexpected Platform.String()")
		}
	})

	// 2. Binary header negative / edge cases across ELF, Mach-O, PE
	t.Run("binary_header_edge_cases", func(t *testing.T) {
		dir := t.TempDir()
		write := func(name string, b []byte) string {
			p := filepath.Join(dir, name)
			_ = os.WriteFile(p, b, 0o755)
			return p
		}

		badELF := write("bad_elf", []byte{0x7f, 'E', 'L', 'F', 0xff, 0xff})
		elfMips := write("elf_mips", buildELF64Binary(elf.EM_MIPS, elf.ELFOSABI_NONE, "x", 0))
		elf32X64 := write("elf32_x64", buildELF32Binary(elf.EM_X86_64))
		elf32Arm64 := write("elf32_arm64", buildELF32Binary(elf.EM_AARCH64))
		elf32Riscv := write("elf32_riscv", buildELF32Binary(elf.EM_RISCV))
		badMachO := write("bad_macho", []byte{0xcf, 0xfa, 0xed, 0xfe, 0x00})
		machoPPC := write("macho_ppc", buildMachOBinary(macho.CpuPpc, false))
		machoArm := write("macho_arm", buildMachOBinary(macho.CpuArm, false))
		badFat := write("bad_fat", []byte{0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x01})
		fatUnsupported := write("fat_ppc", buildMachOFatBinary(macho.CpuPpc))
		badPE := write("bad_pe", []byte{'M', 'Z', 0x00, 0x00})
		peUnsupported := write("pe_unknown", buildPEBinary(0x9999))

		if err := VerifyBinaryArch(machoArm, "darwin", "arm"); err != nil {
			t.Errorf("expected darwin/arm Mach-O to verify, got %v", err)
		}
		for _, p := range []string{badELF, elfMips, elf32X64, elf32Arm64, elf32Riscv, badMachO, machoPPC, badFat, fatUnsupported, badPE, peUnsupported} {
			if _, _, err := DetectBinaryTargets(p); !errors.Is(err, ErrArchMismatch) {
				t.Errorf("DetectBinaryTargets(%s): want ErrArchMismatch, got %v", filepath.Base(p), err)
			}
		}
		if _, _, err := DetectBinaryTargets(filepath.Join(dir, "missing")); err == nil {
			t.Errorf("expected error for missing binary file")
		}
	})

	// 3. Transport: HTTPS->HTTPS redirects, redirect limit, 404, 500, size cap
	t.Run("transport_redirects_errors_and_limits", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/hop", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/final", http.StatusFound)
		})
		mux.HandleFunc("/final", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok-payload"))
		})
		mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/loop", http.StatusFound)
		})
		mux.HandleFunc("/err500", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		})
		mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte("a"), 256))
		})

		srv := httptest.NewTLSServer(mux)
		defer srv.Close()
		client := newTestTLSClientForServer(srv)
		defer client.CloseIdleConnections()

		// HTTPS -> HTTPS redirect succeeds
		got, err := fetchHTTPSBytes(ctx, client, srv.URL+"/hop", 1024)
		if err != nil || string(got) != "ok-payload" {
			t.Fatalf("HTTPS redirect failed: err=%v got=%q", err, string(got))
		}
		// Redirect loop blocked
		if _, err := fetchHTTPSBytes(ctx, client, srv.URL+"/loop", 1024); err == nil {
			t.Fatalf("expected error on redirect loop")
		}
		// 404 -> ErrVersionNotFound
		if _, err := fetchHTTPSBytes(ctx, client, srv.URL+"/missing", 1024); !errors.Is(err, ErrVersionNotFound) {
			t.Fatalf("expected ErrVersionNotFound on 404, got %v", err)
		}
		// 500 -> error
		if _, err := fetchHTTPSBytes(ctx, client, srv.URL+"/err500", 1024); err == nil {
			t.Fatalf("expected error on 500")
		}
		// Oversized bytes response -> error
		if _, err := fetchHTTPSBytes(ctx, client, srv.URL+"/big", 64); err == nil {
			t.Fatalf("expected error when response exceeds maxBytes")
		}
		// fetchHTTPSToWriter error cases: http://, 404, 500, oversized
		var dst bytes.Buffer
		if _, err := fetchHTTPSToWriter(ctx, client, "http://example.com/a", &dst, 64); !errors.Is(err, ErrInsecureTransport) {
			t.Fatalf("expected ErrInsecureTransport, got %v", err)
		}
		if _, err := fetchHTTPSToWriter(ctx, client, srv.URL+"/missing", &dst, 64); !errors.Is(err, ErrVersionNotFound) {
			t.Fatalf("expected ErrVersionNotFound on writer 404, got %v", err)
		}
		if _, err := fetchHTTPSToWriter(ctx, client, srv.URL+"/err500", &dst, 64); err == nil {
			t.Fatalf("expected error on writer 500")
		}
		if _, err := fetchHTTPSToWriter(ctx, client, srv.URL+"/big", &dst, 64); err == nil {
			t.Fatalf("expected error on oversized writer download")
		}
	})

	// 4. Archive & checksum helper edge cases
	t.Run("archive_and_checksum_helpers", func(t *testing.T) {
		dir := t.TempDir()

		// sanitizeArchiveEntryName edge cases
		for _, bad := range []string{"a\\b", "/abs/path", "..", "../escape"} {
			if _, err := sanitizeArchiveEntryName(bad); !errors.Is(err, ErrArchiveInvalid) {
				t.Errorf("sanitizeArchiveEntryName(%q): want ErrArchiveInvalid, got %v", bad, err)
			}
		}
		if c, err := sanitizeArchiveEntryName("."); err != nil || c != "." {
			t.Errorf("sanitizeArchiveEntryName('.'): got %q, %v", c, err)
		}

		// tar.gz with wrapper dir, benign dir/symlink, and missing binary case
		wrapTar := filepath.Join(dir, "wrap.tar.gz")
		elfBin := buildELF64Binary(elf.EM_X86_64, elf.ELFOSABI_NONE, "gag 1.0.0\n", 0)
		writeCustomTarGz(t, wrapTar, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: ".", Typeflag: tar.TypeDir, Mode: 0o755})
			_ = tw.WriteHeader(&tar.Header{Name: "gag_1.0.0_linux_amd64/", Typeflag: tar.TypeDir, Mode: 0o755})
			_ = tw.WriteHeader(&tar.Header{Name: "README.link", Linkname: "README.md", Typeflag: tar.TypeSymlink})
			_ = tw.WriteHeader(&tar.Header{Name: "gag_1.0.0_linux_amd64/gag", Mode: 0o755, Size: int64(len(elfBin)), Typeflag: tar.TypeReg})
			_, _ = tw.Write(elfBin)
		})
		outDir := filepath.Join(dir, "ex")
		_ = os.MkdirAll(outDir, 0o755)
		gotBin, err := extractBinaryFromTarGz(wrapTar, outDir, "gag")
		if err != nil {
			t.Fatalf("extractBinaryFromTarGz wrapped: %v", err)
		}
		if err := VerifyBinaryArch(gotBin, "linux", "amd64"); err != nil {
			t.Fatalf("VerifyBinaryArch wrapped: %v", err)
		}

		emptyTar := filepath.Join(dir, "empty.tar.gz")
		writeCustomTarGz(t, emptyTar, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "README.md", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
			_, _ = tw.Write([]byte("hi"))
		})
		if _, err := extractBinaryFromTarGz(emptyTar, outDir, "gag"); !errors.Is(err, ErrArchiveInvalid) {
			t.Fatalf("expected ErrArchiveInvalid when binary missing in tar.gz, got %v", err)
		}
		corruptGz := filepath.Join(dir, "corrupt.tar.gz")
		_ = os.WriteFile(corruptGz, []byte("not-gzip"), 0o644)
		if _, err := extractBinaryFromTarGz(corruptGz, outDir, "gag"); !errors.Is(err, ErrArchiveInvalid) {
			t.Fatalf("expected ErrArchiveInvalid on corrupt gzip, got %v", err)
		}
		if err := extractTarGzDir(corruptGz, filepath.Join(dir, "corrupt_out")); !errors.Is(err, ErrArchiveInvalid) {
			t.Fatalf("expected ErrArchiveInvalid on corrupt bundle gzip, got %v", err)
		}

		// zip: directory + non-binary symlink skipped + missing binary + binary symlink rejected + corrupt zip
		emptyZip := filepath.Join(dir, "empty.zip")
		var zbuf bytes.Buffer
		zw := zip.NewWriter(&zbuf)
		_, _ = zw.Create("docs/")
		symHdr := &zip.FileHeader{Name: "gag.exe"}
		symHdr.SetMode(os.ModeSymlink | 0o777)
		sw, _ := zw.CreateHeader(symHdr)
		_, _ = sw.Write([]byte("/etc/passwd"))
		_ = zw.Close()
		_ = os.WriteFile(emptyZip, zbuf.Bytes(), 0o644)
		if _, err := extractBinaryFromZip(emptyZip, outDir, "gag.exe"); !errors.Is(err, ErrArchiveInvalid) {
			t.Fatalf("expected ErrArchiveInvalid for symlink binary in zip, got %v", err)
		}

		noBinZip := filepath.Join(dir, "nobin.zip")
		var zbuf2 bytes.Buffer
		zw2 := zip.NewWriter(&zbuf2)
		fw, _ := zw2.Create("README.md")
		_, _ = fw.Write([]byte("docs"))
		_ = zw2.Close()
		_ = os.WriteFile(noBinZip, zbuf2.Bytes(), 0o644)
		if _, err := extractBinaryFromZip(noBinZip, outDir, "gag.exe"); !errors.Is(err, ErrArchiveInvalid) {
			t.Fatalf("expected ErrArchiveInvalid when binary missing in zip, got %v", err)
		}
		if _, err := extractBinaryFromZip(corruptGz, outDir, "gag.exe"); !errors.Is(err, ErrArchiveInvalid) {
			t.Fatalf("expected ErrArchiveInvalid on corrupt zip, got %v", err)
		}

		// FormatChecksums & VerifyFileSHA256 errors
		if _, err := FormatChecksums(nil); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected ErrInvalidOptions on empty FormatChecksums")
		}
		if _, err := FormatChecksums(map[string]string{"../bad": SHA256Bytes([]byte("a"))}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected ErrInvalidOptions on unsafe FormatChecksums filename")
		}
		if _, err := FormatChecksums(map[string]string{"a.tar.gz": "short"}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected ErrInvalidOptions on bad digest in FormatChecksums")
		}
		if _, err := VerifyFileSHA256(wrapTar, "bad-hex"); !errors.Is(err, ErrChecksumMismatch) {
			t.Errorf("expected ErrChecksumMismatch on invalid expected hex")
		}
		if _, err := VerifyFileSHA256(filepath.Join(dir, "nope"), SHA256Bytes([]byte("x"))); err == nil {
			t.Errorf("expected error for missing file in VerifyFileSHA256")
		}
	})

	// 5. Upgrader manifest overrides, Run error propagation, parseVersionOutput, New defaults
	t.Run("upgrader_manifest_overrides_and_defaults", func(t *testing.T) {
		archives, _, runner := buildAllPlatformArchives(t, "1.4.0", 0)
		archName := ArchiveName("1.4.0", runtime.GOOS, runtime.GOARCH)
		sums, _ := FormatChecksums(map[string]string{archName: SHA256Bytes(archives[archName])})
		sig, _ := SignChecksums(priv, sums)

		var srvURL string
		mux := http.NewServeMux()
		mux.HandleFunc("/channels/stable.json", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(ChannelManifest{
				TagName:        "v1.4.0", // exercises TagName fallback
				ReleaseBaseURL: srvURL + "/custom",
				ChecksumsURL:   srvURL + "/custom/SUMS",
				SignatureURL:   srvURL + "/custom/SUMS.sig",
				Assets:         map[string]string{archName: srvURL + "/custom/dl/" + archName},
			})
		})
		mux.HandleFunc("/channels/beta.json", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("{invalid-json"))
		})
		mux.HandleFunc("/custom/SUMS", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(sums) })
		mux.HandleFunc("/custom/SUMS.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(sig) })
		mux.HandleFunc("/custom/dl/"+archName, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archives[archName]) })

		srv := httptest.NewTLSServer(mux)
		defer srv.Close()
		srvURL = srv.URL
		client := newTestTLSClientForServer(srv)
		defer client.CloseIdleConnections()

		binPath := filepath.Join(t.TempDir(), BinaryName(runtime.GOOS))
		u, err := New(Options{
			BinaryPath:     binPath,
			CurrentVersion: "1.4.0",
			CheckOnly:      true,
			BaseURL:        srv.URL,
			PublicKey:      pub,
			HTTPClient:     client,
			PackageProber:  noopProber(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		chk, err := u.Check(ctx)
		if err != nil || chk.UpdateAvailable || chk.LatestVersion != "1.4.0" {
			t.Fatalf("Check with custom manifest URLs failed: chk=%+v err=%v", chk, err)
		}

		// Upgrade using custom manifest URLs (fresh install without existing binary)
		uFresh, _ := New(Options{
			BinaryPath:     binPath,
			BaseURL:        srv.URL,
			PublicKey:      pub,
			HTTPClient:     client,
			PackageProber:  noopProber(),
			SelfTestRunner: runner,
		})
		if _, err := uFresh.Run(ctx); err != nil {
			t.Fatalf("fresh upgrade via custom manifest URLs failed: %v", err)
		}

		// Bad manifest JSON via Run(check) & Run(upgrade) & Run(rollback error)
		uBadCheck, _ := New(Options{BinaryPath: binPath, CheckOnly: true, Channel: ChannelBeta, BaseURL: srv.URL, PublicKey: pub, HTTPClient: client, PackageProber: noopProber()})
		if _, err := uBadCheck.Run(ctx); err == nil {
			t.Fatalf("expected error on invalid manifest JSON")
		}
		uBadUpg, _ := New(Options{BinaryPath: binPath, Channel: ChannelBeta, BaseURL: srv.URL, PublicKey: pub, HTTPClient: client, PackageProber: noopProber()})
		if _, err := uBadUpg.Run(ctx); err == nil {
			t.Fatalf("expected error on invalid manifest JSON during upgrade")
		}
		uBadRb, _ := New(Options{BinaryPath: filepath.Join(t.TempDir(), "missing-bin"), Rollback: true, PackageProber: noopProber()})
		if _, err := uBadRb.Run(ctx); !errors.Is(err, ErrNoRollbackBinary) {
			t.Fatalf("expected ErrNoRollbackBinary from Run(rollback), got %v", err)
		}

		// Default New() with empty BinaryPath/BaseURL/PublicKey/HTTPClient (publicKey fails closed to nil when ReleasePublicKeyHex is unset)
		uDef, err := New(Options{})
		if err != nil || uDef.binaryPath == "" || uDef.baseURL != DefaultBaseURL || uDef.publicKey != nil {
			t.Fatalf("New(Options{}) defaults failed: u=%+v err=%v", uDef, err)
		}
		if TagVersion("") != "" {
			t.Errorf("TagVersion('') must be empty")
		}
		if _, ok := parseVersionOutput("other 1.0.0"); ok {
			t.Errorf("parseVersionOutput must reject non-gag prefix")
		}
		if _, ok := parseVersionOutput("gag   "); ok {
			t.Errorf("parseVersionOutput must reject missing version token")
		}
		if v, ok := parseVersionOutput("gag v1.2.3\nextra line"); !ok || v != "1.2.3" {
			t.Errorf("parseVersionOutput multiline failed: %q %v", v, ok)
		}
		if _, err := CompareSemver("bad", "1.0.0"); err == nil {
			t.Errorf("CompareSemver invalid a must fail")
		}
		if _, err := CompareSemver("1.0.0", "bad"); err == nil {
			t.Errorf("CompareSemver invalid b must fail")
		}
		if cmp, err := CompareSemver("1.0.0-alpha.1", "1.0.0-alpha.beta"); err != nil || cmp != -1 {
			t.Errorf("numeric prerelease must sort before alphanumeric: (%d, %v)", cmp, err)
		}
		if cmp, err := CompareSemver("1.0.0-alpha.beta", "1.0.0-alpha.1"); err != nil || cmp != 1 {
			t.Errorf("alphanumeric prerelease must sort after numeric: (%d, %v)", cmp, err)
		}
	})

	// 6. Supply-chain & offline bundle error paths + Windows zip offline install
	t.Run("supplychain_and_offline_edge_cases", func(t *testing.T) {
		if _, err := GenerateCycloneDX(ReleaseSpec{Version: "bad"}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for bad CycloneDX version")
		}
		if _, err := GenerateSPDX(ReleaseSpec{Version: "bad"}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for bad SPDX version")
		}
		if sanitizeSPDXID("---") != "component" {
			t.Errorf("sanitizeSPDXID fallback failed")
		}
		if _, err := GenerateSLSAProvenance(ReleaseSpec{Version: "1.0.0", Artifacts: []ReleaseArtifact{{Name: "", SHA256: SHA256Bytes([]byte("x"))}}}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for empty SLSA artifact name")
		}
		if _, err := GenerateSLSAProvenance(ReleaseSpec{Version: "1.0.0", Artifacts: []ReleaseArtifact{{Name: "a.tar.gz", SHA256: "short"}}}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for invalid SLSA artifact SHA")
		}
		if _, err := BuildReleaseArchive("linux", nil, nil); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for empty binary data")
		}
		if _, err := BuildReleaseArchive("linux", []byte("x"), map[string][]byte{"../evil": []byte("x")}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for unsafe extra filename")
		}

		// BuildAirGappedBundle validation errors + pre-signed signature path
		dir := t.TempDir()
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{Version: "1.0.0"}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for missing OutputPath")
		}
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{Version: "1.0.0", OutputPath: filepath.Join(dir, "b.tar.gz"), Archives: map[string][]byte{"../bad": []byte("x")}, PrivateKey: priv}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for unsafe archive filename")
		}
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{Version: "1.0.0", OutputPath: filepath.Join(dir, "b.tar.gz"), Archives: map[string][]byte{"a.tar.gz": nil}, PrivateKey: priv}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for empty archive payload")
		}
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{Version: "1.0.0", OutputPath: filepath.Join(dir, "b.tar.gz"), PrivateKey: priv}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error for zero archives")
		}
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{Version: "1.0.0", OutputPath: filepath.Join(dir, "b.tar.gz"), Archives: map[string][]byte{"a.tar.gz": []byte("ok")}}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected error when neither PrivateKey nor Signature provided")
		}

		// Pre-signed Windows .zip bundle + zero-network Windows offline verification!
		peBin := buildPEBinary(pe.IMAGE_FILE_MACHINE_AMD64)
		winZip, err := BuildReleaseArchive("windows", peBin, map[string][]byte{"LICENSE": []byte("0BSD\n")})
		if err != nil {
			t.Fatalf("BuildReleaseArchive windows: %v", err)
		}
		winArchiveName := ArchiveName("1.8.0", "windows", "amd64")
		winSums, _ := FormatChecksums(map[string]string{winArchiveName: SHA256Bytes(winZip)})
		winSig, _ := SignChecksums(priv, winSums)
		winBundle := filepath.Join(dir, "win_bundle.tar.gz")
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{
			Version:    "1.8.0",
			OutputPath: winBundle,
			Archives:   map[string][]byte{winArchiveName: winZip},
			Signature:  winSig,
		}); err != nil {
			t.Fatalf("BuildAirGappedBundle pre-signed windows: %v", err)
		}
		winTarget := filepath.Join(dir, "win_install", "gag.exe")
		winRes, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
			BundlePath:    winBundle,
			TargetPath:    winTarget,
			TargetOS:      "windows",
			TargetArch:    "amd64",
			PublicKey:     pub,
			PackageProber: noopProber(),
			SelfTestRunner: func(_ context.Context, _ string) (string, error) {
				return "gag 1.8.0 (windows/amd64)\n", nil
			},
		})
		if err != nil || winRes.TargetVersion != "1.8.0" || winRes.ArchiveName != winArchiveName {
			t.Fatalf("Windows zip offline install failed: res=%+v err=%v", winRes, err)
		}

		// Offline install error cases: missing platform, invalid version, missing SHA256SUMS/sig
		if _, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
			BundlePath:    winBundle,
			TargetPath:    filepath.Join(dir, "x", "gag"),
			TargetOS:      "linux",
			TargetArch:    "arm64",
			PublicKey:     pub,
			PackageProber: noopProber(),
		}); !errors.Is(err, ErrChecksumMissing) {
			t.Fatalf("expected ErrChecksumMissing for absent platform in bundle, got %v", err)
		}
		if _, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
			BundlePath:    winBundle,
			TargetPath:    filepath.Join(dir, "x", "gag"),
			Version:       "not-semver",
			PublicKey:     pub,
			PackageProber: noopProber(),
		}); !errors.Is(err, ErrInvalidOptions) {
			t.Fatalf("expected ErrInvalidOptions for bad offline version, got %v", err)
		}
		noSumsBundle := filepath.Join(dir, "nosums.tar.gz")
		writeCustomTarGz(t, noSumsBundle, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "sub/", Typeflag: tar.TypeDir, Mode: 0o755})
			_ = tw.WriteHeader(&tar.Header{Name: "sub/readme.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2})
			_, _ = tw.Write([]byte("hi"))
		})
		if _, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
			BundlePath:    noSumsBundle,
			TargetPath:    filepath.Join(dir, "y", "gag"),
			PublicKey:     pub,
			PackageProber: noopProber(),
		}); !errors.Is(err, ErrArchiveInvalid) {
			t.Fatalf("expected ErrArchiveInvalid when SHA256SUMS missing from bundle, got %v", err)
		}

		// Bundle with SHA256SUMS but missing SHA256SUMS.sig
		noSigBundle := filepath.Join(dir, "nosig.tar.gz")
		writeCustomTarGz(t, noSigBundle, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "SHA256SUMS", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(winSums))})
			_, _ = tw.Write(winSums)
		})
		if _, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
			BundlePath:    noSigBundle,
			TargetPath:    filepath.Join(dir, "y2", "gag"),
			PublicKey:     pub,
			PackageProber: noopProber(),
		}); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature when SHA256SUMS.sig missing from bundle, got %v", err)
		}

		// Bundle with signed SHA256SUMS referencing archive not present in bundle
		missingArchBundle := filepath.Join(dir, "missing_arch.tar.gz")
		writeCustomTarGz(t, missingArchBundle, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "SHA256SUMS", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(winSums))})
			_, _ = tw.Write(winSums)
			_ = tw.WriteHeader(&tar.Header{Name: "SHA256SUMS.sig", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(winSig))})
			_, _ = tw.Write(winSig)
		})
		if _, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{
			BundlePath:    missingArchBundle,
			TargetPath:    filepath.Join(dir, "y3", "gag.exe"),
			TargetOS:      "windows",
			TargetArch:    "amd64",
			PublicKey:     pub,
			PackageProber: noopProber(),
		}); !errors.Is(err, ErrArchiveInvalid) {
			t.Fatalf("expected ErrArchiveInvalid when archive file missing from bundle, got %v", err)
		}
		if _, err := VerifyAndInstallAirGappedBundle(ctx, OfflineInstallOptions{BundlePath: winBundle}); !errors.Is(err, ErrInvalidOptions) {
			t.Fatalf("expected ErrInvalidOptions for missing TargetPath, got %v", err)
		}

		// BuildAirGappedBundle additional error paths
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{
			Version:    "1.0.0",
			OutputPath: filepath.Join(dir, "bad_extra.tar.gz"),
			Archives:   map[string][]byte{"a.tar.gz": []byte("ok")},
			PrivateKey: priv,
			ExtraFiles: map[string][]byte{"../evil": []byte("x")},
		}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected ErrInvalidOptions for unsafe ExtraFiles name, got %v", err)
		}
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{
			Version:      "1.0.0",
			OutputPath:   filepath.Join(dir, "missing_path.tar.gz"),
			ArchivePaths: []string{filepath.Join(dir, "does-not-exist.tar.gz")},
			PrivateKey:   priv,
		}); err == nil {
			t.Errorf("expected error for missing ArchivePaths file")
		}
		emptyArchFile := filepath.Join(dir, "empty.tar.gz")
		_ = os.WriteFile(emptyArchFile, nil, 0o644)
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{
			Version:      "1.0.0",
			OutputPath:   filepath.Join(dir, "empty_path.tar.gz"),
			ArchivePaths: []string{emptyArchFile},
			PrivateKey:   priv,
		}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected ErrInvalidOptions for empty archive file in ArchivePaths, got %v", err)
		}
		if _, err := BuildAirGappedBundle(AirGappedBundleOptions{
			Version:    "1.0.0",
			OutputPath: filepath.Join(dir, "bad_key.tar.gz"),
			Archives:   map[string][]byte{"a.tar.gz": []byte("ok")},
			PrivateKey: ed25519.PrivateKey("short"),
		}); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("expected ErrInvalidOptions for bad PrivateKey, got %v", err)
		}
	})

	// 7. File I/O helpers, rollback directory/fresh-restore, Check/Upgrade error paths, manifest validation
	t.Run("io_rollback_and_http_error_paths", func(t *testing.T) {
		dir := t.TempDir()

		// writeLimitedFile limit exceeded & bad path
		if err := writeLimitedFile(filepath.Join(dir, "lim"), bytes.NewReader([]byte("0123456789")), 4, 0o600); !errors.Is(err, ErrArchiveInvalid) {
			t.Errorf("expected ErrArchiveInvalid when writeLimitedFile exceeds limit, got %v", err)
		}
		if err := writeLimitedFile(filepath.Join(dir, "no-such-dir", "f"), bytes.NewReader([]byte("a")), 10, 0o600); err == nil {
			t.Errorf("expected error for writeLimitedFile into missing dir")
		}
		// copyFileSync error paths
		if err := copyFileSync(filepath.Join(dir, "missing"), filepath.Join(dir, "dst"), 0o600); err == nil {
			t.Errorf("expected error for copyFileSync missing src")
		}
		srcFile := filepath.Join(dir, "src")
		_ = os.WriteFile(srcFile, []byte("hello"), 0o600)
		if err := copyFileSync(srcFile, filepath.Join(dir, "no-such-dir", "dst"), 0o600); err == nil {
			t.Errorf("expected error for copyFileSync missing dst dir")
		}

		// Rollback when .gag.prev is a directory -> ErrNoRollbackBinary
		dirBin := filepath.Join(dir, "gag_dirprev")
		_ = os.MkdirAll(PrevBinaryPath(dirBin), 0o755)
		uDirPrev, _ := New(Options{BinaryPath: dirBin, Rollback: true, PackageProber: noopProber()})
		if _, err := uDirPrev.Rollback(ctx); !errors.Is(err, ErrNoRollbackBinary) {
			t.Errorf("expected ErrNoRollbackBinary when .gag.prev is directory, got %v", err)
		}

		// Rollback when active binary does not exist yet (restores .gag.prev cleanly)
		freshBin := filepath.Join(dir, "gag_fresh")
		v100, runner100 := buildTestBinaryForHost("1.0.0", 0)
		_ = os.WriteFile(PrevBinaryPath(freshBin), v100, 0o755)
		uFreshRb, _ := New(Options{BinaryPath: freshBin, Rollback: true, PackageProber: noopProber(), SelfTestRunner: runner100})
		rbRes, err := uFreshRb.Rollback(ctx)
		if err != nil || rbRes.RestoredVersion != "1.0.0" || rbRes.ReplacedSHA256 != "" {
			t.Errorf("rollback without existing active binary failed: res=%+v err=%v", rbRes, err)
		}

		// Default timeout constructors & Check/Upgrade error paths (missing archive entry, 404s, insecure manifest URL, invalid manifest version)
		_ = NewSafeHTTPClient(0)
		_ = NewNetguardTLSClient(nil, true, 0)

		otherSums, _ := FormatChecksums(map[string]string{"gag_1.0.0_other_arch.tar.gz": SHA256Bytes([]byte("x"))})
		otherSig, _ := SignChecksums(priv, otherSums)

		mux := http.NewServeMux()
		mux.HandleFunc("/channels/stable.json", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(ChannelManifest{Version: "not-a-semver"})
		})
		mux.HandleFunc("/channels/beta.json", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(ChannelManifest{Version: "1.0.0", ReleaseBaseURL: "http://insecure.example/v1.0.0"})
		})
		mux.HandleFunc("/v1.0.0/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(otherSums) })
		mux.HandleFunc("/v1.0.0/SHA256SUMS.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(otherSig) })
		mux.HandleFunc("/v2.0.0/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(otherSums) })
		// /v2.0.0/SHA256SUMS.sig intentionally 404

		srv := httptest.NewTLSServer(mux)
		defer srv.Close()
		client := newTestTLSClientForServer(srv)
		defer client.CloseIdleConnections()

		// Invalid manifest version -> ErrVersionNotFound
		uBadVer, _ := New(Options{BinaryPath: filepath.Join(dir, "b1"), BaseURL: srv.URL, PublicKey: pub, HTTPClient: client, PackageProber: noopProber()})
		if _, err := uBadVer.Check(ctx); !errors.Is(err, ErrVersionNotFound) {
			t.Errorf("expected ErrVersionNotFound for bad manifest version, got %v", err)
		}
		// Insecure ReleaseBaseURL inside manifest -> ErrInsecureTransport
		uInsecMan, _ := New(Options{BinaryPath: filepath.Join(dir, "b1"), Channel: ChannelBeta, BaseURL: srv.URL, PublicKey: pub, HTTPClient: client, PackageProber: noopProber()})
		if _, err := uInsecMan.Check(ctx); !errors.Is(err, ErrInsecureTransport) {
			t.Errorf("expected ErrInsecureTransport for http ReleaseBaseURL in manifest, got %v", err)
		}
		// Missing archive entry in SHA256SUMS -> ErrChecksumMissing (both Check and Upgrade)
		uMissArch, _ := New(Options{BinaryPath: filepath.Join(dir, "b1"), Version: "1.0.0", BaseURL: srv.URL, PublicKey: pub, HTTPClient: client, PackageProber: noopProber()})
		if _, err := uMissArch.Check(ctx); !errors.Is(err, ErrChecksumMissing) {
			t.Errorf("expected ErrChecksumMissing in Check, got %v", err)
		}
		if _, err := uMissArch.Upgrade(ctx); !errors.Is(err, ErrChecksumMissing) {
			t.Errorf("expected ErrChecksumMissing in Upgrade, got %v", err)
		}
		// Missing signature file (404) -> ErrVersionNotFound (both Check and Upgrade)
		uMissSig, _ := New(Options{BinaryPath: filepath.Join(dir, "b1"), Version: "2.0.0", BaseURL: srv.URL, PublicKey: pub, HTTPClient: client, PackageProber: noopProber()})
		if _, err := uMissSig.Check(ctx); !errors.Is(err, ErrVersionNotFound) {
			t.Errorf("expected ErrVersionNotFound on missing sig in Check, got %v", err)
		}
		if _, err := uMissSig.Upgrade(ctx); !errors.Is(err, ErrVersionNotFound) {
			t.Errorf("expected ErrVersionNotFound on missing sig in Upgrade, got %v", err)
		}
		// Missing SHA256SUMS (404) -> ErrVersionNotFound
		uMissSums, _ := New(Options{BinaryPath: filepath.Join(dir, "b1"), Version: "3.0.0", BaseURL: srv.URL, PublicKey: pub, HTTPClient: client, PackageProber: noopProber()})
		if _, err := uMissSums.Upgrade(ctx); !errors.Is(err, ErrVersionNotFound) {
			t.Errorf("expected ErrVersionNotFound on missing SHA256SUMS, got %v", err)
		}

		// ParseFlags with explicit stderr writer and unknown flag
		var errBuf bytes.Buffer
		if _, err := ParseFlags([]string{"--unknown-flag"}, &errBuf); !errors.Is(err, ErrInvalidOptions) || errBuf.Len() == 0 {
			t.Errorf("expected ErrInvalidOptions and stderr output for unknown flag, got %v", err)
		}
		if cmpInt(5, 5) != 0 {
			t.Errorf("cmpInt(5, 5) must return 0")
		}
	})
}
