package upgrade

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the open-source GitHub Releases download base URL.
	DefaultBaseURL = "https://github.com/peter061112/gag/releases/download"
	// DefaultRepositoryURL is the canonical open-source repository URL.
	DefaultRepositoryURL = "https://github.com/peter061112/gag"

	defaultSelfTestTimeout = 5 * time.Second
)

// Channel selects the release track for self-upgrade discovery.
type Channel string

const (
	ChannelStable Channel = "stable"
	ChannelBeta   Channel = "beta"
)

// Platform represents an OS/architecture distribution target.
type Platform struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

// String returns the "<os>/<arch>" representation of the platform.
func (p Platform) String() string {
	return p.OS + "/" + p.Arch
}

// SupportedPlatforms returns the 5 canonical release platforms for gag.
func SupportedPlatforms() []Platform {
	return []Platform{
		{OS: "linux", Arch: "amd64"},
		{OS: "linux", Arch: "arm64"},
		{OS: "darwin", Arch: "amd64"},
		{OS: "darwin", Arch: "arm64"},
		{OS: "windows", Arch: "amd64"},
	}
}

// BinaryName returns the executable filename for the given target OS.
func BinaryName(goos string) string {
	if strings.EqualFold(goos, "windows") {
		return "gag.exe"
	}
	return "gag"
}

// ArchiveName returns the canonical release archive filename for version/os/arch.
func ArchiveName(version, goos, goarch string) string {
	ver := NormalizeVersion(version)
	ext := "tar.gz"
	if strings.EqualFold(goos, "windows") {
		ext = "zip"
	}
	return fmt.Sprintf("gag_%s_%s_%s.%s", ver, strings.ToLower(goos), strings.ToLower(goarch), ext)
}

// PrevBinaryPath returns the backup path used to preserve the previous binary
// for one-click rollback (`<bin>.gag.prev`).
func PrevBinaryPath(binPath string) string {
	return binPath + ".gag.prev"
}

// SelfTestRunner executes a staged or backup binary with `--version` and returns
// its combined output. Returning a non-nil error fails the self-test gate.
type SelfTestRunner func(ctx context.Context, binPath string) (string, error)

// Options configures the self-upgrade and rollback engine.
type Options struct {
	// BinaryPath is the path to the gag executable to upgrade or roll back.
	// Defaults to os.Executable() when empty.
	BinaryPath string

	// CurrentVersion is the version of the currently running binary (e.g. "0.2.0").
	CurrentVersion string

	// CheckOnly corresponds to `--check`: check for updates without modifying disk.
	CheckOnly bool

	// Channel corresponds to `--channel stable|beta` (defaults to "stable").
	Channel Channel

	// Version corresponds to `--version <semver>` to pin an exact release version.
	Version string

	// Rollback corresponds to `--rollback`: restore `<bin>.gag.prev` after self-test.
	Rollback bool

	// BaseURL corresponds to `--base-url <https-url>` (defaults to DefaultBaseURL).
	BaseURL string

	// TargetOS and TargetArch default to runtime.GOOS and runtime.GOARCH.
	TargetOS   string
	TargetArch string

	// PublicKey is the pinned Ed25519 public key used to verify SHA256SUMS.sig.
	// Defaults to DefaultReleasePublicKey().
	PublicKey ed25519.PublicKey

	// Optional injectable collaborators for deterministic unit testing.
	HTTPClient      *http.Client
	PackageProber   PackageProber
	SelfTestRunner  SelfTestRunner
	SelfTestTimeout time.Duration
	HTTPTimeout     time.Duration
}

// ParseFlags parses `gag upgrade` CLI flags into Options.
func ParseFlags(args []string, stderr io.Writer) (Options, error) {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	} else {
		fs.SetOutput(io.Discard)
	}

	var opts Options
	var channelStr string
	fs.BoolVar(&opts.CheckOnly, "check", false, "check whether a newer version is available without modifying the binary")
	fs.StringVar(&channelStr, "channel", string(ChannelStable), "release channel (stable or beta)")
	fs.StringVar(&opts.Version, "version", "", "install a specific semver release version")
	fs.BoolVar(&opts.Rollback, "rollback", false, "roll back to the previous verified binary (.gag.prev)")
	fs.StringVar(&opts.BaseURL, "base-url", DefaultBaseURL, "HTTPS base URL for release artifacts")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Options{}, flag.ErrHelp
		}
		return Options{}, fmt.Errorf("%w: %v", ErrInvalidOptions, err)
	}
	if fs.NArg() > 0 {
		return Options{}, fmt.Errorf("%w: unexpected positional arguments: %s", ErrInvalidOptions, strings.Join(fs.Args(), " "))
	}

	opts.Channel = Channel(strings.ToLower(strings.TrimSpace(channelStr)))
	if err := validateStructuralOptions(&opts); err != nil {
		return Options{}, err
	}
	return opts, nil
}

// ChannelManifest describes the latest release published on a channel
// (`<base-url>/channels/<channel>.json`).
type ChannelManifest struct {
	Version        string            `json:"version"`
	TagName        string            `json:"tag_name,omitempty"`
	Channel        Channel           `json:"channel,omitempty"`
	Prerelease     bool              `json:"prerelease,omitempty"`
	PublishedAt    string            `json:"published_at,omitempty"`
	ReleaseBaseURL string            `json:"release_base_url,omitempty"`
	ChecksumsURL   string            `json:"checksums_url,omitempty"`
	SignatureURL   string            `json:"signature_url,omitempty"`
	Assets         map[string]string `json:"assets,omitempty"`
}

// CheckResult reports the outcome of a read-only update check (`--check`).
type CheckResult struct {
	CurrentVersion  string  `json:"current_version"`
	LatestVersion   string  `json:"latest_version"`
	Channel         Channel `json:"channel"`
	UpdateAvailable bool    `json:"update_available"`
	ArchiveName     string  `json:"archive_name"`
	ExpectedSHA256  string  `json:"expected_sha256,omitempty"`
	ManagedBy       string  `json:"managed_by,omitempty"`
	UpgradeHint     string  `json:"upgrade_hint,omitempty"`
	TargetOS        string  `json:"target_os"`
	TargetArch      string  `json:"target_arch"`
}

// UpgradeResult reports a completed verified upgrade or offline install.
type UpgradeResult struct {
	PreviousVersion string  `json:"previous_version,omitempty"`
	TargetVersion   string  `json:"target_version"`
	Channel         Channel `json:"channel,omitempty"`
	BinaryPath      string  `json:"binary_path"`
	PrevBinaryPath  string  `json:"prev_binary_path,omitempty"`
	PreviousSHA256  string  `json:"previous_sha256,omitempty"`
	NewSHA256       string  `json:"new_sha256"`
	ArchiveName     string  `json:"archive_name"`
	ArchiveSHA256   string  `json:"archive_sha256"`
	SelfTestOutput  string  `json:"self_test_output"`
	Offline         bool    `json:"offline,omitempty"`
}

// RollbackResult reports a completed one-click rollback (`--rollback`).
type RollbackResult struct {
	RestoredVersion string `json:"restored_version"`
	BinaryPath      string `json:"binary_path"`
	PrevBinaryPath  string `json:"prev_binary_path"`
	RestoredSHA256  string `json:"restored_sha256"`
	ReplacedSHA256  string `json:"replaced_sha256,omitempty"`
	SelfTestOutput  string `json:"self_test_output"`
}

// RunResult unifies the output of Check, Upgrade, or Rollback when invoked via Run.
type RunResult struct {
	Mode     string          `json:"mode"` // "check", "upgrade", or "rollback"
	Check    *CheckResult    `json:"check,omitempty"`
	Upgrade  *UpgradeResult  `json:"upgrade,omitempty"`
	Rollback *RollbackResult `json:"rollback,omitempty"`
}

// Upgrader executes verified self-upgrades, checks, and rollbacks enforcing all
// five hard security gates.
type Upgrader struct {
	opts            Options
	binaryPath      string
	targetOS        string
	targetArch      string
	channel         Channel
	baseURL         string
	publicKey       ed25519.PublicKey
	httpClient      *http.Client
	prober          PackageProber
	selfTestRunner  SelfTestRunner
	selfTestTimeout time.Duration
}

// New constructs an Upgrader from opts, validating structural options and
// wiring defaults for transport, pinned public key, and target platform.
func New(opts Options) (*Upgrader, error) {
	if err := validateStructuralOptions(&opts); err != nil {
		return nil, err
	}

	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("upgrade: resolve current executable: %w", err)
		}
		binPath = exe
	}
	binPath = filepath.Clean(binPath)

	targetOS := strings.ToLower(strings.TrimSpace(opts.TargetOS))
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	targetArch := strings.ToLower(strings.TrimSpace(opts.TargetArch))
	if targetArch == "" {
		targetArch = runtime.GOARCH
	}

	channel := opts.Channel
	if channel == "" {
		channel = ChannelStable
	}

	baseURL := strings.TrimSpace(opts.BaseURL)
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}

	pubKey := opts.PublicKey
	if len(pubKey) == 0 {
		pubKey = DefaultReleasePublicKey()
	}

	timeout := opts.HTTPTimeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}

	var client *http.Client
	if opts.HTTPClient != nil {
		client = wrapHTTPSOnlyClient(opts.HTTPClient, defaultMaxRedirects)
	} else {
		client = NewSafeHTTPClient(timeout)
	}

	prober := opts.PackageProber
	if prober == nil {
		prober = DefaultPackageProber()
	}

	stTimeout := opts.SelfTestTimeout
	if stTimeout <= 0 {
		stTimeout = defaultSelfTestTimeout
	}

	stRunner := opts.SelfTestRunner
	if stRunner == nil {
		stRunner = defaultSelfTestRunner
	}

	return &Upgrader{
		opts:            opts,
		binaryPath:      binPath,
		targetOS:        targetOS,
		targetArch:      targetArch,
		channel:         channel,
		baseURL:         baseURL,
		publicKey:       pubKey,
		httpClient:      client,
		prober:          prober,
		selfTestRunner:  stRunner,
		selfTestTimeout: stTimeout,
	}, nil
}

func validateStructuralOptions(opts *Options) error {
	if opts.CheckOnly && opts.Rollback {
		return fmt.Errorf("%w: --check and --rollback are mutually exclusive", ErrInvalidOptions)
	}
	if opts.Rollback && strings.TrimSpace(opts.Version) != "" {
		return fmt.Errorf("%w: --rollback and --version are mutually exclusive", ErrInvalidOptions)
	}
	if opts.Channel != "" && opts.Channel != ChannelStable && opts.Channel != ChannelBeta {
		return fmt.Errorf("%w: unsupported channel %q (want %q or %q)", ErrInvalidOptions, opts.Channel, ChannelStable, ChannelBeta)
	}
	if strings.TrimSpace(opts.Version) != "" {
		if _, err := ParseSemver(opts.Version); err != nil {
			return fmt.Errorf("%w: invalid --version %q: %v", ErrInvalidOptions, opts.Version, err)
		}
	}
	return nil
}

// Run dispatches to Rollback, Check, or Upgrade according to Options.
func (u *Upgrader) Run(ctx context.Context) (*RunResult, error) {
	switch {
	case u.opts.Rollback:
		res, err := u.Rollback(ctx)
		if err != nil {
			return nil, err
		}
		return &RunResult{Mode: "rollback", Rollback: res}, nil
	case u.opts.CheckOnly:
		res, err := u.Check(ctx)
		if err != nil {
			return nil, err
		}
		return &RunResult{Mode: "check", Check: res}, nil
	default:
		res, err := u.Upgrade(ctx)
		if err != nil {
			return nil, err
		}
		return &RunResult{Mode: "upgrade", Upgrade: res}, nil
	}
}

type resolvedRelease struct {
	version      string
	archiveName  string
	checksumsURL string
	signatureURL string
	archiveURL   string
}

func (u *Upgrader) resolveRelease(ctx context.Context) (*resolvedRelease, error) {
	// Gate 2: Mandatory HTTPS on base URL before any network call.
	if _, err := ValidateHTTPSURL(u.baseURL); err != nil {
		return nil, err
	}
	trimmedBase := strings.TrimRight(u.baseURL, "/")

	var manifest *ChannelManifest
	version := strings.TrimSpace(u.opts.Version)
	if version == "" {
		manifestURL := fmt.Sprintf("%s/channels/%s.json", trimmedBase, u.channel)
		raw, err := fetchHTTPSBytes(ctx, u.httpClient, manifestURL, defaultMaxMetadataLen)
		if err != nil {
			return nil, err
		}
		var m ChannelManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("upgrade: decode channel manifest: %w", err)
		}
		version = strings.TrimSpace(m.Version)
		if version == "" {
			version = strings.TrimSpace(m.TagName)
		}
		if _, err := ParseSemver(version); err != nil {
			return nil, fmt.Errorf("%w: manifest returned invalid version %q", ErrVersionNotFound, version)
		}
		manifest = &m
	}

	normVer := NormalizeVersion(version)
	tagVer := TagVersion(normVer)
	archiveName := ArchiveName(normVer, u.targetOS, u.targetArch)

	releaseBase := trimmedBase + "/" + tagVer
	checksumsURL := releaseBase + "/SHA256SUMS"
	signatureURL := releaseBase + "/SHA256SUMS.sig"
	archiveURL := releaseBase + "/" + archiveName

	if manifest != nil {
		if strings.TrimSpace(manifest.ReleaseBaseURL) != "" {
			releaseBase = strings.TrimRight(strings.TrimSpace(manifest.ReleaseBaseURL), "/")
			checksumsURL = releaseBase + "/SHA256SUMS"
			signatureURL = releaseBase + "/SHA256SUMS.sig"
			archiveURL = releaseBase + "/" + archiveName
		}
		if strings.TrimSpace(manifest.ChecksumsURL) != "" {
			checksumsURL = strings.TrimSpace(manifest.ChecksumsURL)
		}
		if strings.TrimSpace(manifest.SignatureURL) != "" {
			signatureURL = strings.TrimSpace(manifest.SignatureURL)
		}
		if manifest.Assets != nil {
			if custom, ok := manifest.Assets[archiveName]; ok && strings.TrimSpace(custom) != "" {
				archiveURL = strings.TrimSpace(custom)
			}
		}
	}

	// Gate 2: Validate every resolved URL is strictly HTTPS.
	for _, targetURL := range []string{checksumsURL, signatureURL, archiveURL} {
		if _, err := ValidateHTTPSURL(targetURL); err != nil {
			return nil, err
		}
	}

	return &resolvedRelease{
		version:      normVer,
		archiveName:  archiveName,
		checksumsURL: checksumsURL,
		signatureURL: signatureURL,
		archiveURL:   archiveURL,
	}, nil
}

// Check performs a read-only verified release check (`gag upgrade --check`).
// It enforces Gate 2 (HTTPS) and Gate 3a (Ed25519 signature verification on SHA256SUMS)
// and reports whether the current binary is managed by an external package manager.
func (u *Upgrader) Check(ctx context.Context) (*CheckResult, error) {
	rel, err := u.resolveRelease(ctx)
	if err != nil {
		return nil, err
	}

	sumsBytes, err := fetchHTTPSBytes(ctx, u.httpClient, rel.checksumsURL, defaultMaxMetadataLen)
	if err != nil {
		return nil, err
	}
	sigBytes, err := fetchHTTPSBytes(ctx, u.httpClient, rel.signatureURL, defaultMaxMetadataLen)
	if err != nil {
		return nil, err
	}
	if err := VerifyChecksumsSignature(u.publicKey, sumsBytes, sigBytes); err != nil {
		return nil, err
	}
	checksums, err := ParseChecksums(sumsBytes)
	if err != nil {
		return nil, err
	}
	expectedSHA, ok := checksums[rel.archiveName]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrChecksumMissing, rel.archiveName)
	}

	updateAvailable := true
	cur := strings.TrimSpace(u.opts.CurrentVersion)
	if cur != "" {
		if cmp, cmpErr := CompareSemver(rel.version, cur); cmpErr == nil {
			updateAvailable = cmp > 0
		}
	}

	res := &CheckResult{
		CurrentVersion:  NormalizeVersion(cur),
		LatestVersion:   rel.version,
		Channel:         u.channel,
		UpdateAvailable: updateAvailable,
		ArchiveName:     rel.archiveName,
		ExpectedSHA256:  expectedSHA,
		TargetOS:        u.targetOS,
		TargetArch:      u.targetArch,
	}

	if mErr := CheckManagedPath(ctx, u.binaryPath, u.prober); mErr != nil {
		var managed *ManagedPathError
		if errors.As(mErr, &managed) {
			res.ManagedBy = string(managed.Manager)
			res.UpgradeHint = managed.UpgradeCommand
		}
	}

	return res, nil
}

// Upgrade performs a full verified self-upgrade enforcing all security gates:
// Gate 1 (managed path guard), Gate 2 (mandatory HTTPS), Gate 3 (Ed25519 sig +
// SHA-256 checksum + binary OS/arch header), and Gate 4 (staged `--version`
// self-test + `.gag.prev` backup + atomic rename + guaranteed staging cleanup).
func (u *Upgrader) Upgrade(ctx context.Context) (*UpgradeResult, error) {
	// Gate 1: Refuse overwriting package-manager managed binaries.
	if err := CheckManagedPath(ctx, u.binaryPath, u.prober); err != nil {
		return nil, err
	}

	// Gate 2: Resolve release URLs (strictly HTTPS).
	rel, err := u.resolveRelease(ctx)
	if err != nil {
		return nil, err
	}

	// Download & verify SHA256SUMS + SHA256SUMS.sig before downloading the archive.
	sumsBytes, err := fetchHTTPSBytes(ctx, u.httpClient, rel.checksumsURL, defaultMaxMetadataLen)
	if err != nil {
		return nil, err
	}
	sigBytes, err := fetchHTTPSBytes(ctx, u.httpClient, rel.signatureURL, defaultMaxMetadataLen)
	if err != nil {
		return nil, err
	}

	// Gate 3a: Verify Ed25519 signature against pinned public key.
	if err := VerifyChecksumsSignature(u.publicKey, sumsBytes, sigBytes); err != nil {
		return nil, err
	}

	checksums, err := ParseChecksums(sumsBytes)
	if err != nil {
		return nil, err
	}
	expectedSHA, ok := checksums[rel.archiveName]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrChecksumMissing, rel.archiveName)
	}

	// Prepare same-filesystem staging directory and ALWAYS clean it on exit.
	binDir := filepath.Dir(u.binaryPath)
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return nil, fmt.Errorf("upgrade: ensure target directory %s: %w", binDir, err)
	}
	stagingDir, err := os.MkdirTemp(binDir, ".gag-upgrade-*")
	if err != nil {
		return nil, fmt.Errorf("upgrade: create staging dir: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(stagingDir)
	}()

	archivePath := filepath.Join(stagingDir, rel.archiveName)
	archiveFile, err := os.OpenFile(archivePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("upgrade: create staging archive file: %w", err)
	}
	_, dlErr := fetchHTTPSToWriter(ctx, u.httpClient, rel.archiveURL, archiveFile, defaultMaxArchiveLen)
	closeErr := archiveFile.Close()
	if dlErr != nil {
		return nil, dlErr
	}
	if closeErr != nil {
		return nil, fmt.Errorf("upgrade: close staging archive file: %w", closeErr)
	}

	// Gate 3b, 3c, 4a, 4b: verify archive checksum, extract, verify binary arch,
	// self-test staged binary, preserve .gag.prev, and atomically rename into place.
	res, err := installVerifiedArchive(ctx, verifiedInstallParams{
		archivePath:     archivePath,
		archiveName:     rel.archiveName,
		expectedSHA256:  expectedSHA,
		targetVersion:   rel.version,
		previousVersion: NormalizeVersion(u.opts.CurrentVersion),
		channel:         u.channel,
		binaryPath:      u.binaryPath,
		stagingDir:      stagingDir,
		targetOS:        u.targetOS,
		targetArch:      u.targetArch,
		selfTestRunner:  u.selfTestRunner,
		selfTestTimeout: u.selfTestTimeout,
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// Rollback enforces Gate 1 (managed path guard) and Gate 5 (verifies
// `<bin>.gag.prev` architecture and `--version` self-test exit 0 before
// atomically swapping it back into place).
func (u *Upgrader) Rollback(ctx context.Context) (*RollbackResult, error) {
	// Gate 1: Refuse modifying package-manager managed binaries.
	if err := CheckManagedPath(ctx, u.binaryPath, u.prober); err != nil {
		return nil, err
	}

	prevPath := PrevBinaryPath(u.binaryPath)
	info, err := os.Stat(prevPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNoRollbackBinary, prevPath)
		}
		return nil, fmt.Errorf("upgrade: stat backup binary %s: %w", prevPath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrNoRollbackBinary, prevPath)
	}

	// Verify backup binary header matches target OS/Arch before running it.
	if err := VerifyBinaryArch(prevPath, u.targetOS, u.targetArch); err != nil {
		return nil, err
	}

	// Gate 5: Run `<bin>.gag.prev --version` self-test and confirm exit 0 + valid gag output.
	selfTestOut, restoredVer, err := runBinarySelfTest(ctx, prevPath, "", u.selfTestRunner, u.selfTestTimeout)
	if err != nil {
		return nil, fmt.Errorf("%w: rollback backup verification failed: %v", ErrSelfTestFailed, err)
	}

	restoredSHA, err := SHA256File(prevPath)
	if err != nil {
		return nil, fmt.Errorf("upgrade: hash backup binary: %w", err)
	}

	binDir := filepath.Dir(u.binaryPath)
	stagingDir, err := os.MkdirTemp(binDir, ".gag-rollback-*")
	if err != nil {
		return nil, fmt.Errorf("upgrade: create rollback staging dir: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(stagingDir)
	}()

	var replacedSHA string
	var swapCopyPath string
	if curInfo, statErr := os.Stat(u.binaryPath); statErr == nil && curInfo.Mode().IsRegular() {
		replacedSHA, err = SHA256File(u.binaryPath)
		if err != nil {
			return nil, fmt.Errorf("upgrade: hash current binary: %w", err)
		}
		swapCopyPath = filepath.Join(stagingDir, "current.swap")
		if err := copyFileSync(u.binaryPath, swapCopyPath, 0o755); err != nil {
			return nil, fmt.Errorf("upgrade: stage current binary for swap: %w", err)
		}
	}

	// Atomic rename of verified backup into active binary path.
	if err := os.Rename(prevPath, u.binaryPath); err != nil {
		return nil, fmt.Errorf("upgrade: atomic rollback rename: %w", err)
	}

	// Complete swap by placing replaced binary into `<bin>.gag.prev` if it existed.
	if swapCopyPath != "" {
		_ = os.Rename(swapCopyPath, prevPath)
	}

	return &RollbackResult{
		RestoredVersion: restoredVer,
		BinaryPath:      u.binaryPath,
		PrevBinaryPath:  prevPath,
		RestoredSHA256:  restoredSHA,
		ReplacedSHA256:  replacedSHA,
		SelfTestOutput:  selfTestOut,
	}, nil
}

type verifiedInstallParams struct {
	archivePath     string
	archiveName     string
	expectedSHA256  string
	targetVersion   string
	previousVersion string
	channel         Channel
	binaryPath      string
	stagingDir      string
	targetOS        string
	targetArch      string
	selfTestRunner  SelfTestRunner
	selfTestTimeout time.Duration
	offline         bool
}

func installVerifiedArchive(ctx context.Context, p verifiedInstallParams) (*UpgradeResult, error) {
	// Gate 3b: Verify archive SHA-256 against signed SHA256SUMS.
	actualArchiveSHA, err := VerifyFileSHA256(p.archivePath, p.expectedSHA256)
	if err != nil {
		return nil, err
	}

	extractDir := filepath.Join(p.stagingDir, "extracted")
	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		return nil, fmt.Errorf("upgrade: create extract dir: %w", err)
	}

	binName := BinaryName(p.targetOS)
	stagedBinPath, err := extractBinaryFromArchive(p.archivePath, extractDir, binName)
	if err != nil {
		return nil, err
	}

	// Gate 3c: Verify binary header OS & CPU architecture match target.
	if err := VerifyBinaryArch(stagedBinPath, p.targetOS, p.targetArch); err != nil {
		return nil, err
	}

	// Gate 4a: Staged `<staging>/gag --version` self-test (exit 0 + matching version).
	runner := p.selfTestRunner
	if runner == nil {
		runner = defaultSelfTestRunner
	}
	timeout := p.selfTestTimeout
	if timeout <= 0 {
		timeout = defaultSelfTestTimeout
	}
	selfTestOut, _, err := runBinarySelfTest(ctx, stagedBinPath, p.targetVersion, runner, timeout)
	if err != nil {
		return nil, err
	}

	newBinSHA, err := SHA256File(stagedBinPath)
	if err != nil {
		return nil, fmt.Errorf("upgrade: hash staged binary: %w", err)
	}

	// Gate 4b: Preserve current binary as `<bin>.gag.prev` and atomically rename staged binary into place.
	prevPath := PrevBinaryPath(p.binaryPath)
	var prevSHA string
	var hadExisting bool

	if curInfo, statErr := os.Stat(p.binaryPath); statErr == nil && curInfo.Mode().IsRegular() {
		hadExisting = true
		prevSHA, err = SHA256File(p.binaryPath)
		if err != nil {
			return nil, fmt.Errorf("upgrade: hash existing binary: %w", err)
		}
		prevTmp := filepath.Join(p.stagingDir, "prev.tmp")
		if err := copyFileSync(p.binaryPath, prevTmp, 0o755); err != nil {
			return nil, fmt.Errorf("upgrade: back up existing binary: %w", err)
		}
		if err := os.Rename(prevTmp, prevPath); err != nil {
			return nil, fmt.Errorf("upgrade: atomic backup rename: %w", err)
		}
	}

	if err := os.Rename(stagedBinPath, p.binaryPath); err != nil {
		return nil, fmt.Errorf("upgrade: atomic replace rename: %w", err)
	}

	res := &UpgradeResult{
		PreviousVersion: p.previousVersion,
		TargetVersion:   NormalizeVersion(p.targetVersion),
		Channel:         p.channel,
		BinaryPath:      p.binaryPath,
		NewSHA256:       newBinSHA,
		ArchiveName:     p.archiveName,
		ArchiveSHA256:   actualArchiveSHA,
		SelfTestOutput:  selfTestOut,
		Offline:         p.offline,
	}
	if hadExisting {
		res.PrevBinaryPath = prevPath
		res.PreviousSHA256 = prevSHA
	}
	return res, nil
}

func defaultSelfTestRunner(ctx context.Context, binPath string) (string, error) {
	cmd := exec.CommandContext(ctx, binPath, "--version")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runBinarySelfTest(
	ctx context.Context,
	binPath string,
	expectedVersion string,
	runner SelfTestRunner,
	timeout time.Duration,
) (string, string, error) {
	testCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawOut, err := runner(testCtx, binPath)
	trimmed := strings.TrimSpace(rawOut)
	if err != nil {
		return trimmed, "", fmt.Errorf("%w: `%s --version` failed: %v (output=%q)", ErrSelfTestFailed, filepath.Base(binPath), err, trimmed)
	}

	reportedVer, ok := parseVersionOutput(trimmed)
	if !ok {
		return trimmed, "", fmt.Errorf("%w: unexpected `--version` output %q", ErrSelfTestFailed, trimmed)
	}

	if expectedVersion != "" {
		want := NormalizeVersion(expectedVersion)
		if reportedVer != want {
			return trimmed, reportedVer, fmt.Errorf("%w: version mismatch (want %q, got %q)", ErrSelfTestFailed, want, reportedVer)
		}
	}

	return trimmed, reportedVer, nil
}

func parseVersionOutput(output string) (string, bool) {
	firstLine := output
	if nl := strings.IndexByte(firstLine, '\n'); nl >= 0 {
		firstLine = firstLine[:nl]
	}
	firstLine = strings.TrimSpace(firstLine)
	if !strings.HasPrefix(firstLine, "gag ") {
		return "", false
	}
	fields := strings.Fields(firstLine)
	if len(fields) < 2 {
		return "", false
	}
	ver := NormalizeVersion(fields[1])
	if ver == "" {
		return "", false
	}
	return ver, true
}

func copyFileSync(srcPath, dstPath string, mode os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	return os.Chmod(dstPath, mode)
}

// Semver represents a parsed Semantic Version 2.0 value.
type Semver struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
	Build      string
}

// NormalizeVersion strips an optional leading "v" and trims surrounding spaces.
func NormalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

// TagVersion returns a canonical "v"-prefixed release tag for v.
func TagVersion(v string) string {
	norm := NormalizeVersion(v)
	if norm == "" {
		return ""
	}
	return "v" + norm
}

// ParseSemver parses a SemVer 2.0 version string with optional leading "v".
func ParseSemver(raw string) (Semver, error) {
	s := NormalizeVersion(raw)
	if s == "" {
		return Semver{}, fmt.Errorf("empty semver")
	}

	var build string
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build = s[idx+1:]
		s = s[:idx]
		if build == "" {
			return Semver{}, fmt.Errorf("empty build metadata in %q", raw)
		}
	}

	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
		if pre == "" {
			return Semver{}, fmt.Errorf("empty prerelease in %q", raw)
		}
	}

	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Semver{}, fmt.Errorf("expected MAJOR.MINOR.PATCH in %q", raw)
	}
	nums := [3]int{}
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return Semver{}, fmt.Errorf("invalid numeric identifier %q in %q", part, raw)
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return Semver{}, fmt.Errorf("invalid version number %q in %q", part, raw)
		}
		nums[i] = n
	}

	return Semver{
		Major:      nums[0],
		Minor:      nums[1],
		Patch:      nums[2],
		Prerelease: pre,
		Build:      build,
	}, nil
}

// CompareSemver returns -1 if a < b, 0 if a == b, and +1 if a > b per SemVer 2.0.
func CompareSemver(a, b string) (int, error) {
	va, err := ParseSemver(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseSemver(b)
	if err != nil {
		return 0, err
	}
	if va.Major != vb.Major {
		return cmpInt(va.Major, vb.Major), nil
	}
	if va.Minor != vb.Minor {
		return cmpInt(va.Minor, vb.Minor), nil
	}
	if va.Patch != vb.Patch {
		return cmpInt(va.Patch, vb.Patch), nil
	}
	if va.Prerelease == vb.Prerelease {
		return 0, nil
	}
	if va.Prerelease == "" {
		return 1, nil
	}
	if vb.Prerelease == "" {
		return -1, nil
	}
	return comparePrerelease(va.Prerelease, vb.Prerelease), nil
}

func comparePrerelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	minLen := len(pa)
	if len(pb) < minLen {
		minLen = len(pb)
	}
	for i := 0; i < minLen; i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, errA := strconv.Atoi(pa[i])
		nb, errB := strconv.Atoi(pb[i])
		switch {
		case errA == nil && errB == nil:
			return cmpInt(na, nb)
		case errA == nil:
			return -1 // numeric identifiers have lower precedence than non-numeric
		case errB == nil:
			return 1
		default:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return cmpInt(len(pa), len(pb))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
