package upgrade

import (
	"errors"
	"fmt"
)

// Exit codes for CLI integration.
const (
	ExitCodeOK          = 0
	ExitCodeError       = 1
	ExitCodeManagedPath = 2
	ExitCodeInvalidArgs = 2
)

// Sentinel errors returned by the upgrade and supply-chain engine.
var (
	ErrInsecureTransport = errors.New("upgrade: insecure transport (HTTPS required)")
	ErrInvalidSignature  = errors.New("upgrade: invalid Ed25519 signature")
	ErrChecksumMismatch  = errors.New("upgrade: archive SHA-256 checksum mismatch")
	ErrChecksumMissing   = errors.New("upgrade: archive entry missing from SHA256SUMS")
	ErrArchMismatch      = errors.New("upgrade: binary OS/architecture mismatch")
	ErrSelfTestFailed    = errors.New("upgrade: staged binary self-test failed")
	ErrNoRollbackBinary  = errors.New("upgrade: previous backup binary (.gag.prev) not found")
	ErrInvalidOptions    = errors.New("upgrade: invalid options")
	ErrVersionNotFound   = errors.New("upgrade: release version not found")
	ErrManagedPath       = errors.New("upgrade: binary is managed by an external package manager")
	ErrArchiveInvalid    = errors.New("upgrade: invalid or unsafe release archive")
)

// PackageManager identifies an external package manager owning the gag binary.
type PackageManager string

const (
	PackageManagerHomebrew PackageManager = "homebrew"
	PackageManagerDPKG     PackageManager = "dpkg"
	PackageManagerRPM      PackageManager = "rpm"
)

// ManagedPathError is returned when the target executable is owned by an
// external package manager (Homebrew, dpkg, or rpm). Self-overwrite is strictly
// refused with ExitCode == 2 and the exact package manager upgrade command.
type ManagedPathError struct {
	Path           string
	ResolvedPath   string
	Manager        PackageManager
	UpgradeCommand string
	ExitCode       int
	Detail         string
}

// Error implements the error interface with actionable upgrade guidance.
func (e *ManagedPathError) Error() string {
	path := e.Path
	if e.ResolvedPath != "" && e.ResolvedPath != e.Path {
		path = fmt.Sprintf("%s -> %s", e.Path, e.ResolvedPath)
	}
	if e.Detail != "" {
		return fmt.Sprintf(
			"%s: %s (%s: %s); run `%s` instead",
			ErrManagedPath.Error(),
			path,
			e.Manager,
			e.Detail,
			e.UpgradeCommand,
		)
	}
	return fmt.Sprintf(
		"%s: %s (%s); run `%s` instead",
		ErrManagedPath.Error(),
		path,
		e.Manager,
		e.UpgradeCommand,
	)
}

// Unwrap returns ErrManagedPath so callers can match via errors.Is.
func (e *ManagedPathError) Unwrap() error {
	return ErrManagedPath
}

// ExitCodeForError maps an upgrade error to its deterministic CLI exit code.
func ExitCodeForError(err error) int {
	if err == nil {
		return ExitCodeOK
	}
	var managed *ManagedPathError
	if errors.As(err, &managed) {
		if managed.ExitCode > 0 {
			return managed.ExitCode
		}
		return ExitCodeManagedPath
	}
	if errors.Is(err, ErrInvalidOptions) {
		return ExitCodeInvalidArgs
	}
	return ExitCodeError
}
