package spi

import "errors"

// Sentinel errors shared across storage, coordination, security, and sandbox SPIs.
var (
	ErrNotFound                  = errors.New("spi: not found")
	ErrConflict                  = errors.New("spi: conflict")
	ErrReadOnlyAccount           = errors.New("spi: read-only account")
	ErrLeaseLost                 = errors.New("spi: lease lost")
	ErrContentRevConflict        = errors.New("spi: content revision conflict")
	ErrSessionDeleted            = errors.New("spi: session deleted")
	ErrForbiddenExecutableBlob   = errors.New("spi: forbidden executable blob")
	ErrCiphertextIntegrityFailed = errors.New("spi: ciphertext integrity failed")
	ErrSandboxBackendUnavailable = errors.New("spi: sandbox backend unavailable")
	ErrNotGitRepo                = errors.New("spi: not a git repository")
	ErrSymlinkEscape             = errors.New("spi: symlink escape")

	ErrQuotaExceeded   = errors.New("spi: quota exceeded")
	ErrInvalidArgument = errors.New("spi: invalid argument")
	ErrDAGNodeNotFound = errors.New("spi: dag node not found")
)
