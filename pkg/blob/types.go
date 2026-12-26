package blob

import (
	"errors"
	"time"
)

// DefaultMaxBlobBytes is the default per-blob size ceiling (32 MiB).
const DefaultMaxBlobBytes int64 = 32 * 1024 * 1024

// BackendKind identifies the physical blob payload storage driver.
type BackendKind string

const (
	BackendLocalFS     BackendKind = "local-fs"
	BackendEncryptedDB BackendKind = "encrypted-db"
	BackendS3          BackendKind = "s3"
)

// SecretScanPolicy controls pre-write behavior when text credentials are detected.
type SecretScanPolicy string

const (
	// SecretPolicyReject hard-rejects blobs containing detected credentials (default).
	SecretPolicyReject SecretScanPolicy = "reject"
	// SecretPolicyRedact sanitizes detected credentials in-place before persisting.
	SecretPolicyRedact SecretScanPolicy = "redact"
)

// Sentinel errors returned by pkg/blob.
var (
	ErrSecretDetected     = errors.New("blob: text credential detected in payload")
	ErrBlobTooLarge       = errors.New("blob: payload exceeds maximum allowed size")
	ErrInsecureS3Endpoint = errors.New("blob: s3 endpoint must enforce https TLS")
	ErrEncryptionRequired = errors.New("blob: encrypted-db backend requires a configured keyring")
)

// SecurityEvent captures a pre-write security gate interception for audit/logging.
type SecurityEvent struct {
	OwnerID    string
	SessionID  string
	BlobID     string
	Reason     string // "executable", "secret_detected", "secret_redacted", "size_limit"
	Detail     string
	MatchCount int
	OccurredAt time.Time
}

// PutRequest specifies inputs for writing a blob through the dual security gate.
type PutRequest struct {
	ID          string // optional; auto-generated if empty
	OwnerID     string
	SessionID   string
	TurnSeq     int64
	Filename    string
	ContentType string
	Data        []byte
	Protected   bool
	TTL         time.Duration // optional relative expiry
	ExpiresAt   *time.Time    // optional explicit expiry (overrides TTL if set)
}

// BlobMeta is the persisted metadata record for a stored blob.
type BlobMeta struct {
	ID              string     `json:"id"`
	OwnerID         string     `json:"owner_id"`
	OriginSessionID string     `json:"origin_session_id"`
	TurnSeq         int64      `json:"turn_seq"`
	Filename        string     `json:"filename"`
	ContentType     string     `json:"content_type"`
	SizeBytes       int64      `json:"size_bytes"`
	SHA256          string     `json:"sha256"`
	Backend         string     `json:"backend"`
	StorageKey      string     `json:"storage_key"`
	KeyID           string     `json:"key_id,omitempty"`
	Protected       bool       `json:"protected"`
	Redacted        bool       `json:"redacted,omitempty"`
	RedactionCount  int        `json:"redaction_count,omitempty"`
	RefCount        int        `json:"ref_count"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	LastAccessedAt  time.Time  `json:"last_accessed_at"`
}

// GCResult summarizes blobs reclaimed and shared blobs preserved by a GC pass.
type GCResult struct {
	ReclaimedBlobIDs []string
	ProtectedBlobIDs []string
	ReclaimedBytes   int64
}

// LRUResult summarizes a Pure-LRU capacity eviction sweep.
type LRUResult struct {
	EvictedBlobIDs []string
	ReclaimedBytes int64
	TotalBefore    int64
	TotalAfter     int64
}
