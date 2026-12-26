package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/peter061112/gag/pkg/spi"
)

const (
	// DefaultNamespace is the default AAD namespace prefix when unspecified.
	DefaultNamespace = "gag"

	// TextEnvelopePrefix prefixes base64-encoded AEAD envelopes stored in SQL TEXT columns.
	TextEnvelopePrefix = "aead:v1:"

	envelopeVersion byte = 0x01
	aes256KeySize        = 32
	gcmNonceSize         = 12
	gcmTagSize           = 16
	maxKeyIDLen          = 255
)

// FieldAAD constructs the deterministic Additional Authenticated Data (AAD)
// binding a sealed session/message/checkpoint field to its exact namespace,
// owner, session, and column: "<namespace>/<owner_id>/<session_id>/<field>".
func FieldAAD(namespace, ownerID, sessionID, field string) []byte {
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		ns = DefaultNamespace
	}
	return []byte(ns + "/" + ownerID + "/" + sessionID + "/" + field)
}

// BlobAAD constructs the deterministic AAD binding an encrypted blob payload to
// its exact namespace, owner, session, and blob ID:
// "<namespace>/<owner_id>/<session_id>/blob:<blob_id>".
func BlobAAD(namespace, ownerID, sessionID, blobID string) []byte {
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		ns = DefaultNamespace
	}
	return []byte(ns + "/" + ownerID + "/" + sessionID + "/blob:" + blobID)
}

// KeyRingOption customizes a KeyRing instance.
type KeyRingOption func(*KeyRing)

// WithNamespace sets the AAD namespace prefix (defaults to "gag").
func WithNamespace(ns string) KeyRingOption {
	return func(kr *KeyRing) {
		if trimmed := strings.TrimSpace(ns); trimmed != "" {
			kr.namespace = trimmed
		}
	}
}

// WithKeyRingMetrics attaches Prometheus storage metrics to the KeyRing.
func WithKeyRingMetrics(m *Metrics) KeyRingOption {
	return func(kr *KeyRing) {
		kr.metrics = m
	}
}

// WithRandReader overrides the CSPRNG reader (for deterministic fault-injection tests only).
func WithRandReader(r io.Reader) KeyRingOption {
	return func(kr *KeyRing) {
		if r != nil {
			kr.randReader = r
		}
	}
}

// KeyRing manages multiple readable historical AES-256-GCM key_ids alongside a
// single active write key_id, enforcing deterministic AAD binding and online
// zero-downtime key rotation.
type KeyRing struct {
	mu          sync.RWMutex
	namespace   string
	activeKeyID string
	aeads       map[string]cipher.AEAD
	randReader  io.Reader
	metrics     *Metrics

	countMu       sync.Mutex
	decryptCounts map[string]uint64
}

// NewKeyRing constructs an AES-256-GCM KeyRing from key_id -> 32-byte key pairs.
// activeKeyID must exist in keys.
func NewKeyRing(activeKeyID string, keys map[string][]byte, opts ...KeyRingOption) (*KeyRing, error) {
	if err := validateKeyID(activeKeyID); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: at least one 32-byte key is required", spi.ErrInvalidArgument)
	}

	kr := &KeyRing{
		namespace:     DefaultNamespace,
		activeKeyID:   activeKeyID,
		aeads:         make(map[string]cipher.AEAD, len(keys)),
		randReader:    rand.Reader,
		decryptCounts: make(map[string]uint64),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(kr)
		}
	}

	for id, raw := range keys {
		if err := validateKeyID(id); err != nil {
			return nil, err
		}
		aead, err := newAES256GCM(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: key %q: %v", spi.ErrInvalidArgument, id, err)
		}
		kr.aeads[id] = aead
	}
	if _, ok := kr.aeads[activeKeyID]; !ok {
		return nil, fmt.Errorf("%w: active key_id %q not present in keyring", spi.ErrInvalidArgument, activeKeyID)
	}
	return kr, nil
}

func validateKeyID(id string) error {
	if id == "" || len(id) > maxKeyIDLen {
		return fmt.Errorf("%w: key_id must be 1..%d bytes", spi.ErrInvalidArgument, maxKeyIDLen)
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return fmt.Errorf("%w: key_id contains control character", spi.ErrInvalidArgument)
		}
	}
	return nil
}

func newAES256GCM(raw []byte) (cipher.AEAD, error) {
	if len(raw) != aes256KeySize {
		return nil, fmt.Errorf("expected %d-byte AES-256 key, got %d bytes", aes256KeySize, len(raw))
	}
	keyCopy := make([]byte, aes256KeySize)
	copy(keyCopy, raw)
	block, err := aes.NewCipher(keyCopy)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SetMetrics attaches or replaces the metrics recorder on the KeyRing.
func (kr *KeyRing) SetMetrics(m *Metrics) {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	kr.metrics = m
}

// Namespace returns the AAD namespace bound to this KeyRing.
func (kr *KeyRing) Namespace() string {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return kr.namespace
}

// ActiveKeyID returns the key_id currently used for all new encryptions.
func (kr *KeyRing) ActiveKeyID() string {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return kr.activeKeyID
}

// KeyIDs returns a sorted snapshot of all readable key_ids currently loaded.
func (kr *KeyRing) KeyIDs() []string {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	ids := make([]string, 0, len(kr.aeads))
	for id := range kr.aeads {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// AddKey registers a new AES-256 key online without interrupting concurrent readers/writers.
// When activate is true, the new key immediately becomes the active write key.
func (kr *KeyRing) AddKey(keyID string, rawKey []byte, activate bool) error {
	if err := validateKeyID(keyID); err != nil {
		return err
	}
	aead, err := newAES256GCM(rawKey)
	if err != nil {
		return fmt.Errorf("%w: %v", spi.ErrInvalidArgument, err)
	}
	kr.mu.Lock()
	defer kr.mu.Unlock()
	kr.aeads[keyID] = aead
	if activate {
		kr.activeKeyID = keyID
	}
	return nil
}

// SetActiveKey switches the active write key to an already-loaded key_id.
func (kr *KeyRing) SetActiveKey(keyID string) error {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	if _, ok := kr.aeads[keyID]; !ok {
		return fmt.Errorf("%w: key_id %q not found in keyring", spi.ErrInvalidArgument, keyID)
	}
	kr.activeKeyID = keyID
	return nil
}

// RetireKey removes a historical key_id after rotation completes.
// Attempting to retire the active write key returns ErrInvalidArgument.
func (kr *KeyRing) RetireKey(keyID string) error {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	if keyID == kr.activeKeyID {
		return fmt.Errorf("%w: cannot retire active write key %q", spi.ErrInvalidArgument, keyID)
	}
	if _, ok := kr.aeads[keyID]; !ok {
		return fmt.Errorf("%w: key_id %q not found", spi.ErrNotFound, keyID)
	}
	delete(kr.aeads, keyID)
	return nil
}

// SealBytes encrypts plaintext with AES-256-GCM using the active key, a fresh
// 96-bit CSPRNG nonce, and the caller-provided deterministic AAD.
// Binary envelope format:
//   [version:1B][key_id_len:2B BE][key_id][nonce:12B][ciphertext || tag:16B]
func (kr *KeyRing) SealBytes(aad, plaintext []byte) ([]byte, string, error) {
	kr.mu.RLock()
	keyID := kr.activeKeyID
	aead := kr.aeads[keyID]
	rr := kr.randReader
	kr.mu.RUnlock()

	if aead == nil {
		return nil, "", fmt.Errorf("%w: active key unavailable", spi.ErrCiphertextIntegrityFailed)
	}

	nonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rr, nonce); err != nil {
		return nil, "", fmt.Errorf("store: generate aead nonce: %w", err)
	}

	ct := aead.Seal(nil, nonce, plaintext, aad)
	out := make([]byte, 1+2+len(keyID)+gcmNonceSize+len(ct))
	out[0] = envelopeVersion
	binary.BigEndian.PutUint16(out[1:3], uint16(len(keyID)))
	off := 3
	copy(out[off:], keyID)
	off += len(keyID)
	copy(out[off:], nonce)
	off += gcmNonceSize
	copy(out[off:], ct)
	return out, keyID, nil
}

// OpenBytes verifies and decrypts a binary AEAD envelope against the exact AAD.
// Any header corruption, unknown key_id, ciphertext/tag tamper, or AAD mismatch
// returns spi.ErrCiphertextIntegrityFailed.
func (kr *KeyRing) OpenBytes(field string, aad, envelope []byte) ([]byte, string, error) {
	keyID, nonce, ct, err := parseBinaryEnvelope(envelope)
	if err != nil {
		kr.recordDecrypt(field, false)
		return nil, "", err
	}

	kr.mu.RLock()
	aead, ok := kr.aeads[keyID]
	kr.mu.RUnlock()
	if !ok {
		kr.recordDecrypt(field, false)
		return nil, keyID, fmt.Errorf("%w: unknown key_id %q", spi.ErrCiphertextIntegrityFailed, keyID)
	}

	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		kr.recordDecrypt(field, false)
		return nil, keyID, fmt.Errorf("%w: gcm authentication failed", spi.ErrCiphertextIntegrityFailed)
	}
	kr.recordDecrypt(field, true)
	return pt, keyID, nil
}

// SealString encrypts a UTF-8 string and encodes the envelope with TextEnvelopePrefix.
func (kr *KeyRing) SealString(aad []byte, plaintext string) (string, string, error) {
	env, keyID, err := kr.SealBytes(aad, []byte(plaintext))
	if err != nil {
		return "", "", err
	}
	return TextEnvelopePrefix + base64.RawStdEncoding.EncodeToString(env), keyID, nil
}

// OpenString decodes and decrypts a TextEnvelopePrefix-encoded AEAD string.
func (kr *KeyRing) OpenString(field string, aad []byte, sealed string) (string, string, error) {
	if !strings.HasPrefix(sealed, TextEnvelopePrefix) {
		kr.recordDecrypt(field, false)
		return "", "", fmt.Errorf("%w: missing aead envelope prefix", spi.ErrCiphertextIntegrityFailed)
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(sealed, TextEnvelopePrefix))
	if err != nil {
		kr.recordDecrypt(field, false)
		return "", "", fmt.Errorf("%w: invalid base64 envelope", spi.ErrCiphertextIntegrityFailed)
	}
	pt, keyID, err := kr.OpenBytes(field, aad, raw)
	if err != nil {
		return "", keyID, err
	}
	return string(pt), keyID, nil
}

// IsSealedText reports whether s carries the AEAD text envelope prefix.
func IsSealedText(s string) bool {
	return strings.HasPrefix(s, TextEnvelopePrefix)
}

// ExtractKeyID parses the unencrypted key_id header from a binary AEAD envelope.
func ExtractKeyID(envelope []byte) (string, error) {
	keyID, _, _, err := parseBinaryEnvelope(envelope)
	return keyID, err
}

// ExtractTextKeyID parses the key_id header from a base64 text AEAD envelope.
func ExtractTextKeyID(sealed string) (string, error) {
	if !strings.HasPrefix(sealed, TextEnvelopePrefix) {
		return "", fmt.Errorf("%w: missing aead envelope prefix", spi.ErrCiphertextIntegrityFailed)
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(sealed, TextEnvelopePrefix))
	if err != nil {
		return "", fmt.Errorf("%w: invalid base64 envelope", spi.ErrCiphertextIntegrityFailed)
	}
	return ExtractKeyID(raw)
}

func parseBinaryEnvelope(env []byte) (keyID string, nonce, ct []byte, err error) {
	if len(env) < 1+2+1+gcmNonceSize+gcmTagSize {
		return "", nil, nil, fmt.Errorf("%w: envelope truncated", spi.ErrCiphertextIntegrityFailed)
	}
	if env[0] != envelopeVersion {
		return "", nil, nil, fmt.Errorf("%w: unsupported envelope version %d", spi.ErrCiphertextIntegrityFailed, env[0])
	}
	keyLen := int(binary.BigEndian.Uint16(env[1:3]))
	if keyLen == 0 || keyLen > maxKeyIDLen {
		return "", nil, nil, fmt.Errorf("%w: invalid key_id length %d", spi.ErrCiphertextIntegrityFailed, keyLen)
	}
	minLen := 3 + keyLen + gcmNonceSize + gcmTagSize
	if len(env) < minLen {
		return "", nil, nil, fmt.Errorf("%w: envelope shorter than header+tag", spi.ErrCiphertextIntegrityFailed)
	}
	keyID = string(env[3 : 3+keyLen])
	nonceStart := 3 + keyLen
	nonce = env[nonceStart : nonceStart+gcmNonceSize]
	ct = env[nonceStart+gcmNonceSize:]
	return keyID, nonce, ct, nil
}

func (kr *KeyRing) recordDecrypt(field string, ok bool) {
	if field == "" {
		field = "unknown"
	}
	kr.countMu.Lock()
	kr.decryptCounts[field]++
	kr.countMu.Unlock()

	kr.mu.RLock()
	m := kr.metrics
	kr.mu.RUnlock()
	if m != nil {
		res := "ok"
		if !ok {
			res = "error"
		}
		m.IncAEADDecrypt(field, res)
	}
}

// DecryptCount returns the total number of AEAD decryptions performed across
// the specified fields, or across all fields when no field names are provided.
func (kr *KeyRing) DecryptCount(fields ...string) uint64 {
	if kr == nil {
		return 0
	}
	kr.countMu.Lock()
	defer kr.countMu.Unlock()
	if len(fields) == 0 {
		var total uint64
		for _, c := range kr.decryptCounts {
			total += c
		}
		return total
	}
	var sum uint64
	for _, f := range fields {
		sum += kr.decryptCounts[f]
	}
	return sum
}

// BodyDecryptCount returns the count of message body (content + payload) AEAD
// decryptions. Sidebar queries (ListSessions) must keep this strictly at 0.
func (kr *KeyRing) BodyDecryptCount() uint64 {
	return kr.DecryptCount("message_content", "message_payload")
}

// ResetDecryptCounts zeroes all in-memory decryption counters.
func (kr *KeyRing) ResetDecryptCounts() {
	if kr == nil {
		return
	}
	kr.countMu.Lock()
	defer kr.countMu.Unlock()
	clear(kr.decryptCounts)
}
