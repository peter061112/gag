package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const authFileVersion = 1

// UserInfo describes the authenticated identity returned by the gateway.
type UserInfo struct {
	ID          string `json:"id,omitempty"`
	Username    string `json:"username,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Email       string `json:"email,omitempty"`
	Role        string `json:"role,omitempty"`
}

// flexString decodes either a JSON string or a JSON number into a string.
type flexString string

func (f *flexString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		*f = flexString(s)
		return nil
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err == nil {
		*f = flexString(num.String())
		return nil
	}
	return fmt.Errorf("auth: expected string or number, got %s", string(trimmed))
}

// flexInt decodes a JSON integer, finite float, or integer string into an int.
type flexInt int

func (f *flexInt) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = 0
		return nil
	}
	var n int
	if err := json.Unmarshal(trimmed, &n); err == nil {
		*f = flexInt(n)
		return nil
	}
	var fl float64
	if err := json.Unmarshal(trimmed, &fl); err == nil && !math.IsNaN(fl) && !math.IsInf(fl, 0) {
		*f = flexInt(int(fl))
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			*f = 0
			return nil
		}
		if iv, err := strconv.Atoi(s); err == nil {
			*f = flexInt(iv)
			return nil
		}
	}
	return fmt.Errorf("auth: expected integer, got %s", string(trimmed))
}

// UnmarshalJSON accepts both JSON string and JSON number values for ID and Role
// while standard MarshalJSON continues emitting clean string JSON in auth.json.
func (u *UserInfo) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID          flexString `json:"id"`
		Username    string     `json:"username"`
		DisplayName string     `json:"display_name"`
		Email       string     `json:"email"`
		Role        flexString `json:"role"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	u.ID = string(raw.ID)
	u.Username = raw.Username
	u.DisplayName = raw.DisplayName
	u.Email = raw.Email
	u.Role = string(raw.Role)
	return nil
}

// OriginCredential holds isolated authentication credentials for a single canonical gateway origin.
// device_code is intentionally omitted and NEVER persisted to disk.
type OriginCredential struct {
	Origin          string    `json:"origin"`
	User            *UserInfo `json:"user,omitempty"`
	AccessToken     string    `json:"access_token,omitempty"`
	AccessExpiresAt time.Time `json:"access_expires_at,omitempty"`
	RefreshCookie   string    `json:"refresh_cookie,omitempty"`
	RelayAPIKey     string    `json:"relay_api_key,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`
}

// Clone returns a deep copy of c.
func (c *OriginCredential) Clone() *OriginCredential {
	if c == nil {
		return nil
	}
	cp := *c
	if c.User != nil {
		u := *c.User
		cp.User = &u
	}
	return &cp
}

// AuthFile is the on-disk JSON schema of ~/.config/gag/auth.json (mode 0600).
type AuthFile struct {
	Version int                          `json:"version"`
	Origins map[string]*OriginCredential `json:"origins"`
}

// CredentialStore is the persistence abstraction supporting 0600 auth.json and optional OS Keychain backends.
type CredentialStore interface {
	Get(origin string) (*OriginCredential, error)
	Set(origin string, cred *OriginCredential) error
	Delete(origin string) error
	ListOrigins() ([]string, error)
}

// FileCredentialStore persists multi-origin credentials in an atomic 0600 JSON file
// inside a 0700 directory, rejecting symlink paths.
type FileCredentialStore struct {
	mu   sync.Mutex
	path string
}

// DefaultAuthFilePath resolves the default auth.json path inside XDG_CONFIG_HOME/gag or ~/.config/gag.
func DefaultAuthFilePath(homeDir, xdgConfigHome string) string {
	if strings.TrimSpace(xdgConfigHome) != "" {
		return filepath.Join(strings.TrimSpace(xdgConfigHome), "gag", "auth.json")
	}
	if strings.TrimSpace(homeDir) == "" {
		homeDir, _ = os.UserHomeDir()
	}
	return filepath.Join(homeDir, ".config", "gag", "auth.json")
}

// NewFileCredentialStore creates a FileCredentialStore backed by path.
func NewFileCredentialStore(path string) *FileCredentialStore {
	return &FileCredentialStore{path: path}
}

// Path returns the configured auth.json file path.
func (s *FileCredentialStore) Path() string {
	return s.path
}

// CheckPermissions verifies that the auth file (if it exists) is not a symlink and has
// permissions no looser than 0600, and that its parent directory has no group/world access.
func (s *FileCredentialStore) CheckPermissions() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkPermissionsLocked()
}

func (s *FileCredentialStore) checkPermissionsLocked() error {
	dir := filepath.Dir(s.path)
	if dfi, err := os.Lstat(dir); err == nil {
		if dfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: parent directory %q", ErrSymlinkStore, dir)
		}
		if dfi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: directory %q has mode %04o (require 0700)", ErrInsecureStoreMode, dir, dfi.Mode().Perm())
		}
	}
	fi, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q", ErrSymlinkStore, s.path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %q has mode %04o (require 0600)", ErrInsecureStoreMode, s.path, fi.Mode().Perm())
	}
	return nil
}

// Get retrieves the stored credential for origin (canonicalized).
// Returns (nil, nil) when no credential is stored for origin.
func (s *FileCredentialStore) Get(origin string) (*OriginCredential, error) {
	canon, err := CanonicalOrigin(origin)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	af, err := s.readFileLocked()
	if err != nil {
		return nil, err
	}
	cred, ok := af.Origins[canon]
	if !ok || cred == nil {
		return nil, nil
	}
	return cred.Clone(), nil
}

// Set atomically writes cred under canonical origin in 0600 auth.json without affecting other origins.
func (s *FileCredentialStore) Set(origin string, cred *OriginCredential) error {
	canon, err := CanonicalOrigin(origin)
	if err != nil {
		return err
	}
	if cred == nil {
		return errors.New("auth: nil credential")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	af, err := s.readFileLocked()
	if err != nil {
		return err
	}
	cp := cred.Clone()
	cp.Origin = canon
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	}
	af.Origins[canon] = cp
	return s.writeFileAtomicLocked(af)
}

// Delete removes ONLY the targeted origin slot from auth.json and writes atomically with 0600.
func (s *FileCredentialStore) Delete(origin string) error {
	canon, err := CanonicalOrigin(origin)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	af, err := s.readFileLocked()
	if err != nil {
		return err
	}
	if _, exists := af.Origins[canon]; !exists {
		return nil
	}
	delete(af.Origins, canon)
	return s.writeFileAtomicLocked(af)
}

// ListOrigins returns all stored canonical origins sorted lexicographically.
func (s *FileCredentialStore) ListOrigins() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	af, err := s.readFileLocked()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(af.Origins))
	for k := range af.Origins {
		out = append(out, k)
	}
	slices.Sort(out)
	return out, nil
}

func (s *FileCredentialStore) readFileLocked() (*AuthFile, error) {
	af := &AuthFile{
		Version: authFileVersion,
		Origins: make(map[string]*OriginCredential),
	}
	fi, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return af, nil
		}
		return nil, fmt.Errorf("stat auth store: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %q", ErrSymlinkStore, s.path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %q has mode %04o", ErrInsecureStoreMode, s.path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("read auth store: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return af, nil
	}
	if err := json.Unmarshal(raw, af); err != nil {
		return nil, fmt.Errorf("decode auth store: %w", err)
	}
	if af.Version == 0 {
		af.Version = authFileVersion
	}
	if af.Origins == nil {
		af.Origins = make(map[string]*OriginCredential)
	}
	return af, nil
}

func (s *FileCredentialStore) writeFileAtomicLocked(af *AuthFile) error {
	dir := filepath.Dir(s.path)
	if dfi, err := os.Lstat(dir); err == nil {
		if dfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory %q", ErrSymlinkStore, dir)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return fmt.Errorf("create auth store dir: %w", mkErr)
		}
		_ = os.Chmod(dir, 0o700)
	} else {
		return err
	}

	if fi, err := os.Lstat(s.path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q", ErrSymlinkStore, s.path)
	}

	payload, err := json.MarshalIndent(af, "", "  ")
	if err != nil {
		return fmt.Errorf("encode auth store: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".auth-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp auth file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod 0600 temp auth file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		cleanup()
		return fmt.Errorf("write temp auth file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync temp auth file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp auth file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("atomic rename auth file: %w", err)
	}
	return nil
}
