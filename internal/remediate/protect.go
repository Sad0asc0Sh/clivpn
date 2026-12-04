package remediate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Snapshot protection constants.
const (
	// SnapshotEnvelopeVersion is the version of the protected-snapshot envelope.
	SnapshotEnvelopeVersion = 1
	// SnapshotAlgorithm is the only authenticated encryption suite accepted.
	SnapshotAlgorithm = "AES-256-GCM"
	// snapshotKeyBytes is the AES-256 key length.
	snapshotKeyBytes = 32
	// snapshotAADPrefix binds a ciphertext to its envelope version and key so a
	// ciphertext cannot be replayed under a different version or key id.
	snapshotAADPrefix = "clivpn-snapshot/v1"
)

// ErrSnapshotKeyUnavailable is returned when a snapshot cannot be protected or
// opened because the local key is missing, unreadable or does not match the
// key id recorded in the envelope. Callers must fail closed on this error.
var ErrSnapshotKeyUnavailable = errors.New("snapshot protection key unavailable")

// ErrSnapshotTampered is returned when an envelope fails authenticated
// decryption, which means the stored snapshot was modified or truncated.
var ErrSnapshotTampered = errors.New("snapshot integrity check failed")

// Envelope is the versioned protected-snapshot container stored in the
// before_json / after_json columns.
type Envelope struct {
	Version    int    `json:"v"`
	Algorithm  string `json:"alg"`
	KeyID      string `json:"key_id"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ct"`
}

// KeyRing holds the single local snapshot-protection key.
//
// The key is never hardcoded and is never silently regenerated: a missing key
// while protected snapshots already exist is a hard failure, because silently
// creating a replacement key would make every existing backup unreadable.
type KeyRing struct {
	path  string
	key   []byte
	keyID string
}

// KeyID returns the stable identifier of the loaded key.
func (k *KeyRing) KeyID() string { return k.keyID }

// Path returns the key file location.
func (k *KeyRing) Path() string { return k.path }

// keyIDFor derives the public identifier of a key.
func keyIDFor(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// LoadKeyRing loads the snapshot key from path.
//
// existingKeyIDs lists the key ids already referenced by stored snapshots. When
// that list is non-empty and no usable key is present, LoadKeyRing fails
// closed instead of generating a replacement.
func LoadKeyRing(path string, existingKeyIDs []string) (*KeyRing, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: no key path configured", ErrSnapshotKeyUnavailable)
	}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		key, decodeErr := decodeKey(raw)
		if decodeErr != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrSnapshotKeyUnavailable, path, decodeErr)
		}
		ring := &KeyRing{path: path, key: key, keyID: keyIDFor(key)}
		if err := ring.matchesExisting(existingKeyIDs); err != nil {
			return nil, err
		}
		return ring, nil
	case errors.Is(err, os.ErrNotExist):
		if len(existingKeyIDs) > 0 {
			return nil, fmt.Errorf("%w: %s is missing but %d protected snapshot(s) reference key id(s) %v; "+
				"restore the original key from backup instead of generating a replacement",
				ErrSnapshotKeyUnavailable, path, len(existingKeyIDs), existingKeyIDs)
		}
		return createKeyRing(path)
	default:
		return nil, fmt.Errorf("%w: read %s: %v", ErrSnapshotKeyUnavailable, path, err)
	}
}

func (k *KeyRing) matchesExisting(existingKeyIDs []string) error {
	for _, id := range existingKeyIDs {
		if id == "" || id == k.keyID {
			continue
		}
		return fmt.Errorf("%w: key %s has id %s but stored snapshots reference %s; "+
			"restore the original key instead of replacing it",
			ErrSnapshotKeyUnavailable, k.path, k.keyID, id)
	}
	return nil
}

func createKeyRing(path string) (*KeyRing, error) {
	key := make([]byte, snapshotKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("%w: generate key: %v", ErrSnapshotKeyUnavailable, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("%w: create key directory: %v", ErrSnapshotKeyUnavailable, err)
	}
	// O_EXCL guarantees we never overwrite an existing key.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: create %s: %v", ErrSnapshotKeyUnavailable, path, err)
	}
	if _, err := f.Write([]byte(hex.EncodeToString(key))); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: write %s: %v", ErrSnapshotKeyUnavailable, path, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("%w: close %s: %v", ErrSnapshotKeyUnavailable, path, err)
	}
	// Enforce restrictive permissions explicitly; Windows treats this as
	// advisory, so the operator must also restrict the directory ACL.
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("%w: chmod %s: %v", ErrSnapshotKeyUnavailable, path, err)
	}
	return &KeyRing{path: path, key: key, keyID: keyIDFor(key)}, nil
}

func decodeKey(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	key, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("key file must contain %d hex-encoded bytes", snapshotKeyBytes)
	}
	if len(key) != snapshotKeyBytes {
		return nil, fmt.Errorf("key length is %d bytes, want %d", len(key), snapshotKeyBytes)
	}
	return key, nil
}

func (k *KeyRing) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshotKeyUnavailable, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshotKeyUnavailable, err)
	}
	return gcm, nil
}

func (k *KeyRing) aad() []byte {
	return []byte(snapshotAADPrefix + "|" + k.keyID)
}

// Protect encrypts a snapshot and returns the serialized envelope.
func (k *KeyRing) Protect(plaintext []byte) (string, error) {
	if k == nil || len(k.key) != snapshotKeyBytes {
		return "", ErrSnapshotKeyUnavailable
	}
	gcm, err := k.aead()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("snapshot nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plaintext, k.aad())
	env := Envelope{
		Version:    SnapshotEnvelopeVersion,
		Algorithm:  SnapshotAlgorithm,
		KeyID:      k.keyID,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	out, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("snapshot envelope encode: %w", err)
	}
	return string(out), nil
}

// Unprotect authenticates and decrypts a stored envelope.
func (k *KeyRing) Unprotect(serialized string) ([]byte, error) {
	if k == nil || len(k.key) != snapshotKeyBytes {
		return nil, ErrSnapshotKeyUnavailable
	}
	var env Envelope
	if err := json.Unmarshal([]byte(serialized), &env); err != nil {
		return nil, fmt.Errorf("snapshot envelope decode: %w", err)
	}
	if env.Version != SnapshotEnvelopeVersion {
		return nil, fmt.Errorf("unsupported snapshot envelope version %d (want %d)", env.Version, SnapshotEnvelopeVersion)
	}
	if env.Algorithm != SnapshotAlgorithm {
		return nil, fmt.Errorf("unsupported snapshot algorithm %q", env.Algorithm)
	}
	if env.KeyID != k.keyID {
		return nil, fmt.Errorf("%w: envelope references key id %s but loaded key is %s",
			ErrSnapshotKeyUnavailable, env.KeyID, k.keyID)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed nonce", ErrSnapshotTampered)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed ciphertext", ErrSnapshotTampered)
	}
	gcm, err := k.aead()
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("%w: nonce length %d, want %d", ErrSnapshotTampered, len(nonce), gcm.NonceSize())
	}
	plaintext, err := gcm.Open(nil, nonce, ct, k.aad())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshotTampered, err)
	}
	return plaintext, nil
}

// IsEnvelope reports whether a stored column value is a protected snapshot
// envelope written by this release, as opposed to legacy plaintext content.
func IsEnvelope(serialized string) bool {
	var env Envelope
	if err := json.Unmarshal([]byte(serialized), &env); err != nil {
		return false
	}
	return env.Version == SnapshotEnvelopeVersion &&
		env.Algorithm == SnapshotAlgorithm &&
		env.KeyID != "" && env.Nonce != "" && env.Ciphertext != ""
}
