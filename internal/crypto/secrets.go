// Package crypto provides versioned AES-256-GCM encryption for stored webhook signing secrets.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"

	"github.com/google/uuid"
)

const (
	// KeySize is the required AES-256 master key length in bytes.
	KeySize = 32
	// NonceSize is the standard 96-bit AES-GCM nonce length in bytes.
	NonceSize = 12
)

var (
	// ErrInvalidKey indicates malformed or wrong-length master encryption key material.
	ErrInvalidKey = errors.New("encryption key must decode to exactly 32 bytes (base64 or hex)")
	// ErrUnknownKeyVersion indicates the requested key_version is not loaded in the keyring.
	ErrUnknownKeyVersion = errors.New("unknown encryption key version")
	// ErrDecryptFailed indicates ciphertext authentication or structural validation failed.
	ErrDecryptFailed = errors.New("decrypt secret failed")
)

// Keyring holds versioned AES-256-GCM master keys for encrypting and decrypting
// stored signing secrets across key rotations.
type Keyring struct {
	activeVersion int32
	ciphers       map[int32]cipher.AEAD
}

// NewKeyring builds a Keyring from a map of key_version -> 32-byte AES-256 keys.
func NewKeyring(activeVersion int32, keys map[int32][]byte) (*Keyring, error) {
	if activeVersion <= 0 {
		return nil, errors.New("active key version must be positive")
	}
	if len(keys) == 0 {
		return nil, errors.New("at least one encryption key is required")
	}
	if _, ok := keys[activeVersion]; !ok {
		return nil, fmt.Errorf("%w: active version %d not present", ErrUnknownKeyVersion, activeVersion)
	}

	ciphers := make(map[int32]cipher.AEAD, len(keys))
	for version, rawKey := range keys {
		if version <= 0 {
			return nil, fmt.Errorf("invalid key version %d: must be positive", version)
		}
		if len(rawKey) != KeySize {
			return nil, fmt.Errorf("key version %d: %w", version, ErrInvalidKey)
		}
		block, err := aes.NewCipher(rawKey)
		if err != nil {
			return nil, fmt.Errorf("init aes cipher for version %d: %w", version, err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("init gcm for version %d: %w", version, err)
		}
		ciphers[version] = aead
	}

	return &Keyring{
		activeVersion: activeVersion,
		ciphers:       ciphers,
	}, nil
}

// NewSingleKeyring constructs a Keyring containing a single encoded 32-byte key
// (standard/raw base64 or 64-character hex) at the given version.
func NewSingleKeyring(version int32, encodedKey string) (*Keyring, error) {
	raw, err := ParseKeyMaterial(encodedKey)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return NewKeyring(version, map[int32][]byte{version: raw})
}

// ParseKeyMaterial decodes a 32-byte AES-256 key encoded as hex (64 chars) or
// strict standard/URL/raw base64 without embedded newlines.
func ParseKeyMaterial(encoded string) ([]byte, error) {
	s := strings.TrimSpace(encoded)
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return nil, ErrInvalidKey
	}

	if len(s) == KeySize*2 {
		if decoded, err := hex.DecodeString(s); err == nil && len(decoded) == KeySize {
			return decoded, nil
		}
	}

	for _, enc := range []*base64.Encoding{
		base64.StdEncoding.Strict(),
		base64.RawStdEncoding.Strict(),
		base64.URLEncoding.Strict(),
		base64.RawURLEncoding.Strict(),
	} {
		if decoded, err := enc.DecodeString(s); err == nil && len(decoded) == KeySize {
			return decoded, nil
		}
	}

	return nil, ErrInvalidKey
}

// SourceSecretAAD constructs deterministic Additional Authenticated Data (AAD)
// binding an encrypted inbound source signing secret to its tenant, environment, source, and key version.
func SourceSecretAAD(tenantID uuid.UUID, environment string, sourceID uuid.UUID, keyVersion int32) []byte {
	return fmt.Appendf(nil, "bronze.source_secret.v1:%s:%s:%s:%d", tenantID, environment, sourceID, keyVersion)
}

// RouteSecretAAD constructs deterministic Additional Authenticated Data (AAD)
// binding an encrypted outbound route signing secret to its tenant, environment, route, and key version.
func RouteSecretAAD(tenantID uuid.UUID, environment string, routeID uuid.UUID, keyVersion int32) []byte {
	return fmt.Appendf(nil, "bronze.route_secret.v1:%s:%s:%s:%d", tenantID, environment, routeID, keyVersion)
}

// GenerateSigningSecret creates a new 256-bit CSPRNG outbound webhook signing secret
// prefixed with `brz_sig_` for HMAC-SHA-256 signing of downstream deliveries.
func GenerateSigningSecret() (string, error) {
	raw := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", fmt.Errorf("generate signing secret: %w", err)
	}
	defer clear(raw)
	return "brz_sig_" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ActiveVersion returns the key version used for new encryptions.
func (k *Keyring) ActiveVersion() int32 {
	if k == nil {
		return 0
	}
	return k.activeVersion
}

// Encrypt seals plaintext using the keyring's active AES-256-GCM key and optional AAD.
// Wire format: [12-byte random nonce || ciphertext || 16-byte GCM tag].
func (k *Keyring) Encrypt(plaintext, aad []byte) (ciphertext []byte, keyVersion int32, err error) {
	if k == nil {
		return nil, 0, errors.New("keyring must not be nil")
	}
	if len(plaintext) == 0 {
		return nil, 0, errors.New("secret plaintext must not be empty")
	}
	aead, ok := k.ciphers[k.activeVersion]
	if !ok {
		return nil, 0, fmt.Errorf("%w: %d", ErrUnknownKeyVersion, k.activeVersion)
	}

	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, 0, fmt.Errorf("generate gcm nonce: %w", err)
	}

	sealed := aead.Seal(nonce, nonce, plaintext, aad)
	return sealed, k.activeVersion, nil
}

// Decrypt authenticates and decrypts ciphertext sealed under keyVersion with aad.
func (k *Keyring) Decrypt(keyVersion int32, ciphertext, aad []byte) ([]byte, error) {
	if k == nil {
		return nil, errors.New("keyring must not be nil")
	}
	aead, ok := k.ciphers[keyVersion]
	if !ok {
		return nil, fmt.Errorf("%w: %d", ErrUnknownKeyVersion, keyVersion)
	}
	minLen := aead.NonceSize() + aead.Overhead()
	if len(ciphertext) <= minLen {
		return nil, ErrDecryptFailed
	}

	nonce := ciphertext[:aead.NonceSize()]
	body := ciphertext[aead.NonceSize():]

	plaintext, err := aead.Open(nil, nonce, body, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

// String implements fmt.Stringer without exposing key material.
func (k *Keyring) String() string {
	if k == nil {
		return "Keyring<nil>"
	}
	return fmt.Sprintf("Keyring{active_version=%d, versions=%v}", k.activeVersion, k.versions())
}

// GoString implements fmt.GoStringer without exposing key material.
func (k *Keyring) GoString() string {
	return k.String()
}

// LogValue implements slog.LogValuer without exposing key material.
func (k *Keyring) LogValue() slog.Value {
	if k == nil {
		return slog.StringValue("Keyring<nil>")
	}
	return slog.GroupValue(
		slog.Int("active_version", int(k.activeVersion)),
		slog.Any("versions", k.versions()),
	)
}

// MarshalJSON redacts the keyring metadata safely.
func (k *Keyring) MarshalJSON() ([]byte, error) {
	if k == nil {
		return json.Marshal(nil)
	}
	return json.Marshal(struct {
		ActiveVersion int32   `json:"active_version"`
		Versions      []int32 `json:"versions"`
	}{
		ActiveVersion: k.activeVersion,
		Versions:      k.versions(),
	})
}

func (k *Keyring) versions() []int32 {
	out := make([]int32, 0, len(k.ciphers))
	for v := range k.ciphers {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}
