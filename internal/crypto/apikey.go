package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	apiKeyPrefixRandBytes = 4  // 8 hex chars in [a-z0-9]
	apiKeySecretRandBytes = 32 // 256 bits of entropy (43 base64url chars)
	apiKeySaltBytes       = 16
	minAPIKeySecretLen    = 8
	maxAPIKeySecretLen    = 128
)

// ErrInvalidAPIKeyFormat indicates an API key token does not match baas_(live|test)_<prefix>_<secret>.
var ErrInvalidAPIKeyFormat = errors.New("invalid api key format")

// GenerateAPIKey generates a new environment-prefixed API key (`baas_live_...` or `baas_test_...`)
// along with its unique public prefix, 16-byte random salt, and 32-byte HMAC-SHA-256 digest.
func GenerateAPIKey(environment string) (plaintext, prefix string, salt, hash []byte, err error) {
	var envTag string
	switch environment {
	case "live":
		envTag = "baas_live_"
	case "sandbox":
		envTag = "baas_test_"
	default:
		return "", "", nil, nil, fmt.Errorf("invalid api key environment %q: must be sandbox or live", environment)
	}

	prefixRand := make([]byte, apiKeyPrefixRandBytes)
	if _, err := io.ReadFull(rand.Reader, prefixRand); err != nil {
		return "", "", nil, nil, fmt.Errorf("generate api key prefix: %w", err)
	}
	secretRand := make([]byte, apiKeySecretRandBytes)
	if _, err := io.ReadFull(rand.Reader, secretRand); err != nil {
		return "", "", nil, nil, fmt.Errorf("generate api key secret: %w", err)
	}
	salt = make([]byte, apiKeySaltBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", "", nil, nil, fmt.Errorf("generate api key salt: %w", err)
	}

	prefix = envTag + hex.EncodeToString(prefixRand)
	secretPart := base64.RawURLEncoding.EncodeToString(secretRand)
	plaintext = prefix + "_" + secretPart
	hash = HashAPIKey(salt, plaintext)
	return plaintext, prefix, salt, hash, nil
}

// ParseAPIKeyPrefix validates the structural format of a bearer API key token
// (`baas_live_<pub>_<secret>` or `baas_test_<pub>_<secret>`) and returns its public
// `key_prefix` (`baas_live_<pub>` / `baas_test_<pub>`) for database lookup.
func ParseAPIKeyPrefix(token string) (string, error) {
	if token == "" || strings.TrimSpace(token) != token {
		return "", ErrInvalidAPIKeyFormat
	}

	var envTag, rest string
	switch {
	case strings.HasPrefix(token, "baas_live_"):
		envTag = "baas_live_"
		rest = token[len(envTag):]
	case strings.HasPrefix(token, "baas_test_"):
		envTag = "baas_test_"
		rest = token[len(envTag):]
	default:
		return "", ErrInvalidAPIKeyFormat
	}

	pubID, secretPart, ok := strings.Cut(rest, "_")
	if !ok {
		return "", ErrInvalidAPIKeyFormat
	}
	if len(pubID) < 4 || len(pubID) > 16 || !isASCIIAlphaNum(pubID) {
		return "", ErrInvalidAPIKeyFormat
	}
	if len(secretPart) < minAPIKeySecretLen || len(secretPart) > maxAPIKeySecretLen || !isPrintableToken(secretPart) {
		return "", ErrInvalidAPIKeyFormat
	}

	return envTag + pubID, nil
}

// HashAPIKey derives the 32-byte keyed HMAC-SHA-256 digest stored in public.api_keys.key_hash
// for high-entropy (256-bit CSPRNG) API keys.
func HashAPIKey(salt []byte, plaintext string) []byte {
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write([]byte(plaintext))
	return mac.Sum(nil)
}

func isASCIIAlphaNum(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func isPrintableToken(s string) bool {
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
