package customhmac

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/living-metal/bronze/internal/adapter"
)

const (
	// MaxSignatureHeaderBytes caps accepted custom HMAC signature header size.
	MaxSignatureHeaderBytes = 256
	// MaxTimestampHeaderBytes caps accepted custom HMAC timestamp header size.
	MaxTimestampHeaderBytes = 64

	defaultReplayWindow = 5 * time.Minute
)

// VerifySignature verifies an inbound custom_hmac webhook against exact wire bytes
// using constant-time HMAC equality across primary and optional secondary secrets.
// Cryptographic HMAC validation runs before replay-window validation so unauthenticated
// callers cannot probe per-source replay windows with forged signatures.
func VerifySignature(
	cfg Config,
	headers http.Header,
	rawBody []byte,
	primarySecret []byte,
	secondarySecret []byte,
	replayWindow time.Duration,
	now time.Time,
) error {
	if len(primarySecret) == 0 {
		return adapter.ErrInvalidSignature
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	rawSig, ok := singleHeaderValue(headers, cfg.SignatureHeader)
	if !ok || rawSig == "" || len(rawSig) > MaxSignatureHeaderBytes {
		return adapter.ErrInvalidSignature
	}

	var (
		rawTS string
		ts    time.Time
	)
	if cfg.TimestampEnabled {
		var tsOK bool
		rawTS, tsOK = singleHeaderValue(headers, cfg.TimestampHeader)
		if !tsOK || rawTS == "" || len(rawTS) > MaxTimestampHeaderBytes {
			return adapter.ErrInvalidSignature
		}
		parsedTS, tsErr := parseWebhookTimestamp(rawTS)
		if tsErr != nil {
			return adapter.ErrInvalidSignature
		}
		ts = parsedTS
	}

	newHash, digestSize, err := hashFactory(cfg.SignatureAlgorithm)
	if err != nil {
		return adapter.ErrInvalidSignature
	}

	candidate, ok := decodeSignatureValue(cfg, rawSig, digestSize)
	if !ok {
		return adapter.ErrInvalidSignature
	}

	if !matchAnySecret(newHash, cfg, rawTS, rawBody, candidate, primarySecret, secondarySecret) {
		return adapter.ErrInvalidSignature
	}

	if !cfg.TimestampEnabled {
		return nil
	}

	effectiveWindow := replayWindow
	if cfg.HasCustomReplayWindow {
		effectiveWindow = cfg.ReplayWindow
	}
	if effectiveWindow <= 0 {
		effectiveWindow = defaultReplayWindow
	}
	return checkReplayWindow(ts, effectiveWindow, now)
}

// ComputeSignature generates a formatted signature header value matching cfg
// for tests and CLI webhook simulation tooling.
func ComputeSignature(cfg Config, secret []byte, rawTimestamp string, rawBody []byte) (string, error) {
	newHash, _, err := hashFactory(cfg.SignatureAlgorithm)
	if err != nil {
		return "", err
	}
	digest := computeHMACDigest(newHash, secret, cfg.TimestampEnabled, rawTimestamp, cfg.TimestampSeparator, rawBody)

	var encoded string
	switch cfg.SignatureEncoding {
	case EncodingHex:
		encoded = hex.EncodeToString(digest)
	case EncodingBase64:
		encoded = base64.StdEncoding.EncodeToString(digest)
	default:
		return "", fmt.Errorf("unsupported signature encoding %q", cfg.SignatureEncoding)
	}

	if cfg.HasExplicitPrefix {
		return cfg.SignaturePrefix + encoded, nil
	}
	return cfg.SignatureAlgorithm + "=" + encoded, nil
}

// ComputeDefaultSignature generates a hex-encoded timestamped HMAC-SHA256 signature
// (`sha256=<hex>`) using default "." timestamp separation.
func ComputeDefaultSignature(secret []byte, rawTimestamp string, rawBody []byte) string {
	digest := computeHMACDigest(sha256.New, secret, true, rawTimestamp, DefaultTimestampSeparator, rawBody)
	return AlgorithmSHA256 + "=" + hex.EncodeToString(digest)
}

func singleHeaderValue(headers http.Header, name string) (string, bool) {
	vals := headers.Values(name)
	if len(vals) != 1 {
		return "", false
	}
	return strings.TrimSpace(vals[0]), true
}

func hashFactory(algorithm string) (factory func() hash.Hash, size int, err error) {
	switch algorithm {
	case AlgorithmSHA256:
		return sha256.New, sha256.Size, nil
	case AlgorithmSHA512:
		return sha512.New, sha512.Size, nil
	default:
		return nil, 0, fmt.Errorf("unsupported HMAC algorithm %q", algorithm)
	}
}

func decodeSignatureValue(cfg Config, rawSig string, digestSize int) ([]byte, bool) {
	encoded := rawSig
	if cfg.HasExplicitPrefix {
		if cfg.SignaturePrefix != "" {
			if !strings.HasPrefix(encoded, cfg.SignaturePrefix) {
				return nil, false
			}
			encoded = encoded[len(cfg.SignaturePrefix):]
		}
	} else {
		// Default mode strips an optional case-insensitive "<algorithm>=" prefix (e.g. "sha256=" or "SHA256=").
		prefix := cfg.SignatureAlgorithm + "="
		if len(encoded) >= len(prefix) && strings.EqualFold(encoded[:len(prefix)], prefix) {
			encoded = encoded[len(prefix):]
		}
	}

	switch cfg.SignatureEncoding {
	case EncodingHex:
		decoded, err := hex.DecodeString(encoded)
		if err != nil || len(decoded) != digestSize {
			return nil, false
		}
		return decoded, true
	case EncodingBase64:
		// Go's base64.StdEncoding.Strict() enforces zeroed trailing padding bits,
		// while still ignoring embedded \r and \n — reject \r and \n explicitly.
		if strings.ContainsAny(encoded, "\r\n") {
			return nil, false
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(decoded) != digestSize {
			return nil, false
		}
		return decoded, true
	default:
		return nil, false
	}
}

func matchAnySecret(
	newHash func() hash.Hash,
	cfg Config,
	rawTS string,
	rawBody []byte,
	candidate []byte,
	primarySecret []byte,
	secondarySecret []byte,
) bool {
	primaryExpected := computeHMACDigest(newHash, primarySecret, cfg.TimestampEnabled, rawTS, cfg.TimestampSeparator, rawBody)
	matched := subtle.ConstantTimeCompare(primaryExpected, candidate) == 1
	if len(secondarySecret) > 0 {
		secondaryExpected := computeHMACDigest(newHash, secondarySecret, cfg.TimestampEnabled, rawTS, cfg.TimestampSeparator, rawBody)
		if subtle.ConstantTimeCompare(secondaryExpected, candidate) == 1 {
			matched = true
		}
	}
	return matched
}

func computeHMACDigest(
	newHash func() hash.Hash,
	secret []byte,
	includeTimestamp bool,
	rawTimestamp string,
	separator string,
	rawBody []byte,
) []byte {
	mac := hmac.New(newHash, secret)
	if includeTimestamp {
		_, _ = mac.Write([]byte(rawTimestamp))
		if separator != "" {
			_, _ = mac.Write([]byte(separator))
		}
	}
	_, _ = mac.Write(rawBody)
	return mac.Sum(nil)
}

func parseWebhookTimestamp(raw string) (time.Time, error) {
	if unixSec, err := strconv.ParseInt(raw, 10, 64); err == nil && unixSec > 0 {
		return time.Unix(unixSec, 0).UTC(), nil
	}
	if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return parsed.UTC(), nil
	}
	return time.Time{}, errors.New("invalid timestamp")
}

// checkReplayWindow checks whether ts falls within [now-tolerance, now+tolerance].
// Uses Before/After directly so far-future timestamps cannot overflow time.Duration.
func checkReplayWindow(ts time.Time, tolerance time.Duration, now time.Time) error {
	if ts.Before(now.Add(-tolerance)) || ts.After(now.Add(tolerance)) {
		return adapter.ErrTimestampExpired
	}
	return nil
}
