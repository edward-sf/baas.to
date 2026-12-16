// Package stripe implements the built-in Stripe ProviderAdapter covering signature
// verification and canonical financial normalization for Stripe Payments, Connect,
// and Treasury webhooks.
package stripe

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/living-metal/bronze/internal/adapter"
)

const (
	// SignatureHeader is the canonical HTTP header carrying Stripe webhook signatures.
	SignatureHeader = "Stripe-Signature"

	// MaxSignatureHeaderBytes caps accepted Stripe-Signature header length.
	MaxSignatureHeaderBytes = 4096
	// MaxV1Signatures caps the number of v1= entries parsed from a single Stripe-Signature header.
	MaxV1Signatures     = 16
	defaultReplayWindow = 5 * time.Minute
)

// VerifySignature verifies a Stripe-Signature header against exact wire bytes using
// constant-time HMAC-SHA256 comparison across primary and optional secondary secrets.
// Cryptographic verification runs before replay-window enforcement so forged requests
// cannot probe per-source replay windows.
func VerifySignature(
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
	if replayWindow <= 0 {
		replayWindow = defaultReplayWindow
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	vals := headers.Values(SignatureHeader)
	if len(vals) != 1 {
		return adapter.ErrInvalidSignature
	}
	sigHeader := strings.TrimSpace(vals[0])
	if sigHeader == "" || len(sigHeader) > MaxSignatureHeaderBytes {
		return adapter.ErrInvalidSignature
	}

	var (
		seenTS bool
		tsStr  string
		v1Sigs [][]byte
	)
	for part := range strings.SplitSeq(sigHeader, ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			if seenTS {
				// Reject duplicate t= fields (including empty t=) to prevent parser ambiguity.
				return adapter.ErrInvalidSignature
			}
			seenTS = true
			tsStr = v
		case "v1":
			if len(v1Sigs) >= MaxV1Signatures {
				return adapter.ErrInvalidSignature
			}
			decoded, err := hex.DecodeString(v)
			if err != nil || len(decoded) != sha256.Size {
				continue
			}
			v1Sigs = append(v1Sigs, decoded)
		}
	}

	if tsStr == "" || len(v1Sigs) == 0 {
		return adapter.ErrInvalidSignature
	}

	unixSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || unixSec <= 0 {
		return adapter.ErrInvalidSignature
	}

	if !matchAnySecretHMAC(tsStr, rawBody, v1Sigs, primarySecret, secondarySecret) {
		return adapter.ErrInvalidSignature
	}

	ts := time.Unix(unixSec, 0)
	if ts.Before(now.Add(-replayWindow)) || ts.After(now.Add(replayWindow)) {
		return adapter.ErrTimestampExpired
	}
	return nil
}

// ComputeSignatureHeader builds a valid Stripe-Signature header (`t=<unix>,v1=<hex>`)
// for synthetic test fixtures and CLI webhook simulation.
func ComputeSignatureHeader(secret []byte, ts time.Time, rawBody []byte) string {
	tsStr := strconv.FormatInt(ts.Unix(), 10)
	mac := computeTimestampedHMAC(secret, tsStr, rawBody)
	return fmt.Sprintf("t=%s,v1=%s", tsStr, hex.EncodeToString(mac))
}

func matchAnySecretHMAC(timestamp string, rawBody []byte, candidates [][]byte, primarySecret, secondarySecret []byte) bool {
	primaryExpected := computeTimestampedHMAC(primarySecret, timestamp, rawBody)
	for _, candidate := range candidates {
		if subtle.ConstantTimeCompare(primaryExpected, candidate) == 1 {
			return true
		}
	}
	if len(secondarySecret) > 0 {
		secondaryExpected := computeTimestampedHMAC(secondarySecret, timestamp, rawBody)
		for _, candidate := range candidates {
			if subtle.ConstantTimeCompare(secondaryExpected, candidate) == 1 {
				return true
			}
		}
	}
	return false
}

func computeTimestampedHMAC(secret []byte, timestamp string, rawBody []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(rawBody)
	return mac.Sum(nil)
}
