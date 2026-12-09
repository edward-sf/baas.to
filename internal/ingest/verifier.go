// Package ingest implements raw-body webhook signature verification, source caching,
// and single-transaction zero-drop ingestion into PostgreSQL + River.
package ingest

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/edward-sf/baas.to/internal/adapter"
)

const (
	// ProviderStripe is the built-in Stripe webhook provider identifier.
	ProviderStripe = adapter.ProviderStripe
	// ProviderCustomHMAC is the built-in generic custom HMAC-SHA256 provider identifier.
	ProviderCustomHMAC = adapter.ProviderCustomHMAC

	// MaxExternalEventIDLength bounds external_event_id length safely below
	// PostgreSQL B-tree primary-key index row size limits (~2704 bytes).
	MaxExternalEventIDLength = 256

	maxStripeSignatureHeaderBytes = 4096
	maxStripeV1Signatures         = 16
	maxCustomSignatureHeaderBytes = 256
	maxCustomTimestampHeaderBytes = 64
	maxScrubbedHeaderValueBytes   = 1024
	maxContentTypeBytes           = 256

	defaultCustomSignatureHeader = "X-Webhook-Signature"
	defaultCustomTimestampHeader = "X-Webhook-Timestamp"
	defaultCustomEventIDHeader   = "X-Webhook-Event-Id"
	defaultCustomEventTypeHeader = "X-Webhook-Event-Type"
)

var (
	// ErrInvalidSignature aliases adapter.ErrInvalidSignature so built-in and community
	// adapters share one error contract with ingestion secret-rotation refresh and HTTP 401 mapping.
	ErrInvalidSignature = adapter.ErrInvalidSignature
	// ErrTimestampExpired aliases adapter.ErrTimestampExpired (HTTP 401 without secret refresh).
	ErrTimestampExpired = adapter.ErrTimestampExpired
	// ErrInvalidPayload aliases adapter.ErrInvalidPayload (HTTP 400).
	ErrInvalidPayload = adapter.ErrInvalidPayload
	// ErrUnsupportedProvider indicates an unrecognized source provider configuration.
	ErrUnsupportedProvider = errors.New("unsupported webhook provider")
)

// CustomHMACConfig holds non-secret header/field configuration stored in sources.config
// for custom_hmac sources.
type CustomHMACConfig struct {
	SignatureHeader string `json:"signature_header"`
	TimestampHeader string `json:"timestamp_header"`
	EventIDHeader   string `json:"event_id_header"`
	EventTypeHeader string `json:"event_type_header"`
}

// ParseCustomHMACConfig decodes sources.config JSON with safe defaults.
func ParseCustomHMACConfig(raw []byte) (CustomHMACConfig, error) {
	cfg := CustomHMACConfig{
		SignatureHeader: defaultCustomSignatureHeader,
		TimestampHeader: defaultCustomTimestampHeader,
		EventIDHeader:   defaultCustomEventIDHeader,
		EventTypeHeader: defaultCustomEventTypeHeader,
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return cfg, nil
	}

	var parsed CustomHMACConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return CustomHMACConfig{}, fmt.Errorf("decode custom_hmac config: %w", err)
	}
	if s := strings.TrimSpace(parsed.SignatureHeader); s != "" {
		cfg.SignatureHeader = s
	}
	if s := strings.TrimSpace(parsed.TimestampHeader); s != "" {
		cfg.TimestampHeader = s
	}
	if s := strings.TrimSpace(parsed.EventIDHeader); s != "" {
		cfg.EventIDHeader = s
	}
	if s := strings.TrimSpace(parsed.EventTypeHeader); s != "" {
		cfg.EventTypeHeader = s
	}
	return cfg, nil
}

// VerifySignature verifies an inbound webhook's cryptographic signature and replay window
// against exact wire bytes using constant-time equality across primary and optional secondary secrets.
// Cryptographic HMAC validation runs before replay-window validation so unauthenticated callers
// cannot probe per-source replay windows with forged signatures.
func VerifySignature(
	provider string,
	headers http.Header,
	rawBody []byte,
	primarySecret []byte,
	secondarySecret []byte,
	replayWindow time.Duration,
	sourceConfig []byte,
	now time.Time,
) error {
	if len(primarySecret) == 0 {
		return ErrInvalidSignature
	}
	if replayWindow <= 0 {
		replayWindow = 5 * time.Minute
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	switch provider {
	case ProviderStripe:
		return verifyStripeSignature(headers, rawBody, primarySecret, secondarySecret, replayWindow, now)
	case ProviderCustomHMAC:
		cfg, err := ParseCustomHMACConfig(sourceConfig)
		if err != nil {
			return err
		}
		return verifyCustomHMACSignature(cfg, headers, rawBody, primarySecret, secondarySecret, replayWindow, now)
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
	}
}

func verifyStripeSignature(
	headers http.Header,
	rawBody []byte,
	primarySecret []byte,
	secondarySecret []byte,
	replayWindow time.Duration,
	now time.Time,
) error {
	sigHeader := strings.TrimSpace(headers.Get("Stripe-Signature"))
	if sigHeader == "" || len(sigHeader) > maxStripeSignatureHeaderBytes {
		return ErrInvalidSignature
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
				return ErrInvalidSignature
			}
			seenTS = true
			tsStr = v
		case "v1":
			if len(v1Sigs) >= maxStripeV1Signatures {
				return ErrInvalidSignature
			}
			decoded, err := hex.DecodeString(v)
			if err != nil || len(decoded) != sha256.Size {
				continue
			}
			v1Sigs = append(v1Sigs, decoded)
		}
	}

	if tsStr == "" || len(v1Sigs) == 0 {
		return ErrInvalidSignature
	}

	unixSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || unixSec <= 0 {
		return ErrInvalidSignature
	}

	if !matchAnySecretHMAC(tsStr, rawBody, v1Sigs, primarySecret, secondarySecret) {
		return ErrInvalidSignature
	}
	return checkReplayWindow(time.Unix(unixSec, 0), replayWindow, now)
}

func verifyCustomHMACSignature(
	cfg CustomHMACConfig,
	headers http.Header,
	rawBody []byte,
	primarySecret []byte,
	secondarySecret []byte,
	replayWindow time.Duration,
	now time.Time,
) error {
	rawSig := strings.TrimSpace(headers.Get(cfg.SignatureHeader))
	rawTS := strings.TrimSpace(headers.Get(cfg.TimestampHeader))
	if rawSig == "" || rawTS == "" || len(rawSig) > maxCustomSignatureHeaderBytes || len(rawTS) > maxCustomTimestampHeaderBytes {
		return ErrInvalidSignature
	}

	ts, err := parseWebhookTimestamp(rawTS)
	if err != nil {
		return ErrInvalidSignature
	}

	hexSig := stripSHA256Prefix(rawSig)
	decoded, err := hex.DecodeString(hexSig)
	if err != nil || len(decoded) != sha256.Size {
		return ErrInvalidSignature
	}

	if !matchAnySecretHMAC(rawTS, rawBody, [][]byte{decoded}, primarySecret, secondarySecret) {
		return ErrInvalidSignature
	}
	return checkReplayWindow(ts, replayWindow, now)
}

func stripSHA256Prefix(sig string) string {
	const prefix = "sha256="
	if len(sig) >= len(prefix) && strings.EqualFold(sig[:len(prefix)], prefix) {
		return sig[len(prefix):]
	}
	return sig
}

func parseWebhookTimestamp(raw string) (time.Time, error) {
	if unixSec, err := strconv.ParseInt(raw, 10, 64); err == nil && unixSec > 0 {
		return time.Unix(unixSec, 0), nil
	}
	if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
		return parsed, nil
	}
	return time.Time{}, errors.New("invalid timestamp")
}

// checkReplayWindow checks whether ts falls within [now-tolerance, now+tolerance].
// Uses Before/After directly so far-future timestamps cannot overflow time.Duration.
func checkReplayWindow(ts time.Time, tolerance time.Duration, now time.Time) error {
	if ts.Before(now.Add(-tolerance)) || ts.After(now.Add(tolerance)) {
		return ErrTimestampExpired
	}
	return nil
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

// ComputeStripeSignatureHeader generates a valid Stripe-Signature header value
// for tests and CLI simulation tooling.
func ComputeStripeSignatureHeader(secret []byte, timestamp time.Time, rawBody []byte) string {
	ts := strconv.FormatInt(timestamp.Unix(), 10)
	sig := computeTimestampedHMAC(secret, ts, rawBody)
	return fmt.Sprintf("t=%s,v1=%s", ts, hex.EncodeToString(sig))
}

// ComputeCustomHMACSignature generates a hex-encoded timestamped HMAC-SHA256
// signature (`sha256=<hex>`) for tests and CLI simulation tooling.
func ComputeCustomHMACSignature(secret []byte, rawTimestamp string, rawBody []byte) string {
	sig := computeTimestampedHMAC(secret, rawTimestamp, rawBody)
	return "sha256=" + hex.EncodeToString(sig)
}

// EventMetadata holds safe metadata extracted from an inbound webhook.
type EventMetadata struct {
	ExternalEventID   string
	ProviderEventType string
}

type eventEnvelope struct {
	ID   json.RawMessage `json:"id"`
	Type json.RawMessage `json:"type"`
}

// ExtractEventMetadata validates the full JSON object payload (rejecting trailing data
// and non-objects without allocating a full map[string]any tree), extracts
// external_event_id and provider_event_type using json.NewDecoder with UseNumber(),
// and enforces UTF-8/NUL safety and MaxExternalEventIDLength.
func ExtractEventMetadata(provider string, headers http.Header, rawBody, sourceConfig []byte) (EventMetadata, error) {
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		return EventMetadata{}, fmt.Errorf("%w: empty body", ErrInvalidPayload)
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return EventMetadata{}, fmt.Errorf("%w: valid JSON object required", ErrInvalidPayload)
	}

	var env eventEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return EventMetadata{}, fmt.Errorf("%w: invalid JSON body", ErrInvalidPayload)
	}

	var meta EventMetadata
	switch provider {
	case ProviderStripe:
		meta.ExternalEventID = decodeScalarField(env.ID)
		meta.ProviderEventType = decodeScalarField(env.Type)
	case ProviderCustomHMAC:
		cfg, err := ParseCustomHMACConfig(sourceConfig)
		if err != nil {
			return EventMetadata{}, err
		}
		meta.ExternalEventID = strings.TrimSpace(headers.Get(cfg.EventIDHeader))
		if meta.ExternalEventID == "" {
			meta.ExternalEventID = decodeScalarField(env.ID)
		}
		meta.ProviderEventType = strings.TrimSpace(headers.Get(cfg.EventTypeHeader))
		if meta.ProviderEventType == "" {
			meta.ProviderEventType = decodeScalarField(env.Type)
		}
	default:
		return EventMetadata{}, fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
	}

	if meta.ExternalEventID == "" {
		return EventMetadata{}, fmt.Errorf("%w: missing external event id", ErrInvalidPayload)
	}
	if len(meta.ExternalEventID) > MaxExternalEventIDLength {
		return EventMetadata{}, fmt.Errorf("%w: external event id exceeds %d bytes", ErrInvalidPayload, MaxExternalEventIDLength)
	}
	if !isSafePostgresText(meta.ExternalEventID) {
		return EventMetadata{}, fmt.Errorf("%w: external event id contains invalid UTF-8 or control characters", ErrInvalidPayload)
	}

	if meta.ProviderEventType != "" {
		if !isSafePostgresText(meta.ProviderEventType) {
			return EventMetadata{}, fmt.Errorf("%w: event type contains invalid UTF-8 or control characters", ErrInvalidPayload)
		}
		meta.ProviderEventType = truncateUTF8(meta.ProviderEventType, MaxExternalEventIDLength)
	}

	return meta, nil
}

func decodeScalarField(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}

	var val any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&val); err != nil {
		return ""
	}
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return strings.TrimSpace(v.String())
	default:
		return ""
	}
}

func isSafePostgresText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cutoff := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cutoff = i
	}
	return s[:cutoff]
}

// SanitizeContentType ensures raw_events.content_type is valid UTF-8, free of
// NUL/control bytes, and bounded in length.
func SanitizeContentType(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !isSafePostgresText(s) {
		return "application/json"
	}
	return truncateUTF8(s, maxContentTypeBytes)
}

var allowedHeaderKeys = []string{
	"Content-Type",
	"User-Agent",
	"X-Webhook-Event-Id",
	"X-Webhook-Event-Type",
	"X-Webhook-Timestamp",
	"Stripe-Webhook-Id",
}

// ScrubHeaders serializes only explicitly allowlisted non-secret request headers
// as a JSON object for audit storage in raw_events.headers, rejecting invalid UTF-8/NUL
// values and capping per-header size.
func ScrubHeaders(headers http.Header) ([]byte, error) {
	scrubbed := make(map[string]string, len(allowedHeaderKeys))
	for _, key := range allowedHeaderKeys {
		val := strings.TrimSpace(headers.Get(key))
		if val == "" || !isSafePostgresText(val) {
			continue
		}
		scrubbed[strings.ToLower(key)] = truncateUTF8(val, maxScrubbedHeaderValueBytes)
	}
	encoded, err := json.Marshal(scrubbed)
	if err != nil {
		return nil, fmt.Errorf("marshal scrubbed headers: %w", err)
	}
	return encoded, nil
}
