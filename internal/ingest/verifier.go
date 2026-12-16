// Package ingest implements raw-body webhook signature verification, source caching,
// and single-transaction zero-drop ingestion into PostgreSQL + River.
package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/adapter/customhmac"
	"github.com/living-metal/bronze/internal/adapter/stripe"
)

const (
	// ProviderStripe is the built-in Stripe webhook provider identifier.
	ProviderStripe = adapter.ProviderStripe
	// ProviderCustomHMAC is the built-in generic custom HMAC provider identifier.
	ProviderCustomHMAC = adapter.ProviderCustomHMAC

	// MaxExternalEventIDLength bounds external_event_id length safely below
	// PostgreSQL B-tree primary-key index row size limits (~2704 bytes).
	MaxExternalEventIDLength = 256

	maxStripeSignatureHeaderBytes = stripe.MaxSignatureHeaderBytes
	maxStripeV1Signatures         = stripe.MaxV1Signatures
	maxScrubbedHeaderValueBytes   = 1024
	maxContentTypeBytes           = 256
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

// CustomHMACConfig holds non-secret header/signature/mapping configuration stored
// in sources.config for custom_hmac sources.
type CustomHMACConfig = customhmac.Config

// ParseCustomHMACConfig decodes and validates sources.config JSON with safe defaults.
func ParseCustomHMACConfig(raw []byte) (CustomHMACConfig, error) {
	return customhmac.ParseAndValidateConfig(raw)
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
		return stripe.VerifySignature(headers, rawBody, primarySecret, secondarySecret, replayWindow, now)
	case ProviderCustomHMAC:
		cfg, err := customhmac.ParseAndValidateConfig(sourceConfig)
		if err != nil {
			return fmt.Errorf("%w: %w", adapter.ErrInvalidSourceConfig, err)
		}
		return customhmac.VerifySignature(cfg, headers, rawBody, primarySecret, secondarySecret, replayWindow, now)
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
	}
}

// ComputeStripeSignatureHeader generates a valid Stripe-Signature header value
// for tests and CLI simulation tooling.
func ComputeStripeSignatureHeader(secret []byte, timestamp time.Time, rawBody []byte) string {
	return stripe.ComputeSignatureHeader(secret, timestamp, rawBody)
}

// ComputeCustomHMACSignature generates a hex-encoded timestamped HMAC-SHA256
// signature (`sha256=<hex>`) for tests and CLI simulation tooling.
func ComputeCustomHMACSignature(secret []byte, rawTimestamp string, rawBody []byte) string {
	return customhmac.ComputeDefaultSignature(secret, rawTimestamp, rawBody)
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
// and non-objects), extracts external_event_id and provider_event_type using provider-specific
// rules (headers + declarative JSONPath for custom_hmac, strict string fields for stripe),
// and enforces UTF-8/NUL safety and MaxExternalEventIDLength.
func ExtractEventMetadata(provider string, headers http.Header, rawBody, sourceConfig []byte) (EventMetadata, error) {
	switch provider {
	case ProviderStripe:
		return extractStripeEventMetadata(rawBody)
	case ProviderCustomHMAC:
		cm, err := customhmac.ExtractEventMetadata(headers, rawBody, sourceConfig)
		if err != nil {
			return EventMetadata{}, err
		}
		return EventMetadata{
			ExternalEventID:   cm.ExternalEventID,
			ProviderEventType: cm.ProviderEventType,
		}, nil
	default:
		return EventMetadata{}, fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
	}
}

func extractStripeEventMetadata(rawBody []byte) (EventMetadata, error) {
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		return EventMetadata{}, fmt.Errorf("%w: empty body", ErrInvalidPayload)
	}
	if !utf8.Valid(trimmed) {
		return EventMetadata{}, fmt.Errorf("%w: valid UTF-8 required", ErrInvalidPayload)
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return EventMetadata{}, fmt.Errorf("%w: valid JSON object required", ErrInvalidPayload)
	}

	var env eventEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return EventMetadata{}, fmt.Errorf("%w: invalid JSON body", ErrInvalidPayload)
	}

	idStr, idErr := decodeStringField(env.ID)
	if idErr != nil {
		return EventMetadata{}, fmt.Errorf("%w: invalid Stripe event id", ErrInvalidPayload)
	}
	typeStr, typeErr := decodeStringField(env.Type)
	if typeErr != nil {
		return EventMetadata{}, fmt.Errorf("%w: invalid Stripe event type", ErrInvalidPayload)
	}

	meta := EventMetadata{
		ExternalEventID:   idStr,
		ProviderEventType: typeStr,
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

func decodeStringField(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	if trimmed[0] != '"' {
		return "", errors.New("expected JSON string")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", err
	}
	if strings.TrimSpace(s) != s {
		return "", errors.New("unexpected leading or trailing whitespace")
	}
	return s, nil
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
