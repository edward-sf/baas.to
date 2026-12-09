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
)

const (
	// ProviderStripe is the built-in Stripe webhook provider identifier.
	ProviderStripe = "stripe"
	// ProviderCustomHMAC is the built-in generic custom HMAC-SHA256 provider identifier.
	ProviderCustomHMAC = "custom_hmac"

	// MaxExternalEventIDLength bounds external_event_id length safely below
	// PostgreSQL B-tree primary-key index row size limits (~2704 bytes).
	MaxExternalEventIDLength = 256

	defaultCustomSignatureHeader = "X-Webhook-Signature"
	defaultCustomTimestampHeader = "X-Webhook-Timestamp"
	defaultCustomEventIDHeader   = "X-Webhook-Event-Id"
	defaultCustomEventTypeHeader = "X-Webhook-Event-Type"
)

var (
	// ErrInvalidSignature indicates missing, malformed, or mismatched webhook signatures.
	ErrInvalidSignature = errors.New("invalid webhook signature")
	// ErrTimestampExpired indicates the webhook timestamp falls outside the replay window.
	ErrTimestampExpired = errors.New("webhook timestamp outside replay window")
	// ErrInvalidPayload indicates a malformed JSON body or missing/oversized event ID.
	ErrInvalidPayload = errors.New("invalid webhook payload")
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
	if sigHeader == "" {
		return ErrInvalidSignature
	}

	var (
		tsStr  string
		v1Sigs [][]byte
	)
	for _, part := range strings.Split(sigHeader, ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			if tsStr == "" {
				tsStr = v
			}
		case "v1":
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
	if err := checkReplayWindow(time.Unix(unixSec, 0), replayWindow, now); err != nil {
		return err
	}

	if matchAnySecretHMAC(tsStr, rawBody, v1Sigs, primarySecret, secondarySecret) {
		return nil
	}
	return ErrInvalidSignature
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
	if rawSig == "" || rawTS == "" {
		return ErrInvalidSignature
	}

	ts, err := parseWebhookTimestamp(rawTS)
	if err != nil {
		return ErrInvalidSignature
	}
	if winErr := checkReplayWindow(ts, replayWindow, now); winErr != nil {
		return winErr
	}

	hexSig := strings.TrimPrefix(rawSig, "sha256=")
	decoded, err := hex.DecodeString(hexSig)
	if err != nil || len(decoded) != sha256.Size {
		return ErrInvalidSignature
	}

	if matchAnySecretHMAC(rawTS, rawBody, [][]byte{decoded}, primarySecret, secondarySecret) {
		return nil
	}
	return ErrInvalidSignature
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

func checkReplayWindow(ts time.Time, tolerance time.Duration, now time.Time) error {
	delta := now.Sub(ts)
	if delta < 0 {
		delta = -delta
	}
	if delta > tolerance {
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

// ExtractEventMetadata extracts external_event_id and provider_event_type using
// json.NewDecoder with UseNumber() (never coercing monetary numbers to float64)
// and enforces MaxExternalEventIDLength.
func ExtractEventMetadata(provider string, headers http.Header, rawBody, sourceConfig []byte) (EventMetadata, error) {
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return EventMetadata{}, fmt.Errorf("%w: empty body", ErrInvalidPayload)
	}

	var envelope map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()
	if err := dec.Decode(&envelope); err != nil {
		return EventMetadata{}, fmt.Errorf("%w: invalid JSON body", ErrInvalidPayload)
	}
	if envelope == nil {
		return EventMetadata{}, fmt.Errorf("%w: JSON object required", ErrInvalidPayload)
	}

	var meta EventMetadata
	switch provider {
	case ProviderStripe:
		meta.ExternalEventID = stringField(envelope, "id")
		meta.ProviderEventType = stringField(envelope, "type")
	case ProviderCustomHMAC:
		cfg, err := ParseCustomHMACConfig(sourceConfig)
		if err != nil {
			return EventMetadata{}, err
		}
		meta.ExternalEventID = strings.TrimSpace(headers.Get(cfg.EventIDHeader))
		if meta.ExternalEventID == "" {
			meta.ExternalEventID = stringField(envelope, "id")
		}
		meta.ProviderEventType = strings.TrimSpace(headers.Get(cfg.EventTypeHeader))
		if meta.ProviderEventType == "" {
			meta.ProviderEventType = stringField(envelope, "type")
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
	if len(meta.ProviderEventType) > MaxExternalEventIDLength {
		meta.ProviderEventType = meta.ProviderEventType[:MaxExternalEventIDLength]
	}

	return meta, nil
}

func stringField(m map[string]any, key string) string {
	raw, ok := m[key]
	if !ok || raw == nil {
		return ""
	}
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return strings.TrimSpace(v.String())
	default:
		return ""
	}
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
// as a JSON object for audit storage in raw_events.headers.
func ScrubHeaders(headers http.Header) ([]byte, error) {
	scrubbed := make(map[string]string, len(allowedHeaderKeys))
	for _, key := range allowedHeaderKeys {
		if val := strings.TrimSpace(headers.Get(key)); val != "" {
			scrubbed[strings.ToLower(key)] = val
		}
	}
	encoded, err := json.Marshal(scrubbed)
	if err != nil {
		return nil, fmt.Errorf("marshal scrubbed headers: %w", err)
	}
	return encoded, nil
}
