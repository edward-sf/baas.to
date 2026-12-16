// Package adapter defines the pluggable ProviderAdapter extension interface and
// thread-safe provider registry for webhook verification, classification, and
// canonical financial normalization.
package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
)

const (
	// ProviderStripe is the domain registry slug for the Stripe adapter.
	ProviderStripe = "stripe"
	// ProviderCustomHMAC is the domain registry slug for the Generic Custom HMAC adapter.
	ProviderCustomHMAC = "custom_hmac"
)

var (
	// ErrInvalidProviderSlug indicates a provider slug violates ^[a-z][a-z0-9_]{1,63}$.
	ErrInvalidProviderSlug = domain.ErrInvalidProviderSlug
	// ErrUnknownProvider indicates no adapter is registered for the requested provider slug.
	ErrUnknownProvider = errors.New("unknown webhook provider")
	// ErrDuplicateProvider indicates an adapter is already registered for the provider slug.
	ErrDuplicateProvider = errors.New("duplicate webhook provider registration")
	// ErrInvalidSourceConfig indicates a source's JSON configuration is malformed or rejected by its adapter.
	ErrInvalidSourceConfig = errors.New("invalid source configuration")
	// ErrInvalidSignature indicates missing, malformed, or mismatched webhook signatures.
	// Ingestion treats this sentinel as eligible for rate-limited dual-secret rotation refresh + HTTP 401.
	ErrInvalidSignature = errors.New("invalid webhook signature")
	// ErrTimestampExpired indicates the webhook timestamp falls outside the configured replay window (HTTP 401).
	ErrTimestampExpired = errors.New("webhook timestamp outside replay window")
	// ErrInvalidPayload indicates a malformed JSON body or missing/oversized external event ID (HTTP 400).
	ErrInvalidPayload = errors.New("invalid webhook payload")
	// ErrUnparseablePayload indicates a verified webhook body could not be normalized cleanly.
	ErrUnparseablePayload = errors.New("unparseable webhook payload")
	// ErrNotImplemented indicates a lifecycle method is not yet implemented for a baseline adapter.
	ErrNotImplemented = errors.New("adapter operation not implemented")
)

// ValidateProviderSlug enforces the PostgreSQL sources.provider constraint:
// ^[a-z][a-z0-9_]{1,63}$ (2 to 64 lowercase ASCII characters starting with a-z).
func ValidateProviderSlug(slug string) error {
	return domain.ValidateProviderSlug(slug)
}

// VerifyInput carries exact wire bytes, headers, and decrypted secrets for
// constant-time signature verification. LogValue redacts all secrets, headers, and bodies.
type VerifyInput struct {
	Headers         http.Header
	RawBody         []byte
	PrimarySecret   []byte
	SecondarySecret []byte
	ReplayWindow    time.Duration
	SourceConfig    json.RawMessage
	Now             time.Time
}

// LogValue implements slog.LogValuer so secrets, raw webhook bodies, and signature headers
// are never emitted to structured logs.
func (v VerifyInput) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("raw_body_bytes", len(v.RawBody)),
		slog.Bool("has_primary_secret", len(v.PrimarySecret) > 0),
		slog.Bool("has_secondary_secret", len(v.SecondarySecret) > 0),
		slog.Duration("replay_window", v.ReplayWindow),
	)
}

// ExtractInput provides verified raw wire payload and headers for extracting the
// provider's idempotency external_event_id. LogValue redacts raw headers and body.
type ExtractInput struct {
	Headers      http.Header
	RawBody      []byte
	SourceConfig json.RawMessage
}

// LogValue implements slog.LogValuer to prevent raw webhook body or header leakage.
func (e ExtractInput) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("raw_body_bytes", len(e.RawBody)),
	)
}

// ClassifyInput provides verified raw payload and headers for mapping a provider
// notification to a domain EventType. LogValue redacts raw headers and body.
type ClassifyInput struct {
	Headers           http.Header
	RawBody           []byte
	ProviderEventType string
	SourceConfig      json.RawMessage
}

// LogValue implements slog.LogValuer to prevent raw webhook body or header leakage.
func (c ClassifyInput) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("provider_event_type", c.ProviderEventType),
		slog.Int("raw_body_bytes", len(c.RawBody)),
	)
}

// EventClassification describes the domain classification of a provider webhook.
type EventClassification struct {
	ProviderEventType string
	CanonicalType     domain.EventType
	Financial         bool
}

// NormalizeInput carries a persisted raw_events record and tenant context into
// ProviderAdapter.Normalize. LogValue redacts raw webhook payload and headers.
type NormalizeInput struct {
	TenantID          uuid.UUID
	Environment       db.Environment
	SourceID          uuid.UUID
	RawEventID        uuid.UUID
	RawEventCreatedAt time.Time
	ExternalEventID   string
	ProviderEventType string
	Headers           http.Header
	RawBody           []byte
	SourceConfig      json.RawMessage
}

// LogValue implements slog.LogValuer to keep raw webhook bodies and headers out of logs.
func (n NormalizeInput) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("tenant_id", n.TenantID.String()),
		slog.String("environment", string(n.Environment)),
		slog.String("source_id", n.SourceID.String()),
		slog.String("raw_event_id", n.RawEventID.String()),
		slog.String("external_event_id", n.ExternalEventID),
		slog.String("provider_event_type", n.ProviderEventType),
		slog.Int("raw_body_bytes", len(n.RawBody)),
	)
}

// NormalizationResult is returned by ProviderAdapter.Normalize and contains one
// canonical event plus zero or more immutable financial ledger entries.
type NormalizationResult struct {
	Event         domain.CanonicalEvent
	LedgerEntries []domain.LedgerEntry
}

// LogValue implements slog.LogValuer so logging a NormalizationResult never bypasses
// nested CanonicalEvent/LedgerEntry redaction via encoding/json fallback.
func (r NormalizationResult) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Any("event", r.Event),
		slog.Int("ledger_entry_count", len(r.LedgerEntries)),
	)
}

// ProviderAdapter is the uniform Go extension contract implemented by all built-in
// (stripe, custom_hmac) and community webhook provider adapters.
//
// Implementations must be safe for concurrent use by multiple goroutines, must never
// use floating-point types for monetary amounts (use int64 minor units + json.Decoder.UseNumber),
// and must verify signatures in constant time against exact wire bytes.
type ProviderAdapter interface {
	// Provider returns the stable lowercase registry slug (e.g. "stripe", "custom_hmac").
	Provider() string

	// ValidateConfig validates per-source JSON configuration at source creation/update time.
	ValidateConfig(sourceConfig json.RawMessage) error

	// VerifySignature performs constant-time cryptographic signature and replay-window verification.
	VerifySignature(ctx context.Context, input VerifyInput) error

	// ExtractEventID extracts the bounded provider external_event_id for global idempotency.
	ExtractEventID(ctx context.Context, input ExtractInput) (string, error)

	// ClassifyEvent maps a provider webhook into a canonical EventType and financial indicator.
	ClassifyEvent(ctx context.Context, input ClassifyInput) (EventClassification, error)

	// Normalize transforms a verified raw webhook into a CanonicalEvent and zero or more LedgerEntries.
	Normalize(ctx context.Context, input NormalizeInput) (NormalizationResult, error)
}
