// Package routing manages downstream webhook routes, append-only delivery attempts,
// and atomic dead-letter events under PostgreSQL tenant/environment RLS.
package routing

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ledger"
)

const (
	// Default route delivery & resilience policy bounds.
	DefaultMaxAttempts                    int32 = 8
	MinMaxAttempts                        int32 = 1
	MaxMaxAttempts                        int32 = 25
	DefaultTimeoutMs                      int32 = 10000
	MinTimeoutMs                          int32 = 500
	MaxTimeoutMs                          int32 = 60000
	DefaultBackoffInitialMs               int32 = 1000
	MinBackoffInitialMs                   int32 = 100
	MaxBackoffInitialMs                   int32 = 300000
	DefaultBackoffMaxMs                   int32 = 3600000
	MaxBackoffMaxMs                       int32 = 86400000
	MaxRateLimitPerSec                    int32 = 100000
	MaxRateLimitBurst                     int32 = 100000
	DefaultCircuitBreakerFailureThreshold int32 = 5
	MinCircuitBreakerFailureThreshold     int32 = 1
	MaxCircuitBreakerFailureThreshold     int32 = 1000
	DefaultCircuitBreakerOpenSeconds      int32 = 60
	MinCircuitBreakerOpenSeconds          int32 = 5
	MaxCircuitBreakerOpenSeconds          int32 = 86400
	DefaultCircuitBreakerHalfOpenMax      int32 = 1
	MinCircuitBreakerHalfOpenMax          int32 = 1
	MaxCircuitBreakerHalfOpenMax          int32 = 100

	maxRouteNameLen          = 128
	maxTargetURLLen          = 2048
	maxCustomHeaders         = 20
	maxHeaderNameLen         = 64
	maxHeaderValueLen        = 1024
	maxFilterListItems       = 64
	maxFilterMetadataEntries = 32
	maxFilterMetadataKeyLen  = 64
	maxFilterMetadataValLen  = 256
	minSigningSecretLen      = 16
	maxSigningSecretLen      = 256
)

var (
	// ErrNotFound indicates the requested route, delivery attempt, or dead-letter event
	// does not exist within the authenticated tenant and environment scope.
	ErrNotFound = errors.New("routing record not found")
	// ErrInvalidInput indicates a route configuration or query filter failed validation.
	ErrInvalidInput = errors.New("invalid routing input")
	// ErrRouteInUse indicates a route cannot be hard-deleted because immutable delivery
	// attempts or dead-letter events still reference it (disable via PATCH instead).
	ErrRouteInUse = errors.New("route is referenced by delivery history and cannot be deleted; disable it instead")
	// ErrEncryptionNotConfigured indicates the AES-256-GCM keyring is not initialized for route secret encryption.
	ErrEncryptionNotConfigured = errors.New("route secret encryption keyring is not configured")
)

// RouteStatus defines the operational lifecycle state of a downstream webhook route.
type RouteStatus string

const (
	RouteStatusActive   RouteStatus = "active"
	RouteStatusPaused   RouteStatus = "paused"
	RouteStatusDisabled RouteStatus = "disabled"
)

// Validate checks that s is a supported route status.
func (s RouteStatus) Validate() error {
	switch s {
	case RouteStatusActive, RouteStatusPaused, RouteStatusDisabled:
		return nil
	default:
		return fmt.Errorf("%w: invalid route status %q", ErrInvalidInput, s)
	}
}

// PayloadFormat controls which payload representation outbound delivery workers send.
type PayloadFormat string

const (
	PayloadFormatCanonical PayloadFormat = "canonical"
	PayloadFormatRaw       PayloadFormat = "raw"
	PayloadFormatBoth      PayloadFormat = "both"
)

// Validate checks that f is a supported payload format.
func (f PayloadFormat) Validate() error {
	switch f {
	case PayloadFormatCanonical, PayloadFormatRaw, PayloadFormatBoth:
		return nil
	default:
		return fmt.Errorf("%w: invalid payload_format %q", ErrInvalidInput, f)
	}
}

// DeliveryStatus classifies the outcome of a single outbound delivery attempt.
type DeliveryStatus string

const (
	DeliveryStatusSucceeded   DeliveryStatus = "succeeded"
	DeliveryStatusFailed      DeliveryStatus = "failed"
	DeliveryStatusRateLimited DeliveryStatus = "rate_limited"
	DeliveryStatusCircuitOpen DeliveryStatus = "circuit_open"
)

// Validate checks that s is a supported delivery attempt status.
func (s DeliveryStatus) Validate() error {
	switch s {
	case DeliveryStatusSucceeded, DeliveryStatusFailed, DeliveryStatusRateLimited, DeliveryStatusCircuitOpen:
		return nil
	default:
		return fmt.Errorf("%w: invalid delivery status %q", ErrInvalidInput, s)
	}
}

// DLQStatus defines the resolution lifecycle of a dead-letter event.
type DLQStatus string

const (
	DLQStatusOpen     DLQStatus = "open"
	DLQStatusReplayed DLQStatus = "replayed"
	DLQStatusIgnored  DLQStatus = "ignored"
)

// Validate checks that s is a supported DLQ status.
func (s DLQStatus) Validate() error {
	switch s {
	case DLQStatusOpen, DLQStatusReplayed, DLQStatusIgnored:
		return nil
	default:
		return fmt.Errorf("%w: invalid dlq status %q", ErrInvalidInput, s)
	}
}

// DLQReason classifies why a delivery escalated to dead_letter_events.
type DLQReason string

const (
	DLQReasonMaxAttemptsExhausted DLQReason = "max_attempts_exhausted"
	DLQReasonNonRetryable4xx      DLQReason = "non_retryable_4xx"
	DLQReasonCircuitOpen          DLQReason = "circuit_open"
	DLQReasonSSRFBlocked          DLQReason = "ssrf_blocked"
	DLQReasonRedirectBlocked      DLQReason = "redirect_blocked"
	DLQReasonPayloadError         DLQReason = "payload_error"
	DLQReasonWorkerPanic          DLQReason = "worker_panic"
)

// Validate checks that r is a supported DLQ escalation reason.
func (r DLQReason) Validate() error {
	switch r {
	case DLQReasonMaxAttemptsExhausted,
		DLQReasonNonRetryable4xx,
		DLQReasonCircuitOpen,
		DLQReasonSSRFBlocked,
		DLQReasonRedirectBlocked,
		DLQReasonPayloadError,
		DLQReasonWorkerPanic:
		return nil
	default:
		return fmt.Errorf("%w: invalid dlq reason %q", ErrInvalidInput, r)
	}
}

// Filter defines declarative event-matching predicates evaluated before outbound fan-out.
// All monetary bounds use exact int64 minor currency units (zero floats).
type Filter struct {
	Providers      []string          `json:"providers,omitempty" doc:"Optional list of allowed provider slugs (e.g. stripe, custom_hmac)."`
	EventTypes     []string          `json:"event_types,omitempty" doc:"Optional list of canonical event type patterns supporting wildcards (e.g. payment.*, *)."`
	Currencies     []string          `json:"currencies,omitempty" doc:"Optional list of uppercase ISO-4217 3-letter currency codes (e.g. USD, EUR)."`
	MinAmountMinor *int64            `json:"min_amount_minor,omitempty" minimum:"0" doc:"Optional inclusive minimum amount in integer minor units."`
	MaxAmountMinor *int64            `json:"max_amount_minor,omitempty" minimum:"0" doc:"Optional inclusive maximum amount in integer minor units."`
	Metadata       map[string]string `json:"metadata,omitempty" doc:"Optional exact key/value metadata predicates."`
}

// RouteRecord is the public representation of a persisted downstream webhook route.
// Signing secret ciphertexts and plaintexts are never exposed on read responses.
type RouteRecord struct {
	ID                                uuid.UUID         `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the route."`
	TenantID                          uuid.UUID         `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment                       string            `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	Name                              string            `json:"name" doc:"Human-readable route name."`
	TargetURL                         string            `json:"target_url" format:"uri" doc:"Downstream HTTP(S) destination URL (HTTPS required in live)."`
	Status                            string            `json:"status" enum:"active,paused,disabled" doc:"Operational route status."`
	PayloadFormat                     string            `json:"payload_format" enum:"canonical,raw,both" doc:"Outbound payload format sent to target_url."`
	Filter                            Filter            `json:"filter" doc:"Declarative event filter predicate."`
	Headers                           map[string]string `json:"headers" doc:"Optional static custom headers sent with outbound deliveries."`
	KeyVersion                        int32             `json:"key_version" minimum:"1" doc:"Active encryption key version for the outbound signing secret."`
	HasSecondarySecret                bool              `json:"has_secondary_secret" doc:"True when a secondary signing secret is active during secret rotation."`
	SecretRotatedAt                   *time.Time        `json:"secret_rotated_at,omitempty" doc:"UTC timestamp of the last signing secret rotation."`
	MaxAttempts                       int32             `json:"max_attempts" minimum:"1" maximum:"25" doc:"Maximum delivery attempts before DLQ escalation."`
	TimeoutMs                         int32             `json:"timeout_ms" minimum:"500" maximum:"60000" doc:"Per-attempt outbound HTTP timeout in milliseconds."`
	BackoffInitialMs                  int32             `json:"backoff_initial_ms" minimum:"100" maximum:"300000" doc:"Initial exponential backoff delay in milliseconds."`
	BackoffMaxMs                      int32             `json:"backoff_max_ms" minimum:"100" maximum:"86400000" doc:"Maximum exponential backoff delay cap in milliseconds."`
	RateLimitPerSec                   int32             `json:"rate_limit_per_sec" minimum:"0" maximum:"100000" doc:"Per-route delivery rate limit in requests/sec (0 = unlimited)."`
	RateLimitBurst                    int32             `json:"rate_limit_burst" minimum:"0" maximum:"100000" doc:"Per-route token bucket burst size (0 when unlimited)."`
	CircuitBreakerEnabled             bool              `json:"circuit_breaker_enabled" doc:"Whether the per-route circuit breaker is active."`
	CircuitBreakerFailureThreshold    int32             `json:"circuit_breaker_failure_threshold" minimum:"1" maximum:"1000" doc:"Consecutive failures required to open the circuit breaker."`
	CircuitBreakerOpenSeconds         int32             `json:"circuit_breaker_open_seconds" minimum:"5" maximum:"86400" doc:"Cooldown duration in seconds before transitioning from open to half-open."`
	CircuitBreakerHalfOpenMaxRequests int32             `json:"circuit_breaker_half_open_max_requests" minimum:"1" maximum:"100" doc:"Maximum probe deliveries permitted in half-open state."`
	CreatedAt                         time.Time         `json:"created_at" doc:"UTC timestamp when the route was created."`
	UpdatedAt                         time.Time         `json:"updated_at" doc:"UTC timestamp when the route was last updated."`
}

// CreatedRouteRecord is returned once on POST /v1/routes and includes the one-time
// plaintext outbound signing secret used to verify X-Bronze-Signature.
type CreatedRouteRecord struct {
	RouteRecord
	SigningSecret string `json:"signing_secret" doc:"One-time plaintext outbound webhook signing secret (stored encrypted with AES-256-GCM; never returned again)."`
}

// LogValue implements slog.LogValuer to prevent accidental logging of SigningSecret.
func (r CreatedRouteRecord) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", r.ID.String()),
		slog.String("tenant_id", r.TenantID.String()),
		slog.String("environment", r.Environment),
		slog.String("name", r.Name),
		slog.String("signing_secret", "[REDACTED]"),
	)
}

// String implements fmt.Stringer without exposing SigningSecret.
func (r CreatedRouteRecord) String() string {
	return fmt.Sprintf("CreatedRouteRecord{id=%s, name=%q, signing_secret=[REDACTED]}", r.ID, r.Name)
}

// GoString implements fmt.GoStringer without exposing SigningSecret.
func (r CreatedRouteRecord) GoString() string {
	return r.String()
}

// CreateRouteParams configures a new downstream webhook route.
type CreateRouteParams struct {
	Name                              string
	TargetURL                         string
	Status                            RouteStatus
	PayloadFormat                     PayloadFormat
	Filter                            Filter
	Headers                           map[string]string
	SigningSecret                     string // Optional caller-supplied secret; auto-generated when empty.
	MaxAttempts                       *int32
	TimeoutMs                         *int32
	BackoffInitialMs                  *int32
	BackoffMaxMs                      *int32
	RateLimitPerSec                   *int32
	RateLimitBurst                    *int32
	CircuitBreakerEnabled             *bool
	CircuitBreakerFailureThreshold    *int32
	CircuitBreakerOpenSeconds         *int32
	CircuitBreakerHalfOpenMaxRequests *int32
}

// LogValue implements slog.LogValuer to redact SigningSecret from structured logs.
func (p CreateRouteParams) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", p.Name),
		slog.String("target_url", p.TargetURL),
		slog.String("status", string(p.Status)),
		slog.String("payload_format", string(p.PayloadFormat)),
		slog.String("signing_secret", "[REDACTED]"),
	)
}

// String implements fmt.Stringer without exposing SigningSecret.
func (p CreateRouteParams) String() string {
	return fmt.Sprintf("CreateRouteParams{name=%q, target_url=%q, signing_secret=[REDACTED]}", p.Name, p.TargetURL)
}

// GoString implements fmt.GoStringer without exposing SigningSecret.
func (p CreateRouteParams) GoString() string {
	return p.String()
}

// UpdateRouteParams specifies partial field updates applied atomically under FOR UPDATE.
type UpdateRouteParams struct {
	Name                              *string
	TargetURL                         *string
	Status                            *RouteStatus
	PayloadFormat                     *PayloadFormat
	Filter                            *Filter
	Headers                           *map[string]string
	MaxAttempts                       *int32
	TimeoutMs                         *int32
	BackoffInitialMs                  *int32
	BackoffMaxMs                      *int32
	RateLimitPerSec                   *int32
	RateLimitBurst                    *int32
	CircuitBreakerEnabled             *bool
	CircuitBreakerFailureThreshold    *int32
	CircuitBreakerOpenSeconds         *int32
	CircuitBreakerHalfOpenMaxRequests *int32
}

// DeliveryAttemptRecord is an immutable persisted delivery_attempts row.
type DeliveryAttemptRecord struct {
	ID               uuid.UUID `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the delivery attempt."`
	CreatedAt        time.Time `json:"created_at" doc:"Partition key UTC timestamp when the attempt was recorded."`
	TenantID         uuid.UUID `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment      string    `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	RouteID          uuid.UUID `json:"route_id" format:"uuid" doc:"Target route UUID."`
	CanonicalEventID uuid.UUID `json:"canonical_event_id" format:"uuid" doc:"Canonical event UUID being delivered."`
	DeliveryID       uuid.UUID `json:"delivery_id" format:"uuid" doc:"Per-attempt delivery UUID sent in X-Bronze-Delivery-Id."`
	IdempotencyKey   string    `json:"idempotency_key" doc:"Stable idempotency key sent in X-Bronze-Idempotency-Key across retries and replays."`
	AttemptNumber    int32     `json:"attempt_number" minimum:"1" doc:"1-indexed delivery attempt count."`
	Status           string    `json:"status" enum:"succeeded,failed,rate_limited,circuit_open" doc:"Outcome status of the attempt."`
	HTTPStatus       *int32    `json:"http_status,omitempty" minimum:"100" maximum:"599" doc:"Downstream HTTP response status code when an HTTP response was received."`
	LatencyMs        int32     `json:"latency_ms" minimum:"0" doc:"End-to-end attempt duration in milliseconds."`
	ErrorCode        string    `json:"error_code,omitempty" doc:"Machine-readable error classification (e.g. timeout, ssrf_blocked, http_5xx)."`
	ErrorMessage     string    `json:"error_message,omitempty" doc:"Redacted human-readable failure summary."`
	ResponseSnippet  string    `json:"response_snippet,omitempty" doc:"Size-capped, redacted downstream HTTP response excerpt."`
	IsReplay         bool      `json:"is_replay" doc:"True when this delivery attempt originated from a DLQ replay."`
}

// DeadLetterEventRecord is a durable persisted dead_letter_events row.
type DeadLetterEventRecord struct {
	ID                   uuid.UUID  `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the dead-letter event."`
	TenantID             uuid.UUID  `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment          string     `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	RouteID              uuid.UUID  `json:"route_id" format:"uuid" doc:"Target route UUID."`
	CanonicalEventID     uuid.UUID  `json:"canonical_event_id" format:"uuid" doc:"Canonical event UUID that failed delivery."`
	LastAttemptID        *uuid.UUID `json:"last_attempt_id,omitempty" format:"uuid" doc:"Most recent delivery_attempts UUIDv7 associated with this DLQ record."`
	LastAttemptCreatedAt *time.Time `json:"last_attempt_created_at,omitempty" doc:"Partition key timestamp of last_attempt_id."`
	Reason               string     `json:"reason" enum:"max_attempts_exhausted,non_retryable_4xx,circuit_open,ssrf_blocked,redirect_blocked,payload_error,worker_panic" doc:"Escalation reason."`
	Status               string     `json:"status" enum:"open,replayed,ignored" doc:"Resolution status of the DLQ item."`
	AttemptCount         int32      `json:"attempt_count" minimum:"0" doc:"Total delivery attempts recorded before DLQ escalation."`
	LastHTTPStatus       *int32     `json:"last_http_status,omitempty" minimum:"100" maximum:"599" doc:"Last observed downstream HTTP status code, if any."`
	LastError            string     `json:"last_error,omitempty" doc:"Redacted summary of the final error."`
	ReplayCount          int32      `json:"replay_count" minimum:"0" doc:"Number of times this DLQ event has been replayed."`
	ReplayedAt           *time.Time `json:"replayed_at,omitempty" doc:"UTC timestamp of the most recent replay."`
	ResolvedAt           *time.Time `json:"resolved_at,omitempty" doc:"UTC timestamp when the DLQ event was resolved (replayed or ignored)."`
	CreatedAt            time.Time  `json:"created_at" doc:"UTC timestamp when the DLQ record was created."`
	UpdatedAt            time.Time  `json:"updated_at" doc:"UTC timestamp when the DLQ record was last updated."`
}

// RouteFilter specifies optional filters and cursor parameters for GET /v1/routes.
type RouteFilter struct {
	Status        *string
	PayloadFormat *string
	Cursor        *ledger.Cursor
	Limit         int
}

// DeliveryFilter specifies optional filters and cursor parameters for GET /v1/deliveries.
type DeliveryFilter struct {
	RouteID          *uuid.UUID
	CanonicalEventID *uuid.UUID
	Status           *string
	From             *time.Time
	To               *time.Time
	Cursor           *ledger.Cursor
	Limit            int
}

// DLQFilter specifies optional filters and cursor parameters for GET /v1/dlq.
type DLQFilter struct {
	RouteID          *uuid.UUID
	CanonicalEventID *uuid.UUID
	Status           *string
	Reason           *string
	From             *time.Time
	To               *time.Time
	Cursor           *ledger.Cursor
	Limit            int
}

// RoutePage is a cursor-paginated slice of routes.
type RoutePage struct {
	Data       []RouteRecord `json:"data" doc:"Page of routes ordered by created_at DESC, id DESC."`
	NextCursor string        `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool          `json:"has_more" doc:"True when additional routes exist beyond this page."`
}

// DeliveryAttemptPage is a cursor-paginated slice of delivery attempts.
type DeliveryAttemptPage struct {
	Data       []DeliveryAttemptRecord `json:"data" doc:"Page of delivery attempts ordered by created_at DESC, id DESC."`
	NextCursor string                  `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool                    `json:"has_more" doc:"True when additional delivery attempts exist beyond this page."`
}

// DeadLetterEventPage is a cursor-paginated slice of dead-letter events.
type DeadLetterEventPage struct {
	Data       []DeadLetterEventRecord `json:"data" doc:"Page of dead-letter events ordered by created_at DESC, id DESC."`
	NextCursor string                  `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool                    `json:"has_more" doc:"True when additional dead-letter events exist beyond this page."`
}

// ValidateRouteName verifies that a route name is non-empty, trimmed, UTF-8, bounded, and control-char free.
func ValidateRouteName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > maxRouteNameLen || !utf8.ValidString(trimmed) {
		return "", fmt.Errorf("%w: route name must be 1..%d valid UTF-8 bytes", ErrInvalidInput, maxRouteNameLen)
	}
	if containsControlChar(trimmed) {
		return "", fmt.Errorf("%w: route name must not contain control characters", ErrInvalidInput)
	}
	return trimmed, nil
}

// ValidateTargetURL validates downstream webhook URL syntax, port range, and scheme policy
// (HTTPS strictly required in live; HTTP or HTTPS permitted in sandbox), returning the URL
// with its scheme normalized to lowercase.
// Network-level SSRF enforcement runs inside net.Dialer.Control at delivery time.
func ValidateTargetURL(env db.Environment, rawURL string) (string, error) {
	if rawURL == "" || strings.TrimSpace(rawURL) != rawURL || len(rawURL) > maxTargetURLLen || !utf8.ValidString(rawURL) {
		return "", fmt.Errorf("%w: target_url must be a non-empty URL up to %d bytes without surrounding whitespace", ErrInvalidInput, maxTargetURLLen)
	}
	if containsControlChar(rawURL) {
		return "", fmt.Errorf("%w: target_url must not contain control characters", ErrInvalidInput)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("%w: invalid target_url: %w", ErrInvalidInput, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch env {
	case db.EnvLive:
		if scheme != "https" {
			return "", fmt.Errorf("%w: live routes must use https:// target_url", ErrInvalidInput)
		}
	case db.EnvSandbox:
		if scheme != "https" && scheme != "http" {
			return "", fmt.Errorf("%w: target_url scheme must be https or http", ErrInvalidInput)
		}
	default:
		return "", fmt.Errorf("%w: invalid environment %q", ErrInvalidInput, env)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return "", fmt.Errorf("%w: target_url must include a host", ErrInvalidInput)
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return "", fmt.Errorf("%w: target_url must not have an empty port", ErrInvalidInput)
	}
	if rawPort := parsed.Port(); rawPort != "" {
		portNum, portErr := strconv.Atoi(rawPort)
		if portErr != nil || portNum < 1 || portNum > 65535 {
			return "", fmt.Errorf("%w: target_url port must be in [1, 65535]", ErrInvalidInput)
		}
	}
	if parsed.User != nil {
		return "", fmt.Errorf("%w: target_url must not embed credentials", ErrInvalidInput)
	}
	if parsed.Fragment != "" || strings.Contains(rawURL, "#") {
		return "", fmt.Errorf("%w: target_url must not include a fragment", ErrInvalidInput)
	}
	return scheme + rawURL[len(parsed.Scheme):], nil
}

// ValidateSigningSecret checks an optional caller-supplied outbound signing secret.
func ValidateSigningSecret(secret string) error {
	if len(secret) < minSigningSecretLen || len(secret) > maxSigningSecretLen || !utf8.ValidString(secret) {
		return fmt.Errorf("%w: signing_secret must be %d..%d valid UTF-8 bytes", ErrInvalidInput, minSigningSecretLen, maxSigningSecretLen)
	}
	if strings.TrimSpace(secret) != secret || containsControlChar(secret) {
		return fmt.Errorf("%w: signing_secret must not contain leading/trailing whitespace or control characters", ErrInvalidInput)
	}
	return nil
}

// ValidateHeaders validates custom outbound HTTP headers and blocks hop-by-hop and X-Bronze-* reserved headers.
func ValidateHeaders(headers map[string]string) (map[string]string, error) {
	if len(headers) == 0 {
		return map[string]string{}, nil
	}
	if len(headers) > maxCustomHeaders {
		return nil, fmt.Errorf("%w: at most %d custom headers are allowed", ErrInvalidInput, maxCustomHeaders)
	}

	out := make(map[string]string, len(headers))
	seenLower := make(map[string]struct{}, len(headers))
	for k, v := range headers {
		if k == "" || len(k) > maxHeaderNameLen || !isValidHTTPHeaderToken(k) {
			return nil, fmt.Errorf("%w: invalid header name %q", ErrInvalidInput, k)
		}
		lower := strings.ToLower(k)
		if isReservedOutboundHeader(lower) {
			return nil, fmt.Errorf("%w: header %q is reserved and cannot be overridden", ErrInvalidInput, k)
		}
		if _, dup := seenLower[lower]; dup {
			return nil, fmt.Errorf("%w: duplicate header %q (case-insensitive)", ErrInvalidInput, k)
		}
		seenLower[lower] = struct{}{}

		if len(v) > maxHeaderValueLen || !utf8.ValidString(v) || containsControlChar(v) {
			return nil, fmt.Errorf("%w: invalid value for header %q", ErrInvalidInput, k)
		}
		out[k] = v
	}
	return out, nil
}

// ValidateFilter validates and normalizes a declarative route filter predicate.
func ValidateFilter(f Filter) (Filter, error) {
	out := Filter{}

	if len(f.Providers) > maxFilterListItems {
		return Filter{}, fmt.Errorf("%w: filter.providers exceeds max %d entries", ErrInvalidInput, maxFilterListItems)
	}
	if len(f.Providers) > 0 {
		out.Providers = make([]string, 0, len(f.Providers))
		seen := make(map[string]struct{}, len(f.Providers))
		for _, p := range f.Providers {
			if err := domain.ValidateProviderSlug(p); err != nil {
				return Filter{}, fmt.Errorf("%w: invalid filter provider %q", ErrInvalidInput, p)
			}
			if _, dup := seen[p]; !dup {
				seen[p] = struct{}{}
				out.Providers = append(out.Providers, p)
			}
		}
	}

	if len(f.EventTypes) > maxFilterListItems {
		return Filter{}, fmt.Errorf("%w: filter.event_types exceeds max %d entries", ErrInvalidInput, maxFilterListItems)
	}
	if len(f.EventTypes) > 0 {
		out.EventTypes = make([]string, 0, len(f.EventTypes))
		seen := make(map[string]struct{}, len(f.EventTypes))
		for _, pat := range f.EventTypes {
			if err := ValidateEventTypePattern(pat); err != nil {
				return Filter{}, err
			}
			if _, dup := seen[pat]; !dup {
				seen[pat] = struct{}{}
				out.EventTypes = append(out.EventTypes, pat)
			}
		}
	}

	if len(f.Currencies) > maxFilterListItems {
		return Filter{}, fmt.Errorf("%w: filter.currencies exceeds max %d entries", ErrInvalidInput, maxFilterListItems)
	}
	if len(f.Currencies) > 0 {
		out.Currencies = make([]string, 0, len(f.Currencies))
		seen := make(map[string]struct{}, len(f.Currencies))
		for _, c := range f.Currencies {
			parsed, err := domain.ParseCurrency(c)
			if err != nil {
				return Filter{}, fmt.Errorf("%w: invalid filter currency %q", ErrInvalidInput, c)
			}
			cs := string(parsed)
			if _, dup := seen[cs]; !dup {
				seen[cs] = struct{}{}
				out.Currencies = append(out.Currencies, cs)
			}
		}
	}

	if f.MinAmountMinor != nil {
		if *f.MinAmountMinor < 0 {
			return Filter{}, fmt.Errorf("%w: filter.min_amount_minor must be >= 0", ErrInvalidInput)
		}
		v := *f.MinAmountMinor
		out.MinAmountMinor = &v
	}
	if f.MaxAmountMinor != nil {
		if *f.MaxAmountMinor < 0 {
			return Filter{}, fmt.Errorf("%w: filter.max_amount_minor must be >= 0", ErrInvalidInput)
		}
		v := *f.MaxAmountMinor
		out.MaxAmountMinor = &v
	}
	if out.MinAmountMinor != nil && out.MaxAmountMinor != nil && *out.MinAmountMinor > *out.MaxAmountMinor {
		return Filter{}, fmt.Errorf("%w: filter.min_amount_minor must not exceed filter.max_amount_minor", ErrInvalidInput)
	}

	if len(f.Metadata) > maxFilterMetadataEntries {
		return Filter{}, fmt.Errorf("%w: filter.metadata exceeds max %d entries", ErrInvalidInput, maxFilterMetadataEntries)
	}
	if len(f.Metadata) > 0 {
		out.Metadata = make(map[string]string, len(f.Metadata))
		for k, v := range f.Metadata {
			if k == "" || strings.TrimSpace(k) != k || len(k) > maxFilterMetadataKeyLen || !utf8.ValidString(k) || containsControlChar(k) {
				return Filter{}, fmt.Errorf("%w: invalid filter.metadata key %q", ErrInvalidInput, k)
			}
			if len(v) > maxFilterMetadataValLen || !utf8.ValidString(v) || containsControlChar(v) {
				return Filter{}, fmt.Errorf("%w: invalid filter.metadata value for key %q", ErrInvalidInput, k)
			}
			out.Metadata[k] = v
		}
	}

	return out, nil
}

// ValidateEventTypePattern validates exact canonical event types (e.g. "payment.succeeded")
// and wildcard prefixes (e.g. "*", "payment.*", "treasury.outbound_payment.*").
func ValidateEventTypePattern(pattern string) error {
	if pattern == "*" {
		return nil
	}
	if prefix, hasWildcard := strings.CutSuffix(pattern, ".*"); hasWildcard {
		if prefix == "" || len(pattern) > 128 {
			return fmt.Errorf("%w: invalid event_type wildcard pattern %q", ErrInvalidInput, pattern)
		}
		for seg := range strings.SplitSeq(prefix, ".") {
			if !isLowerSnakeSegment(seg) {
				return fmt.Errorf("%w: invalid event_type wildcard pattern %q", ErrInvalidInput, pattern)
			}
		}
		return nil
	}
	if err := domain.EventType(pattern).Validate(); err != nil {
		return fmt.Errorf("%w: invalid event_type filter %q", ErrInvalidInput, pattern)
	}
	return nil
}

// ValidatePolicy verifies retry, timeout, backoff, rate-limit, and circuit-breaker invariants.
func ValidatePolicy(
	maxAttempts, timeoutMs, backoffInitialMs, backoffMaxMs int32,
	rateLimitPerSec, rateLimitBurst int32,
	cbFailureThreshold, cbOpenSeconds, cbHalfOpenMax int32,
) error {
	if maxAttempts < MinMaxAttempts || maxAttempts > MaxMaxAttempts {
		return fmt.Errorf("%w: max_attempts must be in [%d, %d]", ErrInvalidInput, MinMaxAttempts, MaxMaxAttempts)
	}
	if timeoutMs < MinTimeoutMs || timeoutMs > MaxTimeoutMs {
		return fmt.Errorf("%w: timeout_ms must be in [%d, %d]", ErrInvalidInput, MinTimeoutMs, MaxTimeoutMs)
	}
	if backoffInitialMs < MinBackoffInitialMs || backoffInitialMs > MaxBackoffInitialMs {
		return fmt.Errorf("%w: backoff_initial_ms must be in [%d, %d]", ErrInvalidInput, MinBackoffInitialMs, MaxBackoffInitialMs)
	}
	if backoffMaxMs < backoffInitialMs || backoffMaxMs > MaxBackoffMaxMs {
		return fmt.Errorf("%w: backoff_max_ms must be in [backoff_initial_ms (%d), %d]", ErrInvalidInput, backoffInitialMs, MaxBackoffMaxMs)
	}
	if rateLimitPerSec < 0 || rateLimitPerSec > MaxRateLimitPerSec {
		return fmt.Errorf("%w: rate_limit_per_sec must be in [0, %d]", ErrInvalidInput, MaxRateLimitPerSec)
	}
	if rateLimitBurst < 0 || rateLimitBurst > MaxRateLimitBurst {
		return fmt.Errorf("%w: rate_limit_burst must be in [0, %d]", ErrInvalidInput, MaxRateLimitBurst)
	}
	if rateLimitPerSec == 0 && rateLimitBurst != 0 {
		return fmt.Errorf("%w: rate_limit_burst must be 0 when rate_limit_per_sec is 0", ErrInvalidInput)
	}
	if rateLimitPerSec > 0 && rateLimitBurst < 1 {
		return fmt.Errorf("%w: rate_limit_burst must be >= 1 when rate_limit_per_sec > 0", ErrInvalidInput)
	}
	if cbFailureThreshold < MinCircuitBreakerFailureThreshold || cbFailureThreshold > MaxCircuitBreakerFailureThreshold {
		return fmt.Errorf("%w: circuit_breaker_failure_threshold must be in [%d, %d]", ErrInvalidInput, MinCircuitBreakerFailureThreshold, MaxCircuitBreakerFailureThreshold)
	}
	if cbOpenSeconds < MinCircuitBreakerOpenSeconds || cbOpenSeconds > MaxCircuitBreakerOpenSeconds {
		return fmt.Errorf("%w: circuit_breaker_open_seconds must be in [%d, %d]", ErrInvalidInput, MinCircuitBreakerOpenSeconds, MaxCircuitBreakerOpenSeconds)
	}
	if cbHalfOpenMax < MinCircuitBreakerHalfOpenMax || cbHalfOpenMax > MaxCircuitBreakerHalfOpenMax {
		return fmt.Errorf("%w: circuit_breaker_half_open_max_requests must be in [%d, %d]", ErrInvalidInput, MinCircuitBreakerHalfOpenMax, MaxCircuitBreakerHalfOpenMax)
	}
	return nil
}

func isLowerSnakeSegment(seg string) bool {
	if seg == "" {
		return false
	}
	for i := range len(seg) {
		c := seg[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower {
			return false
		}
		if !isLower && !isDigit && c != '_' {
			return false
		}
	}
	return true
}

func isValidHTTPHeaderToken(name string) bool {
	for i := range len(name) {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isReservedOutboundHeader(lowerName string) bool {
	if strings.HasPrefix(lowerName, "x-bronze-") || strings.HasPrefix(lowerName, "proxy-") {
		return true
	}
	switch lowerName {
	case "host", "content-length", "transfer-encoding", "connection", "keep-alive", "te", "trailer", "upgrade", "content-type", "content-encoding", "expect":
		return true
	default:
		return false
	}
}

func containsControlChar(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
