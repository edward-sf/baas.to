package customhmac

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/edward-sf/baas.to/internal/adapter"
	"github.com/edward-sf/baas.to/internal/domain"
)

// Compile-time check that Adapter satisfies adapter.ProviderAdapter.
var _ adapter.ProviderAdapter = Adapter{}

const (
	// Unix seconds range: 1970-01-01T00:00:01Z .. 9999-12-31T23:59:59Z.
	maxUnixSeconds int64 = 253_402_300_799
	// Unix milliseconds range: 1e12 (2001-09-09T01:46:40Z) .. 9999-12-31T23:59:59.999Z.
	// Values above maxUnixMillis (e.g. microseconds, nanoseconds, MaxInt64) are rejected
	// cleanly as ErrUnparseablePayload rather than risking Postgres TIMESTAMPTZ overflow.
	minUnixMillis int64 = 1_000_000_000_000
	maxUnixMillis int64 = 253_402_300_799_999
)

var (
	minOccurredAt = time.Date(1970, 1, 1, 0, 0, 1, 0, time.UTC)
	maxOccurredAt = time.Date(9999, 12, 31, 23, 59, 59, 999_999_999, time.UTC)
)

// EventMetadata holds safe envelope identifiers extracted from a custom_hmac webhook.
type EventMetadata struct {
	ExternalEventID   string
	ProviderEventType string
}

// Adapter implements adapter.ProviderAdapter for arbitrary custom HMAC-authenticated
// webhook providers using declarative JSONPath normalization.
// It is stateless and safe for concurrent use across goroutines.
type Adapter struct{}

// New returns a new built-in Generic Custom HMAC ProviderAdapter.
func New() Adapter {
	return Adapter{}
}

// Provider returns the stable lowercase registry slug ("custom_hmac").
func (Adapter) Provider() string {
	return adapter.ProviderCustomHMAC
}

// ValidateConfig strictly validates the per-source JSON configuration and JSONPath
// mappings at source creation/update time so malformed mappings fail fast.
func (Adapter) ValidateConfig(sourceConfig json.RawMessage) error {
	_, err := ParseAndValidateConfig(sourceConfig)
	return err
}

// VerifySignature verifies the configured HMAC signature header (sha256/sha512, hex/base64)
// and optional timestamp replay window in constant time against exact wire bytes.
func (Adapter) VerifySignature(_ context.Context, input adapter.VerifyInput) error {
	cfg, err := ParseAndValidateConfig(input.SourceConfig)
	if err != nil {
		return fmt.Errorf("%w: %w", adapter.ErrInvalidSourceConfig, err)
	}
	return VerifySignature(
		cfg,
		input.Headers,
		input.RawBody,
		input.PrimarySecret,
		input.SecondarySecret,
		input.ReplayWindow,
		input.Now,
	)
}

// ExtractEventID extracts and validates the bounded external_event_id for global idempotency.
func (Adapter) ExtractEventID(_ context.Context, input adapter.ExtractInput) (string, error) {
	meta, err := ExtractEventMetadata(input.Headers, input.RawBody, input.SourceConfig)
	if err != nil {
		return "", err
	}
	return meta.ExternalEventID, nil
}

// ExtractEventMetadata extracts and validates external_event_id and provider_event_type.
// When mapping.external_event_id or mapping.event_type is configured, extraction reads
// strictly from the HMAC-signed JSON body path (never from unsigned HTTP headers) to
// prevent idempotency bypass or event-type spoofing on replayed requests.
func ExtractEventMetadata(headers http.Header, rawBody, sourceConfig []byte) (EventMetadata, error) {
	cfg, err := ParseAndValidateConfig(sourceConfig)
	if err != nil {
		return EventMetadata{}, fmt.Errorf("%w: %w", adapter.ErrInvalidSourceConfig, err)
	}
	doc, err := decodeJSONObjectDocument(rawBody)
	if err != nil {
		return EventMetadata{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
	}

	extID, err := resolveEventID(cfg, headers, doc)
	if err != nil {
		return EventMetadata{}, err
	}

	eventType, err := resolveEventType(cfg, headers, doc)
	if err != nil {
		return EventMetadata{}, err
	}

	return EventMetadata{
		ExternalEventID:   extID,
		ProviderEventType: eventType,
	}, nil
}

// ClassifyEvent maps a custom_hmac webhook into a canonical domain.EventType
// and reports whether the event produces immutable financial ledger entries.
func (Adapter) ClassifyEvent(_ context.Context, input adapter.ClassifyInput) (adapter.EventClassification, error) {
	cfg, err := ParseAndValidateConfig(input.SourceConfig)
	if err != nil {
		return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidSourceConfig, err)
	}

	hasMappedEventType := cfg.Mapping != nil && !cfg.Mapping.EventType.IsZero()
	hasRawBody := len(bytes.TrimSpace(input.RawBody)) > 0

	providerType, err := sanitizeEventType(input.ProviderEventType)
	if err != nil {
		return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
	}

	if hasMappedEventType && hasRawBody {
		doc, decErr := decodeJSONObjectDocument(input.RawBody)
		if decErr != nil {
			return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, decErr)
		}
		bodyType, typeErr := resolveEventType(cfg, input.Headers, doc)
		if typeErr != nil {
			return adapter.EventClassification{}, typeErr
		}
		if providerType != "" && providerType != bodyType {
			return adapter.EventClassification{}, fmt.Errorf("%w: provider_event_type %q does not match signed mapping.event_type %q", adapter.ErrInvalidPayload, providerType, bodyType)
		}
		providerType = bodyType
	} else if providerType == "" {
		if !hasMappedEventType {
			hdrType, hdrErr := optionalSingleHeader(input.Headers, cfg.EventTypeHeader)
			if hdrErr != nil {
				return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, hdrErr)
			}
			sanitizedHdr, sanErr := sanitizeEventType(hdrType)
			if sanErr != nil {
				return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, sanErr)
			}
			providerType = sanitizedHdr
		}
		if providerType == "" && hasRawBody {
			doc, decErr := decodeJSONObjectDocument(input.RawBody)
			if decErr != nil {
				return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, decErr)
			}
			extractedType, typeErr := resolveEventType(cfg, input.Headers, doc)
			if typeErr != nil {
				return adapter.EventClassification{}, typeErr
			}
			providerType = extractedType
		}
	}

	canonicalType, financial := classifyEvent(cfg, providerType)
	return adapter.EventClassification{
		ProviderEventType: providerType,
		CanonicalType:     canonicalType,
		Financial:         financial,
	}, nil
}

// Normalize transforms a verified custom_hmac webhook payload into a provider-agnostic
// CanonicalEvent and zero or one immutable LedgerEntry according to sources.config mappings.
// Malformed or incomplete financial payloads return adapter.ErrUnparseablePayload so workers
// route them safely for inspection without recording corrupt ledger entries.
func (Adapter) Normalize(_ context.Context, input adapter.NormalizeInput) (adapter.NormalizationResult, error) {
	cfg, err := ParseAndValidateConfig(input.SourceConfig)
	if err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: %w", adapter.ErrInvalidSourceConfig, err)
	}

	doc, err := decodeJSONObjectDocument(input.RawBody)
	if err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: %w", adapter.ErrUnparseablePayload, err)
	}

	extEventID, err := resolveNormalizedEventID(cfg, input, doc)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	providerType, err := resolveNormalizedEventType(cfg, input, doc)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	occurredAt := input.RawEventCreatedAt.UTC()
	if cfg.Mapping != nil && !cfg.Mapping.OccurredAt.IsZero() {
		if rawVal, found := cfg.Mapping.OccurredAt.Evaluate(doc); found {
			parsedTS, tsErr := parseOccurredAtValue(rawVal)
			if tsErr != nil {
				return adapter.NormalizationResult{}, fmt.Errorf("%w: occurred_at (%s): %w", adapter.ErrUnparseablePayload, cfg.Mapping.OccurredAt, tsErr)
			}
			occurredAt = parsedTS
		}
	}

	canonicalType, financial := classifyEvent(cfg, providerType)

	var extObjID string
	if cfg.Mapping != nil && !cfg.Mapping.ExternalObjectID.IsZero() {
		if rawObj, found := cfg.Mapping.ExternalObjectID.Evaluate(doc); found {
			objStr, sErr := extractScalarString(rawObj)
			if sErr != nil {
				return adapter.NormalizationResult{}, fmt.Errorf("%w: external_object_id (%s): %w", adapter.ErrUnparseablePayload, cfg.Mapping.ExternalObjectID, sErr)
			}
			if vErr := validateStrictID("external_object_id", objStr, financial); vErr != nil {
				return adapter.NormalizationResult{}, vErr
			}
			extObjID = objStr
		} else if financial {
			return adapter.NormalizationResult{}, fmt.Errorf("%w: missing external_object_id at %s", adapter.ErrUnparseablePayload, cfg.Mapping.ExternalObjectID)
		}
	}

	dataMap := map[string]any{
		"external_event_id": extEventID,
	}
	if providerType != "" {
		dataMap["provider_event_type"] = providerType
	}
	if extObjID != "" {
		dataMap["external_object_id"] = extObjID
	}

	metaMap := map[string]any{
		"mapping_mode": "envelope_only",
	}
	if cfg.Mapping != nil {
		metaMap["mapping_mode"] = "declarative_jsonpath"
	}

	var entries []domain.LedgerEntry
	if financial {
		entry, entryFields, normErr := buildFinancialLedgerEntry(input, cfg.Mapping, doc, providerType, canonicalType, extObjID, occurredAt, metaMap)
		if normErr != nil {
			return adapter.NormalizationResult{}, normErr
		}
		for k, v := range entryFields {
			dataMap[k] = v
		}
		entries = []domain.LedgerEntry{entry}
	}

	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	metaJSON, err := marshalJSONObject(metaMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	if len(entries) == 1 {
		entries[0].Metadata = metaJSON
	}

	return adapter.NormalizationResult{
		Event: domain.CanonicalEvent{
			TenantID:          input.TenantID,
			Environment:       input.Environment,
			SourceID:          input.SourceID,
			RawEventID:        input.RawEventID,
			RawEventCreatedAt: input.RawEventCreatedAt.UTC(),
			Provider:          adapter.ProviderCustomHMAC,
			ProviderEventType: providerType,
			ExternalEventID:   extEventID,
			EventType:         canonicalType,
			ExternalObjectID:  extObjID,
			OccurredAt:        occurredAt.UTC(),
			Data:              dataJSON,
			Metadata:          metaJSON,
		},
		LedgerEntries: entries,
	}, nil
}

func resolveNormalizedEventID(cfg Config, input adapter.NormalizeInput, doc map[string]any) (string, error) {
	if cfg.Mapping != nil && !cfg.Mapping.ExternalEventID.IsZero() {
		bodyID, err := resolveEventID(cfg, nil, doc)
		if err != nil {
			return "", fmt.Errorf("%w: %w", adapter.ErrUnparseablePayload, err)
		}
		if input.ExternalEventID != "" && input.ExternalEventID != bodyID {
			return "", fmt.Errorf("%w: external_event_id %q does not match signed mapping.external_event_id %q", adapter.ErrUnparseablePayload, input.ExternalEventID, bodyID)
		}
		return bodyID, nil
	}

	if input.ExternalEventID != "" {
		if err := validateStrictID("external_event_id", input.ExternalEventID, true); err != nil {
			return "", err
		}
		return input.ExternalEventID, nil
	}
	extractedID, err := resolveEventID(cfg, input.Headers, doc)
	if err != nil {
		return "", fmt.Errorf("%w: %w", adapter.ErrUnparseablePayload, err)
	}
	return extractedID, nil
}

func resolveNormalizedEventType(cfg Config, input adapter.NormalizeInput, doc map[string]any) (string, error) {
	if cfg.Mapping != nil && !cfg.Mapping.EventType.IsZero() {
		bodyType, err := resolveEventType(cfg, nil, doc)
		if err != nil {
			return "", fmt.Errorf("%w: %w", adapter.ErrUnparseablePayload, err)
		}
		if input.ProviderEventType != "" && input.ProviderEventType != bodyType {
			return "", fmt.Errorf("%w: provider_event_type %q does not match signed mapping.event_type %q", adapter.ErrUnparseablePayload, input.ProviderEventType, bodyType)
		}
		return bodyType, nil
	}

	if input.ProviderEventType != "" {
		if err := validateStrictID("provider_event_type", input.ProviderEventType, false); err != nil {
			return "", err
		}
		return input.ProviderEventType, nil
	}
	extractedType, err := resolveEventType(cfg, input.Headers, doc)
	if err != nil {
		return "", fmt.Errorf("%w: %w", adapter.ErrUnparseablePayload, err)
	}
	return extractedType, nil
}

func buildFinancialLedgerEntry(
	input adapter.NormalizeInput,
	m *CompiledMapping,
	doc map[string]any,
	providerType string,
	canonicalType domain.EventType,
	extObjID string,
	occurredAt time.Time,
	metaMap map[string]any,
) (domain.LedgerEntry, map[string]any, error) {
	if extObjID == "" {
		return domain.LedgerEntry{}, nil, fmt.Errorf("%w: missing external_object_id", adapter.ErrUnparseablePayload)
	}

	rawAmt, found := m.AmountMinor.Evaluate(doc)
	if !found {
		return domain.LedgerEntry{}, nil, fmt.Errorf("%w: missing amount_minor at %s", adapter.ErrUnparseablePayload, m.AmountMinor)
	}
	amountMinor, err := parseNonNegativeAmountMinor(rawAmt)
	if err != nil {
		return domain.LedgerEntry{}, nil, fmt.Errorf("%w: amount_minor (%s): %w", adapter.ErrUnparseablePayload, m.AmountMinor, err)
	}

	currency, err := resolveCurrency(m, doc)
	if err != nil {
		return domain.LedgerEntry{}, nil, err
	}

	direction, rawDir, err := resolveDirection(m, doc)
	if err != nil {
		return domain.LedgerEntry{}, nil, err
	}

	status, rawStatus, err := resolveStatus(m, doc)
	if err != nil {
		return domain.LedgerEntry{}, nil, err
	}

	entryType, err := resolveEntryType(m, doc, providerType, canonicalType, status)
	if err != nil {
		return domain.LedgerEntry{}, nil, err
	}

	fields := map[string]any{
		"amount_minor": amountMinor,
		"currency":     string(currency),
		"direction":    string(direction),
		"status":       string(status),
		"entry_type":   string(entryType),
	}
	if rawStatus != "" && rawStatus != string(status) {
		fields["provider_status"] = rawStatus
		metaMap["provider_status"] = rawStatus
	}
	if rawDir != "" && rawDir != string(direction) {
		fields["provider_direction"] = rawDir
	}

	entry := domain.LedgerEntry{
		TenantID:         input.TenantID,
		Environment:      input.Environment,
		SourceID:         input.SourceID,
		ExternalObjectID: extObjID,
		EntryType:        entryType,
		Direction:        direction,
		AmountMinor:      amountMinor,
		Currency:         currency,
		Status:           status,
		OccurredAt:       occurredAt.UTC(),
	}
	return entry, fields, nil
}

func classifyEvent(cfg Config, providerType string) (canonicalType domain.EventType, financial bool) {
	canonicalType = domain.EventUnclassified
	if cfg.Mapping != nil {
		if mapped, ok := cfg.Mapping.EventTypeMap[providerType]; ok {
			canonicalType = mapped
		}
	}
	if canonicalType == domain.EventUnclassified && providerType != "" {
		if candidate := domain.EventType(providerType); candidate.Validate() == nil {
			canonicalType = candidate
		}
	}

	if cfg.Mapping == nil || !cfg.Mapping.FinancialEnabled {
		return canonicalType, false
	}
	if _, skip := cfg.Mapping.NonFinancialEventTypes[providerType]; skip {
		return canonicalType, false
	}
	if _, skip := cfg.Mapping.NonFinancialEventTypes[string(canonicalType)]; skip {
		return canonicalType, false
	}
	return canonicalType, true
}

func resolveEventID(cfg Config, headers http.Header, doc map[string]any) (string, error) {
	var rawID string
	if cfg.Mapping != nil && !cfg.Mapping.ExternalEventID.IsZero() {
		// Strictly trust the HMAC-signed JSONPath body field; never allow an unsigned
		// HTTP header to override it and bypass raw_event_dedup idempotency.
		val, found := cfg.Mapping.ExternalEventID.Evaluate(doc)
		if !found {
			return "", fmt.Errorf("%w: missing external_event_id at %s", adapter.ErrInvalidPayload, cfg.Mapping.ExternalEventID)
		}
		extracted, sErr := extractScalarString(val)
		if sErr != nil {
			return "", fmt.Errorf("%w: external_event_id (%s): %w", adapter.ErrInvalidPayload, cfg.Mapping.ExternalEventID, sErr)
		}
		rawID = extracted
	} else {
		hdrID, err := optionalSingleHeader(headers, cfg.EventIDHeader)
		if err != nil {
			return "", fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
		}
		rawID = hdrID
		if rawID == "" {
			if val, exists := doc["id"]; exists && val != nil {
				extracted, sErr := extractScalarString(val)
				if sErr != nil {
					return "", fmt.Errorf("%w: invalid id field: %w", adapter.ErrInvalidPayload, sErr)
				}
				rawID = extracted
			}
		}
	}

	if rawID == "" {
		return "", fmt.Errorf("%w: missing external event id", adapter.ErrInvalidPayload)
	}
	if len(rawID) > domain.MaxExternalIDLength {
		return "", fmt.Errorf("%w: external event id exceeds %d bytes", adapter.ErrInvalidPayload, domain.MaxExternalIDLength)
	}
	if !isSafePostgresText(rawID) {
		return "", fmt.Errorf("%w: external event id contains invalid UTF-8 or control characters", adapter.ErrInvalidPayload)
	}
	return rawID, nil
}

func resolveEventType(cfg Config, headers http.Header, doc map[string]any) (string, error) {
	var rawType string
	if cfg.Mapping != nil && !cfg.Mapping.EventType.IsZero() {
		// Strictly trust the HMAC-signed JSONPath body field; never allow an unsigned
		// HTTP header to spoof non_financial_event_types or event classification.
		if val, found := cfg.Mapping.EventType.Evaluate(doc); found {
			extracted, sErr := extractScalarString(val)
			if sErr != nil {
				return "", fmt.Errorf("%w: event_type (%s): %w", adapter.ErrInvalidPayload, cfg.Mapping.EventType, sErr)
			}
			rawType = extracted
		}
	} else {
		hdrType, err := optionalSingleHeader(headers, cfg.EventTypeHeader)
		if err != nil {
			return "", fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
		}
		rawType = hdrType
		if rawType == "" {
			if val, exists := doc["type"]; exists && val != nil {
				extracted, sErr := extractScalarString(val)
				if sErr != nil {
					return "", fmt.Errorf("%w: invalid type field: %w", adapter.ErrInvalidPayload, sErr)
				}
				rawType = extracted
			}
		}
	}

	sanitized, err := sanitizeEventType(rawType)
	if err != nil {
		return "", fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
	}
	return sanitized, nil
}

func sanitizeEventType(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if !isSafePostgresText(trimmed) {
		return "", errors.New("event type contains invalid UTF-8 or control characters")
	}
	truncated := truncateUTF8(trimmed, domain.MaxExternalIDLength)
	// Strip any trailing whitespace exposed when truncation lands right after a space.
	return strings.TrimRightFunc(truncated, unicode.IsSpace), nil
}

func resolveCurrency(m *CompiledMapping, doc map[string]any) (domain.Currency, error) {
	if !m.Currency.IsZero() {
		if rawVal, found := m.Currency.Evaluate(doc); found {
			strVal, ok := rawVal.(string)
			if !ok {
				return "", fmt.Errorf("%w: currency (%s) must be a JSON string", adapter.ErrUnparseablePayload, m.Currency)
			}
			cur, err := domain.ParseCurrency(strVal)
			if err != nil {
				return "", fmt.Errorf("%w: currency (%s): %w", adapter.ErrUnparseablePayload, m.Currency, err)
			}
			return cur, nil
		}
	}
	if m.DefaultCurrency != "" {
		return m.DefaultCurrency, nil
	}
	return "", fmt.Errorf("%w: missing currency at %s", adapter.ErrUnparseablePayload, m.Currency)
}

func resolveDirection(m *CompiledMapping, doc map[string]any) (dir domain.Direction, rawVal string, err error) {
	if !m.Direction.IsZero() {
		if val, found := m.Direction.Evaluate(doc); found {
			strVal, ok := val.(string)
			if !ok {
				return "", "", fmt.Errorf("%w: direction (%s) must be a JSON string", adapter.ErrUnparseablePayload, m.Direction)
			}
			trimmed := strings.TrimSpace(strVal)
			if trimmed == "" || !isSafePostgresText(trimmed) {
				return "", "", fmt.Errorf("%w: invalid direction value at %s", adapter.ErrUnparseablePayload, m.Direction)
			}
			if mapped, exists := m.DirectionMap[trimmed]; exists {
				return mapped, trimmed, nil
			}
			candidate := domain.Direction(strings.ToLower(trimmed))
			if vErr := candidate.Validate(); vErr == nil {
				return candidate, trimmed, nil
			}
			return "", "", fmt.Errorf("%w: unmapped direction %q at %s", adapter.ErrUnparseablePayload, trimmed, m.Direction)
		}
	}
	if m.DefaultDirection != "" {
		return m.DefaultDirection, "", nil
	}
	return "", "", fmt.Errorf("%w: missing direction at %s", adapter.ErrUnparseablePayload, m.Direction)
}

func resolveStatus(m *CompiledMapping, doc map[string]any) (status domain.TransactionStatus, rawVal string, err error) {
	if !m.Status.IsZero() {
		if val, found := m.Status.Evaluate(doc); found {
			strVal, ok := val.(string)
			if !ok {
				return "", "", fmt.Errorf("%w: status (%s) must be a JSON string", adapter.ErrUnparseablePayload, m.Status)
			}
			trimmed := strings.TrimSpace(strVal)
			if trimmed == "" || !isSafePostgresText(trimmed) {
				return "", "", fmt.Errorf("%w: invalid status value at %s", adapter.ErrUnparseablePayload, m.Status)
			}
			if mapped, exists := m.StatusMap[trimmed]; exists {
				return mapped, trimmed, nil
			}
			candidate := domain.TransactionStatus(strings.ToLower(trimmed))
			if vErr := candidate.Validate(); vErr == nil {
				return candidate, trimmed, nil
			}
			return "", "", fmt.Errorf("%w: unmapped status %q at %s", adapter.ErrUnparseablePayload, trimmed, m.Status)
		}
	}
	if m.DefaultStatus != "" {
		return m.DefaultStatus, "", nil
	}
	return "", "", fmt.Errorf("%w: missing status at %s", adapter.ErrUnparseablePayload, m.Status)
}

func resolveEntryType(
	m *CompiledMapping,
	doc map[string]any,
	providerType string,
	canonicalType domain.EventType,
	status domain.TransactionStatus,
) (domain.EntryType, error) {
	if !m.EntryType.IsZero() {
		if val, found := m.EntryType.Evaluate(doc); found {
			strVal, ok := val.(string)
			if !ok {
				return "", fmt.Errorf("%w: entry_type (%s) must be a JSON string", adapter.ErrUnparseablePayload, m.EntryType)
			}
			trimmed := strings.TrimSpace(strVal)
			if trimmed == "" || !isSafePostgresText(trimmed) {
				return "", fmt.Errorf("%w: invalid entry_type value at %s", adapter.ErrUnparseablePayload, m.EntryType)
			}
			if mapped, exists := m.EntryTypeMap[trimmed]; exists {
				return mapped, nil
			}
			candidate := domain.EntryType(strings.ToLower(trimmed))
			if vErr := candidate.Validate(); vErr == nil {
				return candidate, nil
			}
			return "", fmt.Errorf("%w: unmapped entry_type %q at %s", adapter.ErrUnparseablePayload, trimmed, m.EntryType)
		}
	}
	if mapped, exists := m.EntryTypeMap[providerType]; exists {
		return mapped, nil
	}
	if m.DefaultEntryType != "" {
		return m.DefaultEntryType, nil
	}
	return inferEntryType(canonicalType, status), nil
}

func inferEntryType(canonicalType domain.EventType, status domain.TransactionStatus) domain.EntryType {
	ct := string(canonicalType)
	switch {
	case canonicalType == domain.EventPaymentAuthorized,
		canonicalType == domain.EventPaymentProcessing,
		canonicalType == domain.EventPaymentRequiresAction,
		canonicalType == domain.EventPaymentFailed,
		canonicalType == domain.EventPaymentCanceled:
		return domain.EntryAuthorization
	case canonicalType == domain.EventPaymentCaptured:
		return domain.EntryCapture
	case strings.HasPrefix(ct, "refund."):
		return domain.EntryRefund
	case strings.HasPrefix(ct, "dispute."):
		return domain.EntryDispute
	case strings.HasPrefix(ct, "payout."):
		return domain.EntryPayout
	case strings.HasPrefix(ct, "transfer.") || strings.HasPrefix(ct, "treasury."):
		return domain.EntryTransfer
	case strings.HasPrefix(ct, "fee."):
		return domain.EntryFee
	case status == domain.StatusAuthorized, status == domain.StatusPending:
		return domain.EntryAuthorization
	case status == domain.StatusCaptured:
		return domain.EntryCapture
	default:
		return domain.EntrySettlement
	}
}

func parseNonNegativeAmountMinor(val any) (int64, error) {
	var num json.Number
	switch v := val.(type) {
	case json.Number:
		num = v
	case string:
		// Accept canonical integer strings (e.g. "1999"), still rejecting decimals,
		// scientific notation, leading zeros, whitespace, and signs via ParseAmountMinorJSON.
		num = json.Number(v)
	default:
		return 0, fmt.Errorf("expected integer minor units, got %T", val)
	}
	amt, err := domain.ParseAmountMinorJSON(num)
	if err != nil {
		return 0, err
	}
	if amt < 0 {
		return 0, fmt.Errorf("negative amount_minor %d is not allowed", amt)
	}
	return amt, nil
}

func parseOccurredAtValue(val any) (time.Time, error) {
	switch v := val.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return time.Time{}, errors.New("empty timestamp string")
		}
		if parsed, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
			utc := parsed.UTC()
			if utc.IsZero() || utc.Before(minOccurredAt) || utc.After(maxOccurredAt) {
				return time.Time{}, fmt.Errorf("timestamp %q outside supported range (1970..9999 UTC)", trimmed)
			}
			return utc, nil
		}
		if unixVal, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			return unixToTime(unixVal)
		}
		return time.Time{}, fmt.Errorf("invalid timestamp %q", trimmed)
	case json.Number:
		unixVal, err := domain.ParseAmountMinorJSON(v)
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid numeric timestamp %q", v.String())
		}
		return unixToTime(unixVal)
	default:
		return time.Time{}, fmt.Errorf("expected timestamp string or integer, got %T", val)
	}
}

func unixToTime(v int64) (time.Time, error) {
	switch {
	case v >= 1 && v <= maxUnixSeconds:
		return time.Unix(v, 0).UTC(), nil
	case v >= minUnixMillis && v <= maxUnixMillis:
		return time.UnixMilli(v).UTC(), nil
	default:
		return time.Time{}, fmt.Errorf("unix timestamp %d outside supported seconds/milliseconds range (1970..9999 UTC)", v)
	}
}

func extractScalarString(val any) (string, error) {
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v), nil
	case json.Number:
		// Preserve exact non-negative integer digits (including > 2^53 and uint64 snowflake IDs)
		// without float64 coercion, while rejecting fractional, negative, or scientific numbers.
		s := v.String()
		if !isCanonicalNonNegativeIntString(s) {
			return "", fmt.Errorf("numeric identifier %q must be a canonical non-negative integer", s)
		}
		return s, nil
	default:
		return "", fmt.Errorf("expected string or integer scalar, got %T", val)
	}
}

func isCanonicalNonNegativeIntString(s string) bool {
	if s == "" || len(s) > domain.MaxExternalIDLength {
		return false
	}
	if s == "0" {
		return true
	}
	if s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func optionalSingleHeader(headers http.Header, name string) (string, error) {
	if headers == nil || name == "" {
		return "", nil
	}
	vals := headers.Values(name)
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) > 1 {
		return "", fmt.Errorf("duplicate %s header", name)
	}
	return strings.TrimSpace(vals[0]), nil
}

func validateStrictID(field, val string, required bool) error {
	if val == "" {
		if required {
			return fmt.Errorf("%w: missing %s", adapter.ErrUnparseablePayload, field)
		}
		return nil
	}
	if strings.TrimSpace(val) != val {
		return fmt.Errorf("%w: %s must not have leading or trailing whitespace", adapter.ErrUnparseablePayload, field)
	}
	if len(val) > domain.MaxExternalIDLength {
		return fmt.Errorf("%w: %s exceeds %d bytes", adapter.ErrUnparseablePayload, field, domain.MaxExternalIDLength)
	}
	if !isSafePostgresText(val) {
		return fmt.Errorf("%w: %s contains invalid UTF-8 or control characters", adapter.ErrUnparseablePayload, field)
	}
	return nil
}

func isSafePostgresText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for i := range len(s) {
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

func marshalJSONObject(m map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal canonical json: %w", adapter.ErrUnparseablePayload, err)
	}
	if valErr := domain.ValidateJSONBObject(raw); valErr != nil {
		return nil, fmt.Errorf("%w: canonical json invalid for JSONB: %w", adapter.ErrUnparseablePayload, valErr)
	}
	return raw, nil
}
