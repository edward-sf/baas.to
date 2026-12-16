package customhmac

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/living-metal/bronze/internal/domain"
)

const (
	// DefaultSignatureHeader is the default HTTP header carrying the HMAC digest.
	DefaultSignatureHeader = "X-Webhook-Signature"
	// DefaultTimestampHeader is the default HTTP header carrying the webhook timestamp.
	DefaultTimestampHeader = "X-Webhook-Timestamp"
	// DefaultTimestampSeparator separates timestamp and raw body bytes in the HMAC input.
	DefaultTimestampSeparator = "."
	// DefaultEventIDHeader is the default HTTP header carrying the external event ID.
	DefaultEventIDHeader = "X-Webhook-Event-Id"
	// DefaultEventTypeHeader is the default HTTP header carrying the provider event type.
	DefaultEventTypeHeader = "X-Webhook-Event-Type"

	// AlgorithmSHA256 selects HMAC-SHA256.
	AlgorithmSHA256 = "sha256"
	// AlgorithmSHA512 selects HMAC-SHA512.
	AlgorithmSHA512 = "sha512"

	// EncodingHex selects lowercase/uppercase hexadecimal signature encoding.
	EncodingHex = "hex"
	// EncodingBase64 selects canonical padded base64 signature encoding.
	EncodingBase64 = "base64"

	maxHeaderNameBytes       = 128
	maxSignaturePrefixBytes  = 32
	maxTimestampSepBytes     = 16
	maxReplayWindowSeconds   = 86400
	maxMappingEntries        = 256
	maxNonFinancialTypeCount = 128
	maxMapKeyBytes           = 128
)

// reservedAuditHeaders mirrors ingest.ScrubHeaders' persisted allowlist so a source
// configuration can never designate an audit-persisted header as signature_header
// (preventing raw HMAC signature storage in raw_events.headers).
var reservedAuditHeaders = []string{
	"Content-Type",
	"User-Agent",
	"X-Webhook-Event-Id",
	"X-Webhook-Event-Type",
	"X-Webhook-Timestamp",
	"Stripe-Webhook-Id",
}

// strictString tracks presence vs omission and rejects explicit JSON null values.
type strictString struct {
	set bool
	val string
}

func (s *strictString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return errors.New("must not be null")
	}
	var out string
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return err
	}
	s.set = true
	s.val = out
	return nil
}

// strictInt tracks presence vs omission and rejects JSON null, floats, and scientific notation.
type strictInt struct {
	set bool
	val int
}

func (s *strictInt) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return errors.New("must not be null")
	}
	num, err := domain.ParseAmountMinorJSON(json.Number(trimmed))
	if err != nil {
		return fmt.Errorf("must be a canonical integer: %w", err)
	}
	if num < -1<<31 || num > 1<<31-1 {
		return errors.New("integer out of range")
	}
	s.set = true
	s.val = int(num)
	return nil
}

// strictMapping tracks presence vs omission and rejects explicit JSON null.
type strictMapping struct {
	set bool
	val rawMappingConfig
}

func (m *strictMapping) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return errors.New("must not be null")
	}
	var out rawMappingConfig
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data")
	}
	m.set = true
	m.val = out
	return nil
}

type rawConfig struct {
	SignatureHeader     strictString  `json:"signature_header"`
	SignatureAlgorithm  strictString  `json:"signature_algorithm"`
	SignatureEncoding   strictString  `json:"signature_encoding"`
	SignaturePrefix     strictString  `json:"signature_prefix"`
	TimestampHeader     strictString  `json:"timestamp_header"`
	TimestampSeparator  strictString  `json:"timestamp_separator"`
	ReplayWindowSeconds strictInt     `json:"replay_window_seconds"`
	EventIDHeader       strictString  `json:"event_id_header"`
	EventTypeHeader     strictString  `json:"event_type_header"`
	Mapping             strictMapping `json:"mapping"`
}

type rawMappingConfig struct {
	ExternalEventID        strictString      `json:"external_event_id"`
	EventType              strictString      `json:"event_type"`
	ExternalObjectID       strictString      `json:"external_object_id"`
	OccurredAt             strictString      `json:"occurred_at"`
	AmountMinor            strictString      `json:"amount_minor"`
	Currency               strictString      `json:"currency"`
	Direction              strictString      `json:"direction"`
	Status                 strictString      `json:"status"`
	EntryType              strictString      `json:"entry_type"`
	EventTypeMap           map[string]string `json:"event_type_map"`
	DirectionMap           map[string]string `json:"direction_map"`
	StatusMap              map[string]string `json:"status_map"`
	EntryTypeMap           map[string]string `json:"entry_type_map"`
	DefaultCurrency        strictString      `json:"default_currency"`
	DefaultDirection       strictString      `json:"default_direction"`
	DefaultStatus          strictString      `json:"default_status"`
	DefaultEntryType       strictString      `json:"default_entry_type"`
	NonFinancialEventTypes []string          `json:"non_financial_event_types"`
}

// Config is the validated, compiled runtime configuration for a custom_hmac source.
type Config struct {
	SignatureHeader       string
	SignatureAlgorithm    string
	SignatureEncoding     string
	SignaturePrefix       string
	HasExplicitPrefix     bool
	TimestampHeader       string
	TimestampEnabled      bool
	TimestampSeparator    string
	ReplayWindow          time.Duration
	HasCustomReplayWindow bool
	EventIDHeader         string
	EventTypeHeader       string
	Mapping               *CompiledMapping
}

// CompiledMapping holds pre-parsed JSONPath ASTs and validated enum lookup tables.
type CompiledMapping struct {
	ExternalEventID        JSONPath
	EventType              JSONPath
	ExternalObjectID       JSONPath
	OccurredAt             JSONPath
	AmountMinor            JSONPath
	Currency               JSONPath
	Direction              JSONPath
	Status                 JSONPath
	EntryType              JSONPath
	EventTypeMap           map[string]domain.EventType
	DirectionMap           map[string]domain.Direction
	StatusMap              map[string]domain.TransactionStatus
	EntryTypeMap           map[string]domain.EntryType
	DefaultCurrency        domain.Currency
	DefaultDirection       domain.Direction
	DefaultStatus          domain.TransactionStatus
	DefaultEntryType       domain.EntryType
	NonFinancialEventTypes map[string]struct{}
	FinancialEnabled       bool
}

// ParseAndValidateConfig strictly decodes and validates a custom_hmac source configuration.
// Empty/nil sourceConfig yields safe backward-compatible defaults (HMAC-SHA256 hex with
// X-Webhook-Signature, X-Webhook-Timestamp, X-Webhook-Event-Id, X-Webhook-Event-Type).
func ParseAndValidateConfig(raw []byte) (Config, error) {
	cfg := Config{
		SignatureHeader:    DefaultSignatureHeader,
		SignatureAlgorithm: AlgorithmSHA256,
		SignatureEncoding:  EncodingHex,
		TimestampHeader:    DefaultTimestampHeader,
		TimestampEnabled:   true,
		TimestampSeparator: DefaultTimestampSeparator,
		EventIDHeader:      DefaultEventIDHeader,
		EventTypeHeader:    DefaultEventTypeHeader,
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return cfg, nil
	}
	if err := domain.ValidateJSONBObject(trimmed); err != nil {
		return Config{}, fmt.Errorf("custom_hmac source config: %w", err)
	}

	var parsed rawConfig
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return Config{}, fmt.Errorf("custom_hmac source config: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("custom_hmac source config: unexpected trailing data")
	}

	if parsed.SignatureHeader.set {
		if err := validateHTTPHeaderToken("signature_header", parsed.SignatureHeader.val); err != nil {
			return Config{}, err
		}
		cfg.SignatureHeader = parsed.SignatureHeader.val
	}

	if parsed.SignatureAlgorithm.set {
		switch parsed.SignatureAlgorithm.val {
		case AlgorithmSHA256, AlgorithmSHA512:
			cfg.SignatureAlgorithm = parsed.SignatureAlgorithm.val
		default:
			return Config{}, fmt.Errorf("signature_algorithm must be %q or %q, got %q", AlgorithmSHA256, AlgorithmSHA512, parsed.SignatureAlgorithm.val)
		}
	}

	if parsed.SignatureEncoding.set {
		switch parsed.SignatureEncoding.val {
		case EncodingHex, EncodingBase64:
			cfg.SignatureEncoding = parsed.SignatureEncoding.val
		default:
			return Config{}, fmt.Errorf("signature_encoding must be %q or %q, got %q", EncodingHex, EncodingBase64, parsed.SignatureEncoding.val)
		}
	}

	if parsed.SignaturePrefix.set {
		if err := validateSignaturePrefix(parsed.SignaturePrefix.val); err != nil {
			return Config{}, err
		}
		cfg.SignaturePrefix = parsed.SignaturePrefix.val
		cfg.HasExplicitPrefix = true
	}

	if parsed.TimestampHeader.set {
		if parsed.TimestampHeader.val == "" {
			cfg.TimestampHeader = ""
			cfg.TimestampEnabled = false
		} else {
			if err := validateHTTPHeaderToken("timestamp_header", parsed.TimestampHeader.val); err != nil {
				return Config{}, err
			}
			cfg.TimestampHeader = parsed.TimestampHeader.val
			cfg.TimestampEnabled = true
		}
	}

	if parsed.TimestampSeparator.set {
		if !cfg.TimestampEnabled {
			return Config{}, errors.New("timestamp_separator cannot be set when timestamp_header is disabled")
		}
		sep := parsed.TimestampSeparator.val
		if len(sep) > maxTimestampSepBytes {
			return Config{}, fmt.Errorf("timestamp_separator exceeds max length %d bytes", maxTimestampSepBytes)
		}
		if !utf8.ValidString(sep) || strings.ContainsRune(sep, '\x00') {
			return Config{}, errors.New("timestamp_separator must be valid UTF-8 without NUL bytes")
		}
		cfg.TimestampSeparator = sep
	}

	if parsed.ReplayWindowSeconds.set {
		if !cfg.TimestampEnabled {
			return Config{}, errors.New("replay_window_seconds cannot be set when timestamp_header is disabled")
		}
		secs := parsed.ReplayWindowSeconds.val
		if secs <= 0 || secs > maxReplayWindowSeconds {
			return Config{}, fmt.Errorf("replay_window_seconds must be in 1..%d", maxReplayWindowSeconds)
		}
		cfg.ReplayWindow = time.Duration(secs) * time.Second
		cfg.HasCustomReplayWindow = true
	}

	if parsed.EventIDHeader.set {
		if err := validateHTTPHeaderToken("event_id_header", parsed.EventIDHeader.val); err != nil {
			return Config{}, err
		}
		cfg.EventIDHeader = parsed.EventIDHeader.val
	}

	if parsed.EventTypeHeader.set {
		if err := validateHTTPHeaderToken("event_type_header", parsed.EventTypeHeader.val); err != nil {
			return Config{}, err
		}
		cfg.EventTypeHeader = parsed.EventTypeHeader.val
	}

	if err := validateHeaderCollisions(cfg); err != nil {
		return Config{}, err
	}

	if parsed.Mapping.set {
		compiled, err := compileMapping(&parsed.Mapping.val)
		if err != nil {
			return Config{}, err
		}
		if parsed.EventIDHeader.set && !compiled.ExternalEventID.IsZero() {
			return Config{}, errors.New("event_id_header and mapping.external_event_id cannot both be configured (prefer HMAC-signed mapping.external_event_id)")
		}
		if parsed.EventTypeHeader.set && !compiled.EventType.IsZero() {
			return Config{}, errors.New("event_type_header and mapping.event_type cannot both be configured (prefer HMAC-signed mapping.event_type)")
		}
		cfg.Mapping = compiled
	}

	return cfg, nil
}

func validateHeaderCollisions(cfg Config) error {
	for _, reserved := range reservedAuditHeaders {
		if strings.EqualFold(cfg.SignatureHeader, reserved) {
			return fmt.Errorf("signature_header %q collides with allowlisted audit header %q", cfg.SignatureHeader, reserved)
		}
	}
	if cfg.TimestampEnabled && strings.EqualFold(cfg.SignatureHeader, cfg.TimestampHeader) {
		return fmt.Errorf("signature_header %q must not equal timestamp_header", cfg.SignatureHeader)
	}
	if strings.EqualFold(cfg.SignatureHeader, cfg.EventIDHeader) {
		return fmt.Errorf("signature_header %q must not equal event_id_header", cfg.SignatureHeader)
	}
	if strings.EqualFold(cfg.SignatureHeader, cfg.EventTypeHeader) {
		return fmt.Errorf("signature_header %q must not equal event_type_header", cfg.SignatureHeader)
	}
	return nil
}

func compileMapping(raw *rawMappingConfig) (*CompiledMapping, error) {
	m := &CompiledMapping{}

	pathFields := []struct {
		name string
		expr strictString
		dst  *JSONPath
	}{
		{name: "mapping.external_event_id", expr: raw.ExternalEventID, dst: &m.ExternalEventID},
		{name: "mapping.event_type", expr: raw.EventType, dst: &m.EventType},
		{name: "mapping.external_object_id", expr: raw.ExternalObjectID, dst: &m.ExternalObjectID},
		{name: "mapping.occurred_at", expr: raw.OccurredAt, dst: &m.OccurredAt},
		{name: "mapping.amount_minor", expr: raw.AmountMinor, dst: &m.AmountMinor},
		{name: "mapping.currency", expr: raw.Currency, dst: &m.Currency},
		{name: "mapping.direction", expr: raw.Direction, dst: &m.Direction},
		{name: "mapping.status", expr: raw.Status, dst: &m.Status},
		{name: "mapping.entry_type", expr: raw.EntryType, dst: &m.EntryType},
	}
	for _, pf := range pathFields {
		if !pf.expr.set {
			continue
		}
		parsed, err := ParseJSONPath(pf.expr.val)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", pf.name, err)
		}
		*pf.dst = parsed
	}

	if len(raw.EventTypeMap) > maxMappingEntries {
		return nil, fmt.Errorf("mapping.event_type_map exceeds max %d entries", maxMappingEntries)
	}
	if len(raw.EventTypeMap) > 0 {
		m.EventTypeMap = make(map[string]domain.EventType, len(raw.EventTypeMap))
		for k, v := range raw.EventTypeMap {
			if err := validateMapKey("mapping.event_type_map", k); err != nil {
				return nil, err
			}
			et := domain.EventType(v)
			if err := et.Validate(); err != nil {
				return nil, fmt.Errorf("mapping.event_type_map[%q]: %w", k, err)
			}
			m.EventTypeMap[k] = et
		}
	}

	if len(raw.DirectionMap) > maxMappingEntries {
		return nil, fmt.Errorf("mapping.direction_map exceeds max %d entries", maxMappingEntries)
	}
	if len(raw.DirectionMap) > 0 {
		m.DirectionMap = make(map[string]domain.Direction, len(raw.DirectionMap))
		for k, v := range raw.DirectionMap {
			if err := validateMapKey("mapping.direction_map", k); err != nil {
				return nil, err
			}
			dir := domain.Direction(v)
			if err := dir.Validate(); err != nil {
				return nil, fmt.Errorf("mapping.direction_map[%q]: %w", k, err)
			}
			m.DirectionMap[k] = dir
		}
	}

	if len(raw.StatusMap) > maxMappingEntries {
		return nil, fmt.Errorf("mapping.status_map exceeds max %d entries", maxMappingEntries)
	}
	if len(raw.StatusMap) > 0 {
		m.StatusMap = make(map[string]domain.TransactionStatus, len(raw.StatusMap))
		for k, v := range raw.StatusMap {
			if err := validateMapKey("mapping.status_map", k); err != nil {
				return nil, err
			}
			st := domain.TransactionStatus(v)
			if err := st.Validate(); err != nil {
				return nil, fmt.Errorf("mapping.status_map[%q]: %w", k, err)
			}
			m.StatusMap[k] = st
		}
	}

	if len(raw.EntryTypeMap) > maxMappingEntries {
		return nil, fmt.Errorf("mapping.entry_type_map exceeds max %d entries", maxMappingEntries)
	}
	if len(raw.EntryTypeMap) > 0 {
		m.EntryTypeMap = make(map[string]domain.EntryType, len(raw.EntryTypeMap))
		for k, v := range raw.EntryTypeMap {
			if err := validateMapKey("mapping.entry_type_map", k); err != nil {
				return nil, err
			}
			et := domain.EntryType(v)
			if err := et.Validate(); err != nil {
				return nil, fmt.Errorf("mapping.entry_type_map[%q]: %w", k, err)
			}
			m.EntryTypeMap[k] = et
		}
	}

	if raw.DefaultCurrency.set {
		cur, err := domain.ParseCurrency(raw.DefaultCurrency.val)
		if err != nil {
			return nil, fmt.Errorf("mapping.default_currency: %w", err)
		}
		m.DefaultCurrency = cur
	}
	if raw.DefaultDirection.set {
		dir := domain.Direction(raw.DefaultDirection.val)
		if err := dir.Validate(); err != nil {
			return nil, fmt.Errorf("mapping.default_direction: %w", err)
		}
		m.DefaultDirection = dir
	}
	if raw.DefaultStatus.set {
		st := domain.TransactionStatus(raw.DefaultStatus.val)
		if err := st.Validate(); err != nil {
			return nil, fmt.Errorf("mapping.default_status: %w", err)
		}
		m.DefaultStatus = st
	}
	if raw.DefaultEntryType.set {
		et := domain.EntryType(raw.DefaultEntryType.val)
		if err := et.Validate(); err != nil {
			return nil, fmt.Errorf("mapping.default_entry_type: %w", err)
		}
		m.DefaultEntryType = et
	}

	if len(raw.NonFinancialEventTypes) > maxNonFinancialTypeCount {
		return nil, fmt.Errorf("mapping.non_financial_event_types exceeds max %d entries", maxNonFinancialTypeCount)
	}
	if len(raw.NonFinancialEventTypes) > 0 {
		m.NonFinancialEventTypes = make(map[string]struct{}, len(raw.NonFinancialEventTypes))
		for i, et := range raw.NonFinancialEventTypes {
			if err := validateMapKey(fmt.Sprintf("mapping.non_financial_event_types[%d]", i), et); err != nil {
				return nil, err
			}
			m.NonFinancialEventTypes[et] = struct{}{}
		}
	}

	hasAnyFinancial := !m.AmountMinor.IsZero() ||
		!m.Currency.IsZero() ||
		!m.Direction.IsZero() ||
		!m.Status.IsZero() ||
		!m.EntryType.IsZero() ||
		m.DefaultCurrency != "" ||
		m.DefaultDirection != "" ||
		m.DefaultStatus != "" ||
		m.DefaultEntryType != "" ||
		len(m.DirectionMap) > 0 ||
		len(m.StatusMap) > 0 ||
		len(m.EntryTypeMap) > 0

	if hasAnyFinancial {
		if m.AmountMinor.IsZero() {
			return nil, errors.New("mapping.amount_minor JSONPath is required when financial mapping fields are configured")
		}
		if m.Currency.IsZero() && m.DefaultCurrency == "" {
			return nil, errors.New("mapping.currency JSONPath or mapping.default_currency is required when financial mapping fields are configured")
		}
		if m.Direction.IsZero() && m.DefaultDirection == "" {
			return nil, errors.New("mapping.direction JSONPath or mapping.default_direction is required when financial mapping fields are configured")
		}
		if m.Status.IsZero() && m.DefaultStatus == "" {
			return nil, errors.New("mapping.status JSONPath or mapping.default_status is required when financial mapping fields are configured")
		}
		if m.ExternalObjectID.IsZero() {
			return nil, errors.New("mapping.external_object_id JSONPath is required when financial mapping fields are configured")
		}
		m.FinancialEnabled = true
	}

	return m, nil
}

func validateHTTPHeaderToken(field, name string) error {
	if name == "" || len(name) > maxHeaderNameBytes {
		return fmt.Errorf("%s must be 1..%d bytes", field, maxHeaderNameBytes)
	}
	for i := range len(name) {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return fmt.Errorf("%s contains invalid header character %q", field, c)
		}
	}
	return nil
}

func validateSignaturePrefix(prefix string) error {
	if len(prefix) > maxSignaturePrefixBytes {
		return fmt.Errorf("signature_prefix exceeds max length %d bytes", maxSignaturePrefixBytes)
	}
	for i := range len(prefix) {
		if prefix[i] < 0x21 || prefix[i] > 0x7e {
			return fmt.Errorf("signature_prefix contains invalid byte 0x%02x (only printable non-whitespace ASCII allowed)", prefix[i])
		}
	}
	return nil
}

func validateMapKey(field, key string) error {
	if key == "" {
		return fmt.Errorf("%s key must not be empty", field)
	}
	if strings.TrimSpace(key) != key {
		return fmt.Errorf("%s key %q must not have leading or trailing whitespace", field, key)
	}
	if len(key) > maxMapKeyBytes {
		return fmt.Errorf("%s key exceeds max length %d bytes", field, maxMapKeyBytes)
	}
	if !utf8.ValidString(key) {
		return fmt.Errorf("%s key must be valid UTF-8", field)
	}
	for i := range len(key) {
		if key[i] < 0x20 || key[i] == 0x7f {
			return fmt.Errorf("%s key must not contain control characters", field)
		}
	}
	return nil
}
