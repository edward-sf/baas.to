package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/adapter"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/db/sqlcgen"
	"github.com/edward-sf/baas.to/internal/domain"
)

const (
	maxSourceReplayWindowSeconds = 86400
	maxSourceNameBytes           = 255
	maxCustomHeaderNameBytes     = 128
)

// NewBuiltinRegistry builds a thread-safe adapter.Registry pre-populated with baseline
// built-in adapters for "stripe" and "custom_hmac".
// Phase 2 issues #8 (Stripe) and #9 (Custom HMAC) replace the Normalize stubs with full
// canonical financial normalizers while preserving the exact ProviderAdapter lifecycle.
func NewBuiltinRegistry() (*adapter.Registry, error) {
	reg := adapter.NewRegistry()
	if err := reg.Register(baselineStripeAdapter{}); err != nil {
		return nil, fmt.Errorf("register stripe adapter: %w", err)
	}
	if err := reg.Register(baselineCustomHMACAdapter{}); err != nil {
		return nil, fmt.Errorf("register custom_hmac adapter: %w", err)
	}
	return reg, nil
}

// ValidateSourceCreate validates CreateSourceParams against the adapter registry and
// public.sources database constraints before persisting a new row. Empty Config is
// normalized in-place to `{}` so Postgres JSONB NOT NULL inserts never fail.
func ValidateSourceCreate(reg *adapter.Registry, params *sqlcgen.CreateSourceParams) error {
	if reg == nil {
		return errors.New("adapter registry must not be nil")
	}
	if params == nil {
		return errors.New("create source params must not be nil")
	}
	if params.ID == uuid.Nil {
		return errors.New("source id is required")
	}
	if params.TenantID == uuid.Nil {
		return errors.New("source tenant_id is required")
	}
	if err := validateSourceName(params.Name); err != nil {
		return err
	}
	if !db.Environment(params.Environment).Valid() {
		return fmt.Errorf("invalid environment %q: must be sandbox or live", params.Environment)
	}
	switch params.Status {
	case "active", "paused", "disabled":
	default:
		return fmt.Errorf("invalid source status %q", params.Status)
	}
	if len(params.SigningSecretCiphertext) == 0 {
		return errors.New("signing_secret_ciphertext is required")
	}
	if params.KeyVersion <= 0 {
		return errors.New("key_version must be positive")
	}
	hasSecondarySecret := len(params.SecondarySecretCiphertext) > 0
	hasSecondaryVersion := params.SecondaryKeyVersion != nil
	if hasSecondarySecret != hasSecondaryVersion {
		return errors.New("secondary_secret_ciphertext and secondary_key_version must both be set or both be unset")
	}
	if !hasSecondarySecret {
		params.SecondarySecretCiphertext = nil
	}
	if hasSecondaryVersion && *params.SecondaryKeyVersion <= 0 {
		return errors.New("secondary_key_version must be positive")
	}
	if params.ReplayWindowSeconds <= 0 || params.ReplayWindowSeconds > maxSourceReplayWindowSeconds {
		return fmt.Errorf("replay_window_seconds must be in 1..%d", maxSourceReplayWindowSeconds)
	}

	if len(bytes.TrimSpace(params.Config)) == 0 {
		params.Config = []byte(`{}`)
	}
	return reg.ValidateSource(params.Provider, params.Config)
}

func validateSourceName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("source name is required")
	}
	if len(name) > maxSourceNameBytes {
		return fmt.Errorf("source name exceeds max length %d", maxSourceNameBytes)
	}
	if !utf8.ValidString(name) {
		return errors.New("source name must be valid UTF-8")
	}
	for i := range len(name) {
		if name[i] < 0x20 || name[i] == 0x7f {
			return errors.New("source name must not contain control characters")
		}
	}
	return nil
}

type baselineStripeAdapter struct{}

func (baselineStripeAdapter) Provider() string {
	return adapter.ProviderStripe
}

func (baselineStripeAdapter) ValidateConfig(sourceConfig json.RawMessage) error {
	trimmed := bytes.TrimSpace(sourceConfig)
	if len(trimmed) == 0 {
		return nil
	}
	if err := domain.ValidateJSONBObject(trimmed); err != nil {
		return fmt.Errorf("stripe source config: %w", err)
	}
	// Reject unknown keys in baseline Stripe source config until Stripe-specific options are defined in #8.
	var cfg struct{}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return fmt.Errorf("stripe source config: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("stripe source config: unexpected trailing data")
	}
	return nil
}

func (baselineStripeAdapter) VerifySignature(_ context.Context, input adapter.VerifyInput) error {
	return VerifySignature(
		ProviderStripe,
		input.Headers,
		input.RawBody,
		input.PrimarySecret,
		input.SecondarySecret,
		input.ReplayWindow,
		input.SourceConfig,
		input.Now,
	)
}

func (baselineStripeAdapter) ExtractEventID(_ context.Context, input adapter.ExtractInput) (string, error) {
	meta, err := ExtractEventMetadata(ProviderStripe, input.Headers, input.RawBody, input.SourceConfig)
	if err != nil {
		return "", err
	}
	return meta.ExternalEventID, nil
}

func (baselineStripeAdapter) ClassifyEvent(_ context.Context, input adapter.ClassifyInput) (adapter.EventClassification, error) {
	providerType := strings.TrimSpace(input.ProviderEventType)
	if providerType == "" {
		meta, err := ExtractEventMetadata(ProviderStripe, input.Headers, input.RawBody, input.SourceConfig)
		if err != nil {
			return adapter.EventClassification{}, err
		}
		providerType = meta.ProviderEventType
	}
	return adapter.EventClassification{
		ProviderEventType: providerType,
		CanonicalType:     domain.EventUnclassified,
		Financial:         false,
	}, nil
}

func (baselineStripeAdapter) Normalize(_ context.Context, _ adapter.NormalizeInput) (adapter.NormalizationResult, error) {
	return adapter.NormalizationResult{}, fmt.Errorf("stripe normalize: %w", adapter.ErrNotImplemented)
}

type baselineCustomHMACAdapter struct{}

func (baselineCustomHMACAdapter) Provider() string {
	return adapter.ProviderCustomHMAC
}

type strictCustomHMACConfig struct {
	SignatureHeader *string `json:"signature_header"`
	TimestampHeader *string `json:"timestamp_header"`
	EventIDHeader   *string `json:"event_id_header"`
	EventTypeHeader *string `json:"event_type_header"`
}

func (baselineCustomHMACAdapter) ValidateConfig(sourceConfig json.RawMessage) error {
	trimmed := bytes.TrimSpace(sourceConfig)
	if len(trimmed) == 0 {
		return nil
	}
	if err := domain.ValidateJSONBObject(trimmed); err != nil {
		return fmt.Errorf("custom_hmac source config: %w", err)
	}

	var parsed strictCustomHMACConfig
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return fmt.Errorf("custom_hmac source config: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("custom_hmac source config: unexpected trailing data")
	}

	for _, hdr := range []struct {
		name  string
		value *string
	}{
		{name: "signature_header", value: parsed.SignatureHeader},
		{name: "timestamp_header", value: parsed.TimestampHeader},
		{name: "event_id_header", value: parsed.EventIDHeader},
		{name: "event_type_header", value: parsed.EventTypeHeader},
	} {
		if hdr.value == nil {
			continue
		}
		if err := validateHTTPHeaderToken(hdr.name, *hdr.value); err != nil {
			return err
		}
	}
	return nil
}

func (baselineCustomHMACAdapter) VerifySignature(_ context.Context, input adapter.VerifyInput) error {
	return VerifySignature(
		ProviderCustomHMAC,
		input.Headers,
		input.RawBody,
		input.PrimarySecret,
		input.SecondarySecret,
		input.ReplayWindow,
		input.SourceConfig,
		input.Now,
	)
}

func (baselineCustomHMACAdapter) ExtractEventID(_ context.Context, input adapter.ExtractInput) (string, error) {
	meta, err := ExtractEventMetadata(ProviderCustomHMAC, input.Headers, input.RawBody, input.SourceConfig)
	if err != nil {
		return "", err
	}
	return meta.ExternalEventID, nil
}

func (baselineCustomHMACAdapter) ClassifyEvent(_ context.Context, input adapter.ClassifyInput) (adapter.EventClassification, error) {
	providerType := strings.TrimSpace(input.ProviderEventType)
	if providerType == "" {
		meta, err := ExtractEventMetadata(ProviderCustomHMAC, input.Headers, input.RawBody, input.SourceConfig)
		if err != nil {
			return adapter.EventClassification{}, err
		}
		providerType = meta.ProviderEventType
	}
	return adapter.EventClassification{
		ProviderEventType: providerType,
		CanonicalType:     domain.EventUnclassified,
		Financial:         false,
	}, nil
}

func (baselineCustomHMACAdapter) Normalize(_ context.Context, _ adapter.NormalizeInput) (adapter.NormalizationResult, error) {
	return adapter.NormalizationResult{}, fmt.Errorf("custom_hmac normalize: %w", adapter.ErrNotImplemented)
}

func validateHTTPHeaderToken(field, name string) error {
	if name == "" || len(name) > maxCustomHeaderNameBytes {
		return fmt.Errorf("%s must be 1..%d bytes", field, maxCustomHeaderNameBytes)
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
