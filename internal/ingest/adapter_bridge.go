package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/edward-sf/baas.to/internal/adapter"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/db/sqlcgen"
	"github.com/edward-sf/baas.to/internal/domain"
)

const (
	maxSourceReplayWindowSeconds = 86400
	maxCustomHeaderNameBytes     = 128
)

// NewBuiltinRegistry builds a thread-safe adapter.Registry pre-populated with baseline
// built-in adapters for "stripe" and "custom_hmac".
// Phase 2 issues #8 (Stripe) and #9 (Custom HMAC) replace the Normalize stubs with full
// domain financial normalizers while preserving the exact ProviderAdapter lifecycle.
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
// schema invariants before persisting a new row in public.sources.
func ValidateSourceCreate(reg *adapter.Registry, params sqlcgen.CreateSourceParams) error {
	if reg == nil {
		return errors.New("adapter registry must not be nil")
	}
	if strings.TrimSpace(params.Name) == "" {
		return errors.New("source name is required")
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
	if params.ReplayWindowSeconds <= 0 || params.ReplayWindowSeconds > maxSourceReplayWindowSeconds {
		return fmt.Errorf("replay_window_seconds must be in 1..%d", maxSourceReplayWindowSeconds)
	}
	return reg.ValidateSource(params.Provider, params.Config)
}

type baselineStripeAdapter struct{}

func (baselineStripeAdapter) Provider() string {
	return adapter.ProviderStripe
}

func (baselineStripeAdapter) ValidateConfig(sourceConfig json.RawMessage) error {
	trimmed := bytes.TrimSpace(sourceConfig)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte(`{}`)) {
		return nil
	}
	// Reject unknown keys in baseline Stripe source config until Stripe-specific options are defined in #8.
	var cfg struct{}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return fmt.Errorf("stripe source config: %w", err)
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

func (baselineCustomHMACAdapter) ValidateConfig(sourceConfig json.RawMessage) error {
	cfg, err := ParseCustomHMACConfig(sourceConfig)
	if err != nil {
		return err
	}
	for _, hdr := range []struct {
		name  string
		value string
	}{
		{name: "signature_header", value: cfg.SignatureHeader},
		{name: "timestamp_header", value: cfg.TimestampHeader},
		{name: "event_id_header", value: cfg.EventIDHeader},
		{name: "event_type_header", value: cfg.EventTypeHeader},
	} {
		if err := validateHTTPHeaderToken(hdr.name, hdr.value); err != nil {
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
