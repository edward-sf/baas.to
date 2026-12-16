package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/domain"
)

// Registry is a concurrency-safe registry of ProviderAdapter implementations keyed
// by lowercase provider slug (e.g. "stripe", "custom_hmac").
type Registry struct {
	mu       sync.RWMutex
	adapters map[string]ProviderAdapter
}

// NewRegistry creates an empty thread-safe adapter Registry.
func NewRegistry() *Registry {
	return &Registry{
		adapters: make(map[string]ProviderAdapter),
	}
}

// Register registers a ProviderAdapter under its Provider() slug.
// Duplicate registrations or invalid slugs are rejected fail-closed.
func (r *Registry) Register(a ProviderAdapter) error {
	if r == nil {
		return errors.New("adapter registry must not be nil")
	}
	if a == nil {
		return errors.New("provider adapter must not be nil")
	}

	slug := a.Provider()
	if err := ValidateProviderSlug(slug); err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.adapters == nil {
		r.adapters = make(map[string]ProviderAdapter)
	}
	if _, exists := r.adapters[slug]; exists {
		return fmt.Errorf("%w: %q", ErrDuplicateProvider, slug)
	}
	r.adapters[slug] = a
	return nil
}

// MustRegister registers a ProviderAdapter and panics on invalid or duplicate registration.
// Intended strictly for process startup wiring.
func (r *Registry) MustRegister(a ProviderAdapter) {
	if err := r.Register(a); err != nil {
		panic(err)
	}
}

// Get resolves the registered ProviderAdapter for provider.
func (r *Registry) Get(provider string) (ProviderAdapter, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: registry is nil", ErrUnknownProvider)
	}
	if err := ValidateProviderSlug(provider); err != nil {
		return nil, err
	}

	r.mu.RLock()
	a, ok := r.adapters[provider]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, provider)
	}
	return a, nil
}

// Has reports whether an adapter is registered for provider.
func (r *Registry) Has(provider string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	_, ok := r.adapters[provider]
	r.mu.RUnlock()
	return ok
}

// Providers returns a sorted snapshot of all registered provider slugs.
func (r *Registry) Providers() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]string, 0, len(r.adapters))
	for slug := range r.adapters {
		out = append(out, slug)
	}
	r.mu.RUnlock()
	slices.Sort(out)
	return out
}

// ValidateSource validates provider registration and sourceConfig JSON at source
// creation/update time before persisting a row into public.sources.
func (r *Registry) ValidateSource(provider string, sourceConfig json.RawMessage) error {
	a, err := r.Get(provider)
	if err != nil {
		return err
	}

	normalizedCfg, err := validateSourceConfigJSONObject(sourceConfig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSourceConfig, err)
	}

	if err := a.ValidateConfig(normalizedCfg); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSourceConfig, err)
	}
	return nil
}

// NormalizeAndValidate validates input, resolves the adapter for provider, runs Normalize,
// and enforces all canonical domain invariants, nil pre-persistence IDs, partition-key match,
// and tenant/environment/source ownership guards on the result.
func (r *Registry) NormalizeAndValidate(ctx context.Context, provider string, input NormalizeInput) (NormalizationResult, error) {
	a, err := r.Get(provider)
	if err != nil {
		return NormalizationResult{}, err
	}
	if inputErr := validateNormalizeInput(input); inputErr != nil {
		return NormalizationResult{}, inputErr
	}

	res, err := a.Normalize(ctx, input)
	if err != nil {
		return NormalizationResult{}, err
	}

	if res.Event.ID != uuid.Nil {
		return NormalizationResult{}, fmt.Errorf("%w: adapter %q must not pre-populate canonical event id", domain.ErrInvalidCanonicalEvent, provider)
	}
	if err := res.Event.ValidateNormalized(); err != nil {
		return NormalizationResult{}, err
	}
	if res.Event.Provider != provider {
		return NormalizationResult{}, fmt.Errorf("%w: adapter %q returned mismatched event provider %q", domain.ErrInvalidCanonicalEvent, provider, res.Event.Provider)
	}
	if res.Event.TenantID != input.TenantID || res.Event.Environment != input.Environment || res.Event.SourceID != input.SourceID {
		return NormalizationResult{}, fmt.Errorf("%w: adapter %q returned canonical event with mismatched tenant/environment/source scope", domain.ErrInvalidCanonicalEvent, provider)
	}
	if res.Event.RawEventID != input.RawEventID {
		return NormalizationResult{}, fmt.Errorf("%w: adapter %q returned canonical event with mismatched raw_event_id", domain.ErrInvalidCanonicalEvent, provider)
	}
	if !res.Event.RawEventCreatedAt.Equal(input.RawEventCreatedAt) {
		return NormalizationResult{}, fmt.Errorf("%w: adapter %q returned canonical event with mismatched raw_event_created_at", domain.ErrInvalidCanonicalEvent, provider)
	}
	if input.ExternalEventID != "" && res.Event.ExternalEventID != input.ExternalEventID {
		return NormalizationResult{}, fmt.Errorf("%w: adapter %q returned canonical event with mismatched external_event_id", domain.ErrInvalidCanonicalEvent, provider)
	}
	res.Event.RawEventCreatedAt = res.Event.RawEventCreatedAt.UTC()
	res.Event.OccurredAt = res.Event.OccurredAt.UTC()

	for i := range res.LedgerEntries {
		entry := &res.LedgerEntries[i]
		if entry.ID != uuid.Nil {
			return NormalizationResult{}, fmt.Errorf("%w: ledger_entries[%d]: adapter %q must not pre-populate id", domain.ErrInvalidLedgerEntry, i, provider)
		}
		if entry.CanonicalEventID != uuid.Nil {
			return NormalizationResult{}, fmt.Errorf("%w: ledger_entries[%d]: adapter %q must not pre-populate canonical_event_id", domain.ErrInvalidLedgerEntry, i, provider)
		}
		if err := entry.ValidateNormalized(); err != nil {
			return NormalizationResult{}, fmt.Errorf("ledger_entries[%d]: %w", i, err)
		}
		if entry.TenantID != input.TenantID || entry.Environment != input.Environment || entry.SourceID != input.SourceID {
			return NormalizationResult{}, fmt.Errorf("%w: ledger_entries[%d]: adapter %q returned mismatched tenant/environment/source scope", domain.ErrInvalidLedgerEntry, i, provider)
		}
		entry.OccurredAt = entry.OccurredAt.UTC()
	}

	return res, nil
}

func validateNormalizeInput(input NormalizeInput) error {
	if input.TenantID == uuid.Nil {
		return fmt.Errorf("%w: normalize input tenant_id is required", ErrInvalidPayload)
	}
	if !input.Environment.Valid() {
		return fmt.Errorf("%w: normalize input invalid environment %q", ErrInvalidPayload, input.Environment)
	}
	if input.SourceID == uuid.Nil {
		return fmt.Errorf("%w: normalize input source_id is required", ErrInvalidPayload)
	}
	if input.RawEventID == uuid.Nil {
		return fmt.Errorf("%w: normalize input raw_event_id is required", ErrInvalidPayload)
	}
	if input.RawEventCreatedAt.IsZero() {
		return fmt.Errorf("%w: normalize input raw_event_created_at is required", ErrInvalidPayload)
	}
	if len(bytes.TrimSpace(input.RawBody)) == 0 {
		return fmt.Errorf("%w: normalize input raw_body is required", ErrInvalidPayload)
	}
	return nil
}

// validateSourceConfigJSONObject ensures sourceConfig is either empty (defaulting to `{}`)
// or a single valid PostgreSQL-JSONB-safe UTF-8 JSON object free of \u0000 and trailing tokens.
func validateSourceConfigJSONObject(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage(`{}`), nil
	}
	if err := domain.ValidateJSONBObject(trimmed); err != nil {
		return nil, err
	}
	return trimmed, nil
}
