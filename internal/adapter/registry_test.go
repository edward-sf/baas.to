package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/logging"
)

type stubAdapter struct {
	slug         string
	validateFn   func(json.RawMessage) error
	normalizeFn  func(context.Context, NormalizeInput) (NormalizationResult, error)
	extractID    string
	classifiedAs EventClassification
}

func (s stubAdapter) Provider() string { return s.slug }

func (s stubAdapter) ValidateConfig(cfg json.RawMessage) error {
	if s.validateFn != nil {
		return s.validateFn(cfg)
	}
	return nil
}

func (s stubAdapter) VerifySignature(_ context.Context, _ VerifyInput) error { return nil }

func (s stubAdapter) ExtractEventID(_ context.Context, _ ExtractInput) (string, error) {
	return s.extractID, nil
}

func (s stubAdapter) ClassifyEvent(_ context.Context, _ ClassifyInput) (EventClassification, error) {
	return s.classifiedAs, nil
}

func (s stubAdapter) Normalize(ctx context.Context, input NormalizeInput) (NormalizationResult, error) {
	if s.normalizeFn != nil {
		return s.normalizeFn(ctx, input)
	}
	return NormalizationResult{}, ErrNotImplemented
}

func TestValidateProviderSlug(t *testing.T) {
	t.Parallel()

	for _, valid := range []string{"stripe", "custom_hmac", "ab", "provider_v2", strings.Repeat("a", 64)} {
		if err := ValidateProviderSlug(valid); err != nil {
			t.Fatalf("ValidateProviderSlug(%q) error = %v", valid, err)
		}
	}

	for _, invalid := range []string{"", "a", "Stripe", "1stripe", "custom-hmac", "stripe.v1", strings.Repeat("a", 65), "bad space"} {
		if err := ValidateProviderSlug(invalid); !errors.Is(err, ErrInvalidProviderSlug) {
			t.Fatalf("ValidateProviderSlug(%q) = %v, want ErrInvalidProviderSlug", invalid, err)
		}
	}
}

func TestInputStructsRedactSecretsAndPayloadsInLogs(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger, err := logging.New(&buf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	hdr := http.Header{"Stripe-Signature": []string{"t=123,v1=synthetic_sig_secret"}}
	rawBody := []byte(`{"id":"evt_1","secret_pii":"synthetic_sensitive_body"}`)

	logger.Info("verify", slog.Any("input", VerifyInput{
		Headers:         hdr,
		RawBody:         rawBody,
		PrimarySecret:   []byte("synthetic_primary_secret"),
		SecondarySecret: []byte("synthetic_secondary_secret"),
		ReplayWindow:    5 * time.Minute,
	}))
	logger.Info("extract", slog.Any("input", ExtractInput{Headers: hdr, RawBody: rawBody}))
	logger.Info("classify", slog.Any("input", ClassifyInput{Headers: hdr, RawBody: rawBody, ProviderEventType: "charge.succeeded"}))
	logger.Info("normalize", slog.Any("input", NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		ExternalEventID:   "evt_1",
		ProviderEventType: "charge.succeeded",
		Headers:           hdr,
		RawBody:           rawBody,
	}))
	logger.Info("result", slog.Any("res", NormalizationResult{
		Event: domain.CanonicalEvent{
			ExternalEventID: "evt_1",
			Data:            json.RawMessage(`{"pii":"synthetic_result_data_secret"}`),
			Metadata:        json.RawMessage(`{"meta":"synthetic_result_meta_secret"}`),
		},
		LedgerEntries: []domain.LedgerEntry{
			{Metadata: json.RawMessage(`{"ledger_meta":"synthetic_ledger_meta_secret"}`)},
		},
	}))

	logged := buf.String()
	for _, sensitive := range []string{
		"synthetic_primary_secret",
		"synthetic_secondary_secret",
		"synthetic_sig_secret",
		"synthetic_sensitive_body",
		"synthetic_result_data_secret",
		"synthetic_result_meta_secret",
		"synthetic_ledger_meta_secret",
	} {
		if strings.Contains(logged, sensitive) {
			t.Fatalf("structured log leaked sensitive token %q: %s", sensitive, logged)
		}
	}
}

func TestRegistryZeroValueSafe(t *testing.T) {
	t.Parallel()

	var reg Registry
	if err := reg.Register(stubAdapter{slug: ProviderStripe}); err != nil {
		t.Fatalf("zero-value Registry.Register() error = %v", err)
	}
	if !reg.Has(ProviderStripe) {
		t.Fatal("zero-value Registry missing registered adapter")
	}
}

func TestRegistryRegistrationLookupAndConcurrency(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()

	// Nil and invalid registrations fail closed.
	if err := reg.Register(nil); err == nil {
		t.Fatal("expected error registering nil adapter")
	}
	if err := reg.Register(stubAdapter{slug: "BadSlug"}); !errors.Is(err, ErrInvalidProviderSlug) {
		t.Fatalf("Register(BadSlug) = %v, want ErrInvalidProviderSlug", err)
	}

	// Register stripe and custom_hmac.
	reg.MustRegister(stubAdapter{slug: ProviderStripe})
	reg.MustRegister(stubAdapter{slug: ProviderCustomHMAC})

	// Duplicate registration fails closed.
	if err := reg.Register(stubAdapter{slug: ProviderStripe}); !errors.Is(err, ErrDuplicateProvider) {
		t.Fatalf("duplicate Register(stripe) = %v, want ErrDuplicateProvider", err)
	}

	// Sorted provider list and lookup.
	wantProviders := []string{ProviderCustomHMAC, ProviderStripe}
	if got := reg.Providers(); !slices.Equal(got, wantProviders) {
		t.Fatalf("Providers() = %v, want %v", got, wantProviders)
	}
	if !reg.Has(ProviderStripe) || reg.Has("unknown_provider") {
		t.Fatal("Has() returned unexpected result")
	}
	if _, err := reg.Get("unknown_provider"); !errors.Is(err, ErrUnknownProvider) {
		t.Fatalf("Get(unknown_provider) = %v, want ErrUnknownProvider", err)
	}

	// Nil registry fails closed safely.
	var nilReg *Registry
	if _, err := nilReg.Get(ProviderStripe); !errors.Is(err, ErrUnknownProvider) {
		t.Fatalf("nilReg.Get() = %v, want ErrUnknownProvider", err)
	}
	if nilReg.Has(ProviderStripe) {
		t.Fatal("nilReg.Has() = true, want false")
	}

	// Concurrent reads and writes stay race-free under -race.
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			slug := "community_" + string(rune('a'+idx))
			if regErr := reg.Register(stubAdapter{slug: slug}); regErr != nil {
				t.Errorf("concurrent Register(%q) error = %v", slug, regErr)
			}
		}(i)
		go func() {
			defer wg.Done()
			_ = reg.Providers()
			if _, getErr := reg.Get(ProviderStripe); getErr != nil {
				t.Errorf("concurrent Get(stripe) error = %v", getErr)
			}
			_ = reg.Has(ProviderCustomHMAC)
		}()
	}
	wg.Wait()
}

func TestRegistryValidateSource(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.MustRegister(stubAdapter{
		slug: ProviderCustomHMAC,
		validateFn: func(cfg json.RawMessage) error {
			if strings.Contains(string(cfg), "bad_mapping") {
				return errors.New("invalid JSONPath expression")
			}
			return nil
		},
	})

	// Empty config defaults to `{}` and succeeds.
	if err := reg.ValidateSource(ProviderCustomHMAC, nil); err != nil {
		t.Fatalf("ValidateSource(nil config) error = %v", err)
	}
	if err := reg.ValidateSource(ProviderCustomHMAC, json.RawMessage(`{"signature_header":"X-Sig"}`)); err != nil {
		t.Fatalf("ValidateSource(valid object) error = %v", err)
	}

	// Unregistered provider fails closed.
	if err := reg.ValidateSource(ProviderStripe, json.RawMessage(`{}`)); !errors.Is(err, ErrUnknownProvider) {
		t.Fatalf("ValidateSource(unregistered) = %v, want ErrUnknownProvider", err)
	}

	// Non-object JSON, null, malformed JSON, trailing JSON, invalid UTF-8, NUL escape, and adapter-rejected config fail closed.
	for _, badCfg := range []json.RawMessage{
		json.RawMessage(`[]`),
		json.RawMessage(`null`),
		json.RawMessage(`"string"`),
		json.RawMessage(`{invalid}`),
		json.RawMessage(`{}{}`),
		json.RawMessage("{\"k\":\"\xff\"}"),
		json.RawMessage(`{"k":"bad\u0000nul"}`),
		json.RawMessage(`{"bad_mapping":true}`),
	} {
		if err := reg.ValidateSource(ProviderCustomHMAC, badCfg); !errors.Is(err, ErrInvalidSourceConfig) {
			t.Fatalf("ValidateSource(%s) = %v, want ErrInvalidSourceConfig", string(badCfg), err)
		}
	}
}

func TestRegistryNormalizeAndValidateEnforcesInvariants(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	input := NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvLive,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_synthetic_norm_01",
		ProviderEventType: "payment_intent.succeeded",
		RawBody:           []byte(`{"id":"evt_synthetic_norm_01"}`),
	}

	validResult := func() NormalizationResult {
		return NormalizationResult{
			Event: domain.CanonicalEvent{
				TenantID:          input.TenantID,
				Environment:       input.Environment,
				SourceID:          input.SourceID,
				RawEventID:        input.RawEventID,
				RawEventCreatedAt: input.RawEventCreatedAt,
				Provider:          ProviderStripe,
				ProviderEventType: input.ProviderEventType,
				ExternalEventID:   input.ExternalEventID,
				EventType:         domain.EventPaymentSucceeded,
				ExternalObjectID:  "pi_synthetic_01",
				OccurredAt:        now,
				Data:              json.RawMessage(`{"amount_minor":5000,"currency":"USD"}`),
			},
			LedgerEntries: []domain.LedgerEntry{
				{
					TenantID:         input.TenantID,
					Environment:      input.Environment,
					SourceID:         input.SourceID,
					ExternalObjectID: "pi_synthetic_01",
					EntryType:        domain.EntrySettlement,
					Direction:        domain.DirectionCredit,
					AmountMinor:      5000,
					Currency:         domain.CurrencyUSD,
					Status:           domain.StatusSettled,
					OccurredAt:       now,
				},
			},
		}
	}

	// 1. Valid financial normalization succeeds.
	reg := NewRegistry()
	reg.MustRegister(stubAdapter{
		slug: ProviderStripe,
		normalizeFn: func(_ context.Context, _ NormalizeInput) (NormalizationResult, error) {
			return validResult(), nil
		},
	})
	res, err := reg.NormalizeAndValidate(t.Context(), ProviderStripe, input)
	if err != nil {
		t.Fatalf("NormalizeAndValidate(valid) error = %v", err)
	}
	if len(res.LedgerEntries) != 1 || res.LedgerEntries[0].AmountMinor != 5000 {
		t.Fatalf("unexpected NormalizationResult: %+v", res)
	}

	// 2. Invalid NormalizeInput fails fast before invoking adapter.
	badInput := input
	badInput.TenantID = uuid.Nil
	if _, err := reg.NormalizeAndValidate(t.Context(), ProviderStripe, badInput); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("NormalizeAndValidate(nil tenant_id) = %v, want ErrInvalidPayload", err)
	}
	badInput = input
	badInput.RawBody = nil
	if _, err := reg.NormalizeAndValidate(t.Context(), ProviderStripe, badInput); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("NormalizeAndValidate(empty raw_body) = %v, want ErrInvalidPayload", err)
	}

	// 3. Buggy adapter contract violations are rejected fail-closed with typed sentinels.
	spoofCases := []struct {
		name    string
		mutate  func(*NormalizationResult)
		wantErr error
	}{
		{
			name:    "pre-populated canonical event id",
			mutate:  func(r *NormalizationResult) { r.Event.ID = uuid.Must(uuid.NewV7()) },
			wantErr: domain.ErrInvalidCanonicalEvent,
		},
		{
			name:    "mismatched event provider",
			mutate:  func(r *NormalizationResult) { r.Event.Provider = ProviderCustomHMAC },
			wantErr: domain.ErrInvalidCanonicalEvent,
		},
		{
			name:    "mismatched event tenant_id",
			mutate:  func(r *NormalizationResult) { r.Event.TenantID = uuid.Must(uuid.NewV7()) },
			wantErr: domain.ErrInvalidCanonicalEvent,
		},
		{
			name:    "mismatched event environment",
			mutate:  func(r *NormalizationResult) { r.Event.Environment = db.EnvSandbox },
			wantErr: domain.ErrInvalidCanonicalEvent,
		},
		{
			name:    "mismatched event raw_event_id",
			mutate:  func(r *NormalizationResult) { r.Event.RawEventID = uuid.Must(uuid.NewV7()) },
			wantErr: domain.ErrInvalidCanonicalEvent,
		},
		{
			name:    "mismatched event raw_event_created_at",
			mutate:  func(r *NormalizationResult) { r.Event.RawEventCreatedAt = now.Add(time.Second) },
			wantErr: domain.ErrInvalidCanonicalEvent,
		},
		{
			name:    "mismatched event external_event_id",
			mutate:  func(r *NormalizationResult) { r.Event.ExternalEventID = "evt_spoofed" },
			wantErr: domain.ErrInvalidCanonicalEvent,
		},
		{
			name:    "pre-populated ledger entry id",
			mutate:  func(r *NormalizationResult) { r.LedgerEntries[0].ID = uuid.Must(uuid.NewV7()) },
			wantErr: domain.ErrInvalidLedgerEntry,
		},
		{
			name:    "pre-populated ledger entry canonical_event_id",
			mutate:  func(r *NormalizationResult) { r.LedgerEntries[0].CanonicalEventID = uuid.Must(uuid.NewV7()) },
			wantErr: domain.ErrInvalidLedgerEntry,
		},
		{
			name:    "mismatched ledger entry tenant_id",
			mutate:  func(r *NormalizationResult) { r.LedgerEntries[0].TenantID = uuid.Must(uuid.NewV7()) },
			wantErr: domain.ErrInvalidLedgerEntry,
		},
		{
			name:    "negative ledger entry amount_minor",
			mutate:  func(r *NormalizationResult) { r.LedgerEntries[0].AmountMinor = -100 },
			wantErr: domain.ErrInvalidAmount,
		},
		{
			name:    "invalid ledger entry currency",
			mutate:  func(r *NormalizationResult) { r.LedgerEntries[0].Currency = "BAD" },
			wantErr: domain.ErrInvalidCurrency,
		},
	}

	for _, tc := range spoofCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			badReg := NewRegistry()
			badReg.MustRegister(stubAdapter{
				slug: ProviderStripe,
				normalizeFn: func(_ context.Context, _ NormalizeInput) (NormalizationResult, error) {
					r := validResult()
					tc.mutate(&r)
					return r, nil
				},
			})
			if _, normErr := badReg.NormalizeAndValidate(t.Context(), ProviderStripe, input); !errors.Is(normErr, tc.wantErr) {
				t.Fatalf("expected %v for %s, got %v", tc.wantErr, tc.name, normErr)
			}
		})
	}
}
