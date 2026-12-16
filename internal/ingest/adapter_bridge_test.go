package ingest

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
)

func TestBuiltinRegistryAndSourceCreateValidation(t *testing.T) {
	t.Parallel()

	reg, err := NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}

	want := []string{adapter.ProviderCustomHMAC, adapter.ProviderStripe}
	if got := reg.Providers(); !slices.Equal(got, want) {
		t.Fatalf("Providers() = %v, want %v", got, want)
	}

	validStripeParams := sqlcgen.CreateSourceParams{
		ID:                        uuid.Must(uuid.NewV7()),
		TenantID:                  uuid.Must(uuid.NewV7()),
		Environment:               string(db.EnvLive),
		Name:                      "Stripe Live",
		Provider:                  adapter.ProviderStripe,
		Status:                    "active",
		SigningSecretCiphertext:   []byte("synthetic_ciphertext_bytes"),
		KeyVersion:                1,
		SecondarySecretCiphertext: []byte{}, // Empty non-nil slice must normalize to nil for Postgres NULL.
		ReplayWindowSeconds:       300,
		Config:                    nil, // Empty config must be normalized in-place to `{}`.
	}
	if err := ValidateSourceCreate(reg, &validStripeParams); err != nil {
		t.Fatalf("ValidateSourceCreate(valid stripe) error = %v", err)
	}
	if string(validStripeParams.Config) != "{}" {
		t.Fatalf("normalized Config = %q, want {}", string(validStripeParams.Config))
	}
	if validStripeParams.SecondarySecretCiphertext != nil {
		t.Fatalf("normalized SecondarySecretCiphertext = %v, want nil", validStripeParams.SecondarySecretCiphertext)
	}

	validCustomParams := validStripeParams
	validCustomParams.Provider = adapter.ProviderCustomHMAC
	validCustomParams.Config = []byte(`{"signature_header":"X-Partner-Sig","timestamp_header":"X-Partner-Ts"}`)
	if err := ValidateSourceCreate(reg, &validCustomParams); err != nil {
		t.Fatalf("ValidateSourceCreate(valid custom_hmac) error = %v", err)
	}

	// Unregistered provider fails closed at source creation time.
	badProvider := validStripeParams
	badProvider.Provider = "unregistered_baas"
	if err := ValidateSourceCreate(reg, &badProvider); !errors.Is(err, adapter.ErrUnknownProvider) {
		t.Fatalf("ValidateSourceCreate(unknown provider) = %v, want ErrUnknownProvider", err)
	}

	// Unknown config key for baseline stripe fails closed.
	badStripeCfg := validStripeParams
	badStripeCfg.Config = []byte(`{"unexpected_key":true}`)
	if err := ValidateSourceCreate(reg, &badStripeCfg); !errors.Is(err, adapter.ErrInvalidSourceConfig) {
		t.Fatalf("ValidateSourceCreate(bad stripe config) = %v, want ErrInvalidSourceConfig", err)
	}

	// Invalid header names (CRLF without inner space, whitespace-only, empty) and unknown keys in custom_hmac fail closed.
	for _, badCfg := range []string{
		`{"signature_header":"X-Sig\r\n"}`,
		`{"signature_header":"X-Bad Header"}`,
		`{"signature_header":"   "}`,
		`{"signature_header":""}`,
		`{"signautre_header":"X-Typo"}`,
		`{"signature_header":"X-Sig","bad_mapping":true}`,
	} {
		badCustomCfg := validCustomParams
		badCustomCfg.Config = []byte(badCfg)
		if err := ValidateSourceCreate(reg, &badCustomCfg); !errors.Is(err, adapter.ErrInvalidSourceConfig) {
			t.Fatalf("ValidateSourceCreate(%s) = %v, want ErrInvalidSourceConfig", badCfg, err)
		}
	}

	// DB parity checks: nil IDs, secondary secret/version mismatch, control chars in Name, out-of-range replay window.
	badID := validStripeParams
	badID.ID = uuid.Nil
	if err := ValidateSourceCreate(reg, &badID); err == nil {
		t.Fatal("expected error for nil source id")
	}

	badSecondary := validStripeParams
	badSecondary.SecondarySecretCiphertext = []byte("synthetic_secondary_ct")
	badSecondary.SecondaryKeyVersion = nil
	if err := ValidateSourceCreate(reg, &badSecondary); err == nil {
		t.Fatal("expected error for unpaired secondary_secret_ciphertext")
	}

	badName := validStripeParams
	badName.Name = "Bad\x00Name"
	if err := ValidateSourceCreate(reg, &badName); err == nil {
		t.Fatal("expected error for control char in source name")
	}

	badReplay := validStripeParams
	badReplay.ReplayWindowSeconds = 86401
	if err := ValidateSourceCreate(reg, &badReplay); err == nil {
		t.Fatal("expected error for replay_window_seconds > 86400")
	}
}

func TestBuiltinAdaptersLifecycleMethods(t *testing.T) {
	t.Parallel()

	reg, err := NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}

	now := time.Now().UTC()
	secret := []byte("synthetic_stripe_adapter_secret")
	body := []byte(`{"id":"evt_bridge_01","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bridge_01","object":"payment_intent","amount":2500,"amount_received":2500,"currency":"usd","status":"succeeded"}}}`)

	stripeAdapter, err := reg.Get(adapter.ProviderStripe)
	if err != nil {
		t.Fatalf("Get(stripe) error = %v", err)
	}

	hdrs := http.Header{
		"Stripe-Signature": []string{ComputeStripeSignatureHeader(secret, now, body)},
	}
	// Verify zero VerifyInput.Now defaults safely to time.Now().UTC().
	if verifyErr := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       hdrs,
		RawBody:       body,
		PrimarySecret: secret,
		ReplayWindow:  5 * time.Minute,
	}); verifyErr != nil {
		t.Fatalf("stripeAdapter.VerifySignature(zero Now) error = %v", verifyErr)
	}

	// Sentinel errors align between internal/adapter and internal/ingest.
	if badErr := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       hdrs,
		RawBody:       body,
		PrimarySecret: []byte("wrong_secret"),
		ReplayWindow:  5 * time.Minute,
		Now:           now,
	}); !errors.Is(badErr, adapter.ErrInvalidSignature) || !errors.Is(badErr, ErrInvalidSignature) {
		t.Fatalf("stripeAdapter.VerifySignature(wrong secret) = %v, want adapter/ingest ErrInvalidSignature", badErr)
	}

	eventID, err := stripeAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{
		Headers: hdrs,
		RawBody: body,
	})
	if err != nil || eventID != "evt_bridge_01" {
		t.Fatalf("stripeAdapter.ExtractEventID() = (%q, %v), want (evt_bridge_01, nil)", eventID, err)
	}

	classified, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{
		Headers: hdrs,
		RawBody: body,
	})
	if err != nil || classified.ProviderEventType != "payment_intent.succeeded" || classified.CanonicalType != domain.EventPaymentSucceeded || !classified.Financial {
		t.Fatalf("stripeAdapter.ClassifyEvent() = (%+v, %v)", classified, err)
	}

	normRes, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderStripe, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_bridge_01",
		ProviderEventType: "payment_intent.succeeded",
		RawBody:           body,
	})
	if err != nil {
		t.Fatalf("reg.NormalizeAndValidate(stripe) error = %v", err)
	}
	if normRes.Event.EventType != domain.EventPaymentSucceeded || len(normRes.LedgerEntries) != 1 || normRes.LedgerEntries[0].AmountMinor != 2500 {
		t.Fatalf("unexpected Stripe NormalizationResult: %+v", normRes)
	}

	// Custom HMAC baseline adapter lifecycle.
	customAdapter, err := reg.Get(adapter.ProviderCustomHMAC)
	if err != nil {
		t.Fatalf("Get(custom_hmac) error = %v", err)
	}
	customBody := []byte(`{"id":"evt_hmac_01","type":"transfer.created"}`)
	customTS := now.Format(time.RFC3339)
	customHdrs := http.Header{
		"X-Webhook-Timestamp":  []string{customTS},
		"X-Webhook-Signature":  []string{ComputeCustomHMACSignature(secret, customTS, customBody)},
		"X-Webhook-Event-Id":   []string{"evt_hmac_01"},
		"X-Webhook-Event-Type": []string{"transfer.created"},
	}
	if verifyErr := customAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       customHdrs,
		RawBody:       customBody,
		PrimarySecret: secret,
		ReplayWindow:  5 * time.Minute,
		SourceConfig:  json.RawMessage(`{}`),
		Now:           now,
	}); verifyErr != nil {
		t.Fatalf("customAdapter.VerifySignature() error = %v", verifyErr)
	}

	customID, err := customAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{
		Headers: customHdrs,
		RawBody: customBody,
	})
	if err != nil || customID != "evt_hmac_01" {
		t.Fatalf("customAdapter.ExtractEventID() = (%q, %v), want (evt_hmac_01, nil)", customID, err)
	}

	// Declarative JSONPath financial normalization via Registry.NormalizeAndValidate.
	mappedCfg := json.RawMessage(`{
		"signature_header": "X-Partner-Sig",
		"signature_algorithm": "sha512",
		"signature_encoding": "base64",
		"timestamp_header": "",
		"mapping": {
			"external_event_id": "$.meta.event_id",
			"event_type": "$.meta.kind",
			"external_object_id": "$.transfer.id",
			"amount_minor": "$.transfer.amount_cents",
			"currency": "$.transfer.currency",
			"direction": "$.transfer.side",
			"status": "$.transfer.state",
			"event_type_map": {"WIRE_SETTLED": "transfer.created"},
			"direction_map": {"INBOUND": "credit"},
			"status_map": {"COMPLETED": "settled"}
		}
	}`)
	mappedBody := []byte(`{"meta":{"event_id":"evt_wire_01","kind":"WIRE_SETTLED"},"transfer":{"id":"tr_wire_01","amount_cents":50000,"currency":"usd","side":"INBOUND","state":"COMPLETED"}}`)
	mappedRes, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_wire_01",
		ProviderEventType: "WIRE_SETTLED",
		RawBody:           mappedBody,
		SourceConfig:      mappedCfg,
	})
	if err != nil {
		t.Fatalf("reg.NormalizeAndValidate(custom_hmac) error = %v", err)
	}
	if mappedRes.Event.EventType != domain.EventTransferCreated ||
		len(mappedRes.LedgerEntries) != 1 ||
		mappedRes.LedgerEntries[0].AmountMinor != 50000 ||
		mappedRes.LedgerEntries[0].Currency != domain.Currency("USD") ||
		mappedRes.LedgerEntries[0].Direction != domain.DirectionCredit ||
		mappedRes.LedgerEntries[0].Status != domain.StatusSettled ||
		mappedRes.LedgerEntries[0].EntryType != domain.EntryTransfer {
		t.Fatalf("unexpected custom_hmac NormalizationResult: %+v", mappedRes)
	}
}
