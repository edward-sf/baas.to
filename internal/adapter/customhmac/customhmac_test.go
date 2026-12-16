package customhmac_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/adapter/customhmac"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ingest"
)

func newTestRegistry(t *testing.T) *adapter.Registry {
	t.Helper()
	reg := adapter.NewRegistry()
	if err := reg.Register(customhmac.New()); err != nil {
		t.Fatalf("Register(custom_hmac) error = %v", err)
	}
	return reg
}

func TestJSONPathParseAndEvaluate(t *testing.T) {
	t.Parallel()

	docRaw := []byte(`{
		"id": 9007199254740993,
		"payment-info": {
			"amount.minor": 25050,
			"a'b\\c": "escaped_ok"
		},
		"items": [
			{"currency": "eur", "meta": {"spaced key": "obj_01"}}
		],
		"nullable": null
	}`)

	// Use ParseJSONPath + Evaluate via exported API and verify exact json.Number preservation.
	validExprs := []string{
		"$.id",
		"$.payment-info['amount.minor']",
		`$.payment-info['a\'b\\c']`,
		`$.items[0].meta["spaced key"]`,
		"$.items[0].currency",
		"$.nullable",
	}
	for _, expr := range validExprs {
		p, err := customhmac.ParseJSONPath(expr)
		if err != nil {
			t.Fatalf("ParseJSONPath(%q) unexpected error = %v", expr, err)
		}
		if p.String() != expr || p.IsZero() {
			t.Fatalf("ParseJSONPath(%q) returned unexpected path: %+v", expr, p)
		}
	}

	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(string(docRaw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode test doc: %v", err)
	}

	mustPath := func(expr string) customhmac.JSONPath {
		t.Helper()
		p, err := customhmac.ParseJSONPath(expr)
		if err != nil {
			t.Fatalf("ParseJSONPath(%q) error = %v", expr, err)
		}
		return p
	}

	pID := mustPath("$.id")
	valID, found := pID.Evaluate(doc)
	if !found {
		t.Fatal("expected $.id to be found")
	}
	numID, ok := valID.(json.Number)
	if !ok || numID.String() != "9007199254740993" {
		t.Fatalf("$.id = (%T) %v, want exact json.Number 9007199254740993", valID, valID)
	}

	pEsc := mustPath(`$.payment-info['a\'b\\c']`)
	if v, ok := pEsc.Evaluate(doc); !ok || v != "escaped_ok" {
		t.Fatalf("escaped bracket key = (%v, %v), want (escaped_ok, true)", v, ok)
	}

	pSpaced := mustPath(`$.items[0].meta["spaced key"]`)
	if v, ok := pSpaced.Evaluate(doc); !ok || v != "obj_01" {
		t.Fatalf("spaced bracket key = (%v, %v), want (obj_01, true)", v, ok)
	}

	pNull := mustPath("$.nullable")
	if v, ok := pNull.Evaluate(doc); ok || v != nil {
		t.Fatalf("$.nullable = (%v, %v), want (nil, false)", v, ok)
	}

	pOOB := mustPath("$.items[5].currency")
	if v, ok := pOOB.Evaluate(doc); ok || v != nil {
		t.Fatalf("out-of-bounds index = (%v, %v), want (nil, false)", v, ok)
	}

	// Malformed / unsupported JSONPath expressions must fail fast.
	badExprs := []string{
		"",
		"$",
		"data.id",
		" $.id ",
		"$.id.",
		"$..amount",
		"$.items[*].amount",
		"$.*",
		"$.items[?(@.amount>0)]",
		"$.items[0:1]",
		"$.items[-1]",
		"$.items[01]",
		"$.items[1025]",
		"$.items[]",
		"$.items[abc]",
		"$.items[",
		"$.items['unterminated]",
		"$.items['']",
		"$.items['bad\\x']",
		"$.bad\x00key",
		"$" + strings.Repeat(".a", customhmac.MaxJSONPathDepth+1),
		"$." + strings.Repeat("a", customhmac.MaxJSONPathLength),
	}
	for _, expr := range badExprs {
		if _, err := customhmac.ParseJSONPath(expr); err == nil {
			t.Fatalf("ParseJSONPath(%q) succeeded, want error", expr)
		}
	}
}

func TestValidateConfigFailFast(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)

	validConfigs := []string{
		``,
		`{}`,
		`{"signature_header":"X-Partner-Sig","signature_algorithm":"sha512","signature_encoding":"base64","timestamp_header":""}`,
		`{"signature_header":"X-Sig","signature_prefix":"v1=","timestamp_header":"X-Ts","timestamp_separator":":","replay_window_seconds":120}`,
		`{"signature_prefix":"","timestamp_header":"X-Ts","timestamp_separator":""}`,
		`{"mapping":{"external_event_id":"$.meta.id","event_type":"$.meta.type","event_type_map":{"PING":"account.updated"}}}`,
		`{"mapping":{"external_object_id":"$.tx.id","amount_minor":"$.tx.cents","default_currency":"USD","default_direction":"credit","default_status":"settled"}}`,
	}
	for _, raw := range validConfigs {
		if err := reg.ValidateSource(adapter.ProviderCustomHMAC, json.RawMessage(raw)); err != nil {
			t.Fatalf("ValidateSource(%s) unexpected error = %v", raw, err)
		}
	}

	invalidConfigs := []struct {
		name string
		raw  string
	}{
		{"unknown field", `{"unknown_key":true}`},
		{"trailing JSON", `{}{}`},
		{"non-object JSON", `[]`},
		{"NUL in config", `{"signature_prefix":"v1\u0000"}`},
		{"empty signature_header", `{"signature_header":""}`},
		{"CRLF signature_header", `{"signature_header":"X-Sig\r\n"}`},
		{"whitespace timestamp_header", `{"timestamp_header":"   "}`},
		{"unsupported algorithm", `{"signature_algorithm":"md5"}`},
		{"uppercase algorithm", `{"signature_algorithm":"SHA256"}`},
		{"unsupported encoding", `{"signature_encoding":"base32"}`},
		{"prefix with whitespace", `{"signature_prefix":"v1 "}`},
		{"replay_window when timestamp disabled", `{"timestamp_header":"","replay_window_seconds":300}`},
		{"timestamp_separator when timestamp disabled", `{"timestamp_header":"","timestamp_separator":"."}`},
		{"replay_window zero", `{"replay_window_seconds":0}`},
		{"replay_window > 86400", `{"replay_window_seconds":86401}`},
		{"malformed external_event_id path", `{"mapping":{"external_event_id":"meta.id"}}`},
		{"wildcard amount_minor path", `{"mapping":{"external_object_id":"$.id","amount_minor":"$.items[*].amt","default_currency":"USD","default_direction":"credit","default_status":"settled"}}`},
		{"incomplete financial: missing amount_minor", `{"mapping":{"external_object_id":"$.id","currency":"$.cur","direction":"$.dir","status":"$.st"}}`},
		{"incomplete financial: missing currency", `{"mapping":{"external_object_id":"$.id","amount_minor":"$.amt","direction":"$.dir","status":"$.st"}}`},
		{"incomplete financial: missing direction", `{"mapping":{"external_object_id":"$.id","amount_minor":"$.amt","currency":"$.cur","status":"$.st"}}`},
		{"incomplete financial: missing status", `{"mapping":{"external_object_id":"$.id","amount_minor":"$.amt","currency":"$.cur","direction":"$.dir"}}`},
		{"incomplete financial: missing external_object_id", `{"mapping":{"amount_minor":"$.amt","currency":"$.cur","direction":"$.dir","status":"$.st"}}`},
		{"invalid event_type_map target", `{"mapping":{"event_type_map":{"X":"INVALID_TYPE"}}}`},
		{"invalid direction_map target", `{"mapping":{"external_object_id":"$.id","amount_minor":"$.amt","default_currency":"USD","direction":"$.d","direction_map":{"IN":"sideways"},"default_status":"settled"}}`},
		{"invalid status_map target", `{"mapping":{"external_object_id":"$.id","amount_minor":"$.amt","default_currency":"USD","default_direction":"credit","status":"$.s","status_map":{"OK":"unknown_state"}}}`},
		{"invalid entry_type_map target", `{"mapping":{"external_object_id":"$.id","amount_minor":"$.amt","default_currency":"USD","default_direction":"credit","default_status":"settled","entry_type_map":{"X":"bogus"}}}`},
		{"invalid default_currency", `{"mapping":{"external_object_id":"$.id","amount_minor":"$.amt","default_currency":"ZZZ","default_direction":"credit","default_status":"settled"}}`},
		{"empty non_financial_event_types entry", `{"mapping":{"non_financial_event_types":[""]}}`},
		{"padded map key", `{"mapping":{"event_type_map":{" padded ":"transfer.created"}}}`},
	}
	for _, tc := range invalidConfigs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := reg.ValidateSource(adapter.ProviderCustomHMAC, json.RawMessage(tc.raw)); !errors.Is(err, adapter.ErrInvalidSourceConfig) {
				t.Fatalf("ValidateSource(%s) = %v, want ErrInvalidSourceConfig", tc.name, err)
			}
		})
	}
}

func TestSignatureVerificationMatrix(t *testing.T) {
	t.Parallel()

	a := customhmac.New()
	now := time.Unix(1735689600, 0).UTC()
	primary := []byte("synthetic_primary_hmac_secret")
	secondary := []byte("synthetic_secondary_hmac_secret")
	rawBody := []byte(`{ "id" : "evt_sig_01", "amount_minor" : 1999 }`)

	cases := []struct {
		name         string
		cfgJSON      string
		ts           string
		useSecondary bool
	}{
		{
			name:    "default sha256 hex unix timestamp",
			cfgJSON: `{}`,
			ts:      strconv.FormatInt(now.Unix(), 10),
		},
		{
			name:    "sha256 base64 rfc3339 custom separator",
			cfgJSON: `{"signature_header":"X-Bank-Sig","signature_algorithm":"sha256","signature_encoding":"base64","signature_prefix":"v1=","timestamp_header":"X-Bank-Ts","timestamp_separator":":"}`,
			ts:      now.Format(time.RFC3339Nano),
		},
		{
			name:         "sha512 hex secondary secret rotation",
			cfgJSON:      `{"signature_header":"X-Ledger-Sig","signature_algorithm":"sha512","signature_encoding":"hex","timestamp_header":"X-Ledger-Ts","timestamp_separator":""}`,
			ts:           strconv.FormatInt(now.Unix(), 10),
			useSecondary: true,
		},
		{
			name:    "sha512 base64 no timestamp header",
			cfgJSON: `{"signature_header":"X-Hub-Sig-512","signature_algorithm":"sha512","signature_encoding":"base64","signature_prefix":"","timestamp_header":""}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := customhmac.ParseAndValidateConfig([]byte(tc.cfgJSON))
			if err != nil {
				t.Fatalf("ParseAndValidateConfig error = %v", err)
			}
			signKey := primary
			if tc.useSecondary {
				signKey = secondary
			}
			sigVal, err := customhmac.ComputeSignature(cfg, signKey, tc.ts, rawBody)
			if err != nil {
				t.Fatalf("ComputeSignature error = %v", err)
			}

			hdrs := http.Header{}
			hdrs.Set(cfg.SignatureHeader, sigVal)
			if cfg.TimestampEnabled {
				hdrs.Set(cfg.TimestampHeader, tc.ts)
			}

			if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
				Headers:         hdrs,
				RawBody:         rawBody,
				PrimarySecret:   primary,
				SecondarySecret: secondary,
				ReplayWindow:    5 * time.Minute,
				SourceConfig:    json.RawMessage(tc.cfgJSON),
				Now:             now,
			}); vErr != nil {
				t.Fatalf("VerifySignature(%s) error = %v", tc.name, vErr)
			}

			// Mutating a single whitespace byte must invalidate signature.
			mutated := []byte(`{"id":"evt_sig_01","amount_minor":1999}`)
			if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
				Headers:         hdrs,
				RawBody:         mutated,
				PrimarySecret:   primary,
				SecondarySecret: secondary,
				ReplayWindow:    5 * time.Minute,
				SourceConfig:    json.RawMessage(tc.cfgJSON),
				Now:             now,
			}); !errors.Is(vErr, adapter.ErrInvalidSignature) {
				t.Fatalf("VerifySignature(mutated %s) = %v, want ErrInvalidSignature", tc.name, vErr)
			}

			// Duplicate signature header must be rejected.
			dupHdrs := hdrs.Clone()
			dupHdrs.Add(cfg.SignatureHeader, sigVal)
			if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
				Headers:       dupHdrs,
				RawBody:       rawBody,
				PrimarySecret: primary,
				ReplayWindow:  5 * time.Minute,
				SourceConfig:  json.RawMessage(tc.cfgJSON),
				Now:           now,
			}); !errors.Is(vErr, adapter.ErrInvalidSignature) {
				t.Fatalf("VerifySignature(duplicate header %s) = %v, want ErrInvalidSignature", tc.name, vErr)
			}
		})
	}

	// Custom replay_window_seconds (60s) overrides broader caller window (5m) and prevents replay-window oracle.
	tightCfg := json.RawMessage(`{"replay_window_seconds":60}`)
	cfgTight, err := customhmac.ParseAndValidateConfig(tightCfg)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig(tight) error = %v", err)
	}
	ts90sAgo := strconv.FormatInt(now.Add(-90*time.Second).Unix(), 10)
	validOldSig, err := customhmac.ComputeSignature(cfgTight, primary, ts90sAgo, rawBody)
	if err != nil {
		t.Fatalf("ComputeSignature(validOldSig) error = %v", err)
	}
	hExpired := http.Header{
		customhmac.DefaultSignatureHeader: []string{validOldSig},
		customhmac.DefaultTimestampHeader: []string{ts90sAgo},
	}
	if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       hExpired,
		RawBody:       rawBody,
		PrimarySecret: primary,
		ReplayWindow:  5 * time.Minute,
		SourceConfig:  tightCfg,
		Now:           now,
	}); !errors.Is(vErr, adapter.ErrTimestampExpired) {
		t.Fatalf("VerifySignature(tight replay window expired) = %v, want ErrTimestampExpired", vErr)
	}

	// Forged signature with expired timestamp returns ErrInvalidSignature (never leaks replay window).
	forgedOldSig, err := customhmac.ComputeSignature(cfgTight, []byte("wrong_key"), ts90sAgo, rawBody)
	if err != nil {
		t.Fatalf("ComputeSignature(forgedOldSig) error = %v", err)
	}
	hForgedExpired := http.Header{
		customhmac.DefaultSignatureHeader: []string{forgedOldSig},
		customhmac.DefaultTimestampHeader: []string{ts90sAgo},
	}
	if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       hForgedExpired,
		RawBody:       rawBody,
		PrimarySecret: primary,
		ReplayWindow:  5 * time.Minute,
		SourceConfig:  tightCfg,
		Now:           now,
	}); !errors.Is(vErr, adapter.ErrInvalidSignature) {
		t.Fatalf("VerifySignature(forged expired) = %v, want ErrInvalidSignature", vErr)
	}

	// Explicit signature_prefix: "" rejects prefixed sha256=... headers; embedded \n in base64 rejected.
	rawOnlyCfg := json.RawMessage(`{"signature_encoding":"base64","signature_prefix":"","timestamp_header":""}`)
	cfgRawOnly, err := customhmac.ParseAndValidateConfig(rawOnlyCfg)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig(rawOnly) error = %v", err)
	}
	b64Sig, err := customhmac.ComputeSignature(cfgRawOnly, primary, "", rawBody)
	if err != nil {
		t.Fatalf("ComputeSignature(b64Sig) error = %v", err)
	}
	for _, badSig := range []string{"sha256=" + b64Sig, b64Sig[:10] + "\n" + b64Sig[10:]} {
		if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
			Headers:       http.Header{customhmac.DefaultSignatureHeader: []string{badSig}},
			RawBody:       rawBody,
			PrimarySecret: primary,
			SourceConfig:  rawOnlyCfg,
			Now:           now,
		}); !errors.Is(vErr, adapter.ErrInvalidSignature) {
			t.Fatalf("VerifySignature(bad base64/prefix %q) = %v, want ErrInvalidSignature", badSig, vErr)
		}
	}
}

func TestDeclarativeNormalizationScenarios(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)
	a := customhmac.New()
	now := time.Unix(1735689600, 0).UTC()

	// Scenario A: Long-tail BaaS ACH/Wire provider with nested JSONPath, array index, dotted key,
	// value translation maps, RFC3339 occurred_at, and synthetic PII that MUST NOT leak to canonical Data.
	baasCfg := json.RawMessage(`{
		"signature_header": "X-AcmeBank-Sig",
		"signature_algorithm": "sha512",
		"signature_encoding": "base64",
		"timestamp_header": "X-AcmeBank-Ts",
		"mapping": {
			"external_event_id": "$.envelope.event_id",
			"event_type": "$.envelope.event_name",
			"external_object_id": "$.payload.movements[0].movement_id",
			"occurred_at": "$.envelope.emitted_at",
			"amount_minor": "$.payload.movements[0]['amount.minor']",
			"currency": "$.payload.movements[0].currency_code",
			"direction": "$.payload.movements[0].flow",
			"status": "$.payload.movements[0].lifecycle_state",
			"entry_type": "$.payload.movements[0].rail",
			"event_type_map": {
				"ACH_CREDIT_SETTLED": "treasury.credit.received",
				"ACCOUNT_KYC_UPDATED": "account.updated"
			},
			"direction_map": {
				"INBOUND": "credit",
				"OUTBOUND": "debit"
			},
			"status_map": {
				"POSTED": "settled",
				"RETURNED": "reversed"
			},
			"entry_type_map": {
				"ACH": "transfer",
				"WIRE": "transfer"
			},
			"non_financial_event_types": ["ACCOUNT_KYC_UPDATED"]
		}
	}`)

	baasBody := []byte(`{
		"envelope": {
			"event_id": "evt_syn_baas_001",
			"event_name": "ACH_CREDIT_SETTLED",
			"emitted_at": "2025-01-01T00:05:00Z"
		},
		"payload": {
			"customer": {
				"full_name": "Synthetic Alice Example",
				"email": "alice@example.invalid",
				"ssn_last4": "0000"
			},
			"movements": [
				{
					"movement_id": "mov_syn_ach_9001",
					"amount.minor": 1250000,
					"currency_code": "usd",
					"flow": "INBOUND",
					"lifecycle_state": "POSTED",
					"rail": "ACH"
				}
			]
		}
	}`)

	// Verify ExtractEventMetadata & ClassifyEvent parity between ingest and customhmac adapter.
	ingestMeta, err := ingest.ExtractEventMetadata(ingest.ProviderCustomHMAC, nil, baasBody, baasCfg)
	if err != nil {
		t.Fatalf("ingest.ExtractEventMetadata(baas) error = %v", err)
	}
	if ingestMeta.ExternalEventID != "evt_syn_baas_001" || ingestMeta.ProviderEventType != "ACH_CREDIT_SETTLED" {
		t.Fatalf("unexpected ingestMeta: %+v", ingestMeta)
	}
	adapterID, err := a.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: baasBody, SourceConfig: baasCfg})
	if err != nil || adapterID != ingestMeta.ExternalEventID {
		t.Fatalf("ExtractEventID = (%q, %v), want %q", adapterID, err, ingestMeta.ExternalEventID)
	}
	cls, err := a.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: baasBody, SourceConfig: baasCfg})
	if err != nil || cls.CanonicalType != domain.EventTreasuryCreditReceived || !cls.Financial {
		t.Fatalf("ClassifyEvent(baas) = (%+v, %v)", cls, err)
	}

	res, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvLive,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		RawBody:           baasBody,
		SourceConfig:      baasCfg,
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidate(baas) error = %v", err)
	}
	if res.Event.ExternalEventID != "evt_syn_baas_001" ||
		res.Event.EventType != domain.EventTreasuryCreditReceived ||
		res.Event.ExternalObjectID != "mov_syn_ach_9001" ||
		!res.Event.OccurredAt.Equal(time.Date(2025, 1, 1, 0, 5, 0, 0, time.UTC)) {
		t.Fatalf("unexpected canonical event: %+v", res.Event)
	}
	if len(res.LedgerEntries) != 1 {
		t.Fatalf("len(LedgerEntries) = %d, want 1", len(res.LedgerEntries))
	}
	le := res.LedgerEntries[0]
	if le.AmountMinor != 1250000 || le.Currency != domain.Currency("USD") ||
		le.Direction != domain.DirectionCredit || le.Status != domain.StatusSettled ||
		le.EntryType != domain.EntryTransfer || le.ExternalObjectID != "mov_syn_ach_9001" {
		t.Fatalf("unexpected ledger entry: %+v", le)
	}
	// Verify zero raw customer PII leaked into canonical Data or Metadata.
	serialized := string(res.Event.Data) + string(res.Event.Metadata)
	for _, pii := range []string{"Synthetic Alice Example", "alice@example.invalid", "ssn_last4"} {
		if strings.Contains(serialized, pii) {
			t.Fatalf("PII token %q leaked into canonical event output: %s", pii, serialized)
		}
	}

	// Scenario B: Non-financial event on the same financial source produces 0 ledger entries without requiring amount_minor.
	kycBody := []byte(`{"envelope":{"event_id":"evt_syn_kyc_002","event_name":"ACCOUNT_KYC_UPDATED"},"payload":{"account_id":"acct_syn_1"}}`)
	kycCls, err := a.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: kycBody, SourceConfig: baasCfg})
	if err != nil || kycCls.CanonicalType != domain.EventAccountUpdated || kycCls.Financial {
		t.Fatalf("ClassifyEvent(kyc) = (%+v, %v)", kycCls, err)
	}
	kycRes, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		RawBody:           kycBody,
		SourceConfig:      baasCfg,
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidate(kyc) error = %v", err)
	}
	if kycRes.Event.EventType != domain.EventAccountUpdated || len(kycRes.LedgerEntries) != 0 {
		t.Fatalf("unexpected kyc result: %+v", kycRes)
	}

	// Scenario C: Internal service using defaults (USD/debit/settled), integer string amount, Unix ms occurred_at,
	// large integer event ID (> 2^53), and ignored raw field containing \u0000.
	internalCfg := json.RawMessage(`{
		"timestamp_header": "",
		"mapping": {
			"external_event_id": "$.seq_id",
			"event_type": "$.kind",
			"external_object_id": "$.payout_id",
			"occurred_at": "$.ts_ms",
			"amount_minor": "$.amount_str",
			"default_currency": "USD",
			"default_direction": "debit",
			"default_status": "settled"
		}
	}`)
	internalBody := []byte(`{"seq_id":9007199254740993,"kind":"payout.paid","payout_id":"po_syn_77","ts_ms":1735689900123,"amount_str":"429900","ignored_note":"ok\u0000ignored"}`)
	intRes, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		RawBody:           internalBody,
		SourceConfig:      internalCfg,
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidate(internal) error = %v", err)
	}
	if intRes.Event.ExternalEventID != "9007199254740993" ||
		intRes.Event.EventType != domain.EventPayoutPaid ||
		!intRes.Event.OccurredAt.Equal(time.UnixMilli(1735689900123).UTC()) ||
		len(intRes.LedgerEntries) != 1 ||
		intRes.LedgerEntries[0].AmountMinor != 429900 ||
		intRes.LedgerEntries[0].EntryType != domain.EntryPayout {
		t.Fatalf("unexpected internal result: %+v", intRes)
	}

	// Scenario D: Envelope-only source with `{}` config produces EventUnclassified with 0 ledger entries.
	envRes, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		RawBody:           []byte(`{"id":"evt_env_1","type":"PING"}`),
		SourceConfig:      json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidate(envelope-only) error = %v", err)
	}
	if envRes.Event.EventType != domain.EventUnclassified || len(envRes.LedgerEntries) != 0 {
		t.Fatalf("unexpected envelope-only result: %+v", envRes)
	}
}

func TestUnparseablePayloadsReturnErrUnparseable(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)
	now := time.Unix(1735689600, 0).UTC()
	cfg := json.RawMessage(`{
		"mapping": {
			"external_event_id": "$.event_id",
			"event_type": "$.event_type",
			"external_object_id": "$.tx_id",
			"occurred_at": "$.ts",
			"amount_minor": "$.amount_minor",
			"currency": "$.currency",
			"direction": "$.direction",
			"status": "$.status",
			"entry_type": "$.entry_type"
		}
	}`)

	badBodies := []struct {
		name string
		body string
	}{
		{"floating point amount", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":19.99,"currency":"USD","direction":"credit","status":"settled"}`},
		{"floating string amount", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":"19.99","currency":"USD","direction":"credit","status":"settled"}`},
		{"scientific notation amount", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":1e4,"currency":"USD","direction":"credit","status":"settled"}`},
		{"negative amount", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":-500,"currency":"USD","direction":"credit","status":"settled"}`},
		{"overflow int64 amount", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":99999999999999999999,"currency":"USD","direction":"credit","status":"settled"}`},
		{"boolean amount", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":true,"currency":"USD","direction":"credit","status":"settled"}`},
		{"missing amount_minor", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","currency":"USD","direction":"credit","status":"settled"}`},
		{"invalid currency", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":100,"currency":"ZZZ","direction":"credit","status":"settled"}`},
		{"unmapped direction", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":100,"currency":"USD","direction":"sideways","status":"settled"}`},
		{"unmapped status", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":100,"currency":"USD","direction":"credit","status":"limbo"}`},
		{"unmapped entry_type", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","amount_minor":100,"currency":"USD","direction":"credit","status":"settled","entry_type":"bogus"}`},
		{"missing external_object_id", `{"event_id":"e1","event_type":"payment.succeeded","amount_minor":100,"currency":"USD","direction":"credit","status":"settled"}`},
		{"invalid occurred_at", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"t1","ts":"not-a-timestamp","amount_minor":100,"currency":"USD","direction":"credit","status":"settled"}`},
		{"NUL in mapped tx_id", `{"event_id":"e1","event_type":"payment.succeeded","tx_id":"bad\u0000id","amount_minor":100,"currency":"USD","direction":"credit","status":"settled"}`},
		{"non-object JSON", `[]`},
		{"trailing garbage", `{"event_id":"e1"} trailing`},
	}

	for _, tc := range badBodies {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
				TenantID:          uuid.Must(uuid.NewV7()),
				Environment:       db.EnvSandbox,
				SourceID:          uuid.Must(uuid.NewV7()),
				RawEventID:        uuid.Must(uuid.NewV7()),
				RawEventCreatedAt: now,
				RawBody:           []byte(tc.body),
				SourceConfig:      cfg,
			})
			if !errors.Is(err, adapter.ErrUnparseablePayload) {
				t.Fatalf("%s: NormalizeAndValidate() = %v, want ErrUnparseablePayload", tc.name, err)
			}
		})
	}
}

func TestSecurityAndBoundaryRegressions(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)
	a := customhmac.New()
	now := time.Unix(1735689600, 0).UTC()
	secret := []byte("synthetic_regression_secret")

	// H1: Unsigned X-Webhook-Event-Id / X-Webhook-Event-Type headers must NOT override
	// HMAC-signed mapping.external_event_id / mapping.event_type (prevents dedup bypass & event-type spoofing).
	signedMapCfg := json.RawMessage(`{
		"timestamp_header": "",
		"mapping": {
			"external_event_id": "$.meta.event_id",
			"event_type": "$.meta.kind",
			"external_object_id": "$.tx.id",
			"amount_minor": "$.tx.amount",
			"default_currency": "USD",
			"default_direction": "credit",
			"default_status": "settled",
			"event_type_map": {"PAY_OK": "payment.succeeded", "KYC_NOTE": "account.updated"},
			"non_financial_event_types": ["KYC_NOTE"]
		}
	}`)
	signedBody := []byte(`{"meta":{"event_id":"evt_signed_1","kind":"PAY_OK"},"tx":{"id":"tx_signed_1","amount":5000}}`)
	spoofHdrs := http.Header{
		customhmac.DefaultEventIDHeader:   []string{"evt_spoofed_bypass"},
		customhmac.DefaultEventTypeHeader: []string{"KYC_NOTE"},
	}

	meta, err := ingest.ExtractEventMetadata(ingest.ProviderCustomHMAC, spoofHdrs, signedBody, signedMapCfg)
	if err != nil {
		t.Fatalf("ExtractEventMetadata(H1 spoofed headers) error = %v", err)
	}
	if meta.ExternalEventID != "evt_signed_1" || meta.ProviderEventType != "PAY_OK" {
		t.Fatalf("H1 regression: unsigned headers overrode signed body: %+v", meta)
	}
	clsH1, err := a.ClassifyEvent(t.Context(), adapter.ClassifyInput{
		Headers:      spoofHdrs,
		RawBody:      signedBody,
		SourceConfig: signedMapCfg,
	})
	if err != nil || clsH1.ProviderEventType != "PAY_OK" || clsH1.CanonicalType != domain.EventPaymentSucceeded || !clsH1.Financial {
		t.Fatalf("ClassifyEvent(H1 spoofed header) = (%+v, %v)", clsH1, err)
	}
	// Mismatched input.ExternalEventID or input.ProviderEventType against signed body fails closed in Normalize.
	if _, mErr := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_spoofed_bypass",
		RawBody:           signedBody,
		SourceConfig:      signedMapCfg,
	}); !errors.Is(mErr, adapter.ErrUnparseablePayload) {
		t.Fatalf("Normalize(mismatched ExternalEventID) = %v, want ErrUnparseablePayload", mErr)
	}
	if _, mErr := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_signed_1",
		ProviderEventType: "KYC_NOTE",
		RawBody:           signedBody,
		SourceConfig:      signedMapCfg,
	}); !errors.Is(mErr, adapter.ErrUnparseablePayload) {
		t.Fatalf("Normalize(mismatched ProviderEventType) = %v, want ErrUnparseablePayload", mErr)
	}
	// Dual explicit header + JSONPath config fails fast at ValidateConfig time.
	for _, dualCfg := range []string{
		`{"event_id_header":"X-Partner-Id","mapping":{"external_event_id":"$.id"}}`,
		`{"event_type_header":"X-Partner-Type","mapping":{"event_type":"$.type"}}`,
	} {
		if vErr := reg.ValidateSource(adapter.ProviderCustomHMAC, json.RawMessage(dualCfg)); !errors.Is(vErr, adapter.ErrInvalidSourceConfig) {
			t.Fatalf("ValidateSource(%s) = %v, want ErrInvalidSourceConfig", dualCfg, vErr)
		}
	}

	// M1: occurred_at bounds (zero time, microseconds, nanoseconds, MaxInt64, 0, -1, gap rejected; valid s/ms & null fallback accepted).
	tsCfg := json.RawMessage(`{"mapping":{"external_event_id":"$.id","event_type":"$.type","external_object_id":"$.tx","occurred_at":"$.ts","amount_minor":"$.amt","default_currency":"USD","default_direction":"credit","default_status":"settled"}}`)
	for _, badTS := range []string{
		`"0001-01-01T00:00:00Z"`,
		`"1969-12-31T23:59:59Z"`,
		`0`,
		`-1`,
		`1735689600000000`,
		`1735689600000000000`,
		strconv.FormatInt(math.MaxInt64, 10),
		`500000000000`, // gap between maxUnixSeconds (~2.53e11) and minUnixMillis (1e12)
	} {
		body := []byte(fmt.Sprintf(`{"id":"e_ts","type":"payment.succeeded","tx":"tx_1","ts":%s,"amt":100}`, badTS))
		if _, tsErr := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
			TenantID:          uuid.Must(uuid.NewV7()),
			Environment:       db.EnvSandbox,
			SourceID:          uuid.Must(uuid.NewV7()),
			RawEventID:        uuid.Must(uuid.NewV7()),
			RawEventCreatedAt: now,
			RawBody:           body,
			SourceConfig:      tsCfg,
		}); !errors.Is(tsErr, adapter.ErrUnparseablePayload) {
			t.Fatalf("Normalize(bad occurred_at %s) = %v, want ErrUnparseablePayload", badTS, tsErr)
		}
	}
	// Null occurred_at falls back to RawEventCreatedAt; valid Unix seconds and Unix ms boundary succeed.
	for _, goodTS := range []struct {
		raw  string
		want time.Time
	}{
		{`null`, now},
		{`1735689600`, time.Unix(1735689600, 0).UTC()},
		{`1000000000000`, time.UnixMilli(1000000000000).UTC()},
	} {
		body := []byte(fmt.Sprintf(`{"id":"e_ts_ok","type":"payment.succeeded","tx":"tx_1","ts":%s,"amt":100}`, goodTS.raw))
		res, okErr := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
			TenantID:          uuid.Must(uuid.NewV7()),
			Environment:       db.EnvSandbox,
			SourceID:          uuid.Must(uuid.NewV7()),
			RawEventID:        uuid.Must(uuid.NewV7()),
			RawEventCreatedAt: now,
			RawBody:           body,
			SourceConfig:      tsCfg,
		})
		if okErr != nil || !res.Event.OccurredAt.Equal(goodTS.want) {
			t.Fatalf("Normalize(good occurred_at %s) = (%v, %v), want %v", goodTS.raw, res.Event.OccurredAt, okErr, goodTS.want)
		}
	}

	// M2: provider_event_type > 256 bytes with a space at byte 256 must NOT leave trailing whitespace.
	spaceAt256 := strings.Repeat("a", 255) + " trailing"
	metaM2, err := ingest.ExtractEventMetadata(ingest.ProviderCustomHMAC, nil, []byte(`{"id":"evt_m2","type":"`+spaceAt256+`"}`), nil)
	if err != nil {
		t.Fatalf("ExtractEventMetadata(M2) error = %v", err)
	}
	if strings.TrimSpace(metaM2.ProviderEventType) != metaM2.ProviderEventType || len(metaM2.ProviderEventType) != 255 {
		t.Fatalf("M2 truncated type has trailing space or bad len: %q (len=%d)", metaM2.ProviderEventType, len(metaM2.ProviderEventType))
	}
	if _, normErr := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   metaM2.ExternalEventID,
		ProviderEventType: metaM2.ProviderEventType,
		RawBody:           []byte(`{"id":"evt_m2","type":"` + spaceAt256 + `"}`),
		SourceConfig:      json.RawMessage(`{}`),
	}); normErr != nil {
		t.Fatalf("NormalizeAndValidate(M2 truncated type) error = %v", normErr)
	}

	// M3: Non-canonical base64 trailing padding bits must be rejected (strict base64).
	b64CfgRaw := json.RawMessage(`{"signature_encoding":"base64","signature_prefix":"","timestamp_header":""}`)
	b64Cfg, err := customhmac.ParseAndValidateConfig(b64CfgRaw)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig(b64) error = %v", err)
	}
	validB64, err := customhmac.ComputeSignature(b64Cfg, secret, "", signedBody)
	if err != nil {
		t.Fatalf("ComputeSignature(b64) error = %v", err)
	}
	// Flip the lowest bit of the 43rd char (index 42, before '=') to create a non-canonical padding-bit variant.
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	ch42 := validB64[42]
	idx42 := strings.IndexByte(alphabet, ch42)
	malleableB64 := validB64[:42] + string(alphabet[idx42^1]) + validB64[43:]
	if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       http.Header{customhmac.DefaultSignatureHeader: []string{malleableB64}},
		RawBody:       signedBody,
		PrimarySecret: secret,
		SourceConfig:  b64CfgRaw,
		Now:           now,
	}); !errors.Is(vErr, adapter.ErrInvalidSignature) {
		t.Fatalf("VerifySignature(non-canonical base64 padding bits) = %v, want ErrInvalidSignature", vErr)
	}

	// M4: signature_header collisions with ScrubHeaders allowlist or metadata/timestamp headers fail fast.
	for _, collideCfg := range []string{
		`{"signature_header":"User-Agent"}`,
		`{"signature_header":"content-type"}`,
		`{"signature_header":"X-Webhook-Timestamp","timestamp_header":""}`,
		`{"signature_header":"X-Partner-Shared","timestamp_header":"x-partner-shared"}`,
		`{"signature_header":"X-Same","event_id_header":"X-Same"}`,
		`{"signature_header":"X-Same","event_type_header":"X-Same"}`,
	} {
		if vErr := reg.ValidateSource(adapter.ProviderCustomHMAC, json.RawMessage(collideCfg)); !errors.Is(vErr, adapter.ErrInvalidSourceConfig) {
			t.Fatalf("ValidateSource(collision %s) = %v, want ErrInvalidSourceConfig", collideCfg, vErr)
		}
	}

	// M5: ingest.VerifySignature wraps corrupt custom_hmac SourceConfig in adapter.ErrInvalidSourceConfig.
	if vErr := ingest.VerifySignature(ingest.ProviderCustomHMAC, http.Header{}, signedBody, secret, nil, 5*time.Minute, []byte(`{"unknown":true}`), now); !errors.Is(vErr, adapter.ErrInvalidSourceConfig) {
		t.Fatalf("ingest.VerifySignature(bad config) = %v, want ErrInvalidSourceConfig", vErr)
	}

	// M6: ClassifyEvent rejects control chars / NUL in header-sourced ProviderEventType.
	if _, cErr := a.ClassifyEvent(t.Context(), adapter.ClassifyInput{
		Headers: http.Header{customhmac.DefaultEventTypeHeader: []string{"bad\x00type"}},
	}); !errors.Is(cErr, adapter.ErrInvalidPayload) {
		t.Fatalf("ClassifyEvent(control char header) = %v, want ErrInvalidPayload", cErr)
	}

	// L1 & L2: Explicit JSON null config fields, explicit empty mapping paths, and root array index $[0] fail fast.
	for _, badCfg := range []string{
		`{"timestamp_header":null}`,
		`{"mapping":null}`,
		`{"replay_window_seconds":null}`,
		`{"replay_window_seconds":60.5}`,
		`{"mapping":{"external_event_id":""}}`,
		`{"mapping":{"external_event_id":"$[0]"}}`,
	} {
		if vErr := reg.ValidateSource(adapter.ProviderCustomHMAC, json.RawMessage(badCfg)); !errors.Is(vErr, adapter.ErrInvalidSourceConfig) {
			t.Fatalf("ValidateSource(%s) = %v, want ErrInvalidSourceConfig", badCfg, vErr)
		}
	}

	// Signature edge cases: duplicate timestamp_header, positive clock skew, MaxInt64 timestamp, uppercase hex, case-sensitive prefix.
	defaultCfg, err := customhmac.ParseAndValidateConfig(nil)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig(nil) error = %v", err)
	}
	tsNow := strconv.FormatInt(now.Unix(), 10)
	sigNow, err := customhmac.ComputeSignature(defaultCfg, secret, tsNow, signedBody)
	if err != nil {
		t.Fatalf("ComputeSignature(sigNow) error = %v", err)
	}
	if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers: http.Header{
			customhmac.DefaultSignatureHeader: []string{strings.ToUpper(strings.TrimPrefix(sigNow, "sha256="))},
			customhmac.DefaultTimestampHeader: []string{tsNow},
		},
		RawBody:       signedBody,
		PrimarySecret: secret,
		ReplayWindow:  5 * time.Minute,
		Now:           now,
	}); vErr != nil {
		t.Fatalf("VerifySignature(uppercase hex) error = %v", vErr)
	}
	if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers: http.Header{
			customhmac.DefaultSignatureHeader: []string{sigNow},
			customhmac.DefaultTimestampHeader: []string{tsNow, tsNow},
		},
		RawBody:       signedBody,
		PrimarySecret: secret,
		ReplayWindow:  5 * time.Minute,
		Now:           now,
	}); !errors.Is(vErr, adapter.ErrInvalidSignature) {
		t.Fatalf("VerifySignature(duplicate timestamp header) = %v, want ErrInvalidSignature", vErr)
	}
	for _, futureTS := range []string{strconv.FormatInt(now.Add(10*time.Minute).Unix(), 10), strconv.FormatInt(math.MaxInt64, 10)} {
		sigFut, fErr := customhmac.ComputeSignature(defaultCfg, secret, futureTS, signedBody)
		if fErr != nil {
			t.Fatalf("ComputeSignature(future %s) error = %v", futureTS, fErr)
		}
		if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
			Headers: http.Header{
				customhmac.DefaultSignatureHeader: []string{sigFut},
				customhmac.DefaultTimestampHeader: []string{futureTS},
			},
			RawBody:       signedBody,
			PrimarySecret: secret,
			ReplayWindow:  5 * time.Minute,
			Now:           now,
		}); !errors.Is(vErr, adapter.ErrTimestampExpired) {
			t.Fatalf("VerifySignature(future ts %s) = %v, want ErrTimestampExpired", futureTS, vErr)
		}
	}
	prefCfgRaw := json.RawMessage(`{"signature_prefix":"v1=","timestamp_header":""}`)
	prefCfg, err := customhmac.ParseAndValidateConfig(prefCfgRaw)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig(pref) error = %v", err)
	}
	v1Sig, err := customhmac.ComputeSignature(prefCfg, secret, "", signedBody)
	if err != nil {
		t.Fatalf("ComputeSignature(v1) error = %v", err)
	}
	if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       http.Header{customhmac.DefaultSignatureHeader: []string{"V1=" + strings.TrimPrefix(v1Sig, "v1=")}},
		RawBody:       signedBody,
		PrimarySecret: secret,
		SourceConfig:  prefCfgRaw,
		Now:           now,
	}); !errors.Is(vErr, adapter.ErrInvalidSignature) {
		t.Fatalf("VerifySignature(wrong prefix case V1=) = %v, want ErrInvalidSignature", vErr)
	}

	// JSONPath exact boundary tests: depth=16, index=1024, length=256, Unicode bracket key, double-quoted escapes.
	depth16 := "$" + strings.Repeat(".a", customhmac.MaxJSONPathDepth)
	len256 := "$." + strings.Repeat("x", customhmac.MaxJSONPathLength-2)
	for _, expr := range []string{
		depth16,
		len256,
		"$.items[1024]",
		"$['montant_€']",
		`$["a\"b\\c"]`,
	} {
		if _, pErr := customhmac.ParseJSONPath(expr); pErr != nil {
			t.Fatalf("ParseJSONPath(valid boundary %q) error = %v", expr, pErr)
		}
	}
	// Map size bounds (>256 entries in event_type_map, >128 in non_financial_event_types) fail fast.
	overMap := make(map[string]string, 257)
	for i := range 257 {
		overMap[fmt.Sprintf("EV_%d", i)] = "payment.succeeded"
	}
	overMapJSON, err := json.Marshal(map[string]any{"mapping": map[string]any{"event_type_map": overMap}})
	if err != nil {
		t.Fatalf("json.Marshal(overMap) error = %v", err)
	}
	if vErr := reg.ValidateSource(adapter.ProviderCustomHMAC, overMapJSON); !errors.Is(vErr, adapter.ErrInvalidSourceConfig) {
		t.Fatalf("ValidateSource(event_type_map > 256) = %v, want ErrInvalidSourceConfig", vErr)
	}
	overNF := make([]string, 129)
	for i := range 129 {
		overNF[i] = fmt.Sprintf("NF_%d", i)
	}
	overNFJSON, err := json.Marshal(map[string]any{"mapping": map[string]any{"non_financial_event_types": overNF}})
	if err != nil {
		t.Fatalf("json.Marshal(overNF) error = %v", err)
	}
	if vErr := reg.ValidateSource(adapter.ProviderCustomHMAC, overNFJSON); !errors.Is(vErr, adapter.ErrInvalidSourceConfig) {
		t.Fatalf("ValidateSource(non_financial_event_types > 128) = %v, want ErrInvalidSourceConfig", vErr)
	}

	// Amount boundaries (0, "0", MaxInt64 pass; "-0", "+100", "0100" fail), entry_type_map by providerType,
	// non_financial_event_types by canonical type, and payment.failed -> EntryAuthorization inference (L5).
	amtCfg := json.RawMessage(`{
		"mapping": {
			"external_event_id": "$.id",
			"event_type": "$.kind",
			"external_object_id": "$.tx",
			"amount_minor": "$.amt",
			"default_currency": "USD",
			"default_direction": "credit",
			"default_status": "failed",
			"entry_type_map": {"SPECIAL_FEE": "fee"},
			"non_financial_event_types": ["account.updated"]
		}
	}`)
	for _, validAmt := range []string{`0`, `"0"`, strconv.FormatInt(math.MaxInt64, 10)} {
		res, aErr := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
			TenantID:          uuid.Must(uuid.NewV7()),
			Environment:       db.EnvSandbox,
			SourceID:          uuid.Must(uuid.NewV7()),
			RawEventID:        uuid.Must(uuid.NewV7()),
			RawEventCreatedAt: now,
			RawBody:           []byte(fmt.Sprintf(`{"id":"e_amt","kind":"payment.failed","tx":"tx_1","amt":%s}`, validAmt)),
			SourceConfig:      amtCfg,
		})
		if aErr != nil || len(res.LedgerEntries) != 1 || res.LedgerEntries[0].EntryType != domain.EntryAuthorization {
			t.Fatalf("Normalize(valid amt %s, payment.failed) = (%+v, %v)", validAmt, res, aErr)
		}
	}
	for _, badAmt := range []string{`"-0"`, `"+100"`, `"0100"`} {
		if _, aErr := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
			TenantID:          uuid.Must(uuid.NewV7()),
			Environment:       db.EnvSandbox,
			SourceID:          uuid.Must(uuid.NewV7()),
			RawEventID:        uuid.Must(uuid.NewV7()),
			RawEventCreatedAt: now,
			RawBody:           []byte(fmt.Sprintf(`{"id":"e_amt_bad","kind":"payment.failed","tx":"tx_1","amt":%s}`, badAmt)),
			SourceConfig:      amtCfg,
		}); !errors.Is(aErr, adapter.ErrUnparseablePayload) {
			t.Fatalf("Normalize(bad amt %s) = %v, want ErrUnparseablePayload", badAmt, aErr)
		}
	}
	// entry_type_map keyed by providerType (without mapping.entry_type JSONPath).
	feeRes, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		RawBody:           []byte(`{"id":"e_fee","kind":"SPECIAL_FEE","tx":"tx_fee","amt":250}`),
		SourceConfig:      amtCfg,
	})
	if err != nil || len(feeRes.LedgerEntries) != 1 || feeRes.LedgerEntries[0].EntryType != domain.EntryFee {
		t.Fatalf("Normalize(entry_type_map by providerType) = (%+v, %v)", feeRes, err)
	}
	// non_financial_event_types matching canonical EventType emits 0 ledger entries.
	nfCanonRes, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		RawBody:           []byte(`{"id":"e_nf","kind":"account.updated"}`),
		SourceConfig:      amtCfg,
	})
	if err != nil || nfCanonRes.Event.EventType != domain.EventAccountUpdated || len(nfCanonRes.LedgerEntries) != 0 {
		t.Fatalf("Normalize(non_financial canonical type) = (%+v, %v)", nfCanonRes, err)
	}
}
