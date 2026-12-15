package customhmac_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/adapter"
	"github.com/edward-sf/baas.to/internal/adapter/customhmac"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/domain"
	"github.com/edward-sf/baas.to/internal/ingest"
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
