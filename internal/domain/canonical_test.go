package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/logging"
)

func TestCurrencyParsingValidationAndMinorUnits(t *testing.T) {
	t.Parallel()

	// Valid provider lowercase/padded codes normalize cleanly.
	cases := []struct {
		raw         string
		want        Currency
		minorUnits  int
		zeroDecimal bool
	}{
		{raw: "usd", want: CurrencyUSD, minorUnits: 2, zeroDecimal: false},
		{raw: " EUR ", want: CurrencyEUR, minorUnits: 2, zeroDecimal: false},
		{raw: "jpy", want: CurrencyJPY, minorUnits: 0, zeroDecimal: true},
		{raw: "KRW", want: Currency("KRW"), minorUnits: 0, zeroDecimal: true},
		{raw: "kwd", want: Currency("KWD"), minorUnits: 3, zeroDecimal: false},
		{raw: "BHD", want: Currency("BHD"), minorUnits: 3, zeroDecimal: false},
	}

	for _, tc := range cases {
		got, err := ParseCurrency(tc.raw)
		if err != nil {
			t.Fatalf("ParseCurrency(%q) error = %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParseCurrency(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("Currency(%q).Validate() error = %v", got, err)
		}
		units, ok := got.MinorUnits()
		if !ok || units != tc.minorUnits {
			t.Fatalf("Currency(%q).MinorUnits() = (%d, %v), want (%d, true)", got, units, ok, tc.minorUnits)
		}
		if got.IsZeroDecimal() != tc.zeroDecimal {
			t.Fatalf("Currency(%q).IsZeroDecimal() = %v, want %v", got, got.IsZeroDecimal(), tc.zeroDecimal)
		}
	}

	// Validate() rejects lowercase even if valid code (requires normalized uppercase).
	if err := Currency("usd").Validate(); !errors.Is(err, ErrInvalidCurrency) {
		t.Fatalf("Currency(\"usd\").Validate() = %v, want ErrInvalidCurrency", err)
	}

	// Invalid / non-ISO-4217 codes fail closed.
	for _, bad := range []string{"", "US", "USDT", "US1", "ZZZ", "XXX", "123", "€€€"} {
		if _, err := ParseCurrency(bad); !errors.Is(err, ErrInvalidCurrency) {
			t.Fatalf("ParseCurrency(%q) = %v, want ErrInvalidCurrency", bad, err)
		}
	}

	// JSON unmarshaling normalizes valid strings and rejects null, numbers, and invalid codes.
	var c Currency
	if err := json.Unmarshal([]byte(`"gbp"`), &c); err != nil || c != CurrencyGBP {
		t.Fatalf("json.Unmarshal(\"gbp\") = (%q, %v), want (GBP, nil)", c, err)
	}
	if err := json.Unmarshal([]byte(`null`), &c); !errors.Is(err, ErrInvalidCurrency) {
		t.Fatalf("json.Unmarshal(null) = %v, want ErrInvalidCurrency", err)
	}
	if err := json.Unmarshal([]byte(`840`), &c); !errors.Is(err, ErrInvalidCurrency) {
		t.Fatalf("json.Unmarshal(840) = %v, want ErrInvalidCurrency", err)
	}
}

func TestMoneyArithmeticParsingAndFormatting(t *testing.T) {
	t.Parallel()

	m1, err := NewMoney(1999, CurrencyUSD)
	if err != nil {
		t.Fatalf("NewMoney() error = %v", err)
	}
	m2, err := NewMoney(501, CurrencyUSD)
	if err != nil {
		t.Fatalf("NewMoney() error = %v", err)
	}

	sum, err := m1.CheckedAdd(m2)
	if err != nil || sum.AmountMinor != 2500 || sum.Currency != CurrencyUSD {
		t.Fatalf("CheckedAdd() = (%+v, %v), want 2500 USD", sum, err)
	}

	diff, err := m1.CheckedSub(m2)
	if err != nil || diff.AmountMinor != 1498 || diff.Currency != CurrencyUSD {
		t.Fatalf("CheckedSub() = (%+v, %v), want 1498 USD", diff, err)
	}

	// Currency mismatch fails closed.
	eur, err := NewMoney(100, CurrencyEUR)
	if err != nil {
		t.Fatalf("NewMoney(EUR) error = %v", err)
	}
	if _, err := m1.CheckedAdd(eur); !errors.Is(err, ErrCurrencyMismatch) {
		t.Fatalf("CheckedAdd(USD, EUR) = %v, want ErrCurrencyMismatch", err)
	}
	if _, err := m1.CheckedSub(eur); !errors.Is(err, ErrCurrencyMismatch) {
		t.Fatalf("CheckedSub(USD, EUR) = %v, want ErrCurrencyMismatch", err)
	}

	// Overflow & underflow boundary guards.
	if _, err := CheckedAddInt64(math.MaxInt64, 1); !errors.Is(err, ErrAmountOverflow) {
		t.Fatalf("CheckedAddInt64(MaxInt64, 1) = %v, want ErrAmountOverflow", err)
	}
	if _, err := CheckedAddInt64(math.MinInt64, -1); !errors.Is(err, ErrAmountOverflow) {
		t.Fatalf("CheckedAddInt64(MinInt64, -1) = %v, want ErrAmountOverflow", err)
	}
	if _, err := CheckedSubInt64(math.MinInt64, 1); !errors.Is(err, ErrAmountOverflow) {
		t.Fatalf("CheckedSubInt64(MinInt64, 1) = %v, want ErrAmountOverflow", err)
	}
	if _, err := CheckedSubInt64(math.MaxInt64, -1); !errors.Is(err, ErrAmountOverflow) {
		t.Fatalf("CheckedSubInt64(MaxInt64, -1) = %v, want ErrAmountOverflow", err)
	}
	if _, err := CheckedSubInt64(0, math.MinInt64); !errors.Is(err, ErrAmountOverflow) {
		t.Fatalf("CheckedSubInt64(0, MinInt64) = %v, want ErrAmountOverflow", err)
	}
	if got, err := CheckedSubInt64(-1, math.MinInt64); err != nil || got != math.MaxInt64 {
		t.Fatalf("CheckedSubInt64(-1, MinInt64) = (%d, %v), want (MaxInt64, nil)", got, err)
	}

	// Non-negative validation.
	neg := Money{AmountMinor: -1, Currency: CurrencyUSD}
	if err := neg.ValidateNonNegative(); !errors.Is(err, ErrInvalidAmount) {
		t.Fatalf("ValidateNonNegative(-1) = %v, want ErrInvalidAmount", err)
	}

	// Pure-integer decimal formatting (including zero-decimal, 3-decimal, and math.MinInt64).
	formatCases := []struct {
		money Money
		want  string
	}{
		{money: Money{AmountMinor: 0, Currency: CurrencyUSD}, want: "0.00 USD"},
		{money: Money{AmountMinor: 5, Currency: CurrencyUSD}, want: "0.05 USD"},
		{money: Money{AmountMinor: 1999, Currency: CurrencyUSD}, want: "19.99 USD"},
		{money: Money{AmountMinor: -1999, Currency: CurrencyUSD}, want: "-19.99 USD"},
		{money: Money{AmountMinor: 500, Currency: CurrencyJPY}, want: "500 JPY"},
		{money: Money{AmountMinor: 1234, Currency: Currency("KWD")}, want: "1.234 KWD"},
		{money: Money{AmountMinor: math.MinInt64, Currency: CurrencyUSD}, want: "-92233720368547758.08 USD"},
	}
	for _, tc := range formatCases {
		if got := tc.money.FormatDecimal(); got != tc.want {
			t.Fatalf("FormatDecimal(%+v) = %q, want %q", tc.money, got, tc.want)
		}
	}

	// Strict RFC 8259 JSON integer parsing rejects floats, scientific notation, leading +, leading zeros, -0, whitespace, and overflow.
	if v, err := ParseAmountMinorJSON(json.Number("123456")); err != nil || v != 123456 {
		t.Fatalf("ParseAmountMinorJSON(123456) = (%d, %v), want (123456, nil)", v, err)
	}
	if v, err := ParseAmountMinorJSON(json.Number("-42")); err != nil || v != -42 {
		t.Fatalf("ParseAmountMinorJSON(-42) = (%d, %v), want (-42, nil)", v, err)
	}
	if v, err := ParseAmountMinorJSON(json.Number("0")); err != nil || v != 0 {
		t.Fatalf("ParseAmountMinorJSON(0) = (%d, %v), want (0, nil)", v, err)
	}
	for _, badNum := range []json.Number{
		"", " 100 ", "+100", "007", "-0", "19.99", "100.0", "1e2", "1E+2", "not-a-num", "999999999999999999999999",
	} {
		if _, err := ParseAmountMinorJSON(badNum); !errors.Is(err, ErrInvalidAmount) {
			t.Fatalf("ParseAmountMinorJSON(%q) = %v, want ErrInvalidAmount", badNum, err)
		}
	}
}

func TestTransactionStatusMonotonicTransitions(t *testing.T) {
	t.Parallel()

	allowed := [][2]TransactionStatus{
		{"", StatusPending},
		{"", StatusSettled},
		{StatusPending, StatusPending},
		{StatusPending, StatusAuthorized},
		{StatusPending, StatusCaptured},
		{StatusPending, StatusSettled},
		{StatusPending, StatusFailed},
		{StatusPending, StatusCanceled},
		{StatusAuthorized, StatusCaptured},
		{StatusAuthorized, StatusSettled},
		{StatusAuthorized, StatusFailed},
		{StatusAuthorized, StatusCanceled},
		{StatusCaptured, StatusSettled},
		{StatusCaptured, StatusReversed},
		// Retryable PaymentIntent: failed attempt -> customer retries -> succeeds/cancels.
		{StatusFailed, StatusAuthorized},
		{StatusFailed, StatusCaptured},
		{StatusFailed, StatusSettled},
		{StatusFailed, StatusCanceled},
		{StatusSettled, StatusSettled},
		{StatusSettled, StatusReversed},
		{StatusReversed, StatusReversed},
	}
	for _, pair := range allowed {
		if !CanTransition(pair[0], pair[1]) {
			t.Fatalf("CanTransition(%q -> %q) = false, want true", pair[0], pair[1])
		}
	}

	blocked := [][2]TransactionStatus{
		{StatusAuthorized, StatusPending},
		{StatusCaptured, StatusPending},
		{StatusCaptured, StatusAuthorized},
		// Captured funds cannot fail or cancel; only settle or reverse.
		{StatusCaptured, StatusFailed},
		{StatusCaptured, StatusCanceled},
		{StatusFailed, StatusPending},
		{StatusFailed, StatusReversed},
		{StatusSettled, StatusPending},
		{StatusSettled, StatusAuthorized},
		{StatusSettled, StatusCaptured},
		{StatusSettled, StatusFailed},
		{StatusSettled, StatusCanceled},
		{StatusCanceled, StatusSettled},
		{StatusCanceled, StatusReversed},
		{StatusReversed, StatusSettled},
		{StatusReversed, StatusPending},
		{StatusPending, TransactionStatus("invalid")},
	}
	for _, pair := range blocked {
		if CanTransition(pair[0], pair[1]) {
			t.Fatalf("CanTransition(%q -> %q) = true, want false", pair[0], pair[1])
		}
	}

	if !StatusSettled.IsTerminal() || !StatusReversed.IsTerminal() || !StatusCanceled.IsTerminal() {
		t.Fatal("expected settled/canceled/reversed to be terminal")
	}
	if StatusPending.IsTerminal() || StatusAuthorized.IsTerminal() || StatusCaptured.IsTerminal() || StatusFailed.IsTerminal() {
		t.Fatal("expected pending/authorized/captured/failed to be non-terminal")
	}
	if !StatusCanceled.IsAbsorbing() || !StatusReversed.IsAbsorbing() {
		t.Fatal("expected canceled/reversed to be absorbing")
	}
	if StatusSettled.IsAbsorbing() || StatusFailed.IsAbsorbing() {
		t.Fatal("expected settled and failed to be non-absorbing")
	}
}

func TestCanonicalEventAndLedgerEntryValidationAndLogRedaction(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	rawEventID := uuid.Must(uuid.NewV7())
	canonicalID := uuid.Must(uuid.NewV7())
	entryID := uuid.Must(uuid.NewV7())

	validEvent := CanonicalEvent{
		TenantID:          tenantID,
		Environment:       db.EnvLive,
		SourceID:          sourceID,
		RawEventID:        rawEventID,
		RawEventCreatedAt: now,
		Provider:          "stripe",
		ProviderEventType: "payment_intent.succeeded",
		ExternalEventID:   "evt_synthetic_001",
		EventType:         EventPaymentSucceeded,
		ExternalObjectID:  "pi_synthetic_001",
		OccurredAt:        now,
		Data:              json.RawMessage(`{"amount_minor":1999,"currency":"USD","customer_email":"synthetic_pii@example.test"}`),
		Metadata:          json.RawMessage(`{"note":"synthetic_secret_meta"}`),
	}
	if err := validEvent.ValidateNormalized(); err != nil {
		t.Fatalf("validEvent.ValidateNormalized() error = %v", err)
	}
	if err := validEvent.Validate(); !errors.Is(err, ErrInvalidCanonicalEvent) {
		t.Fatalf("validEvent without ID Validate() = %v, want ErrInvalidCanonicalEvent", err)
	}
	validEvent.ID = canonicalID
	if err := validEvent.Validate(); err != nil {
		t.Fatalf("validEvent.Validate() error = %v", err)
	}

	// Literal escaped backslash + u0000 (`\\u0000`) is valid JSONB text, whereas actual `\u0000` is rejected.
	escapedBackslash := validEvent
	escapedBackslash.Data = json.RawMessage(`{"literal":"\\u0000"}`)
	if err := escapedBackslash.ValidateNormalized(); err != nil {
		t.Fatalf("escaped backslash \\\\u0000 should be valid JSONB, got %v", err)
	}

	// Invalid CanonicalEvent cases.
	badEventCases := []struct {
		name    string
		mutate  func(*CanonicalEvent)
		wantErr error
	}{
		{name: "single segment event type", mutate: func(e *CanonicalEvent) { e.EventType = "SingleSegment" }, wantErr: ErrInvalidEventType},
		{name: "non-object data", mutate: func(e *CanonicalEvent) { e.Data = json.RawMessage(`[1,2,3]`) }, wantErr: ErrInvalidCanonicalEvent},
		{name: "null data", mutate: func(e *CanonicalEvent) { e.Data = json.RawMessage(`null`) }, wantErr: ErrInvalidCanonicalEvent},
		{name: "trailing JSON in data", mutate: func(e *CanonicalEvent) { e.Data = json.RawMessage(`{}{}`) }, wantErr: ErrInvalidCanonicalEvent},
		{name: "invalid UTF-8 in data", mutate: func(e *CanonicalEvent) { e.Data = json.RawMessage("{\"k\":\"\xff\"}") }, wantErr: ErrInvalidCanonicalEvent},
		{name: "unicode NUL in data", mutate: func(e *CanonicalEvent) { e.Data = json.RawMessage(`{"k":"bad\u0000nul"}`) }, wantErr: ErrInvalidCanonicalEvent},
		{name: "control char external_event_id", mutate: func(e *CanonicalEvent) { e.ExternalEventID = "bad\nctrl" }, wantErr: ErrInvalidCanonicalEvent},
		{name: "whitespace-only external_event_id", mutate: func(e *CanonicalEvent) { e.ExternalEventID = "   " }, wantErr: ErrInvalidCanonicalEvent},
		{name: "padded external_object_id", mutate: func(e *CanonicalEvent) { e.ExternalObjectID = " pi_123 " }, wantErr: ErrInvalidCanonicalEvent},
		{name: "control char provider_event_type", mutate: func(e *CanonicalEvent) { e.ProviderEventType = "bad\r\ntype" }, wantErr: ErrInvalidCanonicalEvent},
	}
	for _, tc := range badEventCases {
		bad := validEvent
		tc.mutate(&bad)
		if err := bad.ValidateNormalized(); !errors.Is(err, tc.wantErr) {
			t.Fatalf("%s: ValidateNormalized() = %v, want %v", tc.name, err, tc.wantErr)
		}
	}

	// Valid LedgerEntry.
	validEntry := LedgerEntry{
		TenantID:         tenantID,
		Environment:      db.EnvLive,
		SourceID:         sourceID,
		ExternalObjectID: "pi_synthetic_001",
		EntryType:        EntrySettlement,
		Direction:        DirectionCredit,
		AmountMinor:      1999,
		Currency:         CurrencyUSD,
		Status:           StatusSettled,
		OccurredAt:       now,
		Metadata:         json.RawMessage(`{"card_holder":"synthetic_ledger_pii"}`),
	}
	if err := validEntry.ValidateNormalized(); err != nil {
		t.Fatalf("validEntry.ValidateNormalized() error = %v", err)
	}
	if err := validEntry.Validate(); !errors.Is(err, ErrInvalidLedgerEntry) {
		t.Fatalf("validEntry without IDs Validate() = %v, want ErrInvalidLedgerEntry", err)
	}
	validEntry.ID = entryID
	validEntry.CanonicalEventID = canonicalID
	if err := validEntry.Validate(); err != nil {
		t.Fatalf("validEntry.Validate() error = %v", err)
	}
	if m := validEntry.Money(); m.AmountMinor != 1999 || m.Currency != CurrencyUSD {
		t.Fatalf("validEntry.Money() = %+v, want 1999 USD", m)
	}

	// slog.LogValuer redacts Data and Metadata payloads on both CanonicalEvent and LedgerEntry.
	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}
	logger.Info("domain structs", slog.Any("event", validEvent), slog.Any("entry", validEntry))
	logged := logBuf.String()
	for _, secret := range []string{"synthetic_pii@example.test", "synthetic_secret_meta", "synthetic_ledger_pii"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("structured log leaked sensitive payload %q: %s", secret, logged)
		}
	}

	// Invalid LedgerEntry cases.
	badEntry := validEntry
	badEntry.AmountMinor = -50
	if err := badEntry.ValidateNormalized(); !errors.Is(err, ErrInvalidAmount) {
		t.Fatalf("negative AmountMinor error = %v, want ErrInvalidAmount", err)
	}
	badEntry = validEntry
	badEntry.Currency = "ZZZ"
	if err := badEntry.ValidateNormalized(); !errors.Is(err, ErrInvalidCurrency) {
		t.Fatalf("bad Currency error = %v, want ErrInvalidCurrency", err)
	}
	badEntry = validEntry
	badEntry.EntryType = "unknown"
	if err := badEntry.ValidateNormalized(); !errors.Is(err, ErrInvalidEntryType) {
		t.Fatalf("bad EntryType error = %v, want ErrInvalidEntryType", err)
	}
	badEntry = validEntry
	badEntry.Direction = "sideways"
	if err := badEntry.ValidateNormalized(); !errors.Is(err, ErrInvalidDirection) {
		t.Fatalf("bad Direction error = %v, want ErrInvalidDirection", err)
	}
	badEntry = validEntry
	badEntry.Status = "weird"
	if err := badEntry.ValidateNormalized(); !errors.Is(err, ErrInvalidStatus) {
		t.Fatalf("bad Status error = %v, want ErrInvalidStatus", err)
	}
	badEntry = validEntry
	badEntry.ExternalObjectID = strings.Repeat("x", MaxExternalIDLength+1)
	if err := badEntry.ValidateNormalized(); !errors.Is(err, ErrInvalidLedgerEntry) {
		t.Fatalf("oversized ExternalObjectID error = %v, want ErrInvalidLedgerEntry", err)
	}
	badEntry = validEntry
	badEntry.Metadata = json.RawMessage(`{"k":"bad\u0000nul"}`)
	if err := badEntry.ValidateNormalized(); !errors.Is(err, ErrInvalidLedgerEntry) {
		t.Fatalf("NUL metadata error = %v, want ErrInvalidLedgerEntry", err)
	}
}
