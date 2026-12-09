package domain

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/db"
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

	// JSON unmarshaling normalizes valid strings and rejects numbers / invalid codes.
	var c Currency
	if err := json.Unmarshal([]byte(`"gbp"`), &c); err != nil || c != CurrencyGBP {
		t.Fatalf("json.Unmarshal(\"gbp\") = (%q, %v), want (GBP, nil)", c, err)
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

	// Overflow & underflow guards.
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

	// Strict JSON integer parsing rejects floats, scientific notation, and overflow.
	if v, err := ParseAmountMinorJSON(json.Number("123456")); err != nil || v != 123456 {
		t.Fatalf("ParseAmountMinorJSON(123456) = (%d, %v), want (123456, nil)", v, err)
	}
	if v, err := ParseAmountMinorJSON(json.Number("0")); err != nil || v != 0 {
		t.Fatalf("ParseAmountMinorJSON(0) = (%d, %v), want (0, nil)", v, err)
	}
	for _, badNum := range []json.Number{"", "19.99", "100.0", "1e2", "1E+2", "not-a-num", "999999999999999999999999"} {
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
		{StatusCaptured, StatusSettled},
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
		{StatusCaptured, StatusAuthorized},
		{StatusSettled, StatusPending},
		{StatusSettled, StatusAuthorized},
		{StatusSettled, StatusCaptured},
		{StatusSettled, StatusFailed},
		{StatusSettled, StatusCanceled},
		{StatusFailed, StatusSettled},
		{StatusFailed, StatusReversed},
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

	if !StatusSettled.IsTerminal() || !StatusReversed.IsTerminal() || !StatusFailed.IsTerminal() || !StatusCanceled.IsTerminal() {
		t.Fatal("expected settled/reversed/failed/canceled to be terminal")
	}
	if StatusPending.IsTerminal() || StatusAuthorized.IsTerminal() || StatusCaptured.IsTerminal() {
		t.Fatal("expected pending/authorized/captured to be non-terminal")
	}
}

func TestCanonicalEventAndLedgerEntryValidation(t *testing.T) {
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
		Data:              json.RawMessage(`{"amount_minor":1999,"currency":"USD"}`),
		Metadata:          json.RawMessage(`{"source":"synthetic"}`),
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

	// Invalid CanonicalEvent cases.
	badEvent := validEvent
	badEvent.EventType = "SingleSegment"
	if err := badEvent.ValidateNormalized(); !errors.Is(err, ErrInvalidEventType) {
		t.Fatalf("bad EventType error = %v, want ErrInvalidEventType", err)
	}
	badEvent = validEvent
	badEvent.Data = json.RawMessage(`[1,2,3]`)
	if err := badEvent.ValidateNormalized(); !errors.Is(err, ErrInvalidCanonicalEvent) {
		t.Fatalf("non-object Data error = %v, want ErrInvalidCanonicalEvent", err)
	}
	badEvent = validEvent
	badEvent.ExternalEventID = "bad\nctrl"
	if err := badEvent.ValidateNormalized(); !errors.Is(err, ErrInvalidCanonicalEvent) {
		t.Fatalf("control-char ExternalEventID error = %v, want ErrInvalidCanonicalEvent", err)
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

	// Invalid LedgerEntry cases: negative amount, bad currency, bad entry type, bad direction, bad status, oversized ID.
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
}
