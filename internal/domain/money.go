package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

var (
	// ErrInvalidAmount indicates a monetary amount is negative where disallowed or not an exact int64 minor unit.
	ErrInvalidAmount = errors.New("invalid monetary minor-unit amount")
	// ErrCurrencyMismatch indicates an arithmetic operation attempted to mix distinct currencies.
	ErrCurrencyMismatch = errors.New("currency mismatch")
	// ErrAmountOverflow indicates an int64 minor-unit arithmetic operation would overflow or underflow.
	ErrAmountOverflow = errors.New("monetary amount int64 overflow")
)

// Money represents an exact monetary value stored strictly as int64 minor currency
// units paired with a 3-letter ISO-4217 Currency code. Floating-point types are never used.
type Money struct {
	AmountMinor int64    `json:"amount_minor"`
	Currency    Currency `json:"currency"`
}

// NewMoney constructs a validated Money value (allowing signed minor units).
func NewMoney(amountMinor int64, currency Currency) (Money, error) {
	if err := currency.Validate(); err != nil {
		return Money{}, err
	}
	return Money{
		AmountMinor: amountMinor,
		Currency:    currency,
	}, nil
}

// Validate checks that Currency is a valid normalized ISO-4217 code.
func (m Money) Validate() error {
	return m.Currency.Validate()
}

// ValidateNonNegative verifies Currency and enforces AmountMinor >= 0.
func (m Money) ValidateNonNegative() error {
	if err := m.Currency.Validate(); err != nil {
		return err
	}
	if m.AmountMinor < 0 {
		return fmt.Errorf("%w: negative amount %d", ErrInvalidAmount, m.AmountMinor)
	}
	return nil
}

// CheckedAdd returns m + other in the same currency, returning ErrAmountOverflow on int64 overflow.
func (m Money) CheckedAdd(other Money) (Money, error) {
	if err := m.Validate(); err != nil {
		return Money{}, err
	}
	if err := other.Validate(); err != nil {
		return Money{}, err
	}
	if m.Currency != other.Currency {
		return Money{}, fmt.Errorf("%w: %s vs %s", ErrCurrencyMismatch, m.Currency, other.Currency)
	}
	sum, err := CheckedAddInt64(m.AmountMinor, other.AmountMinor)
	if err != nil {
		return Money{}, err
	}
	return Money{AmountMinor: sum, Currency: m.Currency}, nil
}

// CheckedSub returns m - other in the same currency, returning ErrAmountOverflow on int64 overflow.
func (m Money) CheckedSub(other Money) (Money, error) {
	if err := m.Validate(); err != nil {
		return Money{}, err
	}
	if err := other.Validate(); err != nil {
		return Money{}, err
	}
	if m.Currency != other.Currency {
		return Money{}, fmt.Errorf("%w: %s vs %s", ErrCurrencyMismatch, m.Currency, other.Currency)
	}
	diff, err := CheckedSubInt64(m.AmountMinor, other.AmountMinor)
	if err != nil {
		return Money{}, err
	}
	return Money{AmountMinor: diff, Currency: m.Currency}, nil
}

// CheckedAddInt64 adds two int64 minor-unit values without silent wrap-around.
func CheckedAddInt64(a, b int64) (int64, error) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, ErrAmountOverflow
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, ErrAmountOverflow
	}
	return a + b, nil
}

// CheckedSubInt64 subtracts two int64 minor-unit values without silent wrap-around.
func CheckedSubInt64(a, b int64) (int64, error) {
	if b < 0 && a > math.MaxInt64+b {
		return 0, ErrAmountOverflow
	}
	if b > 0 && a < math.MinInt64+b {
		return 0, ErrAmountOverflow
	}
	return a - b, nil
}

// ParseAmountMinorJSON parses a json.Number (from json.Decoder with UseNumber()) strictly
// as a canonical RFC 8259 base-10 integer int64 minor unit ("0" or optional "-" followed
// by [1-9][0-9]*). Fractional numbers, scientific notation, leading zeros, leading "+",
// "-0", and surrounding whitespace are rejected to enforce zero floating-point money.
func ParseAmountMinorJSON(num json.Number) (int64, error) {
	s := num.String()
	if !isCanonicalJSONInt(s) {
		return 0, fmt.Errorf("%w: non-canonical integer representation %q", ErrInvalidAmount, s)
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidAmount, err)
	}
	return v, nil
}

func isCanonicalJSONInt(s string) bool {
	if s == "" {
		return false
	}
	if s == "0" {
		return true
	}
	start := 0
	if s[0] == '-' {
		if len(s) < 2 {
			return false
		}
		start = 1
	}
	if s[start] < '1' || s[start] > '9' {
		return false
	}
	for i := start + 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// FormatDecimal formats Money as an exact decimal string (e.g. "19.99 USD", "500 JPY", "1.234 KWD")
// using pure base-10 integer string formatting (zero floats, zero overflow casts, safe for math.MinInt64).
func (m Money) FormatDecimal() string {
	minorUnits, ok := m.Currency.MinorUnits()
	if !ok || minorUnits == 0 {
		return fmt.Sprintf("%d %s", m.AmountMinor, m.Currency)
	}

	raw := strconv.FormatInt(m.AmountMinor, 10)
	sign := ""
	if strings.HasPrefix(raw, "-") {
		sign = "-"
		raw = raw[1:]
	}
	if len(raw) <= minorUnits {
		raw = strings.Repeat("0", minorUnits-len(raw)+1) + raw
	}
	split := len(raw) - minorUnits
	return fmt.Sprintf("%s%s.%s %s", sign, raw[:split], raw[split:], m.Currency)
}
