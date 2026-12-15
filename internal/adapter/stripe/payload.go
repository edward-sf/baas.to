package stripe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/edward-sf/baas.to/internal/adapter"
	"github.com/edward-sf/baas.to/internal/domain"
)

// stripeWireZeroDecimalOverrides captures currencies where Stripe's wire minor-unit
// exponent differs from ISO-4217 (notably MGA, which ISO-4217 lists with 2 minor units
// while Stripe transmits MGA amounts as zero-decimal integers on the wire).
// All amounts are preserved directly as Stripe's exact int64 wire minor units without
// scaling, and this metadata flag lets downstream consumers format MGA accurately.
func isStripeWireZeroDecimalOverride(c domain.Currency) bool {
	return c == domain.Currency("MGA")
}

// eventEnvelope represents the top-level Stripe webhook JSON object.
type eventEnvelope struct {
	ID         string          `json:"id"`
	Object     string          `json:"object"`
	APIVersion string          `json:"api_version"`
	Created    json.Number     `json:"created"`
	Livemode   bool            `json:"livemode"`
	Account    string          `json:"account"`
	Type       string          `json:"type"`
	Data       json.RawMessage `json:"data"`
}

type eventDataEnvelope struct {
	Object             json.RawMessage `json:"object"`
	PreviousAttributes json.RawMessage `json:"previous_attributes"`
}

type genericObjectHeader struct {
	ID      string      `json:"id"`
	Object  string      `json:"object"`
	Created json.Number `json:"created"`
	Status  string      `json:"status"`
}

type paymentIntentObject struct {
	ID                   string      `json:"id"`
	Object               string      `json:"object"`
	Amount               json.Number `json:"amount"`
	AmountCapturable     json.Number `json:"amount_capturable"`
	AmountReceived       json.Number `json:"amount_received"`
	ApplicationFeeAmount json.Number `json:"application_fee_amount"`
	Currency             string      `json:"currency"`
	Status               string      `json:"status"`
	CancellationReason   string      `json:"cancellation_reason"`
	LatestCharge         string      `json:"latest_charge"`
	Created              json.Number `json:"created"`
}

type chargeObject struct {
	ID                   string          `json:"id"`
	Object               string          `json:"object"`
	Amount               json.Number     `json:"amount"`
	AmountCaptured       json.Number     `json:"amount_captured"`
	AmountRefunded       json.Number     `json:"amount_refunded"`
	ApplicationFeeAmount json.Number     `json:"application_fee_amount"`
	BalanceTransaction   json.RawMessage `json:"balance_transaction"`
	Currency             string          `json:"currency"`
	Paid                 bool            `json:"paid"`
	Captured             bool            `json:"captured"`
	Refunded             bool            `json:"refunded"`
	Disputed             bool            `json:"disputed"`
	PaymentIntent        string          `json:"payment_intent"`
	Status               string          `json:"status"`
	FailureCode          string          `json:"failure_code"`
	Created              json.Number     `json:"created"`
	Refunds              *refundList     `json:"refunds"`
}

type chargePreviousAttributes struct {
	AmountRefunded json.Number `json:"amount_refunded"`
}

type refundList struct {
	Data []refundItem `json:"data"`
}

type refundItem struct {
	ID     string      `json:"id"`
	Amount json.Number `json:"amount"`
	Reason string      `json:"reason"`
	Status string      `json:"status"`
}

type balanceTransactionObject struct {
	ID       string      `json:"id"`
	Amount   json.Number `json:"amount"`
	Fee      json.Number `json:"fee"`
	Net      json.Number `json:"net"`
	Currency string      `json:"currency"`
}

type disputeObject struct {
	ID            string      `json:"id"`
	Object        string      `json:"object"`
	Amount        json.Number `json:"amount"`
	Currency      string      `json:"currency"`
	Charge        string      `json:"charge"`
	PaymentIntent string      `json:"payment_intent"`
	Reason        string      `json:"reason"`
	Status        string      `json:"status"`
	Created       json.Number `json:"created"`
}

type transferObject struct {
	ID             string        `json:"id"`
	Object         string        `json:"object"`
	Amount         json.Number   `json:"amount"`
	AmountReversed json.Number   `json:"amount_reversed"`
	Currency       string        `json:"currency"`
	Destination    string        `json:"destination"`
	Reversed       bool          `json:"reversed"`
	SourceType     string        `json:"source_type"`
	TransferGroup  string        `json:"transfer_group"`
	Created        json.Number   `json:"created"`
	Reversals      *reversalList `json:"reversals"`
}

type transferPreviousAttributes struct {
	AmountReversed json.Number `json:"amount_reversed"`
}

type reversalList struct {
	Data []reversalItem `json:"data"`
}

type reversalItem struct {
	ID     string      `json:"id"`
	Amount json.Number `json:"amount"`
}

type payoutObject struct {
	ID          string      `json:"id"`
	Object      string      `json:"object"`
	Amount      json.Number `json:"amount"`
	Currency    string      `json:"currency"`
	Status      string      `json:"status"`
	Method      string      `json:"method"`
	Type        string      `json:"type"`
	FailureCode string      `json:"failure_code"`
	ArrivalDate json.Number `json:"arrival_date"`
	Created     json.Number `json:"created"`
}

type accountObject struct {
	ID              string      `json:"id"`
	Object          string      `json:"object"`
	Type            string      `json:"type"`
	Country         string      `json:"country"`
	DefaultCurrency string      `json:"default_currency"`
	ChargesEnabled  bool        `json:"charges_enabled"`
	PayoutsEnabled  bool        `json:"payouts_enabled"`
	DetailsSubmit   bool        `json:"details_submitted"`
	Created         json.Number `json:"created"`
}

type treasuryObject struct {
	ID               string      `json:"id"`
	Object           string      `json:"object"`
	Amount           json.Number `json:"amount"`
	Currency         string      `json:"currency"`
	FinancialAccount string      `json:"financial_account"`
	Status           string      `json:"status"`
	Network          string      `json:"network"`
	Created          json.Number `json:"created"`
}

// decodeStrictJSON decodes a single JSON object using json.Decoder.UseNumber() so
// numeric fields are never coerced through float64.
func decodeStrictJSON(raw []byte, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("empty JSON payload")
	}
	if !utf8.Valid(trimmed) {
		return errors.New("JSON payload must be valid UTF-8")
	}
	if trimmed[0] != '{' {
		return errors.New("JSON payload must be an object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
}

func parseRequiredNonNegativeAmount(field string, num json.Number) (int64, error) {
	if num == "" {
		return 0, fmt.Errorf("%w: missing %s", adapter.ErrUnparseablePayload, field)
	}
	val, err := domain.ParseAmountMinorJSON(num)
	if err != nil {
		return 0, fmt.Errorf("%w: %s: %w", adapter.ErrUnparseablePayload, field, err)
	}
	if val < 0 {
		return 0, fmt.Errorf("%w: %s must be non-negative, got %d", adapter.ErrUnparseablePayload, field, val)
	}
	return val, nil
}

func parseOptionalNonNegativeAmount(field string, num json.Number) (amount int64, present bool, err error) {
	if num == "" {
		return 0, false, nil
	}
	val, parseErr := domain.ParseAmountMinorJSON(num)
	if parseErr != nil {
		return 0, false, fmt.Errorf("%w: %s: %w", adapter.ErrUnparseablePayload, field, parseErr)
	}
	if val < 0 {
		return 0, false, fmt.Errorf("%w: %s must be non-negative, got %d", adapter.ErrUnparseablePayload, field, val)
	}
	return val, true, nil
}

func parseUnixTimestampOrFallback(primary, secondary json.Number, fallback time.Time) time.Time {
	for _, candidate := range []json.Number{primary, secondary} {
		if candidate == "" {
			continue
		}
		if sec, err := domain.ParseAmountMinorJSON(candidate); err == nil && sec > 0 {
			return time.Unix(sec, 0).UTC()
		}
	}
	return fallback.UTC()
}

func parseCurrencyOrErr(raw string) (domain.Currency, error) {
	c, err := domain.ParseCurrency(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %w", adapter.ErrUnparseablePayload, err)
	}
	return c, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func parseBalanceTransactionFee(raw json.RawMessage, fallbackCurrency domain.Currency) (amount int64, currency domain.Currency, ok bool, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] == '"' {
		// Unexpanded balance_transaction ID string or absent.
		return 0, "", false, nil
	}
	if trimmed[0] != '{' {
		return 0, "", false, fmt.Errorf("%w: invalid balance_transaction field", adapter.ErrUnparseablePayload)
	}
	var bt balanceTransactionObject
	if decErr := decodeStrictJSON(trimmed, &bt); decErr != nil {
		return 0, "", false, fmt.Errorf("%w: decode balance_transaction: %w", adapter.ErrUnparseablePayload, decErr)
	}
	fee, present, feeErr := parseOptionalNonNegativeAmount("balance_transaction.fee", bt.Fee)
	if feeErr != nil {
		return 0, "", false, feeErr
	}
	if !present || fee == 0 {
		return 0, "", false, nil
	}
	feeCurrency := fallbackCurrency
	if strings.TrimSpace(bt.Currency) != "" {
		parsedCur, curErr := parseCurrencyOrErr(bt.Currency)
		if curErr != nil {
			return 0, "", false, curErr
		}
		feeCurrency = parsedCur
	}
	return fee, feeCurrency, true, nil
}
