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

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/domain"
)

// stripeWireMinorUnitsOverride returns Stripe's wire minor-unit exponent whenever it
// differs from ISO-4217:
//   - MGA: ISO-4217 defines 2 minor units, while Stripe transmits 0-decimal integers.
//   - ISK, UGX: ISO-4217 defines 0 minor units, while Stripe transmits 2-decimal integers.
//
// All amounts are preserved directly as Stripe's exact int64 wire minor units without scaling;
// emitting these hints allows downstream formatters to display exact decimal values.
func stripeWireMinorUnitsOverride(c domain.Currency) (minorUnits int, overridden bool) {
	switch c {
	case domain.Currency("MGA"):
		return 0, true
	case domain.Currency("ISK"), domain.Currency("UGX"):
		return 2, true
	default:
		return 0, false
	}
}

// expandableID decodes Stripe fields that may be null, a plain string ID, or an
// expanded JSON object containing {"id": "..."}.
type expandableID string

func (e *expandableID) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*e = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*e = expandableID(s)
		return nil
	}
	if trimmed[0] == '{' {
		var obj struct {
			ID string `json:"id"`
		}
		if err := decodeStrictJSON(trimmed, &obj); err != nil {
			return err
		}
		*e = expandableID(obj.ID)
		return nil
	}
	return errors.New("expected string, null, or expanded object with id")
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
	ID             string      `json:"id"`
	Object         string      `json:"object"`
	Created        json.Number `json:"created"`
	Status         string      `json:"status"`
	Captured       *bool       `json:"captured"`
	AmountCaptured json.Number `json:"amount_captured"`

	// Set internally from data.previous_attributes for refund update classification.
	refundFailedTransition *bool
}

func (h genericObjectHeader) isCaptured() bool {
	if h.Captured != nil {
		return *h.Captured
	}
	// If captured field is omitted in minimal synthetic payloads, assume captured unless amount_captured is explicitly 0.
	return h.AmountCaptured != "0"
}

type paymentIntentObject struct {
	ID                   string       `json:"id"`
	Object               string       `json:"object"`
	Amount               json.Number  `json:"amount"`
	AmountCapturable     json.Number  `json:"amount_capturable"`
	AmountReceived       json.Number  `json:"amount_received"`
	ApplicationFeeAmount json.Number  `json:"application_fee_amount"`
	Currency             string       `json:"currency"`
	Status               string       `json:"status"`
	CancellationReason   string       `json:"cancellation_reason"`
	LatestCharge         expandableID `json:"latest_charge"`
	Created              json.Number  `json:"created"`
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
	Captured             *bool           `json:"captured"`
	Refunded             bool            `json:"refunded"`
	Disputed             bool            `json:"disputed"`
	PaymentIntent        expandableID    `json:"payment_intent"`
	Status               string          `json:"status"`
	FailureCode          string          `json:"failure_code"`
	Created              json.Number     `json:"created"`
	Refunds              *refundList     `json:"refunds"`
}

func (c chargeObject) isCaptured() bool {
	return genericObjectHeader{
		Captured:       c.Captured,
		AmountCaptured: c.AmountCaptured,
	}.isCaptured()
}

type chargePreviousAttributes struct {
	AmountRefunded json.Number `json:"amount_refunded"`
}

type refundPreviousAttributes struct {
	Status string `json:"status"`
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

type refundObject struct {
	ID            string       `json:"id"`
	Object        string       `json:"object"`
	Amount        json.Number  `json:"amount"`
	Currency      string       `json:"currency"`
	Charge        expandableID `json:"charge"`
	PaymentIntent expandableID `json:"payment_intent"`
	Reason        string       `json:"reason"`
	FailureReason string       `json:"failure_reason"`
	Status        string       `json:"status"`
	Created       json.Number  `json:"created"`
}

type balanceTransactionObject struct {
	ID         string                        `json:"id"`
	Amount     json.Number                   `json:"amount"`
	Fee        json.Number                   `json:"fee"`
	Net        json.Number                   `json:"net"`
	Currency   string                        `json:"currency"`
	FeeDetails []balanceTransactionFeeDetail `json:"fee_details"`
}

type balanceTransactionFeeDetail struct {
	Amount   json.Number `json:"amount"`
	Currency string      `json:"currency"`
	Type     string      `json:"type"`
}

type stripeFeeItem struct {
	Amount   int64
	Currency domain.Currency
	FeeKind  string
}

type disputeObject struct {
	ID            string       `json:"id"`
	Object        string       `json:"object"`
	Amount        json.Number  `json:"amount"`
	Currency      string       `json:"currency"`
	Charge        expandableID `json:"charge"`
	PaymentIntent expandableID `json:"payment_intent"`
	Reason        string       `json:"reason"`
	Status        string       `json:"status"`
	Created       json.Number  `json:"created"`
}

type transferObject struct {
	ID             string        `json:"id"`
	Object         string        `json:"object"`
	Amount         json.Number   `json:"amount"`
	AmountReversed json.Number   `json:"amount_reversed"`
	Currency       string        `json:"currency"`
	Destination    expandableID  `json:"destination"`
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
	ID               string       `json:"id"`
	Object           string       `json:"object"`
	Amount           json.Number  `json:"amount"`
	Currency         string       `json:"currency"`
	FinancialAccount expandableID `json:"financial_account"`
	Status           string       `json:"status"`
	Network          string       `json:"network"`
	Created          json.Number  `json:"created"`
}

// decodeStrictJSON validates UTF-8 and single-JSON-object structure and decodes
// using json.Decoder.UseNumber() so numeric fields are never coerced through
// float64. PostgreSQL JSONB NUL-safety (\u0000 rejection) is enforced on emitted
// canonical fields via validateStrictID and marshalJSONObject (domain.ValidateJSONBObject)
// so ignored raw Stripe fields (e.g. customer descriptions) cannot cause false failures.
func decodeStrictJSON(raw []byte, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("empty JSON payload")
	}
	if !utf8.Valid(trimmed) {
		return errors.New("JSON payload must be valid UTF-8")
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return errors.New("JSON payload must be a valid JSON object")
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

func validateStrictID(field, value string, required bool) (string, error) {
	if value == "" {
		if required {
			return "", fmt.Errorf("%w: missing %s", adapter.ErrUnparseablePayload, field)
		}
		return "", nil
	}
	if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value {
		return "", fmt.Errorf("%w: %s must not have leading/trailing whitespace", adapter.ErrUnparseablePayload, field)
	}
	if len(value) > domain.MaxExternalIDLength {
		return "", fmt.Errorf("%w: %s exceeds max length %d", adapter.ErrUnparseablePayload, field, domain.MaxExternalIDLength)
	}
	if !utf8.ValidString(value) {
		return "", fmt.Errorf("%w: %s must be valid UTF-8", adapter.ErrUnparseablePayload, field)
	}
	for i := range len(value) {
		if value[i] < 0x20 || value[i] == 0x7f {
			return "", fmt.Errorf("%w: %s must not contain control characters", adapter.ErrUnparseablePayload, field)
		}
	}
	return value, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// resolveChargeFees deduplicates Stripe Connect application_fee_amount against
// expanded balance_transaction.fee_details[] / balance_transaction.fee so fees are never double-counted.
func resolveChargeFees(
	rawBT json.RawMessage,
	chargeCurrency domain.Currency,
	appFee int64,
	hasAppFee bool,
) ([]stripeFeeItem, error) {
	trimmed := bytes.TrimSpace(rawBT)
	hasExpandedBT := len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) && trimmed[0] != '"'

	if !hasExpandedBT {
		if hasAppFee && appFee > 0 {
			return []stripeFeeItem{{Amount: appFee, Currency: chargeCurrency, FeeKind: "application_fee"}}, nil
		}
		return nil, nil
	}

	if trimmed[0] != '{' {
		return nil, fmt.Errorf("%w: invalid balance_transaction field", adapter.ErrUnparseablePayload)
	}
	var bt balanceTransactionObject
	if err := decodeStrictJSON(trimmed, &bt); err != nil {
		return nil, fmt.Errorf("%w: decode balance_transaction: %w", adapter.ErrUnparseablePayload, err)
	}

	btCurrency := chargeCurrency
	if strings.TrimSpace(bt.Currency) != "" {
		parsedCur, curErr := parseCurrencyOrErr(bt.Currency)
		if curErr != nil {
			return nil, curErr
		}
		btCurrency = parsedCur
	}

	// Priority 1: Structured fee_details[] explicitly breaks down stripe_fee, application_fee, and tax.
	if len(bt.FeeDetails) > 0 {
		items := make([]stripeFeeItem, 0, len(bt.FeeDetails)+1)
		sawAppFee := false
		for i, detail := range bt.FeeDetails {
			amt, amtErr := parseRequiredNonNegativeAmount(fmt.Sprintf("balance_transaction.fee_details[%d].amount", i), detail.Amount)
			if amtErr != nil {
				return nil, amtErr
			}
			if amt == 0 {
				continue
			}
			cur := btCurrency
			if strings.TrimSpace(detail.Currency) != "" {
				parsedCur, curErr := parseCurrencyOrErr(detail.Currency)
				if curErr != nil {
					return nil, curErr
				}
				cur = parsedCur
			}
			kind := strings.TrimSpace(detail.Type)
			if kind == "" {
				kind = "stripe_fee"
			}
			if kind == "application_fee" {
				sawAppFee = true
			}
			items = append(items, stripeFeeItem{Amount: amt, Currency: cur, FeeKind: kind})
		}
		if hasAppFee && appFee > 0 && !sawAppFee {
			items = append(items, stripeFeeItem{Amount: appFee, Currency: chargeCurrency, FeeKind: "application_fee"})
		}
		return items, nil
	}

	// Priority 2: Aggregate balance_transaction.fee without fee_details[].
	// In Stripe Connect, balance_transaction.fee already includes application_fee when in the same currency.
	totalBTFee, hasBTFee, feeErr := parseOptionalNonNegativeAmount("balance_transaction.fee", bt.Fee)
	if feeErr != nil {
		return nil, feeErr
	}

	var items []stripeFeeItem
	if hasAppFee && appFee > 0 {
		items = append(items, stripeFeeItem{Amount: appFee, Currency: chargeCurrency, FeeKind: "application_fee"})
		if hasBTFee && totalBTFee > 0 {
			if btCurrency == chargeCurrency && totalBTFee >= appFee {
				processingRemainder, subErr := domain.CheckedSubInt64(totalBTFee, appFee)
				if subErr != nil {
					return nil, fmt.Errorf("%w: compute processing fee remainder: %w", adapter.ErrUnparseablePayload, subErr)
				}
				if processingRemainder > 0 {
					items = append(items, stripeFeeItem{Amount: processingRemainder, Currency: btCurrency, FeeKind: "stripe_processing_fee"})
				}
			} else {
				items = append(items, stripeFeeItem{Amount: totalBTFee, Currency: btCurrency, FeeKind: "stripe_processing_fee"})
			}
		}
		return items, nil
	}

	if hasBTFee && totalBTFee > 0 {
		items = append(items, stripeFeeItem{Amount: totalBTFee, Currency: btCurrency, FeeKind: "stripe_processing_fee"})
	}
	return items, nil
}
