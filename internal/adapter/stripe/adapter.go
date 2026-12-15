package stripe

import (
	"bytes"
	"context"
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

// Adapter implements adapter.ProviderAdapter for Stripe Payments, Connect, and Treasury.
type Adapter struct{}

// New returns a stateless, concurrency-safe Stripe ProviderAdapter.
func New() Adapter {
	return Adapter{}
}

// Provider returns the stable registry slug "stripe".
func (Adapter) Provider() string {
	return adapter.ProviderStripe
}

// ValidateConfig validates per-source JSON configuration for Stripe sources.
func (Adapter) ValidateConfig(sourceConfig json.RawMessage) error {
	trimmed := bytes.TrimSpace(sourceConfig)
	if len(trimmed) == 0 {
		return nil
	}
	if err := domain.ValidateJSONBObject(trimmed); err != nil {
		return fmt.Errorf("stripe source config: %w", err)
	}
	var cfg struct{}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return fmt.Errorf("stripe source config: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("stripe source config: unexpected trailing data")
	}
	return nil
}

// VerifySignature verifies the Stripe-Signature header in constant time against exact wire bytes.
func (Adapter) VerifySignature(_ context.Context, input adapter.VerifyInput) error {
	return VerifySignature(
		input.Headers,
		input.RawBody,
		input.PrimarySecret,
		input.SecondarySecret,
		input.ReplayWindow,
		input.Now,
	)
}

// ExtractEventID extracts and validates the bounded top-level Stripe event `id`.
func (Adapter) ExtractEventID(_ context.Context, input adapter.ExtractInput) (string, error) {
	var env eventEnvelope
	if err := decodeStrictJSON(input.RawBody, &env); err != nil {
		return "", fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
	}
	id := strings.TrimSpace(env.ID)
	if err := validateEventID(id); err != nil {
		return "", err
	}
	return id, nil
}

// ClassifyEvent maps a Stripe webhook event type into a canonical domain.EventType
// and reports whether the event produces immutable financial ledger entries.
func (Adapter) ClassifyEvent(_ context.Context, input adapter.ClassifyInput) (adapter.EventClassification, error) {
	providerType := strings.TrimSpace(input.ProviderEventType)
	var env eventEnvelope
	var parsedEnv bool
	if providerType == "" || providerType == "charge.dispute.closed" {
		if len(bytes.TrimSpace(input.RawBody)) > 0 {
			if err := decodeStrictJSON(input.RawBody, &env); err != nil {
				return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
			}
			parsedEnv = true
			if providerType == "" {
				providerType = strings.TrimSpace(env.Type)
			}
		}
	}
	if providerType == "" {
		return adapter.EventClassification{}, fmt.Errorf("%w: missing Stripe event type", adapter.ErrInvalidPayload)
	}

	disputeStatus := ""
	if providerType == "charge.dispute.closed" && parsedEnv {
		disputeStatus = extractDisputeStatus(env.Data)
	}
	canonicalType, financial := classifyStripeEventType(providerType, disputeStatus)
	return adapter.EventClassification{
		ProviderEventType: providerType,
		CanonicalType:     canonicalType,
		Financial:         financial,
	}, nil
}

// Normalize transforms a verified Stripe webhook payload into a provider-agnostic
// CanonicalEvent and zero or more immutable LedgerEntry records.
func (Adapter) Normalize(_ context.Context, input adapter.NormalizeInput) (adapter.NormalizationResult, error) {
	var env eventEnvelope
	if err := decodeStrictJSON(input.RawBody, &env); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode stripe event: %w", adapter.ErrUnparseablePayload, err)
	}

	providerType := firstNonEmpty(env.Type, input.ProviderEventType)
	if providerType == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: missing stripe event type", adapter.ErrUnparseablePayload)
	}
	extEventID := firstNonEmpty(input.ExternalEventID, env.ID)
	if extEventID == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: missing stripe event id", adapter.ErrUnparseablePayload)
	}

	var dataEnv eventDataEnvelope
	if err := decodeStrictJSON(env.Data, &dataEnv); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode stripe data: %w", adapter.ErrUnparseablePayload, err)
	}
	if len(bytes.TrimSpace(dataEnv.Object)) == 0 {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: missing stripe data.object", adapter.ErrUnparseablePayload)
	}

	switch {
	case strings.HasPrefix(providerType, "payment_intent."):
		return normalizePaymentIntent(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "charge.dispute."):
		return normalizeDispute(input, env, providerType, extEventID, dataEnv.Object)
	case providerType == "charge.refunded":
		return normalizeChargeRefunded(input, env, providerType, extEventID, dataEnv.Object, dataEnv.PreviousAttributes)
	case strings.HasPrefix(providerType, "charge."):
		return normalizeCharge(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "transfer."):
		return normalizeTransfer(input, env, providerType, extEventID, dataEnv.Object, dataEnv.PreviousAttributes)
	case strings.HasPrefix(providerType, "payout."):
		return normalizePayout(input, env, providerType, extEventID, dataEnv.Object)
	case providerType == "account.updated":
		return normalizeAccountUpdated(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "treasury.received_credit."):
		return normalizeTreasuryCredit(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "treasury.received_debit."):
		return normalizeTreasuryDebit(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "treasury.outbound_payment."):
		return normalizeTreasuryOutboundPayment(input, env, providerType, extEventID, dataEnv.Object)
	case strings.HasPrefix(providerType, "treasury.inbound_transfer."):
		return normalizeTreasuryInboundTransfer(input, env, providerType, extEventID, dataEnv.Object)
	default:
		return normalizeUnclassified(input, env, providerType, extEventID, dataEnv.Object)
	}
}

func classifyStripeEventType(providerType, disputeStatus string) (domain.EventType, bool) {
	switch providerType {
	// Payments — PaymentIntent
	case "payment_intent.created", "payment_intent.processing":
		return domain.EventPaymentProcessing, true
	case "payment_intent.requires_action":
		return domain.EventPaymentRequiresAction, true
	case "payment_intent.amount_capturable_updated":
		return domain.EventPaymentAuthorized, true
	case "payment_intent.succeeded":
		return domain.EventPaymentSucceeded, true
	case "payment_intent.payment_failed":
		return domain.EventPaymentFailed, true
	case "payment_intent.canceled":
		return domain.EventPaymentCanceled, true

	// Payments — Charge & Refunds
	case "charge.pending":
		return domain.EventPaymentProcessing, true
	case "charge.captured":
		return domain.EventPaymentCaptured, true
	case "charge.succeeded":
		return domain.EventPaymentSucceeded, true
	case "charge.failed":
		return domain.EventPaymentFailed, true
	case "charge.refunded":
		return domain.EventRefundSucceeded, true

	// Payments — Disputes
	case "charge.dispute.created":
		return domain.EventDisputeCreated, true
	case "charge.dispute.updated", "charge.dispute.funds_withdrawn":
		return domain.EventDisputeUpdated, true
	case "charge.dispute.funds_reinstated":
		return domain.EventDisputeWon, true
	case "charge.dispute.closed":
		switch disputeStatus {
		case "won":
			return domain.EventDisputeWon, true
		case "lost":
			return domain.EventDisputeLost, true
		default:
			return domain.EventDisputeClosed, true
		}

	// Connect — Transfers, Payouts, Accounts
	case "transfer.created":
		return domain.EventTransferCreated, true
	case "transfer.updated":
		return domain.EventTransferUpdated, true
	case "transfer.reversed":
		return domain.EventTransferReversed, true
	case "payout.created":
		return domain.EventPayoutCreated, true
	case "payout.updated":
		return domain.EventPayoutUpdated, true
	case "payout.paid":
		return domain.EventPayoutPaid, true
	case "payout.failed":
		return domain.EventPayoutFailed, true
	case "payout.canceled":
		return domain.EventPayoutCanceled, true
	case "account.updated":
		return domain.EventAccountUpdated, false

	// Treasury
	case "treasury.received_credit.created", "treasury.received_credit.succeeded", "treasury.received_credit.failed":
		return domain.EventTreasuryCreditReceived, true
	case "treasury.received_debit.created":
		return domain.EventTreasuryDebitReceived, true
	case "treasury.outbound_payment.created", "treasury.outbound_payment.processing", "treasury.outbound_payment.expected_arrival_date_updated":
		return domain.EventTreasuryOutboundPaymentCreated, true
	case "treasury.outbound_payment.posted":
		return domain.EventTreasuryOutboundPaymentPosted, true
	case "treasury.outbound_payment.failed":
		return domain.EventTreasuryOutboundPaymentFailed, true
	case "treasury.outbound_payment.canceled":
		return domain.EventTreasuryOutboundPaymentCanceled, true
	case "treasury.outbound_payment.returned":
		return domain.EventTreasuryOutboundPaymentReturn, true
	case "treasury.inbound_transfer.created":
		return domain.EventTreasuryInboundTransferCreated, true
	case "treasury.inbound_transfer.succeeded":
		return domain.EventTreasuryInboundTransferSuccess, true
	case "treasury.inbound_transfer.failed":
		return domain.EventTreasuryInboundTransferFailed, true
	case "treasury.inbound_transfer.canceled":
		return domain.EventTreasuryInboundTransferCanceled, true

	default:
		return domain.EventUnclassified, false
	}
}

func normalizePaymentIntent(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, "")
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var pi paymentIntentObject
	if err := decodeStrictJSON(rawObj, &pi); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode payment_intent: %w", adapter.ErrUnparseablePayload, err)
	}
	if strings.TrimSpace(pi.ID) == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: payment_intent missing id", adapter.ErrUnparseablePayload)
	}

	amount, err := parseRequiredNonNegativeAmount("payment_intent.amount", pi.Amount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	currency, err := parseCurrencyOrErr(pi.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var (
		entryType   domain.EntryType
		status      domain.TransactionStatus
		entryAmount = amount
	)
	switch providerType {
	case "payment_intent.created", "payment_intent.processing", "payment_intent.requires_action":
		entryType = domain.EntryAuthorization
		status = domain.StatusPending
	case "payment_intent.amount_capturable_updated":
		entryType = domain.EntryAuthorization
		status = domain.StatusAuthorized
		if capAmt, ok, capErr := parseOptionalNonNegativeAmount("payment_intent.amount_capturable", pi.AmountCapturable); capErr != nil {
			return adapter.NormalizationResult{}, capErr
		} else if ok && capAmt > 0 {
			entryAmount = capAmt
		}
	case "payment_intent.succeeded":
		entryType = domain.EntrySettlement
		status = domain.StatusSettled
		if recvAmt, ok, recvErr := parseOptionalNonNegativeAmount("payment_intent.amount_received", pi.AmountReceived); recvErr != nil {
			return adapter.NormalizationResult{}, recvErr
		} else if ok && recvAmt > 0 {
			entryAmount = recvAmt
		}
	case "payment_intent.payment_failed":
		entryType = domain.EntryAuthorization
		status = domain.StatusFailed
	case "payment_intent.canceled":
		entryType = domain.EntryAuthorization
		status = domain.StatusCanceled
	default:
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, pi.Created, input.RawEventCreatedAt)
	appFee, hasAppFee, err := parseOptionalNonNegativeAmount("payment_intent.application_fee_amount", pi.ApplicationFeeAmount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	dataMap := baseCanonicalData(env, "payment_intent", pi.ID)
	dataMap["payment_intent_id"] = pi.ID
	dataMap["amount_minor"] = entryAmount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(domain.DirectionCredit)
	if pi.LatestCharge != "" {
		dataMap["charge_id"] = pi.LatestCharge
	}
	if pi.CancellationReason != "" {
		dataMap["cancellation_reason"] = pi.CancellationReason
	}
	if hasAppFee && appFee > 0 && providerType == "payment_intent.succeeded" {
		dataMap["application_fee_minor"] = appFee
	}
	addCurrencyWireHints(dataMap, currency)

	eventMeta := buildStripeMetadata(env, currency, nil)
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, pi.ID, entryType, domain.DirectionCredit, entryAmount, currency, status, occurredAt, eventMeta),
	}
	if providerType == "payment_intent.succeeded" && hasAppFee && appFee > 0 {
		feeMeta := buildStripeMetadata(env, currency, map[string]any{"fee_kind": "application_fee"})
		entries = append(entries, newLedgerEntry(
			input, pi.ID, domain.EntryFee, domain.DirectionDebit, appFee, currency, domain.StatusSettled, occurredAt, feeMeta,
		))
	}

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, pi.ID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizeCharge(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, "")
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var ch chargeObject
	if err := decodeStrictJSON(rawObj, &ch); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode charge: %w", adapter.ErrUnparseablePayload, err)
	}
	if strings.TrimSpace(ch.ID) == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: charge missing id", adapter.ErrUnparseablePayload)
	}

	amount, err := parseRequiredNonNegativeAmount("charge.amount", ch.Amount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	currency, err := parseCurrencyOrErr(ch.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var (
		entryType   domain.EntryType
		status      domain.TransactionStatus
		entryAmount = amount
	)
	switch providerType {
	case "charge.pending":
		entryType = domain.EntryAuthorization
		status = domain.StatusPending
	case "charge.captured":
		entryType = domain.EntryCapture
		status = domain.StatusCaptured
		if capAmt, ok, capErr := parseOptionalNonNegativeAmount("charge.amount_captured", ch.AmountCaptured); capErr != nil {
			return adapter.NormalizationResult{}, capErr
		} else if ok && capAmt > 0 {
			entryAmount = capAmt
		}
	case "charge.succeeded":
		entryType = domain.EntrySettlement
		status = domain.StatusSettled
		if capAmt, ok, capErr := parseOptionalNonNegativeAmount("charge.amount_captured", ch.AmountCaptured); capErr != nil {
			return adapter.NormalizationResult{}, capErr
		} else if ok && capAmt > 0 {
			entryAmount = capAmt
		}
	case "charge.failed":
		entryType = domain.EntryAuthorization
		status = domain.StatusFailed
	default:
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	extObjID := firstNonEmpty(ch.PaymentIntent, ch.ID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, ch.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "charge", ch.ID)
	dataMap["charge_id"] = ch.ID
	if ch.PaymentIntent != "" {
		dataMap["payment_intent_id"] = ch.PaymentIntent
	}
	dataMap["amount_minor"] = entryAmount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(domain.DirectionCredit)
	if ch.FailureCode != "" {
		dataMap["failure_code"] = ch.FailureCode
	}
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{"charge_id": ch.ID}
	if ch.PaymentIntent != "" {
		extraMeta["payment_intent_id"] = ch.PaymentIntent
	}
	eventMeta := buildStripeMetadata(env, currency, extraMeta)

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, extObjID, entryType, domain.DirectionCredit, entryAmount, currency, status, occurredAt, eventMeta),
	}

	if providerType == "charge.succeeded" {
		if appFee, hasAppFee, feeErr := parseOptionalNonNegativeAmount("charge.application_fee_amount", ch.ApplicationFeeAmount); feeErr != nil {
			return adapter.NormalizationResult{}, feeErr
		} else if hasAppFee && appFee > 0 {
			dataMap["application_fee_minor"] = appFee
			feeMeta := buildStripeMetadata(env, currency, map[string]any{"charge_id": ch.ID, "fee_kind": "application_fee"})
			entries = append(entries, newLedgerEntry(
				input, extObjID, domain.EntryFee, domain.DirectionDebit, appFee, currency, domain.StatusSettled, occurredAt, feeMeta,
			))
		}

		btFee, btCur, hasBTFee, btErr := parseBalanceTransactionFee(ch.BalanceTransaction, currency)
		if btErr != nil {
			return adapter.NormalizationResult{}, btErr
		}
		if hasBTFee {
			dataMap["processing_fee_minor"] = btFee
			dataMap["processing_fee_currency"] = string(btCur)
			feeMeta := buildStripeMetadata(env, btCur, map[string]any{"charge_id": ch.ID, "fee_kind": "stripe_processing_fee"})
			entries = append(entries, newLedgerEntry(
				input, extObjID, domain.EntryFee, domain.DirectionDebit, btFee, btCur, domain.StatusSettled, occurredAt, feeMeta,
			))
		}
	}

	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizeChargeRefunded(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
	rawPrev json.RawMessage,
) (adapter.NormalizationResult, error) {
	var ch chargeObject
	if err := decodeStrictJSON(rawObj, &ch); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode refunded charge: %w", adapter.ErrUnparseablePayload, err)
	}
	if strings.TrimSpace(ch.ID) == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: refunded charge missing id", adapter.ErrUnparseablePayload)
	}

	chargeAmount, err := parseRequiredNonNegativeAmount("charge.amount", ch.Amount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	totalRefunded, err := parseRequiredNonNegativeAmount("charge.amount_refunded", ch.AmountRefunded)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	currency, err := parseCurrencyOrErr(ch.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	// Compute exact incremental refund delta so sequential partial refunds never double-count.
	refundDelta := totalRefunded
	if len(bytes.TrimSpace(rawPrev)) > 0 && !bytes.Equal(bytes.TrimSpace(rawPrev), []byte("null")) {
		var prev chargePreviousAttributes
		if prevErr := decodeStrictJSON(rawPrev, &prev); prevErr != nil {
			return adapter.NormalizationResult{}, fmt.Errorf("%w: decode charge previous_attributes: %w", adapter.ErrUnparseablePayload, prevErr)
		}
		if prevRefunded, hasPrev, pErr := parseOptionalNonNegativeAmount("previous_attributes.amount_refunded", prev.AmountRefunded); pErr != nil {
			return adapter.NormalizationResult{}, pErr
		} else if hasPrev {
			delta, subErr := domain.CheckedSubInt64(totalRefunded, prevRefunded)
			if subErr != nil || delta < 0 {
				return adapter.NormalizationResult{}, fmt.Errorf("%w: invalid refund delta (total=%d, prev=%d)", adapter.ErrUnparseablePayload, totalRefunded, prevRefunded)
			}
			refundDelta = delta
		}
	} else if ch.Refunds != nil && len(ch.Refunds.Data) > 0 && ch.Refunds.Data[0].Amount != "" {
		latestAmt, lErr := parseRequiredNonNegativeAmount("charge.refunds.data[0].amount", ch.Refunds.Data[0].Amount)
		if lErr != nil {
			return adapter.NormalizationResult{}, lErr
		}
		refundDelta = latestAmt
	}

	isFullRefund := ch.Refunded || (chargeAmount > 0 && totalRefunded >= chargeAmount)
	status := domain.StatusSettled
	if isFullRefund {
		status = domain.StatusReversed
	}

	extObjID := firstNonEmpty(ch.PaymentIntent, ch.ID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, ch.Created, input.RawEventCreatedAt)

	refundID := ""
	refundReason := ""
	if ch.Refunds != nil && len(ch.Refunds.Data) > 0 {
		refundID = ch.Refunds.Data[0].ID
		refundReason = ch.Refunds.Data[0].Reason
	}

	dataMap := baseCanonicalData(env, "charge", ch.ID)
	dataMap["charge_id"] = ch.ID
	if ch.PaymentIntent != "" {
		dataMap["payment_intent_id"] = ch.PaymentIntent
	}
	if refundID != "" {
		dataMap["refund_id"] = refundID
	}
	if refundReason != "" {
		dataMap["reason"] = refundReason
	}
	dataMap["amount_minor"] = refundDelta
	dataMap["refund_total_minor"] = totalRefunded
	dataMap["charge_amount_minor"] = chargeAmount
	dataMap["partial_refund"] = !isFullRefund
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(domain.DirectionDebit)
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{
		"charge_id":           ch.ID,
		"refund_total_minor":  totalRefunded,
		"charge_amount_minor": chargeAmount,
		"partial_refund":      !isFullRefund,
	}
	if refundID != "" {
		extraMeta["refund_id"] = refundID
	}
	eventMeta := buildStripeMetadata(env, currency, extraMeta)
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, extObjID, domain.EntryRefund, domain.DirectionDebit, refundDelta, currency, status, occurredAt, eventMeta),
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, domain.EventRefundSucceeded, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizeDispute(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	var dp disputeObject
	if err := decodeStrictJSON(rawObj, &dp); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode dispute: %w", adapter.ErrUnparseablePayload, err)
	}
	if strings.TrimSpace(dp.ID) == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: dispute missing id", adapter.ErrUnparseablePayload)
	}

	canonicalType, financial := classifyStripeEventType(providerType, dp.Status)
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	amount, err := parseRequiredNonNegativeAmount("dispute.amount", dp.Amount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	currency, err := parseCurrencyOrErr(dp.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	direction := domain.DirectionDebit
	status := domain.StatusSettled
	switch providerType {
	case "charge.dispute.funds_reinstated":
		direction = domain.DirectionCredit
	case "charge.dispute.closed":
		switch dp.Status {
		case "won":
			direction = domain.DirectionCredit
			status = domain.StatusSettled
		case "lost":
			direction = domain.DirectionDebit
			status = domain.StatusReversed
		}
	}

	extObjID := firstNonEmpty(dp.PaymentIntent, dp.Charge, dp.ID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, dp.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "dispute", dp.ID)
	dataMap["dispute_id"] = dp.ID
	if dp.Charge != "" {
		dataMap["charge_id"] = dp.Charge
	}
	if dp.PaymentIntent != "" {
		dataMap["payment_intent_id"] = dp.PaymentIntent
	}
	if dp.Reason != "" {
		dataMap["reason"] = dp.Reason
	}
	if dp.Status != "" {
		dataMap["provider_status"] = dp.Status
	}
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(direction)
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{"dispute_id": dp.ID}
	if dp.Charge != "" {
		extraMeta["charge_id"] = dp.Charge
	}
	if dp.Reason != "" {
		extraMeta["reason"] = dp.Reason
	}
	eventMeta := buildStripeMetadata(env, currency, extraMeta)
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, extObjID, domain.EntryDispute, direction, amount, currency, status, occurredAt, eventMeta),
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizeTransfer(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
	rawPrev json.RawMessage,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, "")
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var tr transferObject
	if err := decodeStrictJSON(rawObj, &tr); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode transfer: %w", adapter.ErrUnparseablePayload, err)
	}
	if strings.TrimSpace(tr.ID) == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: transfer missing id", adapter.ErrUnparseablePayload)
	}

	amount, err := parseRequiredNonNegativeAmount("transfer.amount", tr.Amount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	currency, err := parseCurrencyOrErr(tr.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	direction := domain.DirectionDebit
	status := domain.StatusSettled
	entryAmount := amount

	if providerType == "transfer.reversed" {
		direction = domain.DirectionCredit
		totalReversed, hasTotalRev, revErr := parseOptionalNonNegativeAmount("transfer.amount_reversed", tr.AmountReversed)
		if revErr != nil {
			return adapter.NormalizationResult{}, revErr
		}
		if hasTotalRev {
			entryAmount = totalReversed
		}
		if len(bytes.TrimSpace(rawPrev)) > 0 && !bytes.Equal(bytes.TrimSpace(rawPrev), []byte("null")) {
			var prev transferPreviousAttributes
			if prevErr := decodeStrictJSON(rawPrev, &prev); prevErr != nil {
				return adapter.NormalizationResult{}, fmt.Errorf("%w: decode transfer previous_attributes: %w", adapter.ErrUnparseablePayload, prevErr)
			}
			if prevRev, hasPrev, pErr := parseOptionalNonNegativeAmount("previous_attributes.amount_reversed", prev.AmountReversed); pErr != nil {
				return adapter.NormalizationResult{}, pErr
			} else if hasPrev && hasTotalRev {
				delta, subErr := domain.CheckedSubInt64(totalReversed, prevRev)
				if subErr != nil || delta < 0 {
					return adapter.NormalizationResult{}, fmt.Errorf("%w: invalid transfer reversal delta", adapter.ErrUnparseablePayload)
				}
				entryAmount = delta
			}
		} else if tr.Reversals != nil && len(tr.Reversals.Data) > 0 && tr.Reversals.Data[0].Amount != "" {
			latestAmt, lErr := parseRequiredNonNegativeAmount("transfer.reversals.data[0].amount", tr.Reversals.Data[0].Amount)
			if lErr != nil {
				return adapter.NormalizationResult{}, lErr
			}
			entryAmount = latestAmt
		}
		if tr.Reversed || (amount > 0 && hasTotalRev && totalReversed >= amount) {
			status = domain.StatusReversed
		}
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, tr.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "transfer", tr.ID)
	dataMap["transfer_id"] = tr.ID
	if tr.Destination != "" {
		dataMap["destination_account_id"] = tr.Destination
	}
	if tr.TransferGroup != "" {
		dataMap["transfer_group"] = tr.TransferGroup
	}
	dataMap["amount_minor"] = entryAmount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(direction)
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{}
	if tr.Destination != "" {
		extraMeta["destination_account_id"] = tr.Destination
	}
	eventMeta := buildStripeMetadata(env, currency, extraMeta)
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, tr.ID, domain.EntryTransfer, direction, entryAmount, currency, status, occurredAt, eventMeta),
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, tr.ID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizePayout(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, "")
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var po payoutObject
	if err := decodeStrictJSON(rawObj, &po); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode payout: %w", adapter.ErrUnparseablePayload, err)
	}
	if strings.TrimSpace(po.ID) == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: payout missing id", adapter.ErrUnparseablePayload)
	}

	amount, err := parseRequiredNonNegativeAmount("payout.amount", po.Amount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	currency, err := parseCurrencyOrErr(po.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	direction := domain.DirectionDebit
	status := domain.StatusPending
	switch providerType {
	case "payout.created":
		status = domain.StatusPending
	case "payout.paid":
		status = domain.StatusSettled
	case "payout.failed":
		direction = domain.DirectionCredit
		status = domain.StatusFailed
	case "payout.canceled":
		direction = domain.DirectionCredit
		status = domain.StatusCanceled
	case "payout.updated":
		switch po.Status {
		case "paid":
			status = domain.StatusSettled
		case "failed":
			direction = domain.DirectionCredit
			status = domain.StatusFailed
		case "canceled":
			direction = domain.DirectionCredit
			status = domain.StatusCanceled
		default:
			status = domain.StatusPending
		}
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, po.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "payout", po.ID)
	dataMap["payout_id"] = po.ID
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(direction)
	if po.Method != "" {
		dataMap["method"] = po.Method
	}
	if po.FailureCode != "" {
		dataMap["failure_code"] = po.FailureCode
	}
	addCurrencyWireHints(dataMap, currency)

	eventMeta := buildStripeMetadata(env, currency, nil)
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, po.ID, domain.EntryPayout, direction, amount, currency, status, occurredAt, eventMeta),
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, po.ID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func normalizeAccountUpdated(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	var acct accountObject
	if err := decodeStrictJSON(rawObj, &acct); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode account: %w", adapter.ErrUnparseablePayload, err)
	}
	if strings.TrimSpace(acct.ID) == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: account missing id", adapter.ErrUnparseablePayload)
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, acct.Created, input.RawEventCreatedAt)

	// Emit only non-PII operational account capabilities (never owner name/email/tax IDs).
	dataMap := baseCanonicalData(env, "account", acct.ID)
	dataMap["account_id"] = acct.ID
	dataMap["charges_enabled"] = acct.ChargesEnabled
	dataMap["payouts_enabled"] = acct.PayoutsEnabled
	dataMap["details_submitted"] = acct.DetailsSubmit
	if acct.Type != "" {
		dataMap["account_type"] = acct.Type
	}
	if acct.Country != "" {
		dataMap["country"] = acct.Country
	}
	if acct.DefaultCurrency != "" {
		if cur, curErr := domain.ParseCurrency(acct.DefaultCurrency); curErr == nil {
			dataMap["default_currency"] = string(cur)
		}
	}

	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	eventMeta := buildStripeMetadata(env, "", nil)

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, domain.EventAccountUpdated, acct.ID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: nil, // Non-financial Connect capability update produces zero ledger entries.
	}, nil
}

func normalizeTreasuryCredit(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	return normalizeTreasuryMovement(input, env, providerType, extEventID, rawObj, "treasury.received_credit", domain.DirectionCredit)
}

func normalizeTreasuryDebit(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	return normalizeTreasuryMovement(input, env, providerType, extEventID, rawObj, "treasury.received_debit", domain.DirectionDebit)
}

func normalizeTreasuryOutboundPayment(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	dir := domain.DirectionDebit
	if providerType == "treasury.outbound_payment.returned" {
		dir = domain.DirectionCredit
	}
	return normalizeTreasuryMovement(input, env, providerType, extEventID, rawObj, "treasury.outbound_payment", dir)
}

func normalizeTreasuryInboundTransfer(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	return normalizeTreasuryMovement(input, env, providerType, extEventID, rawObj, "treasury.inbound_transfer", domain.DirectionCredit)
}

func normalizeTreasuryMovement(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
	objectKind string,
	direction domain.Direction,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, "")
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var obj treasuryObject
	if err := decodeStrictJSON(rawObj, &obj); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode %s: %w", adapter.ErrUnparseablePayload, objectKind, err)
	}
	if strings.TrimSpace(obj.ID) == "" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: %s missing id", adapter.ErrUnparseablePayload, objectKind)
	}

	amount, err := parseRequiredNonNegativeAmount(objectKind+".amount", obj.Amount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	currency, err := parseCurrencyOrErr(obj.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	status := mapTreasuryStatus(providerType, obj.Status)
	occurredAt := parseUnixTimestampOrFallback(env.Created, obj.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, objectKind, obj.ID)
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(direction)
	if obj.FinancialAccount != "" {
		dataMap["financial_account_id"] = obj.FinancialAccount
	}
	if obj.Network != "" {
		dataMap["network"] = obj.Network
	}
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{}
	if obj.FinancialAccount != "" {
		extraMeta["financial_account_id"] = obj.FinancialAccount
	}
	if obj.Network != "" {
		extraMeta["network"] = obj.Network
	}
	eventMeta := buildStripeMetadata(env, currency, extraMeta)
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, obj.ID, domain.EntryTransfer, direction, amount, currency, status, occurredAt, eventMeta),
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, obj.ID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func mapTreasuryStatus(providerType, objStatus string) domain.TransactionStatus {
	switch {
	case strings.HasSuffix(providerType, ".posted"), strings.HasSuffix(providerType, ".succeeded"):
		return domain.StatusSettled
	case strings.HasSuffix(providerType, ".returned"):
		return domain.StatusReversed
	case strings.HasSuffix(providerType, ".failed"):
		return domain.StatusFailed
	case strings.HasSuffix(providerType, ".canceled"):
		return domain.StatusCanceled
	}
	switch objStatus {
	case "succeeded", "posted":
		return domain.StatusSettled
	case "returned":
		return domain.StatusReversed
	case "failed":
		return domain.StatusFailed
	case "canceled":
		return domain.StatusCanceled
	default:
		return domain.StatusPending
	}
}

func normalizeUnclassified(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	var hdr genericObjectHeader
	if err := decodeStrictJSON(rawObj, &hdr); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode unclassified stripe object: %w", adapter.ErrUnparseablePayload, err)
	}

	extObjID := strings.TrimSpace(hdr.ID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, hdr.Created, input.RawEventCreatedAt)

	// Emit strictly sanitized metadata (never copying unknown object fields that may contain PII).
	dataMap := baseCanonicalData(env, firstNonEmpty(hdr.Object, "unknown"), extObjID)
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	eventMeta := buildStripeMetadata(env, "", nil)

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, domain.EventUnclassified, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: nil,
	}, nil
}

func newCanonicalEvent(
	input adapter.NormalizeInput,
	providerType string,
	extEventID string,
	eventType domain.EventType,
	extObjID string,
	occurredAt time.Time,
	data json.RawMessage,
	metadata json.RawMessage,
) domain.CanonicalEvent {
	return domain.CanonicalEvent{
		TenantID:          input.TenantID,
		Environment:       input.Environment,
		SourceID:          input.SourceID,
		RawEventID:        input.RawEventID,
		RawEventCreatedAt: input.RawEventCreatedAt.UTC(),
		Provider:          adapter.ProviderStripe,
		ProviderEventType: providerType,
		ExternalEventID:   extEventID,
		EventType:         eventType,
		ExternalObjectID:  extObjID,
		OccurredAt:        occurredAt.UTC(),
		Data:              data,
		Metadata:          metadata,
	}
}

func newLedgerEntry(
	input adapter.NormalizeInput,
	extObjID string,
	entryType domain.EntryType,
	direction domain.Direction,
	amountMinor int64,
	currency domain.Currency,
	status domain.TransactionStatus,
	occurredAt time.Time,
	metadata json.RawMessage,
) domain.LedgerEntry {
	return domain.LedgerEntry{
		TenantID:         input.TenantID,
		Environment:      input.Environment,
		SourceID:         input.SourceID,
		ExternalObjectID: extObjID,
		EntryType:        entryType,
		Direction:        direction,
		AmountMinor:      amountMinor,
		Currency:         currency,
		Status:           status,
		OccurredAt:       occurredAt.UTC(),
		Metadata:         metadata,
	}
}

func baseCanonicalData(env eventEnvelope, providerObject, objectID string) map[string]any {
	m := map[string]any{
		"provider_object": providerObject,
		"livemode":        env.Livemode,
	}
	if objectID != "" {
		m["object_id"] = objectID
	}
	if env.APIVersion != "" {
		m["api_version"] = env.APIVersion
	}
	if env.Account != "" {
		m["stripe_account_id"] = env.Account
	}
	return m
}

func addCurrencyWireHints(m map[string]any, currency domain.Currency) {
	if isStripeWireZeroDecimalOverride(currency) {
		m["stripe_wire_zero_decimal"] = true
	}
}

func buildStripeMetadata(env eventEnvelope, currency domain.Currency, extra map[string]any) json.RawMessage {
	m := make(map[string]any, len(extra)+2)
	for k, v := range extra {
		m[k] = v
	}
	if env.Account != "" {
		m["stripe_account_id"] = env.Account
	}
	if currency != "" && isStripeWireZeroDecimalOverride(currency) {
		m["stripe_wire_zero_decimal"] = true
	}
	if len(m) == 0 {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	return raw
}

func marshalJSONObject(m map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical data: %w", err)
	}
	return raw, nil
}

func extractDisputeStatus(rawData json.RawMessage) string {
	var dataEnv eventDataEnvelope
	if err := decodeStrictJSON(rawData, &dataEnv); err != nil {
		return ""
	}
	var hdr genericObjectHeader
	if err := decodeStrictJSON(dataEnv.Object, &hdr); err != nil {
		return ""
	}
	return strings.TrimSpace(hdr.Status)
}

func validateEventID(id string) error {
	if id == "" {
		return fmt.Errorf("%w: missing Stripe event id", adapter.ErrInvalidPayload)
	}
	if len(id) > domain.MaxExternalIDLength {
		return fmt.Errorf("%w: Stripe event id exceeds %d bytes", adapter.ErrInvalidPayload, domain.MaxExternalIDLength)
	}
	if !utf8.ValidString(id) {
		return fmt.Errorf("%w: Stripe event id must be valid UTF-8", adapter.ErrInvalidPayload)
	}
	for i := range len(id) {
		if id[i] < 0x20 || id[i] == 0x7f {
			return fmt.Errorf("%w: Stripe event id must not contain control characters", adapter.ErrInvalidPayload)
		}
	}
	return nil
}
