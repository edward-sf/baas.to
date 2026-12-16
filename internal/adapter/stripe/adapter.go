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

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/domain"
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
	if err := validateEventID(env.ID); err != nil {
		return "", err
	}
	return env.ID, nil
}

// ClassifyEvent maps a Stripe webhook event type into a canonical domain.EventType
// and reports whether the event produces immutable financial ledger entries.
func (Adapter) ClassifyEvent(_ context.Context, input adapter.ClassifyInput) (adapter.EventClassification, error) {
	providerType := strings.TrimSpace(input.ProviderEventType)
	var env eventEnvelope
	var parsedEnv bool
	needsObjectInspect := providerType == "" ||
		providerType == "charge.succeeded" ||
		providerType == "charge.dispute.created" ||
		providerType == "charge.dispute.closed" ||
		providerType == "refund.updated" ||
		providerType == "charge.refund.updated"

	if needsObjectInspect && len(bytes.TrimSpace(input.RawBody)) > 0 {
		if err := decodeStrictJSON(input.RawBody, &env); err != nil {
			return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
		}
		parsedEnv = true
		if providerType == "" {
			providerType = strings.TrimSpace(env.Type)
		}
	}
	if providerType == "" {
		return adapter.EventClassification{}, fmt.Errorf("%w: missing Stripe event type", adapter.ErrInvalidPayload)
	}

	var hdr genericObjectHeader
	if parsedEnv && (providerType == "charge.succeeded" ||
		providerType == "charge.dispute.created" ||
		providerType == "charge.dispute.closed" ||
		providerType == "refund.updated" ||
		providerType == "charge.refund.updated") {
		var err error
		hdr, err = extractObjectHeader(env.Data, providerType)
		if err != nil {
			return adapter.EventClassification{}, fmt.Errorf("%w: %w", adapter.ErrInvalidPayload, err)
		}
	}

	canonicalType, financial := classifyStripeEventType(providerType, hdr)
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
	if env.Object != "" && env.Object != "event" {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: unexpected stripe object %q, want event", adapter.ErrUnparseablePayload, env.Object)
	}
	if env.ID != "" && input.ExternalEventID != "" && env.ID != input.ExternalEventID {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: stripe event id %q does not match external_event_id %q", adapter.ErrUnparseablePayload, env.ID, input.ExternalEventID)
	}

	providerType, err := validateStrictID("event.type", firstNonEmpty(env.Type, input.ProviderEventType), true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	extEventID, err := validateStrictID("event.id", firstNonEmpty(input.ExternalEventID, env.ID), true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var dataEnv eventDataEnvelope
	if decErr := decodeStrictJSON(env.Data, &dataEnv); decErr != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode stripe data: %w", adapter.ErrUnparseablePayload, decErr)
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
	case providerType == "charge.refund.updated" || strings.HasPrefix(providerType, "refund."):
		return normalizeRefund(input, env, providerType, extEventID, dataEnv.Object, dataEnv.PreviousAttributes)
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

func isDisputeWarningInquiry(status string) bool {
	return strings.HasPrefix(status, "warning_")
}

func classifyStripeEventType(providerType string, hdr genericObjectHeader) (domain.EventType, bool) {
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
		if !hdr.isCaptured() {
			return domain.EventPaymentAuthorized, true
		}
		return domain.EventPaymentSucceeded, true
	case "charge.failed":
		return domain.EventPaymentFailed, true
	case "charge.expired":
		return domain.EventPaymentCanceled, true
	case "charge.refunded":
		return domain.EventRefundSucceeded, true
	case "refund.created":
		return domain.EventRefundCreated, false
	case "refund.failed":
		return domain.EventRefundFailed, true
	case "refund.updated", "charge.refund.updated":
		if hdr.Status == "failed" {
			if hdr.refundFailedTransition != nil && !*hdr.refundFailedTransition {
				return domain.EventRefundUpdated, false
			}
			return domain.EventRefundFailed, true
		}
		return domain.EventRefundUpdated, false

	// Payments — Disputes
	// Only dispute.created (non-warning) and dispute.closed (won/lost) emit ledger entries so
	// supplementary timing/evidence events (updated, funds_withdrawn, funds_reinstated, warning_*)
	// never double-count disputed funds. (Stateless per-event trade-off: a warning_* inquiry that
	// later escalates to a chargeback without a new dispute.created event relies on dispute.closed
	// or downstream reconciliation.)
	case "charge.dispute.created":
		if isDisputeWarningInquiry(hdr.Status) {
			return domain.EventDisputeCreated, false
		}
		return domain.EventDisputeCreated, true
	case "charge.dispute.updated", "charge.dispute.funds_withdrawn":
		return domain.EventDisputeUpdated, false
	case "charge.dispute.funds_reinstated":
		return domain.EventDisputeWon, false
	case "charge.dispute.closed":
		if isDisputeWarningInquiry(hdr.Status) {
			return domain.EventDisputeClosed, false
		}
		switch hdr.Status {
		case "won":
			return domain.EventDisputeWon, true
		case "lost":
			return domain.EventDisputeLost, true
		default:
			return domain.EventDisputeClosed, false
		}

	// Connect — Transfers, Payouts, Accounts
	case "transfer.created":
		return domain.EventTransferCreated, true
	case "transfer.updated":
		return domain.EventTransferUpdated, false
	case "transfer.reversed":
		return domain.EventTransferReversed, true
	case "payout.created":
		return domain.EventPayoutCreated, true
	case "payout.updated":
		return domain.EventPayoutUpdated, false
	case "payout.paid":
		return domain.EventPayoutPaid, true
	case "payout.failed":
		return domain.EventPayoutFailed, true
	case "payout.canceled":
		return domain.EventPayoutCanceled, true
	case "account.updated":
		return domain.EventAccountUpdated, false

	// Treasury
	case "treasury.received_credit.created", "treasury.received_credit.succeeded":
		return domain.EventTreasuryCreditReceived, true
	case "treasury.received_credit.failed":
		return domain.EventTreasuryCreditFailed, true
	case "treasury.received_debit.created":
		return domain.EventTreasuryDebitReceived, true
	case "treasury.outbound_payment.created", "treasury.outbound_payment.processing":
		return domain.EventTreasuryOutboundPaymentCreated, true
	case "treasury.outbound_payment.expected_arrival_date_updated":
		return domain.EventTreasuryOutboundPaymentUpdated, false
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
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{})
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var pi paymentIntentObject
	if err := decodeStrictJSON(rawObj, &pi); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode payment_intent: %w", adapter.ErrUnparseablePayload, err)
	}
	piID, err := validateStrictID("payment_intent.id", pi.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	latestChargeID, err := validateStrictID("payment_intent.latest_charge", string(pi.LatestCharge), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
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
		} else if ok {
			// Preserve explicit 0 (e.g. authorization released or fully captured) instead of falling back to pi.Amount.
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

	dataMap := baseCanonicalData(env, "payment_intent", piID)
	dataMap["payment_intent_id"] = piID
	dataMap["amount_minor"] = entryAmount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(domain.DirectionCredit)
	if latestChargeID != "" {
		dataMap["charge_id"] = latestChargeID
	}
	if pi.CancellationReason != "" {
		dataMap["cancellation_reason"] = pi.CancellationReason
	}
	if hasAppFee && appFee > 0 && providerType == "payment_intent.succeeded" {
		dataMap["application_fee_minor"] = appFee
	}
	addCurrencyWireHints(dataMap, currency)

	eventMeta, err := buildStripeMetadata(env, currency, map[string]any{"provider_object": "payment_intent"})
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, piID, entryType, domain.DirectionCredit, entryAmount, currency, status, occurredAt, eventMeta),
	}
	if providerType == "payment_intent.succeeded" && hasAppFee && appFee > 0 {
		feeMeta, feeErr := buildStripeMetadata(env, currency, map[string]any{
			"provider_object": "payment_intent",
			"fee_kind":        "application_fee",
		})
		if feeErr != nil {
			return adapter.NormalizationResult{}, feeErr
		}
		entries = append(entries, newLedgerEntry(
			input, piID, domain.EntryFee, domain.DirectionDebit, appFee, currency, domain.StatusSettled, occurredAt, feeMeta,
		))
	}

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, piID, occurredAt, dataJSON, eventMeta),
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
	var ch chargeObject
	if err := decodeStrictJSON(rawObj, &ch); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode charge: %w", adapter.ErrUnparseablePayload, err)
	}
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{Captured: ch.Captured})
	if !financial {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	chID, err := validateStrictID("charge.id", ch.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	piID, err := validateStrictID("charge.payment_intent", string(ch.PaymentIntent), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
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
		settled     = false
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
		if !ch.isCaptured() {
			// Manual-capture authorization: funds are held, NOT yet captured or settled.
			canonicalType = domain.EventPaymentAuthorized
			entryType = domain.EntryAuthorization
			status = domain.StatusAuthorized
		} else {
			settled = true
			entryType = domain.EntrySettlement
			status = domain.StatusSettled
			if capAmt, ok, capErr := parseOptionalNonNegativeAmount("charge.amount_captured", ch.AmountCaptured); capErr != nil {
				return adapter.NormalizationResult{}, capErr
			} else if ok && capAmt > 0 {
				entryAmount = capAmt
			}
		}
	case "charge.failed":
		entryType = domain.EntryAuthorization
		status = domain.StatusFailed
	case "charge.expired":
		entryType = domain.EntryAuthorization
		status = domain.StatusCanceled
	default:
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	extObjID := firstNonEmpty(piID, chID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, ch.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "charge", chID)
	dataMap["charge_id"] = chID
	if piID != "" {
		dataMap["payment_intent_id"] = piID
	}
	dataMap["amount_minor"] = entryAmount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(domain.DirectionCredit)
	dataMap["captured"] = ch.isCaptured()
	if ch.FailureCode != "" {
		dataMap["failure_code"] = ch.FailureCode
	}
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{
		"provider_object": "charge",
		"charge_id":       chID,
	}
	if piID != "" {
		extraMeta["payment_intent_id"] = piID
	}
	eventMeta, err := buildStripeMetadata(env, currency, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	entries := []domain.LedgerEntry{
		newLedgerEntry(input, extObjID, entryType, domain.DirectionCredit, entryAmount, currency, status, occurredAt, eventMeta),
	}

	if settled {
		appFee, hasAppFee, feeErr := parseOptionalNonNegativeAmount("charge.application_fee_amount", ch.ApplicationFeeAmount)
		if feeErr != nil {
			return adapter.NormalizationResult{}, feeErr
		}
		fees, resolveErr := resolveChargeFees(ch.BalanceTransaction, currency, appFee, hasAppFee)
		if resolveErr != nil {
			return adapter.NormalizationResult{}, resolveErr
		}
		for _, f := range fees {
			switch f.FeeKind {
			case "application_fee":
				dataMap["application_fee_minor"] = f.Amount
			case "stripe_fee", "stripe_processing_fee":
				dataMap["processing_fee_minor"] = f.Amount
				dataMap["processing_fee_currency"] = string(f.Currency)
			}
			feeMeta, mErr := buildStripeMetadata(env, f.Currency, map[string]any{
				"provider_object": "charge",
				"charge_id":       chID,
				"fee_kind":        f.FeeKind,
			})
			if mErr != nil {
				return adapter.NormalizationResult{}, mErr
			}
			entries = append(entries, newLedgerEntry(
				input, extObjID, domain.EntryFee, domain.DirectionDebit, f.Amount, f.Currency, domain.StatusSettled, occurredAt, feeMeta,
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
	chID, err := validateStrictID("charge.id", ch.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	piID, err := validateStrictID("charge.payment_intent", string(ch.PaymentIntent), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	chargeAmount, err := parseRequiredNonNegativeAmount("charge.amount", ch.Amount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	amountCaptured, hasCaptured, err := parseOptionalNonNegativeAmount("charge.amount_captured", ch.AmountCaptured)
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

	// Compute exact incremental refund delta without ever double-counting prior partial refunds.
	refundDelta, err := resolveRefundDelta(totalRefunded, ch.Refunds, rawPrev)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	effectiveChargeAmount := chargeAmount
	if hasCaptured && amountCaptured > 0 {
		effectiveChargeAmount = amountCaptured
	}
	isFullRefund := ch.Refunded || (effectiveChargeAmount > 0 && totalRefunded >= effectiveChargeAmount)
	status := domain.StatusSettled
	if isFullRefund {
		status = domain.StatusReversed
	}

	extObjID := firstNonEmpty(piID, chID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, ch.Created, input.RawEventCreatedAt)

	refundID := ""
	refundReason := ""
	if latest, idx := latestEffectiveRefund(ch.Refunds); latest != nil {
		refundID, err = validateStrictID(fmt.Sprintf("charge.refunds.data[%d].id", idx), latest.ID, false)
		if err != nil {
			return adapter.NormalizationResult{}, err
		}
		refundReason = latest.Reason
	}

	dataMap := baseCanonicalData(env, "charge", chID)
	dataMap["charge_id"] = chID
	if piID != "" {
		dataMap["payment_intent_id"] = piID
	}
	if refundID != "" {
		dataMap["refund_id"] = refundID
	}
	if refundReason != "" {
		dataMap["reason"] = refundReason
	}
	dataMap["amount_minor"] = refundDelta
	dataMap["refund_total_minor"] = totalRefunded
	dataMap["charge_amount_minor"] = effectiveChargeAmount
	dataMap["partial_refund"] = !isFullRefund
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(domain.DirectionDebit)
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{
		"provider_object":     "charge",
		"charge_id":           chID,
		"refund_total_minor":  totalRefunded,
		"charge_amount_minor": effectiveChargeAmount,
		"partial_refund":      !isFullRefund,
	}
	if refundID != "" {
		extraMeta["refund_id"] = refundID
	}
	eventMeta, err := buildStripeMetadata(env, currency, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	// Avoid zero-delta ledger pollution on non-amount updates unless transitioning to StatusReversed.
	var entries []domain.LedgerEntry
	if refundDelta > 0 || isFullRefund {
		entries = []domain.LedgerEntry{
			newLedgerEntry(input, extObjID, domain.EntryRefund, domain.DirectionDebit, refundDelta, currency, status, occurredAt, eventMeta),
		}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, domain.EventRefundSucceeded, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func resolveRefundDelta(totalRefunded int64, refunds *refundList, rawPrev json.RawMessage) (int64, error) {
	trimmedPrev := bytes.TrimSpace(rawPrev)
	hasPrevObj := len(trimmedPrev) > 0 && !bytes.Equal(trimmedPrev, []byte("null"))
	if hasPrevObj {
		var prev chargePreviousAttributes
		if err := decodeStrictJSON(trimmedPrev, &prev); err != nil {
			return 0, fmt.Errorf("%w: decode charge previous_attributes: %w", adapter.ErrUnparseablePayload, err)
		}
		if prevRefunded, hasPrevAmt, pErr := parseOptionalNonNegativeAmount("previous_attributes.amount_refunded", prev.AmountRefunded); pErr != nil {
			return 0, pErr
		} else if hasPrevAmt {
			delta, subErr := domain.CheckedSubInt64(totalRefunded, prevRefunded)
			if subErr != nil || delta < 0 {
				return 0, fmt.Errorf("%w: invalid refund delta (total=%d, prev=%d)", adapter.ErrUnparseablePayload, totalRefunded, prevRefunded)
			}
			return delta, nil
		}
		// Non-null previous_attributes did not modify amount_refunded (e.g. metadata/status update):
		// do NOT re-emit cumulative totalRefunded.
		return 0, nil
	}

	if latest, idx := latestEffectiveRefund(refunds); latest != nil && latest.Amount != "" {
		latestAmt, err := parseRequiredNonNegativeAmount(fmt.Sprintf("charge.refunds.data[%d].amount", idx), latest.Amount)
		if err != nil {
			return 0, err
		}
		return latestAmt, nil
	}
	return totalRefunded, nil
}

func latestEffectiveRefund(list *refundList) (item *refundItem, idx int) {
	if list == nil {
		return nil, -1
	}
	for i := range list.Data {
		st := list.Data[i].Status
		if st != "failed" && st != "canceled" {
			return &list.Data[i], i
		}
	}
	return nil, -1
}

// refundTransitionedToFailed reports whether a refund.updated / charge.refund.updated
// event represents a real transition into "failed". When data.previous_attributes is
// present and either omits "status" (e.g. a metadata-only edit on an already-failed
// refund) or already had status "failed", this returns false so no duplicate
// compensating credit entry is emitted.
func refundTransitionedToFailed(rawPrev json.RawMessage) (bool, error) {
	trimmedPrev := bytes.TrimSpace(rawPrev)
	if len(trimmedPrev) == 0 || bytes.Equal(trimmedPrev, []byte("null")) {
		return true, nil
	}
	var prev refundPreviousAttributes
	if err := decodeStrictJSON(trimmedPrev, &prev); err != nil {
		return false, fmt.Errorf("%w: decode refund previous_attributes: %w", adapter.ErrUnparseablePayload, err)
	}
	return prev.Status != "" && prev.Status != "failed", nil
}

func normalizeRefund(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
	rawPrev json.RawMessage,
) (adapter.NormalizationResult, error) {
	// Unknown future refund.* event types delegate to normalizeUnclassified before requiring refund money fields.
	if providerType != "refund.created" &&
		providerType != "refund.failed" &&
		providerType != "refund.updated" &&
		providerType != "charge.refund.updated" {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var rf refundObject
	if err := decodeStrictJSON(rawObj, &rf); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode refund: %w", adapter.ErrUnparseablePayload, err)
	}
	rfID, err := validateStrictID("refund.id", rf.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	chID, err := validateStrictID("refund.charge", string(rf.Charge), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	piID, err := validateStrictID("refund.payment_intent", string(rf.PaymentIntent), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	amount, err := parseRequiredNonNegativeAmount("refund.amount", rf.Amount)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	currency, err := parseCurrencyOrErr(rf.Currency)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	hdr := genericObjectHeader{Status: rf.Status}
	if providerType == "refund.updated" || providerType == "charge.refund.updated" {
		transitioned, prevErr := refundTransitionedToFailed(rawPrev)
		if prevErr != nil {
			return adapter.NormalizationResult{}, prevErr
		}
		hdr.refundFailedTransition = &transitioned
	}

	canonicalType, financial := classifyStripeEventType(providerType, hdr)
	if canonicalType == domain.EventUnclassified {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	extObjID := firstNonEmpty(piID, chID, rfID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, rf.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "refund", rfID)
	dataMap["refund_id"] = rfID
	if chID != "" {
		dataMap["charge_id"] = chID
	}
	if piID != "" {
		dataMap["payment_intent_id"] = piID
	}
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)
	if rf.Status != "" {
		dataMap["provider_status"] = rf.Status
	}
	if rf.Reason != "" {
		dataMap["reason"] = rf.Reason
	}
	if rf.FailureReason != "" {
		dataMap["failure_reason"] = rf.FailureReason
	}
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{"provider_object": "refund", "refund_id": rfID}
	if chID != "" {
		extraMeta["charge_id"] = chID
	}
	eventMeta, err := buildStripeMetadata(env, currency, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	// Only async refund failures (or real transitions to "failed") emit a compensating credit entry;
	// refund.created and non-transition updates emit canonical events only so they never double-count.
	var entries []domain.LedgerEntry
	if financial {
		dataMap["direction"] = string(domain.DirectionCredit)
		dataMap["status"] = string(domain.StatusSettled)
		entries = []domain.LedgerEntry{
			newLedgerEntry(input, extObjID, domain.EntryRefund, domain.DirectionCredit, amount, currency, domain.StatusSettled, occurredAt, eventMeta),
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
	dpID, err := validateStrictID("dispute.id", dp.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	chID, err := validateStrictID("dispute.charge", string(dp.Charge), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	piID, err := validateStrictID("dispute.payment_intent", string(dp.PaymentIntent), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{Status: dp.Status})
	if canonicalType == domain.EventUnclassified {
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

	extObjID := firstNonEmpty(piID, chID, dpID)
	occurredAt := parseUnixTimestampOrFallback(env.Created, dp.Created, input.RawEventCreatedAt)

	isInquiry := isDisputeWarningInquiry(dp.Status)
	dataMap := baseCanonicalData(env, "dispute", dpID)
	dataMap["dispute_id"] = dpID
	if chID != "" {
		dataMap["charge_id"] = chID
	}
	if piID != "" {
		dataMap["payment_intent_id"] = piID
	}
	if dp.Reason != "" {
		dataMap["reason"] = dp.Reason
	}
	if dp.Status != "" {
		dataMap["provider_status"] = dp.Status
	}
	if isInquiry {
		dataMap["inquiry"] = true
	}
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{"provider_object": "dispute", "dispute_id": dpID}
	if chID != "" {
		extraMeta["charge_id"] = chID
	}
	if dp.Reason != "" {
		extraMeta["reason"] = dp.Reason
	}

	var entries []domain.LedgerEntry
	if financial {
		var (
			direction   = domain.DirectionDebit
			status      = domain.StatusSettled
			entryAmount = amount
		)
		if providerType == "charge.dispute.closed" {
			switch dp.Status {
			case "won":
				direction = domain.DirectionCredit
				status = domain.StatusSettled
				extraMeta["dispute_outcome"] = "won"
			case "lost":
				// Dispute debit was already booked on charge.dispute.created; emit a 0-amount
				// state-transition entry so transactions.status advances to reversed without
				// double-counting disputed_amount_minor.
				direction = domain.DirectionDebit
				status = domain.StatusReversed
				entryAmount = 0
				extraMeta["dispute_outcome"] = "lost"
				extraMeta["dispute_amount_minor"] = amount
			}
		}
		dataMap["status"] = string(status)
		dataMap["direction"] = string(direction)

		eventMeta, metaErr := buildStripeMetadata(env, currency, extraMeta)
		if metaErr != nil {
			return adapter.NormalizationResult{}, metaErr
		}
		dataJSON, jsonErr := marshalJSONObject(dataMap)
		if jsonErr != nil {
			return adapter.NormalizationResult{}, jsonErr
		}
		entries = []domain.LedgerEntry{
			newLedgerEntry(input, extObjID, domain.EntryDispute, direction, entryAmount, currency, status, occurredAt, eventMeta),
		}
		return adapter.NormalizationResult{
			Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, extObjID, occurredAt, dataJSON, eventMeta),
			LedgerEntries: entries,
		}, nil
	}

	eventMeta, err := buildStripeMetadata(env, currency, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, extObjID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: nil,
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
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{})
	if canonicalType == domain.EventUnclassified {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var tr transferObject
	if err := decodeStrictJSON(rawObj, &tr); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode transfer: %w", adapter.ErrUnparseablePayload, err)
	}
	trID, err := validateStrictID("transfer.id", tr.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	destID, err := validateStrictID("transfer.destination", string(tr.Destination), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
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
	var (
		totalReversed   int64
		reversalID      string
		isFullReversal  bool
		isReversalEvent = providerType == "transfer.reversed"
	)

	if isReversalEvent {
		direction = domain.DirectionCredit
		var revErr error
		totalReversed, revErr = parseRequiredNonNegativeAmount("transfer.amount_reversed", tr.AmountReversed)
		if revErr != nil {
			return adapter.NormalizationResult{}, revErr
		}
		entryAmount, revErr = resolveTransferReversalDelta(totalReversed, tr.Reversals, rawPrev)
		if revErr != nil {
			return adapter.NormalizationResult{}, revErr
		}
		if tr.Reversals != nil && len(tr.Reversals.Data) > 0 {
			reversalID, err = validateStrictID("transfer.reversals.data[0].id", tr.Reversals.Data[0].ID, false)
			if err != nil {
				return adapter.NormalizationResult{}, err
			}
		}
		isFullReversal = tr.Reversed || (amount > 0 && totalReversed >= amount)
		if isFullReversal {
			status = domain.StatusReversed
		}
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, tr.Created, input.RawEventCreatedAt)

	dataMap := baseCanonicalData(env, "transfer", trID)
	dataMap["transfer_id"] = trID
	if destID != "" {
		dataMap["destination_account_id"] = destID
	}
	if tr.TransferGroup != "" {
		dataMap["transfer_group"] = tr.TransferGroup
	}
	dataMap["amount_minor"] = entryAmount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(direction)
	if isReversalEvent {
		dataMap["reversed_total_minor"] = totalReversed
		dataMap["transfer_amount_minor"] = amount
		dataMap["partial_reversal"] = !isFullReversal
		if reversalID != "" {
			dataMap["reversal_id"] = reversalID
		}
	}
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{"provider_object": "transfer"}
	if destID != "" {
		extraMeta["destination_account_id"] = destID
	}
	if isReversalEvent {
		extraMeta["reversed_total_minor"] = totalReversed
		extraMeta["transfer_amount_minor"] = amount
		extraMeta["partial_reversal"] = !isFullReversal
		if reversalID != "" {
			extraMeta["reversal_id"] = reversalID
		}
	}
	eventMeta, err := buildStripeMetadata(env, currency, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var entries []domain.LedgerEntry
	if financial && (!isReversalEvent || entryAmount > 0 || isFullReversal) {
		entries = []domain.LedgerEntry{
			newLedgerEntry(input, trID, domain.EntryTransfer, direction, entryAmount, currency, status, occurredAt, eventMeta),
		}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, trID, occurredAt, dataJSON, eventMeta),
		LedgerEntries: entries,
	}, nil
}

func resolveTransferReversalDelta(totalReversed int64, reversals *reversalList, rawPrev json.RawMessage) (int64, error) {
	trimmedPrev := bytes.TrimSpace(rawPrev)
	hasPrevObj := len(trimmedPrev) > 0 && !bytes.Equal(trimmedPrev, []byte("null"))
	if hasPrevObj {
		var prev transferPreviousAttributes
		if err := decodeStrictJSON(trimmedPrev, &prev); err != nil {
			return 0, fmt.Errorf("%w: decode transfer previous_attributes: %w", adapter.ErrUnparseablePayload, err)
		}
		if prevRev, hasPrevAmt, pErr := parseOptionalNonNegativeAmount("previous_attributes.amount_reversed", prev.AmountReversed); pErr != nil {
			return 0, pErr
		} else if hasPrevAmt {
			delta, subErr := domain.CheckedSubInt64(totalReversed, prevRev)
			if subErr != nil || delta < 0 {
				return 0, fmt.Errorf("%w: invalid transfer reversal delta (total=%d, prev=%d)", adapter.ErrUnparseablePayload, totalReversed, prevRev)
			}
			return delta, nil
		}
		return 0, nil
	}

	if reversals != nil && len(reversals.Data) > 0 && reversals.Data[0].Amount != "" {
		latestAmt, err := parseRequiredNonNegativeAmount("transfer.reversals.data[0].amount", reversals.Data[0].Amount)
		if err != nil {
			return 0, err
		}
		return latestAmt, nil
	}
	return totalReversed, nil
}

func normalizePayout(
	input adapter.NormalizeInput,
	env eventEnvelope,
	providerType string,
	extEventID string,
	rawObj json.RawMessage,
) (adapter.NormalizationResult, error) {
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{})
	if canonicalType == domain.EventUnclassified {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var po payoutObject
	if err := decodeStrictJSON(rawObj, &po); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode payout: %w", adapter.ErrUnparseablePayload, err)
	}
	poID, err := validateStrictID("payout.id", po.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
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

	dataMap := baseCanonicalData(env, "payout", poID)
	dataMap["payout_id"] = poID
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

	eventMeta, err := buildStripeMetadata(env, currency, map[string]any{"provider_object": "payout"})
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var entries []domain.LedgerEntry
	if financial {
		entries = []domain.LedgerEntry{
			newLedgerEntry(input, poID, domain.EntryPayout, direction, amount, currency, status, occurredAt, eventMeta),
		}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, poID, occurredAt, dataJSON, eventMeta),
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
	acctID, err := validateStrictID("account.id", acct.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	occurredAt := parseUnixTimestampOrFallback(env.Created, acct.Created, input.RawEventCreatedAt)

	// Emit only non-PII operational account capabilities (never owner name/email/tax IDs).
	dataMap := baseCanonicalData(env, "account", acctID)
	dataMap["account_id"] = acctID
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
	eventMeta, err := buildStripeMetadata(env, "", map[string]any{"provider_object": "account"})
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, domain.EventAccountUpdated, acctID, occurredAt, dataJSON, eventMeta),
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
	// Outbound payment debits FinancialAccount on creation; failed, canceled, and returned
	// outcomes credit the held/sent funds back to the FinancialAccount (matching payout.*).
	switch providerType {
	case "treasury.outbound_payment.failed",
		"treasury.outbound_payment.canceled",
		"treasury.outbound_payment.returned":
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
	canonicalType, financial := classifyStripeEventType(providerType, genericObjectHeader{})
	if canonicalType == domain.EventUnclassified {
		return normalizeUnclassified(input, env, providerType, extEventID, rawObj)
	}

	var obj treasuryObject
	if err := decodeStrictJSON(rawObj, &obj); err != nil {
		return adapter.NormalizationResult{}, fmt.Errorf("%w: decode %s: %w", adapter.ErrUnparseablePayload, objectKind, err)
	}
	objID, err := validateStrictID(objectKind+".id", obj.ID, true)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	faID, err := validateStrictID(objectKind+".financial_account", string(obj.FinancialAccount), false)
	if err != nil {
		return adapter.NormalizationResult{}, err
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

	dataMap := baseCanonicalData(env, objectKind, objID)
	dataMap["amount_minor"] = amount
	dataMap["currency"] = string(currency)
	dataMap["status"] = string(status)
	dataMap["direction"] = string(direction)
	if faID != "" {
		dataMap["financial_account_id"] = faID
	}
	if obj.Network != "" {
		dataMap["network"] = obj.Network
	}
	addCurrencyWireHints(dataMap, currency)

	extraMeta := map[string]any{"provider_object": objectKind}
	if faID != "" {
		extraMeta["financial_account_id"] = faID
	}
	if obj.Network != "" {
		extraMeta["network"] = obj.Network
	}
	eventMeta, err := buildStripeMetadata(env, currency, extraMeta)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

	var entries []domain.LedgerEntry
	if financial {
		entries = []domain.LedgerEntry{
			newLedgerEntry(input, objID, domain.EntryTransfer, direction, amount, currency, status, occurredAt, eventMeta),
		}
	}
	return adapter.NormalizationResult{
		Event:         newCanonicalEvent(input, providerType, extEventID, canonicalType, objID, occurredAt, dataJSON, eventMeta),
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

	extObjID, err := validateStrictID("data.object.id", hdr.ID, false)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	occurredAt := parseUnixTimestampOrFallback(env.Created, hdr.Created, input.RawEventCreatedAt)

	// Emit strictly sanitized metadata (never copying unknown object fields that may contain PII).
	dataMap := baseCanonicalData(env, firstNonEmpty(hdr.Object, "unknown"), extObjID)
	dataJSON, err := marshalJSONObject(dataMap)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}
	eventMeta, err := buildStripeMetadata(env, "", nil)
	if err != nil {
		return adapter.NormalizationResult{}, err
	}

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
	if units, ok := stripeWireMinorUnitsOverride(currency); ok {
		m["stripe_wire_minor_units"] = units
		if units == 0 {
			m["stripe_wire_zero_decimal"] = true
		}
	}
}

func buildStripeMetadata(env eventEnvelope, currency domain.Currency, extra map[string]any) (json.RawMessage, error) {
	m := make(map[string]any, len(extra)+3)
	for k, v := range extra {
		m[k] = v
	}
	if env.Account != "" {
		m["stripe_account_id"] = env.Account
	}
	if currency != "" {
		if units, ok := stripeWireMinorUnitsOverride(currency); ok {
			m["stripe_wire_minor_units"] = units
			if units == 0 {
				m["stripe_wire_zero_decimal"] = true
			}
		}
	}
	if len(m) == 0 {
		return nil, nil
	}
	return marshalJSONObject(m)
}

func marshalJSONObject(m map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal canonical json: %w", adapter.ErrUnparseablePayload, err)
	}
	if valErr := domain.ValidateJSONBObject(raw); valErr != nil {
		return nil, fmt.Errorf("%w: canonical json invalid for JSONB: %w", adapter.ErrUnparseablePayload, valErr)
	}
	return raw, nil
}

func extractObjectHeader(rawData json.RawMessage, providerType string) (genericObjectHeader, error) {
	var dataEnv eventDataEnvelope
	if err := decodeStrictJSON(rawData, &dataEnv); err != nil {
		return genericObjectHeader{}, err
	}
	if len(bytes.TrimSpace(dataEnv.Object)) == 0 {
		return genericObjectHeader{}, errors.New("missing stripe data.object")
	}
	var hdr genericObjectHeader
	if err := decodeStrictJSON(dataEnv.Object, &hdr); err != nil {
		return genericObjectHeader{}, err
	}
	if providerType == "refund.updated" || providerType == "charge.refund.updated" {
		transitioned, err := refundTransitionedToFailed(dataEnv.PreviousAttributes)
		if err != nil {
			return genericObjectHeader{}, err
		}
		hdr.refundFailedTransition = &transitioned
	}
	return hdr, nil
}

func validateEventID(id string) error {
	if id == "" {
		return fmt.Errorf("%w: missing Stripe event id", adapter.ErrInvalidPayload)
	}
	if strings.TrimSpace(id) != id {
		return fmt.Errorf("%w: Stripe event id must not have leading/trailing whitespace", adapter.ErrInvalidPayload)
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
