// Package ledger implements single-transaction raw-event normalization into
// append-only canonical_events and ledger_entries, monotonic transaction state
// projection under SELECT ... FOR UPDATE, and tenant-scoped cursor-paginated queries.
package ledger

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/domain"
)

// TransactionState represents the projected current state of a single financial
// transaction scoped to (tenant_id, environment, source_id, external_object_id).
type TransactionState struct {
	ID                   uuid.UUID
	TenantID             uuid.UUID
	Environment          string
	SourceID             uuid.UUID
	Provider             string
	ExternalObjectID     string
	Direction            domain.Direction
	AmountMinor          int64
	Currency             domain.Currency
	Status               domain.TransactionStatus
	RefundedAmountMinor  int64
	DisputedAmountMinor  int64
	LastCanonicalEventID uuid.UUID
	FirstOccurredAt      time.Time
	LastOccurredAt       time.Time
	Metadata             json.RawMessage
}

// InitTransactionState builds the initial projected TransactionState from the first
// batch of ledger entries observed for a given external_object_id.
func InitTransactionState(
	txID uuid.UUID,
	provider string,
	canonicalEventID uuid.UUID,
	entries []domain.LedgerEntry,
) (TransactionState, error) {
	if len(entries) == 0 {
		return TransactionState{}, errors.New("cannot initialize transaction projection from empty ledger entries")
	}

	// Prefer the first non-fee entry as the currency/direction anchor (in case a fee entry
	// precedes or accompanies a primary settlement/refund/dispute entry).
	seed := entries[0]
	for i := range entries {
		if entries[i].EntryType != domain.EntryFee {
			seed = entries[i]
			break
		}
	}

	initDirection := seed.Direction
	if seed.EntryType == domain.EntryRefund || seed.EntryType == domain.EntryDispute {
		// Out-of-order refund/dispute arriving before the payment settlement:
		// anchor direction as credit (the payment inflow); principal amount remains 0
		// until the late settlement/capture webhook populates it.
		initDirection = domain.DirectionCredit
	}

	state := TransactionState{
		ID:                   txID,
		TenantID:             seed.TenantID,
		Environment:          string(seed.Environment),
		SourceID:             seed.SourceID,
		Provider:             provider,
		ExternalObjectID:     seed.ExternalObjectID,
		Direction:            initDirection,
		AmountMinor:          0,
		Currency:             seed.Currency,
		Status:               "",
		RefundedAmountMinor:  0,
		DisputedAmountMinor:  0,
		LastCanonicalEventID: canonicalEventID,
		FirstOccurredAt:      seed.OccurredAt.UTC(),
		LastOccurredAt:       seed.OccurredAt.UTC(),
		Metadata:             normalizeJSONObject(seed.Metadata),
	}

	if err := applyLedgerEntries(&state, canonicalEventID, entries, true); err != nil {
		return TransactionState{}, err
	}
	return state, nil
}

// ApplyLedgerEntries projects one or more immutable ledger entries from a single
// canonical event onto an existing locked TransactionState with monotonic state-rank
// guards, dual-subscription settlement idempotency, and cumulative refund/dispute totals.
func ApplyLedgerEntries(
	current TransactionState,
	canonicalEventID uuid.UUID,
	entries []domain.LedgerEntry,
) (TransactionState, error) {
	next := current
	if err := applyLedgerEntries(&next, canonicalEventID, entries, false); err != nil {
		return TransactionState{}, err
	}
	return next, nil
}

func applyLedgerEntries(
	state *TransactionState,
	canonicalEventID uuid.UUID,
	entries []domain.LedgerEntry,
	isNewTransaction bool,
) error {
	for i := range entries {
		entry := entries[i]
		if err := applySingleEntry(state, canonicalEventID, entry, isNewTransaction && i == 0); err != nil {
			return err
		}
	}
	return nil
}

func applySingleEntry(
	state *TransactionState,
	canonicalEventID uuid.UUID,
	entry domain.LedgerEntry,
	isFirstEntryOnNewTx bool,
) error {
	prevStatus := state.Status
	wasSettledOrReversed := prevStatus == domain.StatusSettled || prevStatus == domain.StatusReversed

	occurredAt := entry.OccurredAt.UTC()
	if state.FirstOccurredAt.IsZero() || occurredAt.Before(state.FirstOccurredAt) {
		state.FirstOccurredAt = occurredAt
	}
	if state.LastOccurredAt.IsZero() || !occurredAt.Before(state.LastOccurredAt) {
		state.LastOccurredAt = occurredAt
		state.LastCanonicalEventID = canonicalEventID
	}

	if domain.CanTransition(state.Status, entry.Status) {
		if entry.Status != state.Status {
			state.Status = entry.Status
			state.LastCanonicalEventID = canonicalEventID
		}
	}

	sameCurrency := entry.Currency == state.Currency

	switch entry.EntryType {
	case domain.EntryFee:
		// Fees are preserved append-only in ledger_entries and never overwrite principal
		// transaction amount, direction, or currency (critical for cross-currency FX fees).
		return nil

	case domain.EntryRefund:
		if !sameCurrency {
			return nil
		}
		if entry.Direction == domain.DirectionDebit {
			sum, err := domain.CheckedAddInt64(state.RefundedAmountMinor, entry.AmountMinor)
			if err != nil {
				return fmt.Errorf("refunded_amount_minor overflow: %w", err)
			}
			state.RefundedAmountMinor = sum
		} else {
			// Compensating credit (e.g. async refund.failed): saturating subtraction at 0.
			if entry.AmountMinor >= state.RefundedAmountMinor {
				state.RefundedAmountMinor = 0
			} else {
				state.RefundedAmountMinor -= entry.AmountMinor
			}
		}
		state.LastCanonicalEventID = canonicalEventID
		return nil

	case domain.EntryDispute:
		if !sameCurrency {
			return nil
		}
		if entry.Direction == domain.DirectionDebit {
			sum, err := domain.CheckedAddInt64(state.DisputedAmountMinor, entry.AmountMinor)
			if err != nil {
				return fmt.Errorf("disputed_amount_minor overflow: %w", err)
			}
			state.DisputedAmountMinor = sum
		} else {
			// Dispute won reversal credit: saturating subtraction at 0.
			if entry.AmountMinor >= state.DisputedAmountMinor {
				state.DisputedAmountMinor = 0
			} else {
				state.DisputedAmountMinor -= entry.AmountMinor
			}
		}
		state.LastCanonicalEventID = canonicalEventID
		return nil

	case domain.EntryTransfer, domain.EntryPayout:
		if !sameCurrency {
			return nil
		}
		if !isFirstEntryOnNewTx && state.AmountMinor > 0 && entry.Direction != state.Direction {
			// Opposite-direction reversal/return on an existing transfer or payout
			// (e.g. partial transfer.reversed or payout.failed / outbound_payment.returned):
			// preserve principal amount_minor and accumulate transfer reversals into refunded_amount_minor.
			if entry.EntryType == domain.EntryTransfer {
				sum, err := domain.CheckedAddInt64(state.RefundedAmountMinor, entry.AmountMinor)
				if err != nil {
					return fmt.Errorf("transfer reversal refunded_amount_minor overflow: %w", err)
				}
				state.RefundedAmountMinor = sum
			}
			state.LastCanonicalEventID = canonicalEventID
			return nil
		}
		if entry.AmountMinor > 0 && (state.AmountMinor == 0 || !wasSettledOrReversed) {
			state.AmountMinor = entry.AmountMinor
			state.Direction = entry.Direction
		}
		return nil

	case domain.EntryAuthorization:
		if !sameCurrency {
			return nil
		}
		if state.AmountMinor == 0 || (!wasSettledOrReversed && prevStatus != domain.StatusCaptured) {
			if entry.AmountMinor > 0 || state.AmountMinor == 0 {
				state.AmountMinor = entry.AmountMinor
				state.Direction = entry.Direction
			}
		}
		return nil

	case domain.EntryCapture:
		if !sameCurrency {
			return nil
		}
		// Partial capture updates principal amount_minor to the actual captured amount
		// unless the transaction already reached settled/reversed.
		if !wasSettledOrReversed && entry.AmountMinor > 0 {
			state.AmountMinor = entry.AmountMinor
			state.Direction = entry.Direction
		} else if state.AmountMinor == 0 && entry.AmountMinor > 0 {
			state.AmountMinor = entry.AmountMinor
			state.Direction = entry.Direction
		}
		return nil

	case domain.EntrySettlement:
		if !sameCurrency {
			return nil
		}
		// Dual-subscription idempotency: when both payment_intent.succeeded and
		// charge.succeeded arrive for the same external_object_id, the second
		// settlement leaves the already-settled principal amount_minor unchanged
		// (never summed), while late settlement arriving after an out-of-order
		// refund still populates a previously-zero principal amount_minor.
		if state.AmountMinor == 0 || !wasSettledOrReversed {
			if entry.AmountMinor > 0 || state.AmountMinor == 0 {
				state.AmountMinor = entry.AmountMinor
				state.Direction = entry.Direction
			}
		}
		return nil

	default:
		return fmt.Errorf("unsupported ledger entry type %q", entry.EntryType)
	}
}

func normalizeJSONObject(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	return raw
}
