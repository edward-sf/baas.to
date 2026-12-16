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

	"github.com/living-metal/bronze/internal/domain"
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

	// Prefer the first non-fee entry as the currency/direction anchor so a leading fee
	// entry never anchors principal currency or direction ahead of the primary movement.
	seed := entries[0]
	for i := range entries {
		if entries[i].EntryType != domain.EntryFee {
			seed = entries[i]
			break
		}
	}

	initDirection := seed.Direction
	switch {
	case seed.EntryType == domain.EntryRefund || seed.EntryType == domain.EntryDispute:
		// Out-of-order refund/dispute arriving before payment settlement:
		// anchor direction as credit (payment inflow) and leave principal amount at 0
		// until the late settlement/capture webhook populates it.
		initDirection = domain.DirectionCredit
	case isTransferReversalEntry(seed):
		// Out-of-order transfer reversal arriving before transfer.created:
		// anchor direction as debit (outbound transfer) and leave principal amount at 0.
		initDirection = domain.DirectionDebit
	case isPayoutFailureCredit(seed):
		// Out-of-order payout.failed/payout.canceled arriving before payout.created:
		// anchor direction as debit (outbound payout).
		initDirection = domain.DirectionDebit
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

	if err := applyLedgerEntries(&state, canonicalEventID, entries); err != nil {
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
	if err := applyLedgerEntries(&next, canonicalEventID, entries); err != nil {
		return TransactionState{}, err
	}
	return next, nil
}

// applyLedgerEntries applies primary entries before EntryFee entries so fee items
// emitted alongside settlements/captures never advance principal status prematurely.
func applyLedgerEntries(
	state *TransactionState,
	canonicalEventID uuid.UUID,
	entries []domain.LedgerEntry,
) error {
	for i := range entries {
		if entries[i].EntryType == domain.EntryFee {
			continue
		}
		if err := applySingleEntry(state, canonicalEventID, entries[i]); err != nil {
			return err
		}
	}
	for i := range entries {
		if entries[i].EntryType != domain.EntryFee {
			continue
		}
		if err := applySingleEntry(state, canonicalEventID, entries[i]); err != nil {
			return err
		}
	}
	return nil
}

func applySingleEntry(
	state *TransactionState,
	canonicalEventID uuid.UUID,
	entry domain.LedgerEntry,
) error {
	occurredAt := entry.OccurredAt.UTC()
	if state.FirstOccurredAt.IsZero() || occurredAt.Before(state.FirstOccurredAt) {
		state.FirstOccurredAt = occurredAt
	}
	newerTimestamp := state.LastOccurredAt.IsZero() || !occurredAt.Before(state.LastOccurredAt)
	if newerTimestamp {
		state.LastOccurredAt = occurredAt
	}

	// Fees are preserved append-only in ledger_entries and never overwrite principal
	// amount, direction, currency, or advance status ahead of primary lifecycle entries.
	if entry.EntryType == domain.EntryFee {
		if state.Status == "" {
			// Standalone fee rows start at pending (lowest rank) so a subsequent primary
			// lifecycle entry always advances status monotonically via domain.CanTransition.
			state.Status = domain.StatusPending
			state.LastCanonicalEventID = canonicalEventID
		} else if newerTimestamp {
			state.LastCanonicalEventID = canonicalEventID
		}
		return nil
	}

	prevStatus := state.Status
	wasUnanchoredPlaceholder := isUnanchoredPlaceholder(state)
	wasTerminal := prevStatus.IsTerminal()

	statusChanged := false
	if domain.CanTransition(state.Status, entry.Status) && entry.Status != state.Status {
		state.Status = entry.Status
		statusChanged = true
	}

	stateMutated := statusChanged || newerTimestamp

	switch entry.EntryType {
	case domain.EntryRefund:
		if wasUnanchoredPlaceholder && entry.Currency != state.Currency {
			state.Currency = entry.Currency
			state.Direction = domain.DirectionCredit
			stateMutated = true
		}
		if entry.Currency != state.Currency {
			if stateMutated {
				state.LastCanonicalEventID = canonicalEventID
			}
			return nil
		}
		prevRefunded := state.RefundedAmountMinor
		if entry.Direction == domain.DirectionDebit {
			sum, err := domain.CheckedAddInt64(state.RefundedAmountMinor, entry.AmountMinor)
			if err != nil {
				return fmt.Errorf("refunded_amount_minor overflow: %w", err)
			}
			state.RefundedAmountMinor = sum
		} else {
			// Compensating credit (e.g. async refund.failed): saturating fallback for pure
			// unit calls; Postgres normalizer recomputes exact commutative totals from ledger_entries.
			if entry.AmountMinor >= state.RefundedAmountMinor {
				state.RefundedAmountMinor = 0
			} else {
				state.RefundedAmountMinor -= entry.AmountMinor
			}
		}
		if stateMutated || state.RefundedAmountMinor != prevRefunded {
			state.LastCanonicalEventID = canonicalEventID
		}
		return nil

	case domain.EntryDispute:
		if wasUnanchoredPlaceholder && entry.Currency != state.Currency {
			state.Currency = entry.Currency
			state.Direction = domain.DirectionCredit
			stateMutated = true
		}
		if entry.Currency != state.Currency {
			if stateMutated {
				state.LastCanonicalEventID = canonicalEventID
			}
			return nil
		}
		prevDisputed := state.DisputedAmountMinor
		if entry.Direction == domain.DirectionDebit {
			sum, err := domain.CheckedAddInt64(state.DisputedAmountMinor, entry.AmountMinor)
			if err != nil {
				return fmt.Errorf("disputed_amount_minor overflow: %w", err)
			}
			state.DisputedAmountMinor = sum
		} else {
			// Dispute won reversal credit: saturating fallback for pure unit calls;
			// Postgres normalizer recomputes exact commutative totals from ledger_entries.
			if entry.AmountMinor >= state.DisputedAmountMinor {
				state.DisputedAmountMinor = 0
			} else {
				state.DisputedAmountMinor -= entry.AmountMinor
			}
		}
		if stateMutated || state.DisputedAmountMinor != prevDisputed {
			state.LastCanonicalEventID = canonicalEventID
		}
		return nil

	case domain.EntryTransfer, domain.EntryPayout:
		// Explicit transfer/outbound-payment reversals (transfer.reversed, treasury.outbound_payment.returned)
		// never overwrite principal amount_minor or direction, even if arriving out of order before creation.
		if isTransferReversalEntry(entry) {
			if wasUnanchoredPlaceholder && entry.Currency != state.Currency {
				state.Currency = entry.Currency
				state.Direction = domain.DirectionDebit
				stateMutated = true
			}
			if entry.Currency == state.Currency {
				sum, err := domain.CheckedAddInt64(state.RefundedAmountMinor, entry.AmountMinor)
				if err != nil {
					return fmt.Errorf("transfer reversal refunded_amount_minor overflow: %w", err)
				}
				state.RefundedAmountMinor = sum
				stateMutated = true
			}
			if stateMutated {
				state.LastCanonicalEventID = canonicalEventID
			}
			return nil
		}

		// Upgrade a standalone fee-only placeholder row to the primary transfer/payout currency & principal.
		if wasUnanchoredPlaceholder && entry.AmountMinor > 0 {
			state.Currency = entry.Currency
			state.Direction = entry.Direction
			if isPayoutFailureCredit(entry) {
				state.Direction = domain.DirectionDebit
			}
			state.AmountMinor = entry.AmountMinor
			state.Metadata = normalizeJSONObject(entry.Metadata)
			state.LastCanonicalEventID = canonicalEventID
			return nil
		}

		if entry.Currency != state.Currency {
			if stateMutated {
				state.LastCanonicalEventID = canonicalEventID
			}
			return nil
		}

		// Opposite-direction pre-settlement reversal/failure/cancellation on an existing payout
		// or treasury outbound payment (e.g. payout.failed, payout.canceled,
		// treasury.outbound_payment.failed, treasury.outbound_payment.canceled):
		// preserve principal amount_minor and do not inflate refunded_amount_minor.
		if state.AmountMinor > 0 && entry.Direction != state.Direction {
			if stateMutated {
				state.LastCanonicalEventID = canonicalEventID
			}
			return nil
		}

		// Primary transfer/payout creation or late arrival populating previously-zero principal.
		if entry.AmountMinor > 0 && (state.AmountMinor == 0 || (!wasTerminal && (statusChanged || newerTimestamp))) {
			if state.AmountMinor == 0 || statusChanged {
				state.Metadata = normalizeJSONObject(entry.Metadata)
			}
			state.AmountMinor = entry.AmountMinor
			state.Direction = entry.Direction
			stateMutated = true
		}
		if stateMutated {
			state.LastCanonicalEventID = canonicalEventID
		}
		return nil

	case domain.EntryAuthorization:
		if wasUnanchoredPlaceholder && entry.AmountMinor > 0 {
			state.Currency = entry.Currency
			state.Direction = entry.Direction
			state.AmountMinor = entry.AmountMinor
			state.Metadata = normalizeJSONObject(entry.Metadata)
			state.LastCanonicalEventID = canonicalEventID
			return nil
		}
		if entry.Currency == state.Currency {
			if state.AmountMinor == 0 || (!wasTerminal && prevStatus != domain.StatusCaptured && (statusChanged || newerTimestamp)) {
				if entry.AmountMinor > 0 || state.AmountMinor == 0 {
					if state.AmountMinor == 0 || statusChanged {
						state.Metadata = normalizeJSONObject(entry.Metadata)
					}
					state.AmountMinor = entry.AmountMinor
					state.Direction = entry.Direction
					stateMutated = true
				}
			}
		}
		if stateMutated {
			state.LastCanonicalEventID = canonicalEventID
		}
		return nil

	case domain.EntryCapture:
		if wasUnanchoredPlaceholder && entry.AmountMinor > 0 {
			state.Currency = entry.Currency
			state.Direction = entry.Direction
			state.AmountMinor = entry.AmountMinor
			state.Metadata = normalizeJSONObject(entry.Metadata)
			state.LastCanonicalEventID = canonicalEventID
			return nil
		}
		if entry.Currency == state.Currency && entry.AmountMinor > 0 {
			// Partial capture updates principal amount_minor to the actual captured amount
			// unless the transaction already reached a terminal state (settled/canceled/reversed).
			if state.AmountMinor == 0 || (!wasTerminal && (statusChanged || newerTimestamp)) {
				state.AmountMinor = entry.AmountMinor
				state.Direction = entry.Direction
				state.Metadata = normalizeJSONObject(entry.Metadata)
				stateMutated = true
			}
		}
		if stateMutated {
			state.LastCanonicalEventID = canonicalEventID
		}
		return nil

	case domain.EntrySettlement:
		if wasUnanchoredPlaceholder && entry.AmountMinor > 0 {
			state.Currency = entry.Currency
			state.Direction = entry.Direction
			state.AmountMinor = entry.AmountMinor
			state.Metadata = normalizeJSONObject(entry.Metadata)
			state.LastCanonicalEventID = canonicalEventID
			return nil
		}
		if entry.Currency == state.Currency {
			// Dual-subscription idempotency: when both payment_intent.succeeded and
			// charge.succeeded arrive for the same external_object_id, the second
			// settlement leaves the already-settled principal amount_minor unchanged
			// (never summed), while late settlement arriving after an out-of-order
			// refund still populates a previously-zero principal amount_minor and metadata.
			if state.AmountMinor == 0 || (!wasTerminal && (statusChanged || newerTimestamp)) {
				if entry.AmountMinor > 0 || state.AmountMinor == 0 {
					state.AmountMinor = entry.AmountMinor
					state.Direction = entry.Direction
					state.Metadata = normalizeJSONObject(entry.Metadata)
					stateMutated = true
				}
			}
		}
		if stateMutated {
			state.LastCanonicalEventID = canonicalEventID
		}
		return nil

	default:
		return fmt.Errorf("unsupported ledger entry type %q", entry.EntryType)
	}
}

// isPayoutFailureCredit identifies compensating credit entries emitted for failed or
// canceled outbound payouts (e.g. Stripe payout.failed / payout.canceled).
func isPayoutFailureCredit(entry domain.LedgerEntry) bool {
	return entry.EntryType == domain.EntryPayout &&
		entry.Direction == domain.DirectionCredit &&
		(entry.Status == domain.StatusFailed || entry.Status == domain.StatusCanceled)
}

// isUnanchoredPlaceholder reports whether state is an unanchored placeholder row (such as
// a standalone fee-only row initialized at pending) with no principal, refund, or dispute amounts.
func isUnanchoredPlaceholder(state *TransactionState) bool {
	return state.AmountMinor == 0 &&
		state.RefundedAmountMinor == 0 &&
		state.DisputedAmountMinor == 0 &&
		(state.Status == "" || state.Status == domain.StatusPending)
}

// isTransferReversalEntry identifies post-settlement transfer/outbound-payment reversals
// (e.g. Stripe transfer.reversed or treasury.outbound_payment.returned), distinguishing
// them from inbound credit transfers and pre-settlement failed/canceled outbound payments.
func isTransferReversalEntry(entry domain.LedgerEntry) bool {
	if entry.EntryType != domain.EntryTransfer || entry.Direction != domain.DirectionCredit {
		return false
	}
	if entry.Status == domain.StatusReversed {
		return true
	}
	if len(entry.Metadata) == 0 {
		return false
	}
	var meta struct {
		ReversalID         json.RawMessage `json:"reversal_id"`
		ReversedTotalMinor json.RawMessage `json:"reversed_total_minor"`
	}
	if err := json.Unmarshal(entry.Metadata, &meta); err != nil {
		return false
	}
	return len(meta.ReversalID) > 0 || len(meta.ReversedTotalMinor) > 0
}

func normalizeJSONObject(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	return raw
}
