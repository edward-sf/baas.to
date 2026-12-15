package ledger

import (
	"encoding/json"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/domain"
)

func makeEntry(
	t *testing.T,
	tenantID, sourceID uuid.UUID,
	extObjID string,
	entryType domain.EntryType,
	dir domain.Direction,
	amount int64,
	cur domain.Currency,
	status domain.TransactionStatus,
	occurredAt time.Time,
) domain.LedgerEntry {
	t.Helper()
	return domain.LedgerEntry{
		TenantID:         tenantID,
		Environment:      db.EnvLive,
		SourceID:         sourceID,
		ExternalObjectID: extObjID,
		EntryType:        entryType,
		Direction:        dir,
		AmountMinor:      amount,
		Currency:         cur,
		Status:           status,
		OccurredAt:       occurredAt,
		Metadata:         json.RawMessage(`{}`),
	}
}

func TestProjectorDualSubscriptionAndMonotonicLifecycle(t *testing.T) {
	t.Parallel()

	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	txID := uuid.Must(uuid.NewV7())
	t0 := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)

	// 1. payment_intent.succeeded settles 5000 USD.
	ev1 := uuid.Must(uuid.NewV7())
	state, err := InitTransactionState(txID, "stripe", ev1, []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_syn_1", domain.EntrySettlement, domain.DirectionCredit, 5000, domain.Currency("USD"), domain.StatusSettled, t0),
	})
	if err != nil {
		t.Fatalf("InitTransactionState() error = %v", err)
	}
	if state.AmountMinor != 5000 || state.Status != domain.StatusSettled || state.RefundedAmountMinor != 0 {
		t.Fatalf("unexpected initial state: %+v", state)
	}

	// 2. Dual-subscription charge.succeeded arrives for same pi_syn_1 with EntrySettlement (5000 USD) + FX EntryFee (88 EUR):
	// amount_minor MUST stay 5000 (idempotent, not 10000!) and currency MUST stay USD.
	ev2 := uuid.Must(uuid.NewV7())
	state, err = ApplyLedgerEntries(state, ev2, []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_syn_1", domain.EntrySettlement, domain.DirectionCredit, 5000, domain.Currency("USD"), domain.StatusSettled, t0.Add(time.Second)),
		makeEntry(t, tenantID, sourceID, "pi_syn_1", domain.EntryFee, domain.DirectionDebit, 88, domain.Currency("EUR"), domain.StatusSettled, t0.Add(time.Second)),
	})
	if err != nil {
		t.Fatalf("ApplyLedgerEntries(dual subscription) error = %v", err)
	}
	if state.AmountMinor != 5000 || state.Currency != domain.Currency("USD") || state.Status != domain.StatusSettled {
		t.Fatalf("dual subscription corrupted projection: %+v", state)
	}

	// 3. Late out-of-order payment_intent.created (pending, earlier timestamp) must NOT regress settled status or rewind last_occurred_at.
	evLate := uuid.Must(uuid.NewV7())
	state, err = ApplyLedgerEntries(state, evLate, []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_syn_1", domain.EntryAuthorization, domain.DirectionCredit, 5000, domain.Currency("USD"), domain.StatusPending, t0.Add(-5*time.Second)),
	})
	if err != nil {
		t.Fatalf("ApplyLedgerEntries(late pending) error = %v", err)
	}
	if state.Status != domain.StatusSettled || !state.FirstOccurredAt.Equal(t0.Add(-5*time.Second)) || !state.LastOccurredAt.Equal(t0.Add(time.Second)) {
		t.Fatalf("late out-of-order event regressed state: %+v", state)
	}

	// 4. Partial refunds accumulate (1000 + 1500 = 2500), async refund.failed credits back 1500 -> 1000, then full refund 4000 -> reversed (5000).
	state, err = ApplyLedgerEntries(state, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_syn_1", domain.EntryRefund, domain.DirectionDebit, 1000, domain.Currency("USD"), domain.StatusSettled, t0.Add(2*time.Second)),
	})
	if err != nil || state.RefundedAmountMinor != 1000 || state.Status != domain.StatusSettled {
		t.Fatalf("partial refund 1 = (%+v, %v)", state, err)
	}
	state, err = ApplyLedgerEntries(state, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_syn_1", domain.EntryRefund, domain.DirectionDebit, 1500, domain.Currency("USD"), domain.StatusSettled, t0.Add(3*time.Second)),
	})
	if err != nil || state.RefundedAmountMinor != 2500 || state.Status != domain.StatusSettled {
		t.Fatalf("partial refund 2 = (%+v, %v)", state, err)
	}
	state, err = ApplyLedgerEntries(state, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_syn_1", domain.EntryRefund, domain.DirectionCredit, 1500, domain.Currency("USD"), domain.StatusSettled, t0.Add(4*time.Second)),
	})
	if err != nil || state.RefundedAmountMinor != 1000 || state.Status != domain.StatusSettled {
		t.Fatalf("refund failure compensating credit = (%+v, %v)", state, err)
	}
	state, err = ApplyLedgerEntries(state, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_syn_1", domain.EntryRefund, domain.DirectionDebit, 4000, domain.Currency("USD"), domain.StatusReversed, t0.Add(5*time.Second)),
	})
	if err != nil || state.RefundedAmountMinor != 5000 || state.Status != domain.StatusReversed {
		t.Fatalf("full refund = (%+v, %v)", state, err)
	}
}

func TestProjectorOutOfOrderRefundDisputeAndTransferReversal(t *testing.T) {
	t.Parallel()

	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	t0 := time.Date(2025, 2, 1, 10, 0, 0, 0, time.UTC)

	// Out-of-order full refund arrives BEFORE charge.succeeded: populates principal later without regressing reversed.
	state, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_ooo", domain.EntryRefund, domain.DirectionDebit, 3000, domain.Currency("USD"), domain.StatusReversed, t0.Add(time.Minute)),
	})
	if err != nil || state.AmountMinor != 0 || state.RefundedAmountMinor != 3000 || state.Status != domain.StatusReversed {
		t.Fatalf("out-of-order refund init = (%+v, %v)", state, err)
	}
	state, err = ApplyLedgerEntries(state, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_ooo", domain.EntrySettlement, domain.DirectionCredit, 3000, domain.Currency("USD"), domain.StatusSettled, t0),
	})
	if err != nil || state.AmountMinor != 3000 || state.Status != domain.StatusReversed || state.RefundedAmountMinor != 3000 {
		t.Fatalf("late settlement after out-of-order refund = (%+v, %v)", state, err)
	}

	// Disputes: created (+2000) -> won (-2000 -> 0) -> new dispute (+2000) -> lost (amount 0, status reversed, disputed stays 2000).
	dpState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_dp", domain.EntrySettlement, domain.DirectionCredit, 2000, domain.Currency("USD"), domain.StatusSettled, t0),
	})
	if err != nil {
		t.Fatalf("init dispute tx error = %v", err)
	}
	dpState, err = ApplyLedgerEntries(dpState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_dp", domain.EntryDispute, domain.DirectionDebit, 2000, domain.Currency("USD"), domain.StatusSettled, t0.Add(time.Second)),
	})
	if err != nil || dpState.DisputedAmountMinor != 2000 {
		t.Fatalf("dispute created = (%+v, %v)", dpState, err)
	}
	dpState, err = ApplyLedgerEntries(dpState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_dp", domain.EntryDispute, domain.DirectionCredit, 2000, domain.Currency("USD"), domain.StatusSettled, t0.Add(2*time.Second)),
	})
	if err != nil || dpState.DisputedAmountMinor != 0 {
		t.Fatalf("dispute won = (%+v, %v)", dpState, err)
	}
	dpState, err = ApplyLedgerEntries(dpState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_dp", domain.EntryDispute, domain.DirectionDebit, 2000, domain.Currency("USD"), domain.StatusSettled, t0.Add(3*time.Second)),
	})
	if err != nil || dpState.DisputedAmountMinor != 2000 {
		t.Fatalf("dispute 2 created = (%+v, %v)", dpState, err)
	}
	dpState, err = ApplyLedgerEntries(dpState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_dp", domain.EntryDispute, domain.DirectionDebit, 0, domain.Currency("USD"), domain.StatusReversed, t0.Add(4*time.Second)),
	})
	if err != nil || dpState.DisputedAmountMinor != 2000 || dpState.Status != domain.StatusReversed {
		t.Fatalf("dispute lost = (%+v, %v)", dpState, err)
	}

	// Partial transfer reversal preserves principal amount_minor (10000) and accumulates reversal delta (4000).
	trState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "tr_syn_1", domain.EntryTransfer, domain.DirectionDebit, 10000, domain.Currency("USD"), domain.StatusSettled, t0),
	})
	if err != nil {
		t.Fatalf("init transfer error = %v", err)
	}
	trState, err = ApplyLedgerEntries(trState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "tr_syn_1", domain.EntryTransfer, domain.DirectionCredit, 4000, domain.Currency("USD"), domain.StatusSettled, t0.Add(time.Second)),
	})
	if err != nil || trState.AmountMinor != 10000 || trState.RefundedAmountMinor != 4000 || trState.Status != domain.StatusSettled {
		t.Fatalf("partial transfer reversal = (%+v, %v)", trState, err)
	}

	// Checked overflow protection on refunded_amount_minor.
	trState.RefundedAmountMinor = math.MaxInt64
	if _, ovErr := ApplyLedgerEntries(trState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "tr_syn_1", domain.EntryRefund, domain.DirectionDebit, 1, domain.Currency("USD"), domain.StatusSettled, t0.Add(2*time.Second)),
	}); !errors.Is(ovErr, domain.ErrAmountOverflow) {
		t.Fatalf("overflow refund err = %v, want ErrAmountOverflow", ovErr)
	}
}

func TestCursorEncodingAndValidation(t *testing.T) {
	t.Parallel()

	ts := time.Date(2025, 3, 15, 9, 30, 45, 123456000, time.UTC)
	id := uuid.Must(uuid.NewV7())
	encoded := EncodeCursor(ts, id)
	decoded, err := DecodeCursor(encoded)
	if err != nil {
		t.Fatalf("DecodeCursor() error = %v", err)
	}
	if !decoded.Time.Equal(ts) || decoded.ID != id {
		t.Fatalf("DecodeCursor() = %+v, want (%v, %v)", decoded, ts, id)
	}

	for _, bad := range []string{
		"",
		"not-base64!!!",
		"e30", // {} missing t and id
		"eyJ0IjoiMDAwMS0wMS0wMVQwMDowMDowMFoiLCJpZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMCJ9",
		encoded + "\n",
	} {
		if _, decErr := DecodeCursor(bad); !errors.Is(decErr, ErrInvalidCursor) {
			t.Fatalf("DecodeCursor(%q) = %v, want ErrInvalidCursor", bad, decErr)
		}
	}

	if lim, err := NormalizePageLimit(0); err != nil || lim != DefaultPageLimit {
		t.Fatalf("NormalizePageLimit(0) = (%d, %v), want (%d, nil)", lim, err, DefaultPageLimit)
	}
	if _, err := NormalizePageLimit(-1); err == nil {
		t.Fatal("expected error for negative limit")
	}
	if _, err := NormalizePageLimit(MaxPageLimit + 1); err == nil {
		t.Fatal("expected error for limit > MaxPageLimit")
	}
}
