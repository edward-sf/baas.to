package ledger

import (
	"encoding/json"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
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
	partialRev := makeEntry(t, tenantID, sourceID, "tr_syn_1", domain.EntryTransfer, domain.DirectionCredit, 4000, domain.Currency("USD"), domain.StatusSettled, t0.Add(time.Second))
	partialRev.Metadata = json.RawMessage(`{"reversal_id":"trr_syn_1","reversed_total_minor":4000}`)
	trState, err = ApplyLedgerEntries(trState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{partialRev})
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

func TestProjectorLifecycleEdgeCases(t *testing.T) {
	t.Parallel()

	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	t0 := time.Date(2025, 2, 10, 12, 0, 0, 0, time.UTC)

	// 1. Partial capture updates principal amount_minor (10000 -> 7500), settles at 7500, ignores late capture.
	capState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_cap", domain.EntryAuthorization, domain.DirectionCredit, 10000, domain.Currency("USD"), domain.StatusAuthorized, t0),
	})
	if err != nil || capState.AmountMinor != 10000 || capState.Status != domain.StatusAuthorized {
		t.Fatalf("init auth = (%+v, %v)", capState, err)
	}
	capState, err = ApplyLedgerEntries(capState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_cap", domain.EntryCapture, domain.DirectionCredit, 7500, domain.Currency("USD"), domain.StatusCaptured, t0.Add(time.Second)),
	})
	if err != nil || capState.AmountMinor != 7500 || capState.Status != domain.StatusCaptured {
		t.Fatalf("partial capture = (%+v, %v)", capState, err)
	}
	capState, err = ApplyLedgerEntries(capState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_cap", domain.EntrySettlement, domain.DirectionCredit, 7500, domain.Currency("USD"), domain.StatusSettled, t0.Add(2*time.Second)),
	})
	if err != nil || capState.AmountMinor != 7500 || capState.Status != domain.StatusSettled {
		t.Fatalf("settlement after partial capture = (%+v, %v)", capState, err)
	}

	// 2. Retryable failed -> settled transition succeeds; canceled is absorbing.
	retryState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_retry", domain.EntryAuthorization, domain.DirectionCredit, 4200, domain.Currency("USD"), domain.StatusFailed, t0),
	})
	if err != nil || retryState.Status != domain.StatusFailed {
		t.Fatalf("init failed = (%+v, %v)", retryState, err)
	}
	retryState, err = ApplyLedgerEntries(retryState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_retry", domain.EntrySettlement, domain.DirectionCredit, 4200, domain.Currency("USD"), domain.StatusSettled, t0.Add(time.Second)),
	})
	if err != nil || retryState.Status != domain.StatusSettled || retryState.AmountMinor != 4200 {
		t.Fatalf("failed -> settled = (%+v, %v)", retryState, err)
	}

	canceledInit := makeEntry(t, tenantID, sourceID, "pi_cancel", domain.EntryAuthorization, domain.DirectionCredit, 1500, domain.Currency("USD"), domain.StatusCanceled, t0)
	canceledInit.Metadata = json.RawMessage(`{"cancel_reason":"requested_by_customer"}`)
	canceledState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{canceledInit})
	if err != nil || canceledState.Status != domain.StatusCanceled {
		t.Fatalf("init canceled = (%+v, %v)", canceledState, err)
	}
	rejectedSettle := makeEntry(t, tenantID, sourceID, "pi_cancel", domain.EntrySettlement, domain.DirectionCredit, 9999, domain.Currency("USD"), domain.StatusSettled, t0.Add(time.Second))
	rejectedSettle.Metadata = json.RawMessage(`{"unexpected":"overwrite"}`)
	canceledState, err = ApplyLedgerEntries(canceledState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{rejectedSettle})
	if err != nil || canceledState.Status != domain.StatusCanceled || canceledState.AmountMinor != 1500 || string(canceledState.Metadata) != `{"cancel_reason":"requested_by_customer"}` {
		t.Fatalf("canceled must be absorbing and immutable on principal/metadata, got %+v (err=%v)", canceledState, err)
	}

	// 2b. Late older lower-rank EntryAuthorization must not regress AmountMinor from a newer authorization update.
	authState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_auth_ooo", domain.EntryAuthorization, domain.DirectionCredit, 7500, domain.Currency("USD"), domain.StatusAuthorized, t0.Add(10*time.Second)),
	})
	if err != nil || authState.AmountMinor != 7500 || authState.Status != domain.StatusAuthorized {
		t.Fatalf("init auth update = (%+v, %v)", authState, err)
	}
	authState, err = ApplyLedgerEntries(authState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_auth_ooo", domain.EntryAuthorization, domain.DirectionCredit, 5000, domain.Currency("USD"), domain.StatusPending, t0),
	})
	if err != nil || authState.AmountMinor != 7500 || authState.Status != domain.StatusAuthorized {
		t.Fatalf("older pending auth regressed amount/status: %+v (err=%v)", authState, err)
	}

	// 3. Payout lifecycle: settled payout rejects earlier out-of-order payout.failed without overwriting LastCanonicalEventID or RefundedAmountMinor.
	evPayoutPaid := uuid.Must(uuid.NewV7())
	poState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "po_syn_1", domain.EntryPayout, domain.DirectionDebit, 25000, domain.Currency("USD"), domain.StatusPending, t0),
	})
	if err != nil {
		t.Fatalf("init payout error = %v", err)
	}
	poState, err = ApplyLedgerEntries(poState, evPayoutPaid, []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "po_syn_1", domain.EntryPayout, domain.DirectionDebit, 25000, domain.Currency("USD"), domain.StatusSettled, t0.Add(2*time.Second)),
	})
	if err != nil || poState.Status != domain.StatusSettled || poState.LastCanonicalEventID != evPayoutPaid {
		t.Fatalf("payout.paid = (%+v, %v)", poState, err)
	}
	evPayoutLateFail := uuid.Must(uuid.NewV7())
	poState, err = ApplyLedgerEntries(poState, evPayoutLateFail, []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "po_syn_1", domain.EntryPayout, domain.DirectionCredit, 25000, domain.Currency("USD"), domain.StatusFailed, t0.Add(time.Second)),
	})
	if err != nil || poState.Status != domain.StatusSettled || poState.AmountMinor != 25000 || poState.RefundedAmountMinor != 0 || poState.LastCanonicalEventID != evPayoutPaid {
		t.Fatalf("rejected late payout.failed mutated projection: %+v (err=%v)", poState, err)
	}

	// 3b. Out-of-order payout.failed arriving before payout.created anchors DirectionDebit.
	poOOO, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "po_syn_ooo", domain.EntryPayout, domain.DirectionCredit, 18000, domain.Currency("USD"), domain.StatusFailed, t0.Add(time.Second)),
	})
	if err != nil || poOOO.Direction != domain.DirectionDebit || poOOO.Status != domain.StatusFailed || poOOO.AmountMinor != 18000 {
		t.Fatalf("out-of-order payout.failed init = (%+v, %v)", poOOO, err)
	}

	// 4. Treasury outbound_payment.failed & .canceled keep RefundedAmountMinor=0; .returned accumulates RefundedAmountMinor and sets StatusReversed.
	obpFailState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "obp_fail", domain.EntryTransfer, domain.DirectionDebit, 60000, domain.Currency("USD"), domain.StatusPending, t0),
	})
	if err != nil {
		t.Fatalf("init obp_fail error = %v", err)
	}
	obpFailState, err = ApplyLedgerEntries(obpFailState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "obp_fail", domain.EntryTransfer, domain.DirectionCredit, 60000, domain.Currency("USD"), domain.StatusFailed, t0.Add(time.Second)),
	})
	if err != nil || obpFailState.Status != domain.StatusFailed || obpFailState.AmountMinor != 60000 || obpFailState.RefundedAmountMinor != 0 {
		t.Fatalf("obp.failed = (%+v, %v)", obpFailState, err)
	}

	obpRetState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "obp_ret", domain.EntryTransfer, domain.DirectionDebit, 180000, domain.Currency("USD"), domain.StatusSettled, t0),
	})
	if err != nil {
		t.Fatalf("init obp_ret error = %v", err)
	}
	obpRetState, err = ApplyLedgerEntries(obpRetState, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "obp_ret", domain.EntryTransfer, domain.DirectionCredit, 180000, domain.Currency("USD"), domain.StatusReversed, t0.Add(time.Second)),
	})
	if err != nil || obpRetState.Status != domain.StatusReversed || obpRetState.AmountMinor != 180000 || obpRetState.RefundedAmountMinor != 180000 {
		t.Fatalf("obp.returned = (%+v, %v)", obpRetState, err)
	}

	// 5. Out-of-order transfer.reversed arriving BEFORE transfer.created anchors DirectionDebit & AmountMinor=0,
	//    then late transfer.created populates AmountMinor=10000 and refreshes metadata.
	oooRev := makeEntry(t, tenantID, sourceID, "tr_ooo", domain.EntryTransfer, domain.DirectionCredit, 4000, domain.Currency("USD"), domain.StatusSettled, t0.Add(time.Minute))
	oooRev.Metadata = json.RawMessage(`{"reversal_id":"trr_ooo","reversed_total_minor":4000}`)
	trOOO, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{oooRev})
	if err != nil || trOOO.Direction != domain.DirectionDebit || trOOO.AmountMinor != 0 || trOOO.RefundedAmountMinor != 4000 {
		t.Fatalf("out-of-order transfer.reversed init = (%+v, %v)", trOOO, err)
	}
	trCreate := makeEntry(t, tenantID, sourceID, "tr_ooo", domain.EntryTransfer, domain.DirectionDebit, 10000, domain.Currency("USD"), domain.StatusSettled, t0)
	trCreate.Metadata = json.RawMessage(`{"destination_account_id":"acct_syn_dest"}`)
	trOOO, err = ApplyLedgerEntries(trOOO, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{trCreate})
	if err != nil || trOOO.Direction != domain.DirectionDebit || trOOO.AmountMinor != 10000 || trOOO.RefundedAmountMinor != 4000 || string(trOOO.Metadata) != `{"destination_account_id":"acct_syn_dest"}` {
		t.Fatalf("late transfer.created after reversal = (%+v, %v)", trOOO, err)
	}

	// 6. Batch with [EntryFee(EUR, settled), EntrySettlement(USD, settled)] anchors USD & 5000 (two-pass ordering).
	batchState, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_fee_first", domain.EntryFee, domain.DirectionDebit, 88, domain.Currency("EUR"), domain.StatusSettled, t0),
		makeEntry(t, tenantID, sourceID, "pi_fee_first", domain.EntrySettlement, domain.DirectionCredit, 5000, domain.Currency("USD"), domain.StatusSettled, t0),
	})
	if err != nil || batchState.Currency != domain.Currency("USD") || batchState.AmountMinor != 5000 || batchState.Direction != domain.DirectionCredit || batchState.Status != domain.StatusSettled {
		t.Fatalf("fee-first batch projection = (%+v, %v)", batchState, err)
	}

	// 7. Standalone cross-currency EntryFee initializes as pending placeholder, upgraded cleanly by primary USD entry.
	feeOnly, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_fee_solo", domain.EntryFee, domain.DirectionDebit, 88, domain.Currency("EUR"), domain.StatusSettled, t0),
	})
	if err != nil || feeOnly.Status != domain.StatusPending || feeOnly.AmountMinor != 0 || feeOnly.Currency != domain.Currency("EUR") {
		t.Fatalf("standalone fee init = (%+v, %v)", feeOnly, err)
	}
	authUSD := makeEntry(t, tenantID, sourceID, "pi_fee_solo", domain.EntryAuthorization, domain.DirectionCredit, 5000, domain.Currency("USD"), domain.StatusAuthorized, t0.Add(time.Second))
	authUSD.Metadata = json.RawMessage(`{"payment_intent_id":"pi_fee_solo"}`)
	feeOnly, err = ApplyLedgerEntries(feeOnly, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{authUSD})
	if err != nil || feeOnly.Status != domain.StatusAuthorized || feeOnly.Currency != domain.Currency("USD") || feeOnly.Direction != domain.DirectionCredit || feeOnly.AmountMinor != 5000 {
		t.Fatalf("standalone fee upgraded by USD auth = (%+v, %v)", feeOnly, err)
	}

	// 7b. Standalone cross-currency EntryFee followed by out-of-order USD EntryRefund upgrades currency so late USD settlement populates principal.
	feeThenRefund, err := InitTransactionState(uuid.Must(uuid.NewV7()), "custom_hmac", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_fee_ref", domain.EntryFee, domain.DirectionDebit, 50, domain.Currency("EUR"), domain.StatusSettled, t0),
	})
	if err != nil {
		t.Fatalf("init feeThenRefund error = %v", err)
	}
	feeThenRefund, err = ApplyLedgerEntries(feeThenRefund, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_fee_ref", domain.EntryRefund, domain.DirectionDebit, 3000, domain.Currency("USD"), domain.StatusReversed, t0.Add(2*time.Second)),
	})
	if err != nil || feeThenRefund.Currency != domain.Currency("USD") || feeThenRefund.RefundedAmountMinor != 3000 || feeThenRefund.Status != domain.StatusReversed {
		t.Fatalf("fee placeholder + out-of-order USD refund = (%+v, %v)", feeThenRefund, err)
	}
	feeThenRefund, err = ApplyLedgerEntries(feeThenRefund, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_fee_ref", domain.EntrySettlement, domain.DirectionCredit, 3000, domain.Currency("USD"), domain.StatusSettled, t0.Add(time.Second)),
	})
	if err != nil || feeThenRefund.AmountMinor != 3000 || feeThenRefund.RefundedAmountMinor != 3000 || feeThenRefund.Status != domain.StatusReversed {
		t.Fatalf("late USD settlement after fee+refund = (%+v, %v)", feeThenRefund, err)
	}

	// 8. $0 settled transaction MUST NOT regress to authorized on a late out-of-order authorization.
	zeroSettled, err := InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_zero", domain.EntrySettlement, domain.DirectionCredit, 0, domain.Currency("USD"), domain.StatusSettled, t0),
	})
	if err != nil || zeroSettled.Status != domain.StatusSettled {
		t.Fatalf("init $0 settled = (%+v, %v)", zeroSettled, err)
	}
	zeroSettled, err = ApplyLedgerEntries(zeroSettled, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(t, tenantID, sourceID, "pi_zero", domain.EntryAuthorization, domain.DirectionCredit, 0, domain.Currency("USD"), domain.StatusAuthorized, t0.Add(-time.Second)),
	})
	if err != nil || zeroSettled.Status != domain.StatusSettled {
		t.Fatalf("$0 settled regressed on late auth: %+v (err=%v)", zeroSettled, err)
	}
}

func TestJSONObjectMarshalUnmarshalAndSchema(t *testing.T) {
	t.Parallel()

	// Preserve >2^53 integer literal verbatim without float64 precision loss.
	raw := `{"amount_minor":9007199254740993,"currency":"USD"}`
	var obj JSONObject
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		t.Fatalf("Unmarshal(JSONObject) error = %v", err)
	}
	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("Marshal(JSONObject) error = %v", err)
	}
	if string(out) != raw {
		t.Fatalf("JSONObject roundtrip = %s, want %s", string(out), raw)
	}

	var empty JSONObject
	emptyOut, err := json.Marshal(empty)
	if err != nil || string(emptyOut) != `{}` {
		t.Fatalf("empty JSONObject marshal = (%s, %v), want {}", string(emptyOut), err)
	}

	schema := empty.Schema(nil)
	if schema == nil || schema.Type != "object" || schema.AdditionalProperties != true {
		t.Fatalf("unexpected JSONObject OpenAPI schema: %+v", schema)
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
