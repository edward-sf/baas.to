package stripe_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/adapter"
	"github.com/edward-sf/baas.to/internal/adapter/stripe"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/domain"
)

type expectedEntry struct {
	extObjID    string
	entryType   domain.EntryType
	direction   domain.Direction
	amountMinor int64
	currency    domain.Currency
	status      domain.TransactionStatus
}

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return raw
}

func newTestRegistry(t *testing.T) *adapter.Registry {
	t.Helper()
	reg := adapter.NewRegistry()
	if err := reg.Register(stripe.New()); err != nil {
		t.Fatalf("Register(stripe) error = %v", err)
	}
	return reg
}

func normalizeFixture(t *testing.T, reg *adapter.Registry, name string) adapter.NormalizationResult {
	t.Helper()
	raw := loadFixture(t, name)
	stripeAdapter := stripe.New()
	eventID, err := stripeAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: raw})
	if err != nil {
		t.Fatalf("%s: ExtractEventID() error = %v", name, err)
	}
	classified, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: raw})
	if err != nil {
		t.Fatalf("%s: ClassifyEvent() error = %v", name, err)
	}
	res, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderStripe, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvLive,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: time.Now().UTC(),
		ExternalEventID:   eventID,
		ProviderEventType: classified.ProviderEventType,
		RawBody:           raw,
	})
	if err != nil {
		t.Fatalf("%s: NormalizeAndValidate() error = %v", name, err)
	}
	return res
}

func TestGoldenFixturesAll32(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)
	stripeAdapter := stripe.New()

	cases := []struct {
		fixture         string
		wantEventID     string
		wantEventType   domain.EventType
		wantFinancial   bool
		wantExtObjID    string
		wantEntries     []expectedEntry
		wantDataContain []string
		wantMetaContain []string
	}{
		{
			fixture:       "01_payment_intent_created.json",
			wantEventID:   "evt_syn_pi_created_01",
			wantEventType: domain.EventPaymentProcessing,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusPending},
			},
		},
		{
			fixture:       "02_payment_intent_requires_action.json",
			wantEventID:   "evt_syn_pi_action_02",
			wantEventType: domain.EventPaymentRequiresAction,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusPending},
			},
		},
		{
			fixture:       "03_payment_intent_amount_capturable_updated.json",
			wantEventID:   "evt_syn_pi_auth_03",
			wantEventType: domain.EventPaymentAuthorized,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 4800, currency: domain.CurrencyUSD, status: domain.StatusAuthorized},
			},
		},
		{
			fixture:       "04_payment_intent_succeeded.json",
			wantEventID:   "evt_syn_pi_succeeded_04",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
			wantDataContain: []string{`"charge_id":"ch_syn_001"`},
		},
		{
			fixture:       "05_payment_intent_succeeded_jpy_zero_decimal.json",
			wantEventID:   "evt_syn_pi_jpy_05",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_jpy_005",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_jpy_005", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 1500, currency: domain.CurrencyJPY, status: domain.StatusSettled},
			},
		},
		{
			fixture:       "06_payment_intent_succeeded_mga_wire_zero_decimal.json",
			wantEventID:   "evt_syn_pi_mga_06",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_mga_006",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_mga_006", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 25000, currency: domain.Currency("MGA"), status: domain.StatusSettled},
			},
			wantDataContain: []string{`"stripe_wire_zero_decimal":true`},
			wantMetaContain: []string{`"stripe_wire_zero_decimal":true`},
		},
		{
			fixture:       "07_payment_intent_succeeded_connect_app_fee.json",
			wantEventID:   "evt_syn_pi_connect_fee_07",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_connect_007",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_connect_007", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 10000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
				{extObjID: "pi_syn_connect_007", entryType: domain.EntryFee, direction: domain.DirectionDebit, amountMinor: 250, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
			wantDataContain: []string{`"stripe_account_id":"acct_syn_connect_01"`, `"application_fee_minor":250`},
			wantMetaContain: []string{`"stripe_account_id":"acct_syn_connect_01"`},
		},
		{
			fixture:       "08_payment_intent_payment_failed.json",
			wantEventID:   "evt_syn_pi_failed_08",
			wantEventType: domain.EventPaymentFailed,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusFailed},
			},
		},
		{
			fixture:       "09_payment_intent_canceled.json",
			wantEventID:   "evt_syn_pi_canceled_09",
			wantEventType: domain.EventPaymentCanceled,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_cancel_009",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_cancel_009", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 3200, currency: domain.CurrencyCAD, status: domain.StatusCanceled},
			},
		},
		{
			fixture:       "10_charge_captured.json",
			wantEventID:   "evt_syn_ch_captured_10",
			wantEventType: domain.EventPaymentCaptured,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryCapture, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusCaptured},
			},
		},
		{
			fixture:       "11_charge_succeeded_with_balance_tx_fee.json",
			wantEventID:   "evt_syn_ch_succeeded_fee_11",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_fee_011",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_fee_011", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 10000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
				{extObjID: "pi_syn_fee_011", entryType: domain.EntryFee, direction: domain.DirectionDebit, amountMinor: 150, currency: domain.CurrencyUSD, status: domain.StatusSettled},
				{extObjID: "pi_syn_fee_011", entryType: domain.EntryFee, direction: domain.DirectionDebit, amountMinor: 320, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
			wantDataContain: []string{`"processing_fee_minor":320`, `"application_fee_minor":150`},
		},
		{
			fixture:       "12_charge_failed.json",
			wantEventID:   "evt_syn_ch_failed_12",
			wantEventType: domain.EventPaymentFailed,
			wantFinancial: true,
			wantExtObjID:  "ch_syn_fail_012",
			wantEntries: []expectedEntry{
				{extObjID: "ch_syn_fail_012", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 4500, currency: domain.CurrencyEUR, status: domain.StatusFailed},
			},
		},
		{
			fixture:       "13_charge_refunded_partial_first.json",
			wantEventID:   "evt_syn_ch_refund_13",
			wantEventType: domain.EventRefundSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryRefund, direction: domain.DirectionDebit, amountMinor: 1000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
			wantDataContain: []string{`"partial_refund":true`, `"refund_id":"re_syn_001"`},
		},
		{
			fixture:       "14_charge_refunded_partial_second.json",
			wantEventID:   "evt_syn_ch_refund_14",
			wantEventType: domain.EventRefundSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryRefund, direction: domain.DirectionDebit, amountMinor: 1500, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
			wantDataContain: []string{`"partial_refund":true`, `"refund_total_minor":2500`},
		},
		{
			fixture:       "15_charge_refunded_full.json",
			wantEventID:   "evt_syn_ch_refund_full_15",
			wantEventType: domain.EventRefundSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryRefund, direction: domain.DirectionDebit, amountMinor: 2500, currency: domain.CurrencyUSD, status: domain.StatusReversed},
			},
			wantDataContain: []string{`"partial_refund":false`, `"refund_total_minor":5000`},
		},
		{
			fixture:       "16_charge_dispute_created.json",
			wantEventID:   "evt_syn_dp_created_16",
			wantEventType: domain.EventDisputeCreated,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryDispute, direction: domain.DirectionDebit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
		},
		{
			fixture:       "17_charge_dispute_closed_won.json",
			wantEventID:   "evt_syn_dp_won_17",
			wantEventType: domain.EventDisputeWon,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryDispute, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
		},
		{
			fixture:       "18_charge_dispute_closed_lost.json",
			wantEventID:   "evt_syn_dp_lost_18",
			wantEventType: domain.EventDisputeLost,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryDispute, direction: domain.DirectionDebit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusReversed},
			},
		},
		{
			fixture:       "19_transfer_created.json",
			wantEventID:   "evt_syn_tr_created_19",
			wantEventType: domain.EventTransferCreated,
			wantFinancial: true,
			wantExtObjID:  "tr_syn_019",
			wantEntries: []expectedEntry{
				{extObjID: "tr_syn_019", entryType: domain.EntryTransfer, direction: domain.DirectionDebit, amountMinor: 8500, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
			wantDataContain: []string{`"destination_account_id":"acct_syn_dest_01"`},
		},
		{
			fixture:       "20_transfer_reversed_partial.json",
			wantEventID:   "evt_syn_tr_rev_20",
			wantEventType: domain.EventTransferReversed,
			wantFinancial: true,
			wantExtObjID:  "tr_syn_019",
			wantEntries: []expectedEntry{
				{extObjID: "tr_syn_019", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 2000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
		},
		{
			fixture:       "21_payout_created.json",
			wantEventID:   "evt_syn_po_created_21",
			wantEventType: domain.EventPayoutCreated,
			wantFinancial: true,
			wantExtObjID:  "po_syn_021",
			wantEntries: []expectedEntry{
				{extObjID: "po_syn_021", entryType: domain.EntryPayout, direction: domain.DirectionDebit, amountMinor: 120000, currency: domain.CurrencyGBP, status: domain.StatusPending},
			},
		},
		{
			fixture:       "22_payout_paid.json",
			wantEventID:   "evt_syn_po_paid_22",
			wantEventType: domain.EventPayoutPaid,
			wantFinancial: true,
			wantExtObjID:  "po_syn_021",
			wantEntries: []expectedEntry{
				{extObjID: "po_syn_021", entryType: domain.EntryPayout, direction: domain.DirectionDebit, amountMinor: 120000, currency: domain.CurrencyGBP, status: domain.StatusSettled},
			},
		},
		{
			fixture:       "23_payout_failed.json",
			wantEventID:   "evt_syn_po_failed_23",
			wantEventType: domain.EventPayoutFailed,
			wantFinancial: true,
			wantExtObjID:  "po_syn_023",
			wantEntries: []expectedEntry{
				{extObjID: "po_syn_023", entryType: domain.EntryPayout, direction: domain.DirectionCredit, amountMinor: 45000, currency: domain.CurrencyGBP, status: domain.StatusFailed},
			},
		},
		{
			fixture:         "24_account_updated.json",
			wantEventID:     "evt_syn_acct_updated_24",
			wantEventType:   domain.EventAccountUpdated,
			wantFinancial:   false,
			wantExtObjID:    "acct_syn_connect_01",
			wantEntries:     nil,
			wantDataContain: []string{`"charges_enabled":true`, `"payouts_enabled":true`, `"default_currency":"USD"`},
		},
		{
			fixture:       "25_treasury_received_credit_succeeded.json",
			wantEventID:   "evt_syn_rc_succeeded_25",
			wantEventType: domain.EventTreasuryCreditReceived,
			wantFinancial: true,
			wantExtObjID:  "rc_syn_025",
			wantEntries: []expectedEntry{
				{extObjID: "rc_syn_025", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 250000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
			wantDataContain: []string{`"financial_account_id":"fa_syn_001"`},
		},
		{
			fixture:       "26_treasury_received_debit_created.json",
			wantEventID:   "evt_syn_rd_created_26",
			wantEventType: domain.EventTreasuryDebitReceived,
			wantFinancial: true,
			wantExtObjID:  "rd_syn_026",
			wantEntries: []expectedEntry{
				{extObjID: "rd_syn_026", entryType: domain.EntryTransfer, direction: domain.DirectionDebit, amountMinor: 75000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
		},
		{
			fixture:       "27_treasury_outbound_payment_created.json",
			wantEventID:   "evt_syn_obp_created_27",
			wantEventType: domain.EventTreasuryOutboundPaymentCreated,
			wantFinancial: true,
			wantExtObjID:  "obp_syn_027",
			wantEntries: []expectedEntry{
				{extObjID: "obp_syn_027", entryType: domain.EntryTransfer, direction: domain.DirectionDebit, amountMinor: 180000, currency: domain.CurrencyUSD, status: domain.StatusPending},
			},
		},
		{
			fixture:       "28_treasury_outbound_payment_posted.json",
			wantEventID:   "evt_syn_obp_posted_28",
			wantEventType: domain.EventTreasuryOutboundPaymentPosted,
			wantFinancial: true,
			wantExtObjID:  "obp_syn_027",
			wantEntries: []expectedEntry{
				{extObjID: "obp_syn_027", entryType: domain.EntryTransfer, direction: domain.DirectionDebit, amountMinor: 180000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
		},
		{
			fixture:       "29_treasury_outbound_payment_returned.json",
			wantEventID:   "evt_syn_obp_returned_29",
			wantEventType: domain.EventTreasuryOutboundPaymentReturn,
			wantFinancial: true,
			wantExtObjID:  "obp_syn_027",
			wantEntries: []expectedEntry{
				{extObjID: "obp_syn_027", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 180000, currency: domain.CurrencyUSD, status: domain.StatusReversed},
			},
		},
		{
			fixture:       "30_treasury_inbound_transfer_succeeded.json",
			wantEventID:   "evt_syn_ibt_succeeded_30",
			wantEventType: domain.EventTreasuryInboundTransferSuccess,
			wantFinancial: true,
			wantExtObjID:  "ibt_syn_030",
			wantEntries: []expectedEntry{
				{extObjID: "ibt_syn_030", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 500000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
		},
		{
			fixture:       "31_treasury_inbound_transfer_failed.json",
			wantEventID:   "evt_syn_ibt_failed_31",
			wantEventType: domain.EventTreasuryInboundTransferFailed,
			wantFinancial: true,
			wantExtObjID:  "ibt_syn_031",
			wantEntries: []expectedEntry{
				{extObjID: "ibt_syn_031", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 90000, currency: domain.CurrencyUSD, status: domain.StatusFailed},
			},
		},
		{
			fixture:       "32_unclassified_customer_updated.json",
			wantEventID:   "evt_syn_cust_updated_32",
			wantEventType: domain.EventUnclassified,
			wantFinancial: false,
			wantExtObjID:  "cus_syn_032",
			wantEntries:   nil,
		},
	}

	// Ensure every golden fixture file on disk is covered by the test matrix.
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatalf("ReadDir(testdata) error = %v", err)
	}
	if len(entries) != len(cases) {
		t.Fatalf("testdata fixture count = %d, test cases = %d (every golden fixture must be tested)", len(entries), len(cases))
	}

	piiTokens := []string{
		"synthetic_buyer@example.invalid",
		"synthetic_charge_pii@example.invalid",
		"synthetic_owner_pii@example.invalid",
		"synthetic_customer_pii@example.invalid",
		"+15550199999",
		"Synthetic Merchant LLC",
	}

	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			t.Parallel()
			raw := loadFixture(t, tc.fixture)

			gotID, idErr := stripeAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: raw})
			if idErr != nil {
				t.Fatalf("ExtractEventID() error = %v", idErr)
			}
			if gotID != tc.wantEventID {
				t.Fatalf("ExtractEventID() = %q, want %q", gotID, tc.wantEventID)
			}

			classified, classErr := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: raw})
			if classErr != nil {
				t.Fatalf("ClassifyEvent() error = %v", classErr)
			}
			if classified.CanonicalType != tc.wantEventType || classified.Financial != tc.wantFinancial {
				t.Fatalf("ClassifyEvent() = %+v, want (%s, financial=%v)", classified, tc.wantEventType, tc.wantFinancial)
			}

			res := normalizeFixture(t, reg, tc.fixture)
			if res.Event.EventType != tc.wantEventType {
				t.Fatalf("Event.EventType = %q, want %q", res.Event.EventType, tc.wantEventType)
			}
			if res.Event.ExternalObjectID != tc.wantExtObjID {
				t.Fatalf("Event.ExternalObjectID = %q, want %q", res.Event.ExternalObjectID, tc.wantExtObjID)
			}

			if len(res.LedgerEntries) != len(tc.wantEntries) {
				t.Fatalf("len(LedgerEntries) = %d, want %d", len(res.LedgerEntries), len(tc.wantEntries))
			}
			for i, want := range tc.wantEntries {
				got := res.LedgerEntries[i]
				if got.ExternalObjectID != want.extObjID ||
					got.EntryType != want.entryType ||
					got.Direction != want.direction ||
					got.AmountMinor != want.amountMinor ||
					got.Currency != want.currency ||
					got.Status != want.status {
					t.Fatalf("LedgerEntries[%d] = %+v, want %+v", i, got, want)
				}
			}

			dataStr := string(res.Event.Data)
			metaStr := string(res.Event.Metadata)
			for _, sub := range tc.wantDataContain {
				if !strings.Contains(dataStr, sub) {
					t.Fatalf("Event.Data missing %q: %s", sub, dataStr)
				}
			}
			for _, sub := range tc.wantMetaContain {
				if !strings.Contains(metaStr, sub) {
					t.Fatalf("Event.Metadata missing %q: %s", sub, metaStr)
				}
			}

			// Verify zero raw PII leaked into canonical Data or Metadata.
			for _, pii := range piiTokens {
				if strings.Contains(dataStr, pii) || strings.Contains(metaStr, pii) {
					t.Fatalf("canonical event leaked PII %q (data=%s, meta=%s)", pii, dataStr, metaStr)
				}
			}
		})
	}
}

func TestOutOfOrderAndMultiStepFinancialSequences(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)

	// 1. Out-of-order Payments arrival: succeeded arrives BEFORE created, authorized, captured, and failed.
	// Projected status must stay strictly settled (never regress).
	var projected domain.TransactionStatus
	for _, fixture := range []string{
		"04_payment_intent_succeeded.json",
		"01_payment_intent_created.json",
		"03_payment_intent_amount_capturable_updated.json",
		"10_charge_captured.json",
		"08_payment_intent_payment_failed.json",
	} {
		res := normalizeFixture(t, reg, fixture)
		next := res.LedgerEntries[0].Status
		if domain.CanTransition(projected, next) {
			projected = next
		}
	}
	if projected != domain.StatusSettled {
		t.Fatalf("out-of-order Payments projected status = %q, want settled", projected)
	}

	// 2. PaymentIntent customer card retry: failed -> succeeded advances cleanly.
	failedRes := normalizeFixture(t, reg, "08_payment_intent_payment_failed.json")
	succeededRes := normalizeFixture(t, reg, "04_payment_intent_succeeded.json")
	if !domain.CanTransition(failedRes.LedgerEntries[0].Status, succeededRes.LedgerEntries[0].Status) {
		t.Fatal("expected failed -> settled retry transition to be allowed")
	}

	// 3. Sequential partial refunds accumulate exact integer delta (1000 + 1500 + 2500 == 5000)
	// and transition settled -> settled -> reversed.
	status := domain.StatusSettled
	var cumulativeRefund int64
	for _, fixture := range []string{
		"13_charge_refunded_partial_first.json",
		"14_charge_refunded_partial_second.json",
		"15_charge_refunded_full.json",
	} {
		res := normalizeFixture(t, reg, fixture)
		entry := res.LedgerEntries[0]
		var err error
		cumulativeRefund, err = domain.CheckedAddInt64(cumulativeRefund, entry.AmountMinor)
		if err != nil {
			t.Fatalf("CheckedAddInt64() error = %v", err)
		}
		if domain.CanTransition(status, entry.Status) {
			status = entry.Status
		}
	}
	if cumulativeRefund != 5000 {
		t.Fatalf("cumulative partial refund = %d, want 5000 (no double counting)", cumulativeRefund)
	}
	if status != domain.StatusReversed {
		t.Fatalf("post-full-refund status = %q, want reversed", status)
	}

	// 4. Dispute lost transitions settled -> reversed; dispute won keeps settled.
	disputeCreated := normalizeFixture(t, reg, "16_charge_dispute_created.json")
	disputeWon := normalizeFixture(t, reg, "17_charge_dispute_closed_won.json")
	disputeLost := normalizeFixture(t, reg, "18_charge_dispute_closed_lost.json")
	if disputeCreated.LedgerEntries[0].Status != domain.StatusSettled || disputeWon.LedgerEntries[0].Status != domain.StatusSettled {
		t.Fatal("dispute created/won should preserve settled status")
	}
	if !domain.CanTransition(domain.StatusSettled, disputeLost.LedgerEntries[0].Status) || disputeLost.LedgerEntries[0].Status != domain.StatusReversed {
		t.Fatal("dispute lost should transition settled -> reversed")
	}

	// 5. Treasury outbound payment lifecycle: created (pending) -> posted (settled) -> returned (reversed, credit).
	treasuryStatus := domain.TransactionStatus("")
	for _, fixture := range []string{
		"27_treasury_outbound_payment_created.json",
		"28_treasury_outbound_payment_posted.json",
		"29_treasury_outbound_payment_returned.json",
	} {
		res := normalizeFixture(t, reg, fixture)
		next := res.LedgerEntries[0].Status
		if !domain.CanTransition(treasuryStatus, next) {
			t.Fatalf("Treasury transition %q -> %q unexpectedly blocked", treasuryStatus, next)
		}
		treasuryStatus = next
	}
	if treasuryStatus != domain.StatusReversed {
		t.Fatalf("Treasury outbound payment final status = %q, want reversed", treasuryStatus)
	}
}

func TestStripeSignatureVerificationAndRotation(t *testing.T) {
	t.Parallel()

	stripeAdapter := stripe.New()
	now := time.Unix(1735689600, 0).UTC()
	primary := []byte("synthetic_primary_stripe_key")
	secondary := []byte("synthetic_secondary_stripe_key")
	body := loadFixture(t, "04_payment_intent_succeeded.json")

	// Primary valid.
	hdr := http.Header{stripe.SignatureHeader: []string{stripe.ComputeSignatureHeader(primary, now, body)}}
	if err := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       hdr,
		RawBody:       body,
		PrimarySecret: primary,
		ReplayWindow:  5 * time.Minute,
		Now:           now,
	}); err != nil {
		t.Fatalf("VerifySignature(primary) error = %v", err)
	}

	// Secondary valid during rotation.
	hdrSec := http.Header{stripe.SignatureHeader: []string{stripe.ComputeSignatureHeader(secondary, now, body)}}
	if err := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:         hdrSec,
		RawBody:         body,
		PrimarySecret:   primary,
		SecondarySecret: secondary,
		ReplayWindow:    5 * time.Minute,
		Now:             now,
	}); err != nil {
		t.Fatalf("VerifySignature(secondary) error = %v", err)
	}

	// Expired timestamp returns ErrTimestampExpired.
	hdrExpired := http.Header{stripe.SignatureHeader: []string{stripe.ComputeSignatureHeader(primary, now.Add(-10*time.Minute), body)}}
	if err := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       hdrExpired,
		RawBody:       body,
		PrimarySecret: primary,
		ReplayWindow:  5 * time.Minute,
		Now:           now,
	}); !errors.Is(err, adapter.ErrTimestampExpired) {
		t.Fatalf("VerifySignature(expired) = %v, want ErrTimestampExpired", err)
	}

	// Forged signature + duplicate t= return ErrInvalidSignature.
	if err := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       http.Header{stripe.SignatureHeader: []string{"t=1735689600,t=1735689600,v1=0000000000000000000000000000000000000000000000000000000000000000"}},
		RawBody:       body,
		PrimarySecret: primary,
		ReplayWindow:  5 * time.Minute,
		Now:           now,
	}); !errors.Is(err, adapter.ErrInvalidSignature) {
		t.Fatalf("VerifySignature(duplicate t=) = %v, want ErrInvalidSignature", err)
	}
}

func TestStripeAdapterMalformedAndUnsafePayloads(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)
	now := time.Now().UTC()

	badPayloads := []struct {
		name string
		body string
	}{
		{
			name: "floating point amount",
			body: `{"id":"evt_bad_1","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_1","amount":19.99,"currency":"usd"}}}`,
		},
		{
			name: "scientific notation amount",
			body: `{"id":"evt_bad_2","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_2","amount":1e4,"currency":"usd"}}}`,
		},
		{
			name: "negative amount",
			body: `{"id":"evt_bad_3","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_3","amount":-500,"currency":"usd"}}}`,
		},
		{
			name: "invalid ISO-4217 currency",
			body: `{"id":"evt_bad_4","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_4","amount":500,"currency":"zzz"}}}`,
		},
		{
			name: "missing data.object",
			body: `{"id":"evt_bad_5","type":"payment_intent.succeeded","created":1735689600,"data":{}}`,
		},
		{
			name: "invalid refund delta (prev > total)",
			body: `{"id":"evt_bad_6","type":"charge.refunded","created":1735689600,"data":{"object":{"id":"ch_bad_6","amount":5000,"amount_refunded":1000,"currency":"usd"},"previous_attributes":{"amount_refunded":2000}}}`,
		},
		{
			name: "trailing JSON object",
			body: `{"id":"evt_bad_7","type":"payment_intent.succeeded"}{"extra":true}`,
		},
	}

	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderStripe, adapter.NormalizeInput{
				TenantID:          uuid.Must(uuid.NewV7()),
				Environment:       db.EnvSandbox,
				SourceID:          uuid.Must(uuid.NewV7()),
				RawEventID:        uuid.Must(uuid.NewV7()),
				RawEventCreatedAt: now,
				RawBody:           []byte(tc.body),
			})
			if !errors.Is(err, adapter.ErrUnparseablePayload) {
				t.Fatalf("%s: NormalizeAndValidate() = %v, want ErrUnparseablePayload", tc.name, err)
			}
		})
	}

	// ValidateSource rejects unknown Stripe config fields and non-object JSON.
	if err := reg.ValidateSource(adapter.ProviderStripe, json.RawMessage(`{"unknown":1}`)); !errors.Is(err, adapter.ErrInvalidSourceConfig) {
		t.Fatalf("ValidateSource(unknown field) = %v, want ErrInvalidSourceConfig", err)
	}
	if err := reg.ValidateSource(adapter.ProviderStripe, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("ValidateSource({}) error = %v", err)
	}
}
