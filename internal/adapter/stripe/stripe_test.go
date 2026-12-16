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

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/adapter/stripe"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ingest"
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

func normalizeRaw(t *testing.T, reg *adapter.Registry, raw []byte) adapter.NormalizationResult {
	t.Helper()
	stripeAdapter := stripe.New()
	eventID, err := stripeAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: raw})
	if err != nil {
		t.Fatalf("ExtractEventID() error = %v", err)
	}
	classified, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: raw})
	if err != nil {
		t.Fatalf("ClassifyEvent() error = %v", err)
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
		t.Fatalf("NormalizeAndValidate() error = %v", err)
	}
	return res
}

func normalizeFixture(t *testing.T, reg *adapter.Registry, name string) adapter.NormalizationResult {
	t.Helper()
	return normalizeRaw(t, reg, loadFixture(t, name))
}

func TestGoldenFixturesAll38(t *testing.T) {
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
			wantDataContain: []string{`"stripe_wire_zero_decimal":true`, `"stripe_wire_minor_units":0`},
			wantMetaContain: []string{`"stripe_wire_zero_decimal":true`, `"stripe_wire_minor_units":0`},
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
			// fee_details[] decomposes fee=470 into stripe_fee=320 + application_fee=150 with zero double-counting of charge.application_fee_amount.
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_fee_011", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 10000, currency: domain.CurrencyUSD, status: domain.StatusSettled},
				{extObjID: "pi_syn_fee_011", entryType: domain.EntryFee, direction: domain.DirectionDebit, amountMinor: 320, currency: domain.CurrencyUSD, status: domain.StatusSettled},
				{extObjID: "pi_syn_fee_011", entryType: domain.EntryFee, direction: domain.DirectionDebit, amountMinor: 150, currency: domain.CurrencyUSD, status: domain.StatusSettled},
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
			// Closed(lost) transitions status -> reversed with 0 additional debit so disputed_amount_minor is never doubled.
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryDispute, direction: domain.DirectionDebit, amountMinor: 0, currency: domain.CurrencyUSD, status: domain.StatusReversed},
			},
			wantMetaContain: []string{`"dispute_outcome":"lost"`, `"dispute_amount_minor":5000`},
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
			wantDataContain: []string{`"reversal_id":"trr_syn_020"`, `"reversed_total_minor":3500`, `"partial_reversal":true`},
			wantMetaContain: []string{`"reversal_id":"trr_syn_020"`, `"reversed_total_minor":3500`, `"partial_reversal":true`},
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
		{
			fixture:       "33_charge_succeeded_uncaptured_manual_auth.json",
			wantEventID:   "evt_syn_ch_manual_auth_33",
			wantEventType: domain.EventPaymentAuthorized,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_auth_033",
			// Manual-capture charge.succeeded (captured:false) records authorization only (no settlement or fees).
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_auth_033", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 7500, currency: domain.CurrencyUSD, status: domain.StatusAuthorized},
			},
			wantDataContain: []string{`"captured":false`},
		},
		{
			fixture:       "34_charge_expired.json",
			wantEventID:   "evt_syn_ch_expired_34",
			wantEventType: domain.EventPaymentCanceled,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_auth_033",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_auth_033", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 7500, currency: domain.CurrencyUSD, status: domain.StatusCanceled},
			},
		},
		{
			fixture:       "35_refund_failed_async.json",
			wantEventID:   "evt_syn_rf_failed_35",
			wantEventType: domain.EventRefundFailed,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryRefund, direction: domain.DirectionCredit, amountMinor: 1500, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
			wantDataContain: []string{`"failure_reason":"expired_or_canceled_card"`},
		},
		{
			fixture:         "36_charge_dispute_warning_inquiry.json",
			wantEventID:     "evt_syn_dp_inquiry_36",
			wantEventType:   domain.EventDisputeCreated,
			wantFinancial:   false,
			wantExtObjID:    "pi_syn_001",
			wantEntries:     nil,
			wantDataContain: []string{`"inquiry":true`},
		},
		{
			fixture:       "37_treasury_received_credit_failed.json",
			wantEventID:   "evt_syn_rc_failed_37",
			wantEventType: domain.EventTreasuryCreditFailed,
			wantFinancial: true,
			wantExtObjID:  "rc_syn_037",
			wantEntries: []expectedEntry{
				{extObjID: "rc_syn_037", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 40000, currency: domain.CurrencyUSD, status: domain.StatusFailed},
			},
		},
		{
			fixture:       "38_treasury_outbound_payment_failed.json",
			wantEventID:   "evt_syn_obp_failed_38",
			wantEventType: domain.EventTreasuryOutboundPaymentFailed,
			wantFinancial: true,
			wantExtObjID:  "obp_syn_038",
			wantEntries: []expectedEntry{
				{extObjID: "obp_syn_038", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 60000, currency: domain.CurrencyUSD, status: domain.StatusFailed},
			},
		},
	}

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
		"+15550100199",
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

	// 2. Manual-capture auth -> auth expired (authorized -> canceled) succeeds cleanly.
	manualAuth := normalizeFixture(t, reg, "33_charge_succeeded_uncaptured_manual_auth.json")
	expired := normalizeFixture(t, reg, "34_charge_expired.json")
	if !domain.CanTransition(manualAuth.LedgerEntries[0].Status, expired.LedgerEntries[0].Status) {
		t.Fatal("expected manual-capture authorized -> canceled on charge.expired to be allowed")
	}

	// 3. PaymentIntent customer card retry: failed -> succeeded advances cleanly.
	failedRes := normalizeFixture(t, reg, "08_payment_intent_payment_failed.json")
	succeededRes := normalizeFixture(t, reg, "04_payment_intent_succeeded.json")
	if !domain.CanTransition(failedRes.LedgerEntries[0].Status, succeededRes.LedgerEntries[0].Status) {
		t.Fatal("expected failed -> settled retry transition to be allowed")
	}

	// 4. Sequential partial refunds accumulate exact integer delta (1000 + 1500 + 2500 == 5000).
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

	// 5. Dispute lifecycle never double-debits: created (5000 debit) + closed(lost) (0 debit, reversed) == 5000 total!
	disputeCreated := normalizeFixture(t, reg, "16_charge_dispute_created.json")
	disputeLost := normalizeFixture(t, reg, "18_charge_dispute_closed_lost.json")
	totalDisputed, err := domain.CheckedAddInt64(disputeCreated.LedgerEntries[0].AmountMinor, disputeLost.LedgerEntries[0].AmountMinor)
	if err != nil || totalDisputed != 5000 {
		t.Fatalf("total disputed amount = (%d, %v), want 5000 without double-debit", totalDisputed, err)
	}
	if !domain.CanTransition(domain.StatusSettled, disputeLost.LedgerEntries[0].Status) || disputeLost.LedgerEntries[0].Status != domain.StatusReversed {
		t.Fatal("dispute lost should transition settled -> reversed")
	}

	// 6. Treasury outbound payment lifecycle: created (pending) -> posted (settled) -> returned (reversed, credit).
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

func TestStripeEdgeCasesAccountingAndProtocol(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)

	// 1. charge.refunded with previous_attributes omitting amount_refunded emits 0 delta and NO ledger entry (no double-count!).
	noAmtPrev := []byte(`{"id":"evt_edge_1","object":"event","type":"charge.refunded","created":1735689600,"data":{"object":{"id":"ch_edge_1","amount":5000,"amount_captured":5000,"amount_refunded":2500,"currency":"usd","refunded":false},"previous_attributes":{"description":"updated"}}}`)
	resNoAmt := normalizeRaw(t, reg, noAmtPrev)
	if len(resNoAmt.LedgerEntries) != 0 {
		t.Fatalf("expected 0 ledger entries when previous_attributes omits amount_refunded, got %d", len(resNoAmt.LedgerEntries))
	}

	// 2. Partial-capture full refund (amount=5000, amount_captured=3000, amount_refunded=3000) -> StatusReversed.
	partialCapFullRefund := []byte(`{"id":"evt_edge_2","object":"event","type":"charge.refunded","created":1735689600,"data":{"object":{"id":"ch_edge_2","amount":5000,"amount_captured":3000,"amount_refunded":3000,"currency":"usd","refunded":false},"previous_attributes":{"amount_refunded":0}}}`)
	resPartialCap := normalizeRaw(t, reg, partialCapFullRefund)
	if len(resPartialCap.LedgerEntries) != 1 || resPartialCap.LedgerEntries[0].Status != domain.StatusReversed || resPartialCap.LedgerEntries[0].AmountMinor != 3000 {
		t.Fatalf("partial-capture full refund = %+v, want StatusReversed 3000", resPartialCap.LedgerEntries)
	}

	// 3. charge.succeeded with aggregate balance_transaction.fee (no fee_details[]) + application_fee_amount does not double-count.
	aggFee := []byte(`{"id":"evt_edge_3","object":"event","type":"charge.succeeded","created":1735689600,"data":{"object":{"id":"ch_edge_3","amount":10000,"amount_captured":10000,"captured":true,"application_fee_amount":200,"balance_transaction":{"id":"txn_3","fee":520,"currency":"usd"},"currency":"usd"}}}`)
	resAggFee := normalizeRaw(t, reg, aggFee)
	if len(resAggFee.LedgerEntries) != 3 {
		t.Fatalf("aggregate fee entries = %d, want 3 (settlement + app_fee 200 + processing remainder 320)", len(resAggFee.LedgerEntries))
	}
	if resAggFee.LedgerEntries[1].AmountMinor != 200 || resAggFee.LedgerEntries[2].AmountMinor != 320 {
		t.Fatalf("aggregate fee split = (%d, %d), want (200, 320)", resAggFee.LedgerEntries[1].AmountMinor, resAggFee.LedgerEntries[2].AmountMinor)
	}

	// 4. Non-monetary updates (dispute.updated, dispute.funds_withdrawn, dispute.funds_reinstated, transfer.updated, payout.updated, treasury ETA) emit 0 ledger entries.
	nonMonetary := []string{
		`{"id":"evt_nm_1","object":"event","type":"charge.dispute.updated","created":1735689600,"data":{"object":{"id":"dp_nm_1","amount":5000,"currency":"usd","charge":"ch_1","status":"under_review"}}}`,
		`{"id":"evt_nm_2","object":"event","type":"charge.dispute.funds_withdrawn","created":1735689600,"data":{"object":{"id":"dp_nm_1","amount":5000,"currency":"usd","charge":"ch_1","status":"needs_response"}}}`,
		`{"id":"evt_nm_3","object":"event","type":"charge.dispute.funds_reinstated","created":1735689600,"data":{"object":{"id":"dp_nm_1","amount":5000,"currency":"usd","charge":"ch_1","status":"won"}}}`,
		`{"id":"evt_nm_4","object":"event","type":"transfer.updated","created":1735689600,"data":{"object":{"id":"tr_nm_1","amount":5000,"currency":"usd"}}}`,
		`{"id":"evt_nm_5","object":"event","type":"payout.updated","created":1735689600,"data":{"object":{"id":"po_nm_1","amount":5000,"currency":"usd","status":"in_transit"}}}`,
		`{"id":"evt_nm_6","object":"event","type":"treasury.outbound_payment.expected_arrival_date_updated","created":1735689600,"data":{"object":{"id":"obp_nm_1","amount":5000,"currency":"usd","status":"processing"}}}`,
	}
	for _, body := range nonMonetary {
		res := normalizeRaw(t, reg, []byte(body))
		if len(res.LedgerEntries) != 0 {
			t.Fatalf("non-monetary event %s emitted %d ledger entries, want 0", res.Event.ProviderEventType, len(res.LedgerEntries))
		}
	}

	// 5. Expandable JSON object IDs (payment_intent, charge, destination, financial_account) decode cleanly.
	expandedObj := []byte(`{"id":"evt_exp_1","object":"event","type":"charge.dispute.created","created":1735689600,"data":{"object":{"id":"dp_exp_1","amount":2500,"currency":"usd","charge":{"id":"ch_exp_1"},"payment_intent":{"id":"pi_exp_1"},"status":"needs_response"}}}`)
	resExp := normalizeRaw(t, reg, expandedObj)
	if resExp.Event.ExternalObjectID != "pi_exp_1" || resExp.LedgerEntries[0].ExternalObjectID != "pi_exp_1" {
		t.Fatalf("expanded ID resolution = %q, want pi_exp_1", resExp.Event.ExternalObjectID)
	}

	// 6. ISK / UGX 2-decimal Stripe wire override emits stripe_wire_minor_units: 2 (not zero_decimal).
	iskPayload := []byte(`{"id":"evt_isk_1","object":"event","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_isk_1","amount":10000,"amount_received":10000,"currency":"isk","status":"succeeded"}}}`)
	resISK := normalizeRaw(t, reg, iskPayload)
	if !strings.Contains(string(resISK.Event.Data), `"stripe_wire_minor_units":2`) || strings.Contains(string(resISK.Event.Data), `"stripe_wire_zero_decimal"`) {
		t.Fatalf("ISK wire hints = %s, want stripe_wire_minor_units:2 without zero_decimal", string(resISK.Event.Data))
	}

	// 7. payment_intent.amount_capturable_updated with explicit amount_capturable=0 preserves 0 instead of falling back to pi.Amount.
	zeroCap := []byte(`{"id":"evt_cap0_1","object":"event","type":"payment_intent.amount_capturable_updated","created":1735689600,"data":{"object":{"id":"pi_cap0_1","amount":5000,"amount_capturable":0,"currency":"usd","status":"succeeded"}}}`)
	resCap0 := normalizeRaw(t, reg, zeroCap)
	if resCap0.LedgerEntries[0].AmountMinor != 0 {
		t.Fatalf("explicit amount_capturable=0 produced %d, want 0", resCap0.LedgerEntries[0].AmountMinor)
	}

	// 8. treasury.outbound_payment.canceled emits DirectionCredit + StatusCanceled.
	obpCanceled := []byte(`{"id":"evt_obp_can_1","object":"event","type":"treasury.outbound_payment.canceled","created":1735689600,"data":{"object":{"id":"obp_can_1","amount":12000,"currency":"usd","financial_account":{"id":"fa_can_1"},"status":"canceled"}}}`)
	resOBPCan := normalizeRaw(t, reg, obpCanceled)
	if resOBPCan.Event.EventType != domain.EventTreasuryOutboundPaymentCanceled ||
		resOBPCan.LedgerEntries[0].Direction != domain.DirectionCredit ||
		resOBPCan.LedgerEntries[0].Status != domain.StatusCanceled {
		t.Fatalf("treasury.outbound_payment.canceled = %+v", resOBPCan)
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

	// Duplicate Stripe-Signature HTTP headers rejected.
	validSig := stripe.ComputeSignatureHeader(primary, now, body)
	if err := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       http.Header{stripe.SignatureHeader: []string{validSig, validSig}},
		RawBody:       body,
		PrimarySecret: primary,
		ReplayWindow:  5 * time.Minute,
		Now:           now,
	}); !errors.Is(err, adapter.ErrInvalidSignature) {
		t.Fatalf("VerifySignature(duplicate header) = %v, want ErrInvalidSignature", err)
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

func TestStripeAdapterMalformedAndIngestParity(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)
	stripeAdapter := stripe.New()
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
		{
			name: "padded object id",
			body: `{"id":"evt_bad_8","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":" pi_padded ","amount":500,"currency":"usd"}}}`,
		},
		{
			name: "unicode NUL in string field",
			body: `{"id":"evt_bad_9","type":"payment_intent.canceled","created":1735689600,"data":{"object":{"id":"pi_bad_9","amount":500,"currency":"usd","cancellation_reason":"bad\u0000nul"}}}`,
		},
		{
			name: "unexpected top-level object",
			body: `{"id":"evt_bad_10","object":"charge","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_10","amount":500,"currency":"usd"}}}`,
		},
		{
			name: "transfer.reversed missing amount_reversed",
			body: `{"id":"evt_bad_11","object":"event","type":"transfer.reversed","created":1735689600,"data":{"object":{"id":"tr_bad_11","amount":5000,"currency":"usd"}}}`,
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

	// Mismatched env.ID vs input.ExternalEventID returns ErrUnparseablePayload.
	_, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderStripe, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_expected",
		RawBody:           []byte(`{"id":"evt_different","object":"event","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_1","amount":500,"currency":"usd"}}}`),
	})
	if !errors.Is(err, adapter.ErrUnparseablePayload) {
		t.Fatalf("mismatched env.ID = %v, want ErrUnparseablePayload", err)
	}

	// ClassifyEvent rejects malformed env.Data on charge.dispute.closed.
	if _, classErr := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{
		RawBody: []byte(`{"id":"evt_bad_cls","type":"charge.dispute.closed","data":"not-an-object"}`),
	}); !errors.Is(classErr, adapter.ErrInvalidPayload) {
		t.Fatalf("ClassifyEvent(malformed data) = %v, want ErrInvalidPayload", classErr)
	}

	// Parity between ingest.ExtractEventMetadata and stripe.Adapter.ExtractEventID:
	// numeric id and invalid UTF-8 are rejected by both.
	for _, badRaw := range [][]byte{
		[]byte(`{"id":12345,"type":"payment_intent.succeeded"}`),
		[]byte("{\"id\":\"evt_utf8\",\"type\":\"payment_intent.succeeded\",\"data\":{\"x\":\"\xff\"}}"),
		[]byte(`{"id":" evt_padded ","type":"payment_intent.succeeded"}`),
	} {
		if _, sErr := stripeAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: badRaw}); !errors.Is(sErr, adapter.ErrInvalidPayload) {
			t.Fatalf("stripe.ExtractEventID(%q) = %v, want ErrInvalidPayload", string(badRaw), sErr)
		}
		if _, iErr := ingest.ExtractEventMetadata(ingest.ProviderStripe, nil, badRaw, nil); !errors.Is(iErr, ingest.ErrInvalidPayload) {
			t.Fatalf("ingest.ExtractEventMetadata(%q) = %v, want ErrInvalidPayload", string(badRaw), iErr)
		}
	}

	// ValidateSource rejects unknown Stripe config fields and non-object JSON.
	if err := reg.ValidateSource(adapter.ProviderStripe, json.RawMessage(`{"unknown":1}`)); !errors.Is(err, adapter.ErrInvalidSourceConfig) {
		t.Fatalf("ValidateSource(unknown field) = %v, want ErrInvalidSourceConfig", err)
	}
	if err := reg.ValidateSource(adapter.ProviderStripe, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("ValidateSource({}) error = %v", err)
	}
}

func TestStripeRefundLifecycleAndSecondPassEdgeCases(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)
	stripeAdapter := stripe.New()

	// 1. refund.created emits EventRefundCreated with zero ledger entries (no double-count with charge.refunded).
	refundCreated := []byte(`{"id":"evt_rf_cr_1","object":"event","type":"refund.created","created":1735689600,"data":{"object":{"id":"re_cr_1","object":"refund","amount":1500,"currency":"usd","charge":"ch_cr_1","payment_intent":"pi_cr_1","status":"pending","reason":"requested_by_customer"}}}`)
	clsCr, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: refundCreated})
	if err != nil || clsCr.CanonicalType != domain.EventRefundCreated || clsCr.Financial {
		t.Fatalf("ClassifyEvent(refund.created) = %+v, err=%v", clsCr, err)
	}
	resCr := normalizeRaw(t, reg, refundCreated)
	if resCr.Event.EventType != domain.EventRefundCreated || len(resCr.LedgerEntries) != 0 {
		t.Fatalf("refund.created = %+v", resCr)
	}

	// 2. refund.updated (pending) -> EventRefundUpdated, 0 ledger entries.
	refundUpdPending := []byte(`{"id":"evt_rf_up_1","object":"event","type":"refund.updated","created":1735689610,"data":{"object":{"id":"re_cr_1","object":"refund","amount":1500,"currency":"usd","charge":"ch_cr_1","payment_intent":"pi_cr_1","status":"pending"},"previous_attributes":{"metadata":{}}}}`)
	clsUpdP, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: refundUpdPending})
	if err != nil || clsUpdP.CanonicalType != domain.EventRefundUpdated || clsUpdP.Financial {
		t.Fatalf("ClassifyEvent(refund.updated pending) = %+v, err=%v", clsUpdP, err)
	}
	resUpdP := normalizeRaw(t, reg, refundUpdPending)
	if resUpdP.Event.EventType != domain.EventRefundUpdated || len(resUpdP.LedgerEntries) != 0 {
		t.Fatalf("refund.updated pending = %+v", resUpdP)
	}

	// 3. refund.updated transitioning pending -> failed emits 1 compensating credit entry.
	refundUpdFailed := []byte(`{"id":"evt_rf_up_2","object":"event","type":"refund.updated","created":1735689620,"data":{"object":{"id":"re_cr_1","object":"refund","amount":1500,"currency":"usd","charge":"ch_cr_1","payment_intent":"pi_cr_1","status":"failed","failure_reason":"expired_or_canceled_card"},"previous_attributes":{"status":"pending"}}}`)
	clsUpdF, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: refundUpdFailed})
	if err != nil || clsUpdF.CanonicalType != domain.EventRefundFailed || !clsUpdF.Financial {
		t.Fatalf("ClassifyEvent(refund.updated -> failed) = %+v, err=%v", clsUpdF, err)
	}
	resUpdF := normalizeRaw(t, reg, refundUpdFailed)
	if resUpdF.Event.EventType != domain.EventRefundFailed || len(resUpdF.LedgerEntries) != 1 ||
		resUpdF.LedgerEntries[0].Direction != domain.DirectionCredit || resUpdF.LedgerEntries[0].AmountMinor != 1500 {
		t.Fatalf("refund.updated -> failed = %+v", resUpdF)
	}

	// 4. Subsequent metadata-only edit on an already-failed refund (refund.updated and charge.refund.updated)
	// must NOT emit another compensating credit entry.
	for _, evType := range []string{"refund.updated", "charge.refund.updated"} {
		alreadyFailedMeta := []byte(`{"id":"evt_rf_meta_` + evType + `","object":"event","type":"` + evType + `","created":1735689630,"data":{"object":{"id":"re_cr_1","object":"refund","amount":1500,"currency":"usd","charge":"ch_cr_1","payment_intent":"pi_cr_1","status":"failed"},"previous_attributes":{"metadata":{"note":"old"}}}}`)
		clsMeta, cErr := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: alreadyFailedMeta})
		if cErr != nil || clsMeta.CanonicalType != domain.EventRefundUpdated || clsMeta.Financial {
			t.Fatalf("ClassifyEvent(%s metadata-only on failed) = %+v, err=%v", evType, clsMeta, cErr)
		}
		resMeta := normalizeRaw(t, reg, alreadyFailedMeta)
		if resMeta.Event.EventType != domain.EventRefundUpdated || len(resMeta.LedgerEntries) != 0 {
			t.Fatalf("%s metadata-only on failed must emit 0 entries, got %+v", evType, resMeta)
		}
	}

	// 5. Unknown future refund.* event delegates cleanly to EventUnclassified without requiring money fields.
	unknownRefund := []byte(`{"id":"evt_rf_unk_1","object":"event","type":"refund.requires_action","created":1735689640,"data":{"object":{"id":"re_unk_1","object":"refund","status":"requires_action"}}}`)
	resUnkRf := normalizeRaw(t, reg, unknownRefund)
	if resUnkRf.Event.EventType != domain.EventUnclassified || len(resUnkRf.LedgerEntries) != 0 {
		t.Fatalf("unknown refund.* = %+v", resUnkRf)
	}

	// 6. Ignored raw Stripe fields containing \u0000 must succeed in both ExtractEventMetadata,
	// ExtractEventID, and Normalize (preserving ingest/normalize parity without dropping valid payments).
	ignoredNUL := []byte(`{"id":"evt_nul_ign_1","object":"event","type":"payment_intent.succeeded","created":1735689650,"data":{"object":{"id":"pi_nul_ign_1","amount":2500,"currency":"usd","description":"customer\u0000note"}}}`)
	if _, iErr := ingest.ExtractEventMetadata(ingest.ProviderStripe, nil, ignoredNUL, nil); iErr != nil {
		t.Fatalf("ingest.ExtractEventMetadata(ignored NUL) error = %v", iErr)
	}
	if _, sErr := stripeAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: ignoredNUL}); sErr != nil {
		t.Fatalf("stripe.ExtractEventID(ignored NUL) error = %v", sErr)
	}
	resIgnNUL := normalizeRaw(t, reg, ignoredNUL)
	if resIgnNUL.Event.EventType != domain.EventPaymentSucceeded || len(resIgnNUL.LedgerEntries) != 1 || resIgnNUL.LedgerEntries[0].AmountMinor != 2500 {
		t.Fatalf("normalize(ignored NUL) = %+v", resIgnNUL)
	}

	// 7. charge.succeeded with omitted `captured` and `amount_captured: 0`: ClassifyEvent and Normalize agree on EventPaymentAuthorized.
	chargeOmittedCap := []byte(`{"id":"evt_ch_cap0","object":"event","type":"charge.succeeded","created":1735689660,"data":{"object":{"id":"ch_cap0","amount":4000,"amount_captured":0,"currency":"usd","payment_intent":"pi_cap0"}}}`)
	clsCap0, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: chargeOmittedCap})
	if err != nil || clsCap0.CanonicalType != domain.EventPaymentAuthorized || !clsCap0.Financial {
		t.Fatalf("ClassifyEvent(charge.succeeded amount_captured=0) = %+v, err=%v", clsCap0, err)
	}
	resCap0 := normalizeRaw(t, reg, chargeOmittedCap)
	if resCap0.Event.EventType != domain.EventPaymentAuthorized || len(resCap0.LedgerEntries) != 1 || resCap0.LedgerEntries[0].Status != domain.StatusAuthorized {
		t.Fatalf("Normalize(charge.succeeded amount_captured=0) = %+v", resCap0)
	}

	// 8. treasury.outbound_payment.expected_arrival_date_updated emits EventTreasuryOutboundPaymentUpdated (non-financial).
	obpETA := []byte(`{"id":"evt_obp_eta_1","object":"event","type":"treasury.outbound_payment.expected_arrival_date_updated","created":1735689670,"data":{"object":{"id":"obp_eta_1","amount":9000,"currency":"usd","financial_account":"fa_eta_1","status":"processing"}}}`)
	clsETA, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: obpETA})
	if err != nil || clsETA.CanonicalType != domain.EventTreasuryOutboundPaymentUpdated || clsETA.Financial {
		t.Fatalf("ClassifyEvent(treasury ETA update) = %+v, err=%v", clsETA, err)
	}
	resETA := normalizeRaw(t, reg, obpETA)
	if resETA.Event.EventType != domain.EventTreasuryOutboundPaymentUpdated || len(resETA.LedgerEntries) != 0 {
		t.Fatalf("Normalize(treasury ETA update) = %+v", resETA)
	}

	// 9. latestEffectiveRefund skips leading failed and canceled refunds to select the next effective refund.
	skipFailedRef := []byte(`{"id":"evt_ch_skip_rf","object":"event","type":"charge.refunded","created":1735689680,"data":{"object":{"id":"ch_skip_rf","amount":5000,"amount_captured":5000,"amount_refunded":1200,"currency":"usd","refunded":false,"refunds":{"data":[{"id":"re_fail_0","amount":500,"status":"failed"},{"id":"re_can_1","amount":700,"status":"canceled"},{"id":"re_ok_2","amount":1200,"status":"succeeded","reason":"requested_by_customer"}]}}}}`)
	resSkipRf := normalizeRaw(t, reg, skipFailedRef)
	if len(resSkipRf.LedgerEntries) != 1 || resSkipRf.LedgerEntries[0].AmountMinor != 1200 {
		t.Fatalf("latestEffectiveRefund skip failed/canceled = %+v", resSkipRf.LedgerEntries)
	}
	var skipData map[string]any
	if uErr := json.Unmarshal(resSkipRf.Event.Data, &skipData); uErr != nil || skipData["refund_id"] != "re_ok_2" {
		t.Fatalf("expected refund_id=re_ok_2, got %v (err=%v)", skipData["refund_id"], uErr)
	}

	// 10. transfer.reversed with previous_attributes omitting amount_reversed (partial) emits 0 ledger entries.
	trRevMeta := []byte(`{"id":"evt_tr_rev_meta","object":"event","type":"transfer.reversed","created":1735689690,"data":{"object":{"id":"tr_rev_meta","amount":5000,"amount_reversed":1000,"reversed":false,"currency":"usd","destination":"acct_meta"},"previous_attributes":{"metadata":{"note":"old"}}}}`)
	resTrMeta := normalizeRaw(t, reg, trRevMeta)
	if resTrMeta.Event.EventType != domain.EventTransferReversed || len(resTrMeta.LedgerEntries) != 0 {
		t.Fatalf("transfer.reversed metadata-only = %+v", resTrMeta)
	}

	// 11. charge.dispute.closed with status=warning_closed emits EventDisputeClosed with 0 ledger entries.
	dpWarnClosed := []byte(`{"id":"evt_dp_wc_1","object":"event","type":"charge.dispute.closed","created":1735689700,"data":{"object":{"id":"dp_wc_1","amount":3000,"currency":"usd","charge":"ch_wc_1","payment_intent":"pi_wc_1","status":"warning_closed","reason":"general"}}}`)
	clsWC, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: dpWarnClosed})
	if err != nil || clsWC.CanonicalType != domain.EventDisputeClosed || clsWC.Financial {
		t.Fatalf("ClassifyEvent(warning_closed) = %+v, err=%v", clsWC, err)
	}
	resWC := normalizeRaw(t, reg, dpWarnClosed)
	if resWC.Event.EventType != domain.EventDisputeClosed || len(resWC.LedgerEntries) != 0 {
		t.Fatalf("Normalize(warning_closed) = %+v", resWC)
	}

	// 12. UGX Stripe 2-decimal wire override hint (ISO-4217 is 0 decimals, Stripe wire uses 2).
	ugxPI := []byte(`{"id":"evt_ugx_1","object":"event","type":"payment_intent.succeeded","created":1735689710,"data":{"object":{"id":"pi_ugx_1","amount":150000,"currency":"ugx","status":"succeeded"}}}`)
	resUGX := normalizeRaw(t, reg, ugxPI)
	if resUGX.LedgerEntries[0].Currency != domain.Currency("UGX") || resUGX.LedgerEntries[0].AmountMinor != 150000 {
		t.Fatalf("UGX entry = %+v", resUGX.LedgerEntries[0])
	}
	var ugxMeta struct {
		StripeWireMinorUnits int `json:"stripe_wire_minor_units"`
	}
	if uErr := json.Unmarshal(resUGX.Event.Metadata, &ugxMeta); uErr != nil || ugxMeta.StripeWireMinorUnits != 2 {
		t.Fatalf("expected UGX stripe_wire_minor_units=2, got %+v (err=%v)", ugxMeta, uErr)
	}
}
