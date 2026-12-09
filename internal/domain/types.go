package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/db"
)

const (
	// MaxExternalIDLength bounds external_event_id and external_object_id safely below
	// PostgreSQL B-tree index limits.
	MaxExternalIDLength = 256
	// MaxEventTypeLength bounds dot-delimited canonical event_type strings.
	MaxEventTypeLength = 128
)

var (
	// ErrInvalidCanonicalEvent indicates a CanonicalEvent violates domain invariants.
	ErrInvalidCanonicalEvent = errors.New("invalid canonical event")
	// ErrInvalidLedgerEntry indicates a LedgerEntry violates domain invariants.
	ErrInvalidLedgerEntry = errors.New("invalid ledger entry")
	// ErrInvalidEventType indicates a malformed canonical event_type.
	ErrInvalidEventType = errors.New("invalid canonical event type")
	// ErrInvalidEntryType indicates an unrecognized ledger entry_type.
	ErrInvalidEntryType = errors.New("invalid ledger entry type")
	// ErrInvalidDirection indicates an unrecognized ledger direction (must be credit or debit).
	ErrInvalidDirection = errors.New("invalid ledger direction")
	// ErrInvalidStatus indicates an unrecognized transaction status.
	ErrInvalidStatus = errors.New("invalid transaction status")
)

// EventType is a provider-agnostic, lowercase dot-delimited canonical event type.
type EventType string

// Standard canonical event types across Payments, Refunds, Disputes, Connect, and Treasury.
const (
	// Payments
	EventPaymentAuthorized     EventType = "payment.authorized"
	EventPaymentCaptured       EventType = "payment.captured"
	EventPaymentSucceeded      EventType = "payment.succeeded"
	EventPaymentFailed         EventType = "payment.failed"
	EventPaymentCanceled       EventType = "payment.canceled"
	EventPaymentProcessing     EventType = "payment.processing"
	EventPaymentRequiresAction EventType = "payment.requires_action"

	// Refunds
	EventRefundCreated   EventType = "refund.created"
	EventRefundSucceeded EventType = "refund.succeeded"
	EventRefundFailed    EventType = "refund.failed"
	EventRefundUpdated   EventType = "refund.updated"

	// Disputes
	EventDisputeCreated EventType = "dispute.created"
	EventDisputeUpdated EventType = "dispute.updated"
	EventDisputeWon     EventType = "dispute.won"
	EventDisputeLost    EventType = "dispute.lost"
	EventDisputeClosed  EventType = "dispute.closed"

	// Connect (Transfers, Payouts, Accounts)
	EventTransferCreated  EventType = "transfer.created"
	EventTransferReversed EventType = "transfer.reversed"
	EventTransferUpdated  EventType = "transfer.updated"
	EventPayoutCreated    EventType = "payout.created"
	EventPayoutPaid       EventType = "payout.paid"
	EventPayoutFailed     EventType = "payout.failed"
	EventPayoutCanceled   EventType = "payout.canceled"
	EventPayoutUpdated    EventType = "payout.updated"
	EventAccountUpdated   EventType = "account.updated"

	// Treasury
	EventTreasuryCreditReceived         EventType = "treasury.credit.received"
	EventTreasuryDebitReceived          EventType = "treasury.debit.received"
	EventTreasuryOutboundPaymentCreated EventType = "treasury.outbound_payment.created"
	EventTreasuryOutboundPaymentPosted  EventType = "treasury.outbound_payment.posted"
	EventTreasuryOutboundPaymentFailed  EventType = "treasury.outbound_payment.failed"
	EventTreasuryOutboundPaymentReturn  EventType = "treasury.outbound_payment.returned"
	EventTreasuryInboundTransferCreated EventType = "treasury.inbound_transfer.created"
	EventTreasuryInboundTransferSuccess EventType = "treasury.inbound_transfer.succeeded"
	EventTreasuryInboundTransferFailed  EventType = "treasury.inbound_transfer.failed"

	// Unclassified fallback for recognized but unmapped provider notifications
	EventUnclassified EventType = "event.unclassified"
)

// Validate verifies EventType is a lowercase dot-delimited identifier (e.g. "payment.succeeded")
// containing at least two non-empty segments matching [a-z][a-z0-9_]*.
func (t EventType) Validate() error {
	s := string(t)
	if s == "" || len(s) > MaxEventTypeLength {
		return fmt.Errorf("%w: %q", ErrInvalidEventType, s)
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return fmt.Errorf("%w: %q must have at least two dot-separated segments", ErrInvalidEventType, s)
	}
	for _, part := range parts {
		if part == "" || part[0] < 'a' || part[0] > 'z' {
			return fmt.Errorf("%w: invalid segment %q in %q", ErrInvalidEventType, part, s)
		}
		for i := 1; i < len(part); i++ {
			c := part[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
				return fmt.Errorf("%w: invalid character in %q", ErrInvalidEventType, s)
			}
		}
	}
	return nil
}

// EntryType classifies an immutable financial movement recorded in ledger_entries.
type EntryType string

const (
	EntryAuthorization EntryType = "authorization"
	EntryCapture       EntryType = "capture"
	EntrySettlement    EntryType = "settlement"
	EntryRefund        EntryType = "refund"
	EntryDispute       EntryType = "dispute"
	EntryFee           EntryType = "fee"
	EntryPayout        EntryType = "payout"
	EntryTransfer      EntryType = "transfer"
)

// Validate checks that EntryType is one of the canonical ledger entry types.
func (e EntryType) Validate() error {
	switch e {
	case EntryAuthorization, EntryCapture, EntrySettlement, EntryRefund,
		EntryDispute, EntryFee, EntryPayout, EntryTransfer:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidEntryType, string(e))
	}
}

// Direction indicates whether a ledger entry represents an inflow (credit) or outflow (debit).
type Direction string

const (
	DirectionCredit Direction = "credit"
	DirectionDebit  Direction = "debit"
)

// Validate checks that Direction is credit or debit.
func (d Direction) Validate() error {
	switch d {
	case DirectionCredit, DirectionDebit:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidDirection, string(d))
	}
}

// TransactionStatus represents the projected lifecycle state of a financial transaction.
type TransactionStatus string

const (
	StatusPending    TransactionStatus = "pending"
	StatusAuthorized TransactionStatus = "authorized"
	StatusCaptured   TransactionStatus = "captured"
	StatusSettled    TransactionStatus = "settled"
	StatusFailed     TransactionStatus = "failed"
	StatusCanceled   TransactionStatus = "canceled"
	StatusReversed   TransactionStatus = "reversed"
)

// Validate checks that TransactionStatus is a recognized lifecycle status.
func (s TransactionStatus) Validate() error {
	switch s {
	case StatusPending, StatusAuthorized, StatusCaptured, StatusSettled,
		StatusFailed, StatusCanceled, StatusReversed:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidStatus, string(s))
	}
}

// StateRank returns the monotonic projection rank for out-of-order transition guards.
// Terminal states (settled, failed, canceled, reversed) never regress to lower-ranked states.
func (s TransactionStatus) StateRank() int {
	switch s {
	case StatusPending:
		return 10
	case StatusAuthorized:
		return 20
	case StatusCaptured:
		return 30
	case StatusSettled, StatusFailed, StatusCanceled:
		return 40
	case StatusReversed:
		return 50
	default:
		return 0
	}
}

// IsTerminal reports whether s is a terminal transaction projection state.
func (s TransactionStatus) IsTerminal() bool {
	switch s {
	case StatusSettled, StatusFailed, StatusCanceled, StatusReversed:
		return true
	default:
		return false
	}
}

// CanTransition reports whether projecting from current to next respects the monotonic
// state-rank guard:
//   - Any valid status advances from an empty/unset initial status.
//   - Equal status is idempotent (allowed).
//   - Non-terminal states may advance to strictly higher-ranked states.
//   - Terminal states (settled, failed, canceled) never regress or flip laterally;
//     only settled -> reversed (rank 40 -> 50) is allowed (e.g. full reversal/chargeback loss).
//   - Reversed is the absorbing terminal state.
func CanTransition(current, next TransactionStatus) bool {
	if err := next.Validate(); err != nil {
		return false
	}
	if current == "" {
		return true
	}
	if err := current.Validate(); err != nil {
		return false
	}
	if current == next {
		return true
	}
	if current == StatusFailed || current == StatusCanceled || current == StatusReversed {
		return false
	}
	return next.StateRank() > current.StateRank()
}

// CanonicalEvent is the vendor-neutral normalized event persisted append-only in
// canonical_events (enforcing UNIQUE (tenant_id, raw_event_id)).
type CanonicalEvent struct {
	ID                uuid.UUID       `json:"id"`
	TenantID          uuid.UUID       `json:"tenant_id"`
	Environment       db.Environment  `json:"environment"`
	SourceID          uuid.UUID       `json:"source_id"`
	RawEventID        uuid.UUID       `json:"raw_event_id"`
	RawEventCreatedAt time.Time       `json:"raw_event_created_at"`
	Provider          string          `json:"provider"`
	ProviderEventType string          `json:"provider_event_type"`
	ExternalEventID   string          `json:"external_event_id"`
	EventType         EventType       `json:"event_type"`
	ExternalObjectID  string          `json:"external_object_id,omitempty"`
	OccurredAt        time.Time       `json:"occurred_at"`
	Data              json.RawMessage `json:"data"`
	Metadata          json.RawMessage `json:"metadata,omitempty"`
}

// ValidateNormalized enforces all domain invariants for an adapter-produced CanonicalEvent
// prior to database ID assignment.
func (e CanonicalEvent) ValidateNormalized() error {
	if e.TenantID == uuid.Nil {
		return fmt.Errorf("%w: tenant_id is required", ErrInvalidCanonicalEvent)
	}
	if !e.Environment.Valid() {
		return fmt.Errorf("%w: invalid environment %q", ErrInvalidCanonicalEvent, e.Environment)
	}
	if e.SourceID == uuid.Nil {
		return fmt.Errorf("%w: source_id is required", ErrInvalidCanonicalEvent)
	}
	if e.RawEventID == uuid.Nil {
		return fmt.Errorf("%w: raw_event_id is required", ErrInvalidCanonicalEvent)
	}
	if e.RawEventCreatedAt.IsZero() {
		return fmt.Errorf("%w: raw_event_created_at is required", ErrInvalidCanonicalEvent)
	}
	if err := validateProviderSlug(e.Provider); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCanonicalEvent, err)
	}
	if err := validateExternalID("external_event_id", e.ExternalEventID, true); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCanonicalEvent, err)
	}
	if err := validateExternalID("external_object_id", e.ExternalObjectID, false); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCanonicalEvent, err)
	}
	if err := e.EventType.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCanonicalEvent, err)
	}
	if e.OccurredAt.IsZero() {
		return fmt.Errorf("%w: occurred_at is required", ErrInvalidCanonicalEvent)
	}
	if err := validateJSONObject("data", e.Data, true); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCanonicalEvent, err)
	}
	if err := validateJSONObject("metadata", e.Metadata, false); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCanonicalEvent, err)
	}
	return nil
}

// Validate enforces all domain invariants including a non-nil persisted CanonicalEvent ID.
func (e CanonicalEvent) Validate() error {
	if e.ID == uuid.Nil {
		return fmt.Errorf("%w: id is required", ErrInvalidCanonicalEvent)
	}
	return e.ValidateNormalized()
}

// LedgerEntry is a strictly append-only financial movement or state-transition record
// persisted in ledger_entries. All monetary values use int64 AmountMinor + ISO-4217 Currency.
type LedgerEntry struct {
	ID               uuid.UUID         `json:"id"`
	TenantID         uuid.UUID         `json:"tenant_id"`
	Environment      db.Environment    `json:"environment"`
	SourceID         uuid.UUID         `json:"source_id"`
	CanonicalEventID uuid.UUID         `json:"canonical_event_id"`
	ExternalObjectID string            `json:"external_object_id"`
	EntryType        EntryType         `json:"entry_type"`
	Direction        Direction         `json:"direction"`
	AmountMinor      int64             `json:"amount_minor"`
	Currency         Currency          `json:"currency"`
	Status           TransactionStatus `json:"status"`
	OccurredAt       time.Time         `json:"occurred_at"`
	Metadata         json.RawMessage   `json:"metadata,omitempty"`
}

// Money returns the LedgerEntry's exact monetary value.
func (l LedgerEntry) Money() Money {
	return Money{
		AmountMinor: l.AmountMinor,
		Currency:    l.Currency,
	}
}

// ValidateNormalized enforces all domain invariants for an adapter-produced LedgerEntry
// prior to database ID and CanonicalEventID assignment.
func (l LedgerEntry) ValidateNormalized() error {
	if l.TenantID == uuid.Nil {
		return fmt.Errorf("%w: tenant_id is required", ErrInvalidLedgerEntry)
	}
	if !l.Environment.Valid() {
		return fmt.Errorf("%w: invalid environment %q", ErrInvalidLedgerEntry, l.Environment)
	}
	if l.SourceID == uuid.Nil {
		return fmt.Errorf("%w: source_id is required", ErrInvalidLedgerEntry)
	}
	if err := validateExternalID("external_object_id", l.ExternalObjectID, true); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLedgerEntry, err)
	}
	if err := l.EntryType.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLedgerEntry, err)
	}
	if err := l.Direction.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLedgerEntry, err)
	}
	if err := l.Money().ValidateNonNegative(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLedgerEntry, err)
	}
	if err := l.Status.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLedgerEntry, err)
	}
	if l.OccurredAt.IsZero() {
		return fmt.Errorf("%w: occurred_at is required", ErrInvalidLedgerEntry)
	}
	if err := validateJSONObject("metadata", l.Metadata, false); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLedgerEntry, err)
	}
	return nil
}

// Validate enforces all domain invariants including persisted ID and CanonicalEventID.
func (l LedgerEntry) Validate() error {
	if l.ID == uuid.Nil {
		return fmt.Errorf("%w: id is required", ErrInvalidLedgerEntry)
	}
	if l.CanonicalEventID == uuid.Nil {
		return fmt.Errorf("%w: canonical_event_id is required", ErrInvalidLedgerEntry)
	}
	return l.ValidateNormalized()
}

func validateProviderSlug(slug string) error {
	if len(slug) < 2 || len(slug) > 64 {
		return fmt.Errorf("invalid provider slug %q: length must be 2..64", slug)
	}
	if slug[0] < 'a' || slug[0] > 'z' {
		return fmt.Errorf("invalid provider slug %q: must start with lowercase ASCII letter", slug)
	}
	for i := 1; i < len(slug); i++ {
		c := slug[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return fmt.Errorf("invalid provider slug %q: disallowed character", slug)
		}
	}
	return nil
}

func validateExternalID(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if len(value) > MaxExternalIDLength {
		return fmt.Errorf("%s exceeds max length %d", field, MaxExternalIDLength)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s must be valid UTF-8", field)
	}
	for i := range len(value) {
		if value[i] < 0x20 || value[i] == 0x7f {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	return nil
}

func validateJSONObject(field string, raw json.RawMessage, required bool) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if required {
			return fmt.Errorf("%s JSON object is required", field)
		}
		return nil
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return fmt.Errorf("%s must be a valid JSON object", field)
	}
	return nil
}
