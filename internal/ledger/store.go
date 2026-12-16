package ledger

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
)

// CanonicalEventRecord is a persisted canonical_events row returned by query APIs.
type CanonicalEventRecord struct {
	ID                uuid.UUID  `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the canonical event."`
	TenantID          uuid.UUID  `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment       string     `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	SourceID          uuid.UUID  `json:"source_id" format:"uuid" doc:"Source UUID that ingested the raw webhook."`
	RawEventID        uuid.UUID  `json:"raw_event_id" format:"uuid" doc:"Originating immutable raw_events UUIDv7."`
	RawEventCreatedAt time.Time  `json:"raw_event_created_at" doc:"Timestamp partition key of the originating raw_events row."`
	Provider          string     `json:"provider" doc:"Webhook provider slug (e.g. stripe, custom_hmac)."`
	ProviderEventType string     `json:"provider_event_type" doc:"Original provider-specific event type string."`
	ExternalEventID   string     `json:"external_event_id" doc:"Provider idempotency event identifier."`
	EventType         string     `json:"event_type" doc:"Normalized canonical event type (e.g. payment.succeeded)."`
	ExternalObjectID  string     `json:"external_object_id,omitempty" doc:"Provider object identifier correlating lifecycle events."`
	OccurredAt        time.Time  `json:"occurred_at" doc:"UTC timestamp when the financial event occurred."`
	Data              JSONObject `json:"data" doc:"Sanitized canonical event payload JSON object."`
	Metadata          JSONObject `json:"metadata" doc:"Structured non-PII metadata JSON object."`
	CreatedAt         time.Time  `json:"created_at" doc:"UTC timestamp when the canonical event was persisted."`
}

// EntryRecord is an immutable persisted ledger_entries row returned by query APIs.
type EntryRecord struct {
	ID               uuid.UUID  `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the immutable ledger entry."`
	TenantID         uuid.UUID  `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment      string     `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	SourceID         uuid.UUID  `json:"source_id" format:"uuid" doc:"Source UUID that emitted the ledger entry."`
	CanonicalEventID uuid.UUID  `json:"canonical_event_id" format:"uuid" doc:"Canonical event UUID that produced this entry."`
	ExternalObjectID string     `json:"external_object_id" doc:"Provider object identifier correlated into transactions."`
	EntryType        string     `json:"entry_type" enum:"authorization,capture,settlement,refund,dispute,fee,payout,transfer" doc:"Financial movement category."`
	Direction        string     `json:"direction" enum:"credit,debit" doc:"Money movement direction (credit or debit)."`
	AmountMinor      int64      `json:"amount_minor" minimum:"0" doc:"Exact monetary amount in integer minor currency units (no floats)."`
	Currency         string     `json:"currency" minLength:"3" maxLength:"3" doc:"Uppercase ISO-4217 3-letter currency code."`
	Status           string     `json:"status" enum:"pending,authorized,captured,settled,failed,canceled,reversed" doc:"Transaction lifecycle status recorded by this entry."`
	OccurredAt       time.Time  `json:"occurred_at" doc:"UTC timestamp when the financial movement occurred."`
	Metadata         JSONObject `json:"metadata" doc:"Structured non-PII metadata JSON object."`
	CreatedAt        time.Time  `json:"created_at" doc:"UTC timestamp when the ledger entry was persisted."`
}

// TransactionRecord is a materialized current-state transactions projection row.
type TransactionRecord struct {
	ID                   uuid.UUID  `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the projected transaction."`
	TenantID             uuid.UUID  `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment          string     `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	SourceID             uuid.UUID  `json:"source_id" format:"uuid" doc:"Source UUID owning this transaction."`
	Provider             string     `json:"provider" doc:"Webhook provider slug (e.g. stripe, custom_hmac)."`
	ExternalObjectID     string     `json:"external_object_id" doc:"Provider object identifier uniquely identifying this transaction per source."`
	Direction            string     `json:"direction" enum:"credit,debit" doc:"Primary money movement direction (credit or debit)."`
	AmountMinor          int64      `json:"amount_minor" minimum:"0" doc:"Exact principal amount in integer minor currency units."`
	Currency             string     `json:"currency" minLength:"3" maxLength:"3" doc:"Uppercase ISO-4217 3-letter currency code."`
	Status               string     `json:"status" enum:"pending,authorized,captured,settled,failed,canceled,reversed" doc:"Monotonic projected transaction lifecycle status."`
	RefundedAmountMinor  int64      `json:"refunded_amount_minor" minimum:"0" doc:"Cumulative refunded or reversed amount in integer minor currency units."`
	DisputedAmountMinor  int64      `json:"disputed_amount_minor" minimum:"0" doc:"Cumulative net disputed amount in integer minor currency units."`
	LastCanonicalEventID uuid.UUID  `json:"last_canonical_event_id" format:"uuid" doc:"Most recent canonical event UUID applied to this projection."`
	FirstOccurredAt      time.Time  `json:"first_occurred_at" doc:"Earliest observed event timestamp for this transaction."`
	LastOccurredAt       time.Time  `json:"last_occurred_at" doc:"Latest observed event timestamp for this transaction."`
	Metadata             JSONObject `json:"metadata" doc:"Structured non-PII metadata JSON object."`
	CreatedAt            time.Time  `json:"created_at" doc:"UTC timestamp when the transaction projection row was created."`
	UpdatedAt            time.Time  `json:"updated_at" doc:"UTC timestamp when the transaction projection row was last updated."`
}

// EventFilter specifies optional filters and keyset cursor parameters for GET /v1/events.
type EventFilter struct {
	Provider         *string
	EventType        *string
	ExternalObjectID *string
	From             *time.Time
	To               *time.Time
	Cursor           *Cursor
	Limit            int
}

// TransactionFilter specifies optional filters and keyset cursor parameters for GET /v1/transactions.
type TransactionFilter struct {
	Provider         *string
	Status           *string
	Currency         *string
	ExternalObjectID *string
	From             *time.Time
	To               *time.Time
	Cursor           *Cursor
	Limit            int
}

// PageParams specifies keyset cursor pagination options for sub-resource list endpoints.
type PageParams struct {
	Cursor *Cursor
	Limit  int
}

// EventPage is a cursor-paginated slice of canonical events.
type EventPage struct {
	Data       []CanonicalEventRecord `json:"data" doc:"Page of canonical events ordered by occurred_at DESC, id DESC."`
	NextCursor string                 `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool                   `json:"has_more" doc:"True when additional matching records exist beyond this page."`
}

// TransactionPage is a cursor-paginated slice of projected transactions.
type TransactionPage struct {
	Data       []TransactionRecord `json:"data" doc:"Page of projected transactions ordered by last_occurred_at DESC, id DESC."`
	NextCursor string              `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool                `json:"has_more" doc:"True when additional matching records exist beyond this page."`
}

// EntryPage is a cursor-paginated slice of immutable ledger entries for a transaction.
type EntryPage struct {
	Data       []EntryRecord `json:"data" doc:"Page of immutable ledger entries ordered by occurred_at DESC, id DESC."`
	NextCursor string        `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool          `json:"has_more" doc:"True when additional ledger entries exist beyond this page."`
}

// QueryStore defines the tenant-scoped read-only ledger query interface used by HTTP API handlers.
type QueryStore interface {
	ListCanonicalEvents(ctx context.Context, tenantCtx db.TenantContext, filter EventFilter) (EventPage, error)
	GetCanonicalEvent(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (CanonicalEventRecord, error)
	ListTransactions(ctx context.Context, tenantCtx db.TenantContext, filter TransactionFilter) (TransactionPage, error)
	GetTransaction(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (TransactionRecord, error)
	ListTransactionEntries(ctx context.Context, tenantCtx db.TenantContext, txID uuid.UUID, page PageParams) (EntryPage, error)
}

// PostgresQueryStore implements QueryStore against PostgreSQL under bronze_app RLS via db.WithTenantTx.
type PostgresQueryStore struct {
	pool *pgxpool.Pool
}

// NewPostgresQueryStore constructs a tenant-scoped PostgresQueryStore.
func NewPostgresQueryStore(pool *pgxpool.Pool) (*PostgresQueryStore, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	return &PostgresQueryStore{pool: pool}, nil
}

// ListCanonicalEvents returns a cursor-paginated page of canonical events within tenantCtx.
func (s *PostgresQueryStore) ListCanonicalEvents(ctx context.Context, tenantCtx db.TenantContext, filter EventFilter) (EventPage, error) {
	limit, err := NormalizePageLimit(filter.Limit)
	if err != nil {
		return EventPage{}, err
	}

	query, args := buildListCanonicalEventsQuery(tenantCtx, filter, pageQueryLimit(limit))

	var rows []sqlcgen.CanonicalEvent
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		pgRows, qErr := tx.Query(txCtx, query, args...)
		if qErr != nil {
			return qErr
		}
		defer pgRows.Close()

		for pgRows.Next() {
			var r sqlcgen.CanonicalEvent
			if scanErr := pgRows.Scan(
				&r.ID,
				&r.TenantID,
				&r.Environment,
				&r.SourceID,
				&r.RawEventID,
				&r.RawEventCreatedAt,
				&r.Provider,
				&r.ProviderEventType,
				&r.ExternalEventID,
				&r.EventType,
				&r.ExternalObjectID,
				&r.OccurredAt,
				&r.Data,
				&r.Metadata,
				&r.CreatedAt,
			); scanErr != nil {
				return scanErr
			}
			rows = append(rows, r)
		}
		return pgRows.Err()
	}); txErr != nil {
		return EventPage{}, fmt.Errorf("list canonical events: %w", txErr)
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]CanonicalEventRecord, len(rows))
	for i := range rows {
		items[i] = mapCanonicalEventRow(rows[i])
	}

	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = EncodeCursor(last.OccurredAt, last.ID)
	}

	return EventPage{
		Data:       items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

// GetCanonicalEvent fetches a single canonical event by ID within tenantCtx, returning ErrNotFound when absent.
func (s *PostgresQueryStore) GetCanonicalEvent(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (CanonicalEventRecord, error) {
	var row sqlcgen.CanonicalEvent
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		var qErr error
		row, qErr = sqlcgen.New(tx).GetCanonicalEventByID(txCtx, id)
		return qErr
	}); txErr != nil {
		if errors.Is(txErr, pgx.ErrNoRows) {
			return CanonicalEventRecord{}, ErrNotFound
		}
		return CanonicalEventRecord{}, fmt.Errorf("get canonical event %s: %w", id, txErr)
	}
	return mapCanonicalEventRow(row), nil
}

// ListTransactions returns a cursor-paginated page of projected transactions within tenantCtx.
func (s *PostgresQueryStore) ListTransactions(ctx context.Context, tenantCtx db.TenantContext, filter TransactionFilter) (TransactionPage, error) {
	limit, err := NormalizePageLimit(filter.Limit)
	if err != nil {
		return TransactionPage{}, err
	}

	query, args := buildListTransactionsQuery(tenantCtx, filter, pageQueryLimit(limit))

	var rows []sqlcgen.Transaction
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		pgRows, qErr := tx.Query(txCtx, query, args...)
		if qErr != nil {
			return qErr
		}
		defer pgRows.Close()

		for pgRows.Next() {
			var r sqlcgen.Transaction
			if scanErr := pgRows.Scan(
				&r.ID,
				&r.TenantID,
				&r.Environment,
				&r.SourceID,
				&r.Provider,
				&r.ExternalObjectID,
				&r.Direction,
				&r.AmountMinor,
				&r.Currency,
				&r.Status,
				&r.RefundedAmountMinor,
				&r.DisputedAmountMinor,
				&r.LastCanonicalEventID,
				&r.FirstOccurredAt,
				&r.LastOccurredAt,
				&r.Metadata,
				&r.CreatedAt,
				&r.UpdatedAt,
			); scanErr != nil {
				return scanErr
			}
			rows = append(rows, r)
		}
		return pgRows.Err()
	}); txErr != nil {
		return TransactionPage{}, fmt.Errorf("list transactions: %w", txErr)
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]TransactionRecord, len(rows))
	for i := range rows {
		items[i] = mapTransactionRow(rows[i])
	}

	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = EncodeCursor(last.LastOccurredAt, last.ID)
	}

	return TransactionPage{
		Data:       items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

// GetTransaction fetches a single projected transaction by ID within tenantCtx, returning ErrNotFound when absent.
func (s *PostgresQueryStore) GetTransaction(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (TransactionRecord, error) {
	var row sqlcgen.Transaction
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		var qErr error
		row, qErr = sqlcgen.New(tx).GetTransactionByID(txCtx, id)
		return qErr
	}); txErr != nil {
		if errors.Is(txErr, pgx.ErrNoRows) {
			return TransactionRecord{}, ErrNotFound
		}
		return TransactionRecord{}, fmt.Errorf("get transaction %s: %w", id, txErr)
	}
	return mapTransactionRow(row), nil
}

// ListTransactionEntries returns a cursor-paginated page of immutable ledger entries for
// transaction txID within tenantCtx, returning ErrNotFound when txID does not exist in scope.
func (s *PostgresQueryStore) ListTransactionEntries(ctx context.Context, tenantCtx db.TenantContext, txID uuid.UUID, page PageParams) (EntryPage, error) {
	limit, err := NormalizePageLimit(page.Limit)
	if err != nil {
		return EntryPage{}, err
	}

	var rows []sqlcgen.LedgerEntry
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		txRow, getErr := q.GetTransactionByID(txCtx, txID)
		if getErr != nil {
			if errors.Is(getErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return getErr
		}

		var qErr error
		if page.Cursor == nil {
			rows, qErr = q.ListLedgerEntriesByTransactionFirstPage(txCtx, sqlcgen.ListLedgerEntriesByTransactionFirstPageParams{
				TenantID:         tenantCtx.TenantID,
				Environment:      string(tenantCtx.Environment),
				SourceID:         txRow.SourceID,
				ExternalObjectID: txRow.ExternalObjectID,
				PageLimit:        pageQueryLimit(limit),
			})
		} else {
			rows, qErr = q.ListLedgerEntriesByTransactionAfterCursor(txCtx, sqlcgen.ListLedgerEntriesByTransactionAfterCursorParams{
				TenantID:         tenantCtx.TenantID,
				Environment:      string(tenantCtx.Environment),
				SourceID:         txRow.SourceID,
				ExternalObjectID: txRow.ExternalObjectID,
				CursorTime:       page.Cursor.Time.UTC(),
				CursorID:         page.Cursor.ID,
				PageLimit:        pageQueryLimit(limit),
			})
		}
		return qErr
	}); txErr != nil {
		if errors.Is(txErr, ErrNotFound) {
			return EntryPage{}, ErrNotFound
		}
		return EntryPage{}, fmt.Errorf("list ledger entries for transaction %s: %w", txID, txErr)
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]EntryRecord, len(rows))
	for i := range rows {
		items[i] = mapLedgerEntryRow(rows[i])
	}

	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = EncodeCursor(last.OccurredAt, last.ID)
	}

	return EntryPage{
		Data:       items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

// buildListCanonicalEventsQuery constructs a parameterized SQL statement containing only
// active filter predicates so PostgreSQL's planner can choose composite index scans cleanly.
func buildListCanonicalEventsQuery(tenantCtx db.TenantContext, filter EventFilter, pageLimit int32) (query string, args []any) {
	var b strings.Builder
	args = make([]any, 0, 10)
	args = append(args, tenantCtx.TenantID, string(tenantCtx.Environment))

	b.WriteString(`SELECT
  id, tenant_id, environment, source_id, raw_event_id, raw_event_created_at,
  provider, provider_event_type, external_event_id, event_type, external_object_id,
  occurred_at, data, metadata, created_at
FROM public.canonical_events
WHERE tenant_id = $1 AND environment = $2`)

	if filter.Provider != nil {
		args = append(args, *filter.Provider)
		b.WriteString(" AND provider = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.EventType != nil {
		args = append(args, *filter.EventType)
		b.WriteString(" AND event_type = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.ExternalObjectID != nil {
		args = append(args, *filter.ExternalObjectID)
		b.WriteString(" AND external_object_id <> '' AND external_object_id = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.From != nil {
		args = append(args, filter.From.UTC())
		b.WriteString(" AND occurred_at >= $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.To != nil {
		args = append(args, filter.To.UTC())
		b.WriteString(" AND occurred_at <= $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Cursor != nil {
		args = append(args, filter.Cursor.Time.UTC())
		tIdx := strconv.Itoa(len(args))
		args = append(args, filter.Cursor.ID)
		idIdx := strconv.Itoa(len(args))
		b.WriteString(" AND (occurred_at, id) < ($")
		b.WriteString(tIdx)
		b.WriteString("::timestamptz, $")
		b.WriteString(idIdx)
		b.WriteString("::uuid)")
	}

	args = append(args, pageLimit)
	b.WriteString(" ORDER BY occurred_at DESC, id DESC LIMIT $")
	b.WriteString(strconv.Itoa(len(args)))

	return b.String(), args
}

// buildListTransactionsQuery constructs a parameterized SQL statement containing only
// active filter predicates so PostgreSQL's planner can choose composite index scans cleanly.
func buildListTransactionsQuery(tenantCtx db.TenantContext, filter TransactionFilter, pageLimit int32) (query string, args []any) {
	var b strings.Builder
	args = make([]any, 0, 11)
	args = append(args, tenantCtx.TenantID, string(tenantCtx.Environment))

	b.WriteString(`SELECT
  id, tenant_id, environment, source_id, provider, external_object_id,
  direction, amount_minor, currency, status, refunded_amount_minor, disputed_amount_minor,
  last_canonical_event_id, first_occurred_at, last_occurred_at, metadata, created_at, updated_at
FROM public.transactions
WHERE tenant_id = $1 AND environment = $2`)

	if filter.Provider != nil {
		args = append(args, *filter.Provider)
		b.WriteString(" AND provider = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Status != nil {
		args = append(args, *filter.Status)
		b.WriteString(" AND status = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Currency != nil {
		args = append(args, *filter.Currency)
		b.WriteString(" AND currency = $")
		b.WriteString(strconv.Itoa(len(args)))
		b.WriteString("::char(3)")
	}
	if filter.ExternalObjectID != nil {
		args = append(args, *filter.ExternalObjectID)
		b.WriteString(" AND external_object_id = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.From != nil {
		args = append(args, filter.From.UTC())
		b.WriteString(" AND last_occurred_at >= $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.To != nil {
		args = append(args, filter.To.UTC())
		b.WriteString(" AND last_occurred_at <= $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Cursor != nil {
		args = append(args, filter.Cursor.Time.UTC())
		tIdx := strconv.Itoa(len(args))
		args = append(args, filter.Cursor.ID)
		idIdx := strconv.Itoa(len(args))
		b.WriteString(" AND (last_occurred_at, id) < ($")
		b.WriteString(tIdx)
		b.WriteString("::timestamptz, $")
		b.WriteString(idIdx)
		b.WriteString("::uuid)")
	}

	args = append(args, pageLimit)
	b.WriteString(" ORDER BY last_occurred_at DESC, id DESC LIMIT $")
	b.WriteString(strconv.Itoa(len(args)))

	return b.String(), args
}

func pageQueryLimit(limit int) int32 {
	// limit is strictly bounded in [1, MaxPageLimit] (1..100), so limit+1 fits safely in int32.
	if limit < 1 {
		limit = 1
	}
	if limit > MaxPageLimit {
		limit = MaxPageLimit
	}
	return int32(limit + 1)
}

func mapCanonicalEventRow(r sqlcgen.CanonicalEvent) CanonicalEventRecord {
	return CanonicalEventRecord{
		ID:                r.ID,
		TenantID:          r.TenantID,
		Environment:       r.Environment,
		SourceID:          r.SourceID,
		RawEventID:        r.RawEventID,
		RawEventCreatedAt: r.RawEventCreatedAt.UTC(),
		Provider:          r.Provider,
		ProviderEventType: r.ProviderEventType,
		ExternalEventID:   r.ExternalEventID,
		EventType:         r.EventType,
		ExternalObjectID:  r.ExternalObjectID,
		OccurredAt:        r.OccurredAt.UTC(),
		Data:              JSONObject(normalizeJSONObject(r.Data)),
		Metadata:          JSONObject(normalizeJSONObject(r.Metadata)),
		CreatedAt:         r.CreatedAt.UTC(),
	}
}

func mapLedgerEntryRow(r sqlcgen.LedgerEntry) EntryRecord {
	return EntryRecord{
		ID:               r.ID,
		TenantID:         r.TenantID,
		Environment:      r.Environment,
		SourceID:         r.SourceID,
		CanonicalEventID: r.CanonicalEventID,
		ExternalObjectID: r.ExternalObjectID,
		EntryType:        r.EntryType,
		Direction:        r.Direction,
		AmountMinor:      r.AmountMinor,
		Currency:         r.Currency,
		Status:           r.Status,
		OccurredAt:       r.OccurredAt.UTC(),
		Metadata:         JSONObject(normalizeJSONObject(r.Metadata)),
		CreatedAt:        r.CreatedAt.UTC(),
	}
}

func mapTransactionRow(r sqlcgen.Transaction) TransactionRecord {
	return TransactionRecord{
		ID:                   r.ID,
		TenantID:             r.TenantID,
		Environment:          r.Environment,
		SourceID:             r.SourceID,
		Provider:             r.Provider,
		ExternalObjectID:     r.ExternalObjectID,
		Direction:            r.Direction,
		AmountMinor:          r.AmountMinor,
		Currency:             r.Currency,
		Status:               r.Status,
		RefundedAmountMinor:  r.RefundedAmountMinor,
		DisputedAmountMinor:  r.DisputedAmountMinor,
		LastCanonicalEventID: r.LastCanonicalEventID,
		FirstOccurredAt:      r.FirstOccurredAt.UTC(),
		LastOccurredAt:       r.LastOccurredAt.UTC(),
		Metadata:             JSONObject(normalizeJSONObject(r.Metadata)),
		CreatedAt:            r.CreatedAt.UTC(),
		UpdatedAt:            r.UpdatedAt.UTC(),
	}
}
