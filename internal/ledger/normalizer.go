package ledger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/queue"
)

// FanOutInserter is the minimal transactional River batch-enqueue interface
// satisfied by *river.Client[pgx.Tx].
type FanOutInserter interface {
	InsertManyTx(ctx context.Context, tx pgx.Tx, params []river.InsertManyParams) ([]*rivertype.JobInsertResult, error)
}

// FanOutPlanner computes downstream River delivery jobs to enqueue atomically inside
// the same pgx.Tx that persists canonical_events, ledger_entries, and transactions.
// Phase 3 (v0.3.0) plugs in the route matcher; nil skips fan-out cleanly in v0.2.0.
type FanOutPlanner interface {
	PlanFanOut(ctx context.Context, tx pgx.Tx, event domain.CanonicalEvent) ([]river.InsertManyParams, error)
}

// FanOutPlannerFunc adapts a function into a FanOutPlanner.
type FanOutPlannerFunc func(ctx context.Context, tx pgx.Tx, event domain.CanonicalEvent) ([]river.InsertManyParams, error)

// PlanFanOut invokes f.
func (f FanOutPlannerFunc) PlanFanOut(ctx context.Context, tx pgx.Tx, event domain.CanonicalEvent) ([]river.InsertManyParams, error) {
	return f(ctx, tx, event)
}

// Normalizer executes single-transaction raw_event -> canonical_events -> ledger_entries ->
// transactions projection -> fan-out river.InsertManyTx inside db.WithTenantTx.
type Normalizer struct {
	pool           *pgxpool.Pool
	registry       *adapter.Registry
	fanOutInserter FanOutInserter
	fanOutPlanner  FanOutPlanner
}

// NewNormalizer constructs a transactional Normalizer. fanOutPlanner is optional when
// downstream route fan-out is not yet configured; if fanOutPlanner is non-nil,
// fanOutInserter must also be provided so planned jobs are never silently dropped.
func NewNormalizer(
	pool *pgxpool.Pool,
	registry *adapter.Registry,
	fanOutInserter FanOutInserter,
	fanOutPlanner FanOutPlanner,
) (*Normalizer, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if registry == nil {
		return nil, errors.New("adapter registry must not be nil")
	}
	if fanOutPlanner != nil && fanOutInserter == nil {
		return nil, errors.New("fan-out inserter must not be nil when fan-out planner is configured")
	}
	return &Normalizer{
		pool:           pool,
		registry:       registry,
		fanOutInserter: fanOutInserter,
		fanOutPlanner:  fanOutPlanner,
	}, nil
}

// NormalizeRawEvent normalizes a persisted raw_events row atomically under tenant RLS.
//   - Duplicate River redeliveries short-circuit cleanly via canonical_events
//     UNIQUE (tenant_id, raw_event_id) ON CONFLICT DO NOTHING.
//   - Deterministic unparseable/invalid payloads cancel the River job cleanly via
//     river.JobCancel so they are preserved for inspection without retry loops.
func (n *Normalizer) NormalizeRawEvent(ctx context.Context, args queue.NormalizeRawEventArgs) error {
	env, err := db.ParseEnvironment(args.Environment)
	if err != nil {
		return river.JobCancel(fmt.Errorf("invalid job environment %q: %w", args.Environment, err))
	}
	if args.TenantID == uuid.Nil || args.SourceID == uuid.Nil || args.RawEventID == uuid.Nil || args.RawEventCreatedAt.IsZero() {
		return river.JobCancel(errors.New("normalize job missing required identifiers"))
	}

	tenantCtx := db.TenantContext{
		TenantID:    args.TenantID,
		Environment: env,
	}

	return db.WithTenantTx(ctx, n.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)

		rawRow, rawErr := q.GetRawEventByKey(txCtx, sqlcgen.GetRawEventByKeyParams{
			CreatedAt: args.RawEventCreatedAt,
			ID:        args.RawEventID,
		})
		if rawErr != nil {
			if errors.Is(rawErr, pgx.ErrNoRows) {
				return river.JobCancel(fmt.Errorf("raw_event %s not found in tenant scope", args.RawEventID))
			}
			return fmt.Errorf("load raw_event %s: %w", args.RawEventID, rawErr)
		}

		srcRow, srcErr := q.GetSourceByID(txCtx, rawRow.SourceID)
		if srcErr != nil {
			if errors.Is(srcErr, pgx.ErrNoRows) {
				return river.JobCancel(fmt.Errorf("source %s not found in tenant scope", rawRow.SourceID))
			}
			return fmt.Errorf("load source %s: %w", rawRow.SourceID, srcErr)
		}

		if rawRow.Provider != srcRow.Provider {
			return river.JobCancel(fmt.Errorf("raw_event provider %q does not match source provider %q", rawRow.Provider, srcRow.Provider))
		}
		provider := srcRow.Provider

		headers := decodeScrubbedHeaders(rawRow.Headers)
		normRes, normErr := n.registry.NormalizeAndValidate(txCtx, provider, adapter.NormalizeInput{
			TenantID:          args.TenantID,
			Environment:       env,
			SourceID:          rawRow.SourceID,
			RawEventID:        rawRow.ID,
			RawEventCreatedAt: rawRow.CreatedAt,
			ExternalEventID:   rawRow.ExternalEventID,
			ProviderEventType: rawRow.ProviderEventType,
			Headers:           headers,
			RawBody:           rawRow.Payload,
			SourceConfig:      srcRow.Config,
		})
		if normErr != nil {
			if isDeterministicNormalizationError(normErr) {
				logging.FromContext(txCtx).WarnContext(txCtx, "canceling normalization job for unparseable payload",
					slog.String("tenant_id", args.TenantID.String()),
					slog.String("environment", string(env)),
					slog.String("source_id", rawRow.SourceID.String()),
					slog.String("raw_event_id", rawRow.ID.String()),
					slog.String("provider", provider),
					slog.String("error", normErr.Error()),
				)
				return river.JobCancel(normErr)
			}
			return fmt.Errorf("normalize raw_event %s: %w", rawRow.ID, normErr)
		}

		canonicalEventID, idErr := db.NewID()
		if idErr != nil {
			return fmt.Errorf("generate canonical_event id: %w", idErr)
		}

		eventMeta := normalizeJSONObject(normRes.Event.Metadata)
		_, insErr := q.InsertCanonicalEvent(txCtx, sqlcgen.InsertCanonicalEventParams{
			ID:                canonicalEventID,
			TenantID:          normRes.Event.TenantID,
			Environment:       string(normRes.Event.Environment),
			SourceID:          normRes.Event.SourceID,
			RawEventID:        normRes.Event.RawEventID,
			RawEventCreatedAt: normRes.Event.RawEventCreatedAt.UTC(),
			Provider:          normRes.Event.Provider,
			ProviderEventType: normRes.Event.ProviderEventType,
			ExternalEventID:   normRes.Event.ExternalEventID,
			EventType:         string(normRes.Event.EventType),
			ExternalObjectID:  normRes.Event.ExternalObjectID,
			OccurredAt:        normRes.Event.OccurredAt.UTC(),
			Data:              normRes.Event.Data,
			Metadata:          eventMeta,
		})
		if insErr != nil {
			if errors.Is(insErr, pgx.ErrNoRows) {
				// River at-least-once redelivery: raw_event_id was already normalized cleanly.
				return nil
			}
			return fmt.Errorf("insert canonical_event: %w", insErr)
		}

		normRes.Event.ID = canonicalEventID

		if len(normRes.LedgerEntries) > 0 {
			for i := range normRes.LedgerEntries {
				entry := &normRes.LedgerEntries[i]
				entryID, eIDErr := db.NewID()
				if eIDErr != nil {
					return fmt.Errorf("generate ledger_entry id: %w", eIDErr)
				}
				entry.ID = entryID
				entry.CanonicalEventID = canonicalEventID
				entryMeta := normalizeJSONObject(entry.Metadata)

				if _, leErr := q.InsertLedgerEntry(txCtx, sqlcgen.InsertLedgerEntryParams{
					ID:               entry.ID,
					TenantID:         entry.TenantID,
					Environment:      string(entry.Environment),
					SourceID:         entry.SourceID,
					CanonicalEventID: canonicalEventID,
					ExternalObjectID: entry.ExternalObjectID,
					EntryType:        string(entry.EntryType),
					Direction:        string(entry.Direction),
					AmountMinor:      entry.AmountMinor,
					Currency:         string(entry.Currency),
					Status:           string(entry.Status),
					OccurredAt:       entry.OccurredAt.UTC(),
					Metadata:         entryMeta,
				}); leErr != nil {
					return fmt.Errorf("insert ledger_entries[%d]: %w", i, leErr)
				}
			}

			if projErr := projectTransactions(txCtx, q, tenantCtx, rawRow.SourceID, provider, canonicalEventID, normRes.LedgerEntries); projErr != nil {
				return projErr
			}
		}

		if n.fanOutPlanner != nil && n.fanOutInserter != nil {
			fanOutJobs, planErr := n.fanOutPlanner.PlanFanOut(txCtx, tx, normRes.Event)
			if planErr != nil {
				return fmt.Errorf("plan fan-out jobs: %w", planErr)
			}
			if len(fanOutJobs) > 0 {
				if _, enqErr := n.fanOutInserter.InsertManyTx(txCtx, tx, fanOutJobs); enqErr != nil {
					return fmt.Errorf("enqueue fan-out jobs: %w", enqErr)
				}
			}
		}

		return nil
	})
}

func projectTransactions(
	ctx context.Context,
	q *sqlcgen.Queries,
	tenantCtx db.TenantContext,
	sourceID uuid.UUID,
	provider string,
	canonicalEventID uuid.UUID,
	entries []domain.LedgerEntry,
) error {
	grouped := make(map[string][]domain.LedgerEntry, 1)
	for i := range entries {
		key := entries[i].ExternalObjectID
		grouped[key] = append(grouped[key], entries[i])
	}

	// Sort object IDs deterministically to guarantee a consistent lock acquisition
	// order across concurrent workers if an event ever touches multiple objects.
	objectIDs := make([]string, 0, len(grouped))
	for objID := range grouped {
		objectIDs = append(objectIDs, objID)
	}
	slices.Sort(objectIDs)

	for _, objID := range objectIDs {
		objEntries := grouped[objID]
		txID, idErr := db.NewID()
		if idErr != nil {
			return fmt.Errorf("generate transaction id: %w", idErr)
		}

		initState, initErr := InitTransactionState(txID, provider, canonicalEventID, objEntries)
		if initErr != nil {
			if errors.Is(initErr, domain.ErrAmountOverflow) {
				return river.JobCancel(fmt.Errorf("init transaction projection for %q: %w", objID, initErr))
			}
			return fmt.Errorf("init transaction projection for %q: %w", objID, initErr)
		}

		_, insErr := q.InsertTransactionIfNotExists(ctx, sqlcgen.InsertTransactionIfNotExistsParams{
			ID:                   initState.ID,
			TenantID:             initState.TenantID,
			Environment:          initState.Environment,
			SourceID:             initState.SourceID,
			Provider:             initState.Provider,
			ExternalObjectID:     initState.ExternalObjectID,
			Direction:            string(initState.Direction),
			AmountMinor:          initState.AmountMinor,
			Currency:             string(initState.Currency),
			Status:               string(initState.Status),
			RefundedAmountMinor:  initState.RefundedAmountMinor,
			DisputedAmountMinor:  initState.DisputedAmountMinor,
			LastCanonicalEventID: initState.LastCanonicalEventID,
			FirstOccurredAt:      initState.FirstOccurredAt,
			LastOccurredAt:       initState.LastOccurredAt,
			Metadata:             normalizeJSONObject(initState.Metadata),
		})
		if insErr == nil {
			// Fresh transaction row inserted with initial projected values.
			continue
		}
		if !errors.Is(insErr, pgx.ErrNoRows) {
			return fmt.Errorf("insert transaction projection for %q: %w", objID, insErr)
		}

		// Row already exists: acquire row-level lock with SELECT ... FOR UPDATE,
		// project monotonically, and persist update atomically.
		lockedRow, lockErr := q.GetTransactionForUpdate(ctx, sqlcgen.GetTransactionForUpdateParams{
			TenantID:         tenantCtx.TenantID,
			Environment:      string(tenantCtx.Environment),
			SourceID:         sourceID,
			ExternalObjectID: objID,
		})
		if lockErr != nil {
			return fmt.Errorf("lock transaction %q for update: %w", objID, lockErr)
		}

		currentState := TransactionState{
			ID:                   lockedRow.ID,
			TenantID:             lockedRow.TenantID,
			Environment:          lockedRow.Environment,
			SourceID:             lockedRow.SourceID,
			Provider:             lockedRow.Provider,
			ExternalObjectID:     lockedRow.ExternalObjectID,
			Direction:            domain.Direction(lockedRow.Direction),
			AmountMinor:          lockedRow.AmountMinor,
			Currency:             domain.Currency(lockedRow.Currency),
			Status:               domain.TransactionStatus(lockedRow.Status),
			RefundedAmountMinor:  lockedRow.RefundedAmountMinor,
			DisputedAmountMinor:  lockedRow.DisputedAmountMinor,
			LastCanonicalEventID: lockedRow.LastCanonicalEventID,
			FirstOccurredAt:      lockedRow.FirstOccurredAt.UTC(),
			LastOccurredAt:       lockedRow.LastOccurredAt.UTC(),
			Metadata:             normalizeJSONObject(lockedRow.Metadata),
		}

		nextState, projErr := ApplyLedgerEntries(currentState, canonicalEventID, objEntries)
		if projErr != nil {
			if errors.Is(projErr, domain.ErrAmountOverflow) {
				return river.JobCancel(fmt.Errorf("apply ledger entries to transaction %q: %w", objID, projErr))
			}
			return fmt.Errorf("apply ledger entries to transaction %q: %w", objID, projErr)
		}

		// Recompute cumulative refund/dispute totals directly from append-only ledger_entries
		// under the FOR UPDATE row lock so out-of-order compensating credits (e.g. refund.failed
		// before charge.refunded, dispute.won before dispute.created) remain strictly commutative.
		totals, totalsErr := q.ComputeTransactionCumulativeTotals(ctx, sqlcgen.ComputeTransactionCumulativeTotalsParams{
			TenantID:         tenantCtx.TenantID,
			Environment:      string(tenantCtx.Environment),
			SourceID:         sourceID,
			ExternalObjectID: objID,
			Currency:         string(nextState.Currency),
		})
		if totalsErr != nil {
			if isPostgresNumericOverflow(totalsErr) {
				return river.JobCancel(fmt.Errorf("cumulative totals overflow for transaction %q: %w", objID, totalsErr))
			}
			return fmt.Errorf("compute cumulative totals for transaction %q: %w", objID, totalsErr)
		}
		nextState.RefundedAmountMinor = totals.RefundedAmountMinor
		nextState.DisputedAmountMinor = totals.DisputedAmountMinor

		if _, updErr := q.UpdateTransactionProjection(ctx, sqlcgen.UpdateTransactionProjectionParams{
			ID:                   nextState.ID,
			Direction:            string(nextState.Direction),
			AmountMinor:          nextState.AmountMinor,
			Currency:             string(nextState.Currency),
			Status:               string(nextState.Status),
			RefundedAmountMinor:  nextState.RefundedAmountMinor,
			DisputedAmountMinor:  nextState.DisputedAmountMinor,
			LastCanonicalEventID: nextState.LastCanonicalEventID,
			FirstOccurredAt:      nextState.FirstOccurredAt,
			LastOccurredAt:       nextState.LastOccurredAt,
			Metadata:             normalizeJSONObject(nextState.Metadata),
		}); updErr != nil {
			return fmt.Errorf("update transaction projection %q: %w", objID, updErr)
		}
	}

	return nil
}

func isPostgresNumericOverflow(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "22003"
}

func isDeterministicNormalizationError(err error) bool {
	return errors.Is(err, adapter.ErrUnparseablePayload) ||
		errors.Is(err, adapter.ErrInvalidPayload) ||
		errors.Is(err, adapter.ErrInvalidSourceConfig) ||
		errors.Is(err, adapter.ErrUnknownProvider) ||
		errors.Is(err, domain.ErrInvalidCanonicalEvent) ||
		errors.Is(err, domain.ErrInvalidLedgerEntry) ||
		errors.Is(err, domain.ErrAmountOverflow)
}

func decodeScrubbedHeaders(raw []byte) http.Header {
	hdrs := make(http.Header)
	if len(raw) == 0 {
		return hdrs
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return hdrs
	}
	for k, v := range m {
		hdrs.Set(k, v)
	}
	return hdrs
}
