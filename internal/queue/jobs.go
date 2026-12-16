package queue

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/internal/logging"
)

// NormalizeRawEventKind is the stable persisted River job kind for raw webhook normalization.
// Never rename persisted JobArgs.Kind() values once deployed.
const NormalizeRawEventKind = "ingest.normalize_raw_event"

// DeliverEventKind is the stable persisted River job kind for outbound canonical event fan-out delivery.
// Never rename persisted JobArgs.Kind() values once deployed.
const DeliverEventKind = "routing.deliver_event"

// NormalizeRawEventArgs identifies a persisted raw_events row ready for
// canonical financial normalization and ledger projection.
type NormalizeRawEventArgs struct {
	TenantID          uuid.UUID `json:"tenant_id"`
	Environment       string    `json:"environment"`
	SourceID          uuid.UUID `json:"source_id"`
	RawEventID        uuid.UUID `json:"raw_event_id"`
	RawEventCreatedAt time.Time `json:"raw_event_created_at"`
	Provider          string    `json:"provider"`
	RequestID         string    `json:"request_id,omitempty"`
}

// Kind implements river.JobArgs.
func (NormalizeRawEventArgs) Kind() string {
	return NormalizeRawEventKind
}

// DeliverEventArgs identifies a canonical event and destination route scheduled for
// outbound webhook fan-out delivery (enqueued transactionally via river.InsertManyTx).
type DeliverEventArgs struct {
	TenantID         uuid.UUID `json:"tenant_id"`
	Environment      string    `json:"environment"`
	CanonicalEventID uuid.UUID `json:"canonical_event_id"`
	RouteID          uuid.UUID `json:"route_id"`
	RequestID        string    `json:"request_id,omitempty"`
}

// Kind implements river.JobArgs.
func (DeliverEventArgs) Kind() string {
	return DeliverEventKind
}

// NormalizeRawEventWorker executes raw webhook normalization, append-only ledger
// recording, atomic transaction projection, and transactional fan-out enqueueing.
type NormalizeRawEventWorker struct {
	river.WorkerDefaults[NormalizeRawEventArgs]
	Logger  *slog.Logger
	Handler func(ctx context.Context, args NormalizeRawEventArgs) error
}

// Work processes a durably queued raw event with structured trace logging.
// When Handler is nil (baseline unit/zero-drop tests), it acknowledges receipt cleanly.
func (w NormalizeRawEventWorker) Work(ctx context.Context, job *river.Job[NormalizeRawEventArgs]) error {
	args := job.Args
	logger := w.Logger
	if logger == nil {
		logger = logging.FromContext(ctx)
	}
	if args.RequestID != "" {
		ctx = logging.WithRequestID(ctx, args.RequestID)
		logger = logger.With(slog.String("request_id", args.RequestID))
	}
	ctx = logging.WithLogger(ctx, logger)

	if w.Handler != nil {
		if err := w.Handler(ctx, args); err != nil {
			return err
		}
	}

	logger.InfoContext(ctx, "normalization job processed",
		slog.String("tenant_id", args.TenantID.String()),
		slog.String("environment", args.Environment),
		slog.String("source_id", args.SourceID.String()),
		slog.String("raw_event_id", args.RawEventID.String()),
		slog.Time("raw_event_created_at", args.RawEventCreatedAt),
		slog.String("provider", args.Provider),
		slog.Int64("river_job_id", job.ID),
		slog.Int("attempt", job.Attempt),
	)
	return nil
}
