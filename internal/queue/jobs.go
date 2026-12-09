package queue

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/edward-sf/baas.to/internal/logging"
)

// NormalizeRawEventKind is the stable persisted River job kind for raw webhook normalization.
// Never rename persisted JobArgs.Kind() values once deployed.
const NormalizeRawEventKind = "ingest.normalize_raw_event"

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

// NormalizeRawEventWorker is the baseline v0.1.0 normalization worker.
// Phase 2 (v0.2.0) extends this worker to invoke provider adapters and write
// canonical_events, ledger_entries, and projected transactions.
type NormalizeRawEventWorker struct {
	river.WorkerDefaults[NormalizeRawEventArgs]
	Logger *slog.Logger
}

// Work acknowledges receipt of the durably queued raw event with structured trace logging.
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
