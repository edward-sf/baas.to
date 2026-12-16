// Package queue configures River transactional Postgres queue clients and workers.
package queue

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
)

// DefaultSchema is the isolated Postgres schema used by River tables.
const DefaultSchema = "river"

// DefaultQueueMaxWorkers is the baseline concurrency for the default worker queue.
const DefaultQueueMaxWorkers = 25

// NoopJobKind is the stable persisted River job kind for system health/noop jobs.
// Never rename persisted JobArgs.Kind() values once deployed.
const NoopJobKind = "system.noop"

// NoopJobArgs is a minimal system job registered by default so bronze worker can
// boot cleanly prior to domain workers being wired in subsequent milestones.
type NoopJobArgs struct{}

// Kind implements river.JobArgs.
func (NoopJobArgs) Kind() string {
	return NoopJobKind
}

// NoopWorker executes NoopJobArgs jobs as a clean no-op.
type NoopWorker struct {
	river.WorkerDefaults[NoopJobArgs]
}

// Work completes a NoopJobArgs job without side effects.
func (NoopWorker) Work(_ context.Context, _ *river.Job[NoopJobArgs]) error {
	return nil
}

// NewDefaultWorkers builds a River Workers bundle pre-populated with baseline
// system and ingestion workers using the default logger fallback.
func NewDefaultWorkers() *river.Workers {
	return NewDefaultWorkersWithLogger(nil)
}

// NewDefaultWorkersWithLogger builds a River Workers bundle pre-populated with baseline
// system and ingestion workers wired to the provided slog.Logger.
func NewDefaultWorkersWithLogger(logger *slog.Logger) *river.Workers {
	return NewWorkers(logger, nil)
}

// NewWorkers builds a River Workers bundle with the given slog.Logger and optional
// raw-event normalization handler.
func NewWorkers(logger *slog.Logger, normalizeHandler func(ctx context.Context, args NormalizeRawEventArgs) error) *river.Workers {
	workers := river.NewWorkers()
	river.AddWorker(workers, NoopWorker{})
	river.AddWorker(workers, NormalizeRawEventWorker{
		Logger:  logger,
		Handler: normalizeHandler,
	})
	return workers
}

// Config controls River client creation for insert-only API nodes and worker nodes.
type Config struct {
	Schema            string
	Logger            *slog.Logger
	PollOnly          bool
	FetchPollInterval time.Duration
	SoftStopTimeout   time.Duration
	Queues            map[string]river.QueueConfig
}

// NewInsertOnlyConfig builds a River config for bronze serve (Queues: nil),
// ensuring no LISTEN connection is opened so API nodes stay PgBouncer-safe.
func NewInsertOnlyConfig(cfg Config) *river.Config {
	return &river.Config{
		Logger: cfg.Logger,
		Schema: normalizeSchema(cfg.Schema),
		Queues: nil,
	}
}

// NewWorkerConfig builds a River config for bronze worker with optional PollOnly
// mode for transaction-pooled PostgreSQL deployments.
func NewWorkerConfig(workers *river.Workers, cfg Config) *river.Config {
	queues := cfg.Queues
	if len(queues) == 0 {
		queues = map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: DefaultQueueMaxWorkers},
		}
	}

	return &river.Config{
		Logger:            cfg.Logger,
		Schema:            normalizeSchema(cfg.Schema),
		PollOnly:          cfg.PollOnly,
		FetchPollInterval: cfg.FetchPollInterval,
		SoftStopTimeout:   cfg.SoftStopTimeout,
		Queues:            queues,
		Workers:           workers,
	}
}

// NewInsertOnlyClient creates an insert-only River client backed by pgx/v5.
func NewInsertOnlyClient(pool *pgxpool.Pool, cfg Config) (*river.Client[pgx.Tx], error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}

	client, err := river.NewClient(riverpgxv5.New(pool), NewInsertOnlyConfig(cfg))
	if err != nil {
		return nil, fmt.Errorf("create insert-only river client: %w", err)
	}
	return client, nil
}

// NewWorkerClient creates a River worker client backed by pgx/v5.
func NewWorkerClient(pool *pgxpool.Pool, workers *river.Workers, cfg Config) (*river.Client[pgx.Tx], error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if workers == nil {
		return nil, errors.New("river workers registry must not be nil")
	}

	client, err := river.NewClient(riverpgxv5.New(pool), NewWorkerConfig(workers, cfg))
	if err != nil {
		return nil, fmt.Errorf("create worker river client: %w", err)
	}
	return client, nil
}

func normalizeSchema(schema string) string {
	s := strings.TrimSpace(schema)
	if s == "" {
		return DefaultSchema
	}
	return s
}
