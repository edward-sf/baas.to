// Package queue configures River transactional Postgres queue clients and workers.
package queue

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
)

// DefaultSchema is the isolated Postgres schema used by River tables.
const DefaultSchema = "river"

// DefaultQueueMaxWorkers is the baseline concurrency for the default worker queue.
const DefaultQueueMaxWorkers = 25

// Config controls River client creation for insert-only API nodes and worker nodes.
type Config struct {
	Schema   string
	Logger   *slog.Logger
	PollOnly bool
	Queues   map[string]river.QueueConfig
}

// NewInsertOnlyConfig builds a River config for baas serve (Queues: nil),
// ensuring no LISTEN connection is opened so API nodes stay PgBouncer-safe.
func NewInsertOnlyConfig(cfg Config) *river.Config {
	return &river.Config{
		Logger: cfg.Logger,
		Schema: normalizeSchema(cfg.Schema),
		Queues: nil,
	}
}

// NewWorkerConfig builds a River config for baas worker with optional PollOnly
// mode for transaction-pooled PostgreSQL deployments.
func NewWorkerConfig(workers *river.Workers, cfg Config) *river.Config {
	queues := cfg.Queues
	if len(queues) == 0 {
		queues = map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: DefaultQueueMaxWorkers},
		}
	}

	return &river.Config{
		Logger:   cfg.Logger,
		Schema:   normalizeSchema(cfg.Schema),
		PollOnly: cfg.PollOnly,
		Queues:   queues,
		Workers:  workers,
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
