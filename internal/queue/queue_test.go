package queue

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"
)

func TestNewDefaultWorkers(t *testing.T) {
	t.Parallel()

	if got := (NoopJobArgs{}).Kind(); got != NoopJobKind {
		t.Fatalf("NoopJobArgs.Kind() = %q, want %q", got, NoopJobKind)
	}

	workers := NewDefaultWorkers()
	if workers == nil {
		t.Fatal("NewDefaultWorkers() returned nil")
	}
	if err := (NoopWorker{}).Work(context.Background(), &river.Job[NoopJobArgs]{}); err != nil {
		t.Fatalf("NoopWorker.Work() error = %v", err)
	}
}

func TestNewInsertOnlyConfig(t *testing.T) {
	t.Parallel()

	cfg := NewInsertOnlyConfig(Config{
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 10},
		},
	})

	if cfg.Schema != DefaultSchema {
		t.Fatalf("Schema = %q, want %q", cfg.Schema, DefaultSchema)
	}
	if cfg.Queues != nil {
		t.Fatalf("Queues = %#v, want nil for insert-only client", cfg.Queues)
	}
}

func TestNewWorkerConfig(t *testing.T) {
	t.Parallel()

	workers := NewDefaultWorkers()
	cfg := NewWorkerConfig(workers, Config{
		Schema:          "custom_river",
		PollOnly:        true,
		SoftStopTimeout: 10 * time.Second,
	})

	if cfg.Schema != "custom_river" {
		t.Fatalf("Schema = %q, want %q", cfg.Schema, "custom_river")
	}
	if !cfg.PollOnly {
		t.Fatal("PollOnly = false, want true")
	}
	if cfg.SoftStopTimeout != 10*time.Second {
		t.Fatalf("SoftStopTimeout = %v, want 10s", cfg.SoftStopTimeout)
	}
	if cfg.Workers != workers {
		t.Fatal("Workers registry was not preserved")
	}
	if q, ok := cfg.Queues[river.QueueDefault]; !ok || q.MaxWorkers != DefaultQueueMaxWorkers {
		t.Fatalf("default queue config = (%#v, %v), want MaxWorkers=%d", q, ok, DefaultQueueMaxWorkers)
	}
}

func TestClientValidation(t *testing.T) {
	t.Parallel()

	if _, err := NewInsertOnlyClient(nil, Config{}); err == nil {
		t.Fatal("expected error for nil pool in NewInsertOnlyClient")
	}
	if _, err := NewWorkerClient(nil, NewDefaultWorkers(), Config{}); err == nil {
		t.Fatal("expected error for nil pool in NewWorkerClient")
	}
}
