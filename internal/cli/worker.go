package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/edward-sf/baas.to/internal/buildinfo"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/ingest"
	"github.com/edward-sf/baas.to/internal/ledger"
	"github.com/edward-sf/baas.to/internal/queue"
)

const (
	hardStopGraceTimeout    = 5 * time.Second
	minWorkerShutdownBudget = 100 * time.Millisecond
)

// computeWorkerShutdownBudgets splits cfg.ShutdownTimeout so River's SoftStopTimeout
// escalates running jobs cleanly before the overall Stop context expires, keeping
// normal graceful drain + hard-stop persistence within the total ShutdownTimeout budget.
func computeWorkerShutdownBudgets(total time.Duration) (softTimeout, hardBudget time.Duration) {
	if total <= 0 {
		total = 15 * time.Second
	}
	if total > hardStopGraceTimeout {
		return total - hardStopGraceTimeout, hardStopGraceTimeout
	}
	hardBudget = max(total/4, minWorkerShutdownBudget)
	softTimeout = max(total-hardBudget, minWorkerShutdownBudget)
	return softTimeout, hardBudget
}

func newWorkerCmd(rootOpts *rootOptions) *cobra.Command {
	var pollOnly bool

	cmd := &cobra.Command{
		Use:   "worker",
		Short: "Start the baas River background worker process",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("poll-only") {
				cfg.RiverPollOnly = pollOnly
			}
			if cfg.DatabaseURL.IsEmpty() {
				return errors.New("BAAS_DATABASE_URL is required to run baas worker")
			}
			slog.SetDefault(logger)

			if cfg.DBSimpleProtocol && !cfg.RiverPollOnly {
				logger.Warn("BAAS_DB_SIMPLE_PROTOCOL=true with BAAS_RIVER_POLL_ONLY=false may fail behind transaction poolers; consider --poll-only")
			}

			parentCtx := cmd.Context()
			sigCtx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			pool, err := db.NewPool(sigCtx, db.PoolConfig{
				DatabaseURL:    cfg.DatabaseURL,
				SimpleProtocol: cfg.DBSimpleProtocol,
				MaxConns:       cfg.DBMaxConns,
				MinConns:       cfg.DBMinConns,
			})
			if err != nil {
				return fmt.Errorf("connect database: %w", err)
			}
			defer pool.Close()

			registry, err := ingest.NewBuiltinRegistry()
			if err != nil {
				return fmt.Errorf("init adapter registry: %w", err)
			}

			softStopTimeout, hardBudget := computeWorkerShutdownBudgets(cfg.ShutdownTimeout)

			var normalizer *ledger.Normalizer
			workers := queue.NewWorkers(logger, func(jobCtx context.Context, args queue.NormalizeRawEventArgs) error {
				if normalizer == nil {
					return errors.New("ledger normalizer not initialized")
				}
				return normalizer.NormalizeRawEvent(jobCtx, args)
			})
			client, err := queue.NewWorkerClient(pool, workers, queue.Config{
				Schema:          cfg.RiverSchema,
				Logger:          logger,
				PollOnly:        cfg.RiverPollOnly,
				SoftStopTimeout: softStopTimeout,
			})
			if err != nil {
				return fmt.Errorf("init river worker client: %w", err)
			}
			normalizer, err = ledger.NewNormalizer(pool, registry, client, nil)
			if err != nil {
				return fmt.Errorf("init ledger normalizer: %w", err)
			}

			logger.Info("starting baas worker",
				slog.String("version", buildinfo.Version),
				slog.String("river_schema", cfg.RiverSchema),
				slog.Bool("poll_only", cfg.RiverPollOnly),
			)

			// Start with non-signal parentCtx so SIGINT/SIGTERM triggers graceful
			// client.Stop() draining rather than abrupt job cancellation.
			if err := client.Start(parentCtx); err != nil {
				return fmt.Errorf("start river worker: %w", err)
			}

			<-sigCtx.Done()
			// Restore default signal handlers immediately so a second signal force-exits a stuck drain.
			stop()
			logger.Info("stopping baas worker")

			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), cfg.ShutdownTimeout)
			defer cancel()

			if err := client.Stop(stopCtx); err != nil {
				hardCtx, hardCancel := context.WithTimeout(context.WithoutCancel(parentCtx), hardBudget)
				defer hardCancel()
				if hardErr := client.StopAndCancel(hardCtx); hardErr != nil {
					return fmt.Errorf("stop river worker (%w); force stop failed: %w", err, hardErr)
				}
				return fmt.Errorf("graceful stop river worker timed out: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&pollOnly, "poll-only", false, "Disable PostgreSQL LISTEN/NOTIFY for PgBouncer transaction poolers")
	return cmd
}
