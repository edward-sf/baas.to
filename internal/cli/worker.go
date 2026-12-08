package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/riverqueue/river"
	"github.com/spf13/cobra"

	"github.com/edward-sf/baas.to/internal/buildinfo"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/queue"
)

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

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			pool, err := db.NewPool(ctx, db.PoolConfig{
				DatabaseURL:    cfg.DatabaseURL.Value(),
				SimpleProtocol: cfg.DBSimpleProtocol,
				MaxConns:       cfg.DBMaxConns,
				MinConns:       cfg.DBMinConns,
			})
			if err != nil {
				return fmt.Errorf("connect database: %w", err)
			}
			defer pool.Close()

			workers := river.NewWorkers()
			client, err := queue.NewWorkerClient(pool, workers, queue.Config{
				Schema:   cfg.RiverSchema,
				Logger:   logger,
				PollOnly: cfg.RiverPollOnly,
			})
			if err != nil {
				return fmt.Errorf("init river worker client: %w", err)
			}

			logger.Info("starting baas worker",
				slog.String("version", buildinfo.Version),
				slog.String("river_schema", cfg.RiverSchema),
				slog.Bool("poll_only", cfg.RiverPollOnly),
			)

			if err := client.Start(ctx); err != nil {
				return fmt.Errorf("start river worker: %w", err)
			}

			<-ctx.Done()
			logger.Info("stopping baas worker")

			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
			defer cancel()

			if err := client.Stop(stopCtx); err != nil {
				return fmt.Errorf("stop river worker: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&pollOnly, "poll-only", false, "Disable PostgreSQL LISTEN/NOTIFY for PgBouncer transaction poolers")
	return cmd
}
