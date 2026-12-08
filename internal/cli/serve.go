package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/edward-sf/baas.to/internal/api"
	"github.com/edward-sf/baas.to/internal/buildinfo"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/queue"
)

func newServeCmd(rootOpts *rootOptions) *cobra.Command {
	var addr string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the baas HTTP ingestion and management API server",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if addr != "" {
				cfg.HTTPAddr = addr
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			var pool *pgxpool.Pool
			var readiness api.ReadinessChecker

			if !cfg.DatabaseURL.IsEmpty() {
				pool, err = db.NewPool(ctx, db.PoolConfig{
					DatabaseURL:    cfg.DatabaseURL.Value(),
					SimpleProtocol: cfg.DBSimpleProtocol,
					MaxConns:       cfg.DBMaxConns,
					MinConns:       cfg.DBMinConns,
				})
				if err != nil {
					return fmt.Errorf("connect database: %w", err)
				}
				defer pool.Close()

				// Insert-only River client (Queues: nil) keeps API nodes PgBouncer-safe.
				if _, err := queue.NewInsertOnlyClient(pool, queue.Config{
					Schema: cfg.RiverSchema,
					Logger: logger,
				}); err != nil {
					return fmt.Errorf("init river client: %w", err)
				}

				readiness = api.ReadinessCheckFunc(func(checkCtx context.Context) error {
					return pool.Ping(checkCtx)
				})
			}

			apiServer := api.New(api.Options{
				Logger:    logger,
				Readiness: readiness,
			})
			httpServer := api.NewHTTPServer(cfg.HTTPAddr, apiServer.Router, cfg)

			errCh := make(chan error, 1)
			go func() {
				logger.Info("starting baas HTTP server",
					slog.String("addr", cfg.HTTPAddr),
					slog.String("version", buildinfo.Version),
					slog.Bool("db_configured", pool != nil),
				)
				if serveErr := httpServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
					errCh <- serveErr
					return
				}
				errCh <- nil
			}()

			select {
			case serveErr := <-errCh:
				return serveErr
			case <-ctx.Done():
				logger.Info("shutting down baas HTTP server")
				shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
				defer cancel()

				if err := httpServer.Shutdown(shutdownCtx); err != nil {
					return fmt.Errorf("shutdown http server: %w", err)
				}
				return <-errCh
			}
		},
	}

	cmd.Flags().StringVar(&addr, "addr", "", "HTTP listen address (overrides BAAS_HTTP_ADDR)")
	return cmd
}
