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
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/buildinfo"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/probe"
	"github.com/living-metal/bronze/internal/queue"
	"github.com/living-metal/bronze/internal/routing"
)

const readinessPingTimeout = 3 * time.Second

func newServeCmd(rootOpts *rootOptions) *cobra.Command {
	var addr string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the bronze HTTP ingestion and management API server",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("addr") {
				cfg.HTTPAddr = addr
				if err = cfg.Validate(); err != nil {
					return fmt.Errorf("validate config: %w", err)
				}
			}
			slog.SetDefault(logger)

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			var (
				pool          *pgxpool.Pool
				readiness     api.ReadinessChecker
				ingester      api.Ingester
				authenticator api.KeyAuthenticator
				ledgerStore   ledger.QueryStore
				routingStore  routing.Store
				redisChecker  *probe.RedisChecker
			)

			// Validate BRONZE_REDIS_URL on startup regardless of whether BRONZE_DATABASE_URL is configured.
			if !cfg.RedisURL.IsEmpty() {
				redisChecker, err = probe.NewRedisChecker(cfg.RedisURL, readinessPingTimeout)
				if err != nil {
					return fmt.Errorf("init redis readiness probe: %w", err)
				}
			}

			if !cfg.DatabaseURL.IsEmpty() {
				pool, err = db.NewPool(ctx, db.PoolConfig{
					DatabaseURL:    cfg.DatabaseURL,
					SimpleProtocol: cfg.DBSimpleProtocol,
					MaxConns:       cfg.DBMaxConns,
					MinConns:       cfg.DBMinConns,
				})
				if err != nil {
					return fmt.Errorf("connect database: %w", err)
				}
				defer pool.Close()

				authenticator, err = api.NewPostgresKeyAuthenticator(pool)
				if err != nil {
					return fmt.Errorf("init api key authenticator: %w", err)
				}
				ledgerStore, err = ledger.NewPostgresQueryStore(pool)
				if err != nil {
					return fmt.Errorf("init ledger query store: %w", err)
				}

				// Insert-only River client (Queues: nil) keeps API nodes PgBouncer-safe.
				riverClient, riverErr := queue.NewInsertOnlyClient(pool, queue.Config{
					Schema: cfg.RiverSchema,
					Logger: logger,
				})
				if riverErr != nil {
					return fmt.Errorf("init river client: %w", riverErr)
				}

				var keyring *crypto.Keyring
				if !cfg.EncryptionKey.IsEmpty() {
					keyring, err = crypto.NewSingleKeyring(cfg.EncryptionKeyVersion, cfg.EncryptionKey.Value())
					if err != nil {
						return fmt.Errorf("init encryption keyring: %w", err)
					}

					ingester, err = ingest.NewPostgresService(pool, riverClient, keyring, ingest.SourceCacheOptions{
						TTL:             cfg.SourceCacheTTL,
						RefreshCooldown: cfg.SourceRefreshCooldown,
					})
					if err != nil {
						return fmt.Errorf("init ingestion service: %w", err)
					}
				} else {
					logger.Warn("BRONZE_ENCRYPTION_KEY is unset; POST /v1/ingest/{source_id}, POST /v1/routes, and /readyz will return 503 until configured")
				}

				routingStore, err = routing.NewPostgresStore(pool, keyring)
				if err != nil {
					return fmt.Errorf("init routing store: %w", err)
				}

				checks := []probe.NamedCheck{
					{
						Name: "ingestion",
						Check: func(_ context.Context) error {
							if ingester == nil {
								return errors.New("BRONZE_ENCRYPTION_KEY is not configured")
							}
							return nil
						},
					},
					{
						Name: "postgres",
						Check: func(checkCtx context.Context) error {
							return pool.Ping(checkCtx)
						},
					},
				}

				if redisChecker != nil {
					checks = append(checks, probe.NamedCheck{
						Name:  "redis",
						Check: redisChecker.Ready,
					})
				}

				readiness = probe.NewCompositeChecker(readinessPingTimeout, checks...)
			}

			apiServer := api.New(api.Options{
				Logger:             logger,
				Readiness:          readiness,
				Ingester:           ingester,
				Authenticator:      authenticator,
				Ledger:             ledgerStore,
				Routing:            routingStore,
				MaxIngestBodyBytes: cfg.MaxIngestBodyBytes,
			})
			httpServer := api.NewHTTPServer(cfg.HTTPAddr, apiServer.Router, cfg, logger)

			errCh := make(chan error, 1)
			go func() {
				logger.Info("starting bronze HTTP server",
					slog.String("addr", cfg.HTTPAddr),
					slog.String("version", buildinfo.Version),
					slog.Bool("db_configured", pool != nil),
					slog.Bool("ingest_enabled", ingester != nil),
					slog.Bool("redis_configured", !cfg.RedisURL.IsEmpty()),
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
				// Restore default signal handlers immediately so a second signal force-exits a stuck drain.
				stop()
				logger.Info("shutting down bronze HTTP server")
				shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
				defer cancel()

				if shutdownErr := httpServer.Shutdown(shutdownCtx); shutdownErr != nil {
					if closeErr := httpServer.Close(); closeErr != nil {
						logger.Warn("force-close http server failed", slog.String("error", closeErr.Error()))
					}
					if serveErr := <-errCh; serveErr != nil {
						logger.Warn("http server returned error after force close", slog.String("error", serveErr.Error()))
					}
					return fmt.Errorf("shutdown http server: %w", shutdownErr)
				}
				return <-errCh
			}
		},
	}

	cmd.Flags().StringVar(&addr, "addr", "", "HTTP listen address (overrides BRONZE_HTTP_ADDR)")
	return cmd
}
