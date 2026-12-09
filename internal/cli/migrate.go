package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/edward-sf/baas.to/internal/db"
)

func newMigrateCmd(rootOpts *rootOptions) *cobra.Command {
	var migrationsDir string

	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Run PostgreSQL goose and River schema migrations using baas_migrator",
	}

	migrateCmd.PersistentFlags().StringVar(&migrationsDir, "dir", "db/migrations", "Directory containing goose SQL migrations")

	upCmd := &cobra.Command{
		Use:   "up",
		Short: "Apply pending goose application migrations and River queue migrations",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if cfg.MigratorDatabaseURL.IsEmpty() {
				return errors.New("BAAS_MIGRATOR_DATABASE_URL is required to run migrations as baas_migrator")
			}
			if dirErr := validateMigrationsDir(migrationsDir); dirErr != nil {
				return dirErr
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			pool, err := db.NewPool(ctx, db.PoolConfig{
				DatabaseURL:    cfg.MigratorDatabaseURL,
				SimpleProtocol: cfg.DBSimpleProtocol,
				MaxConns:       4,
				MinConns:       1,
			})
			if err != nil {
				return fmt.Errorf("connect migrator database: %w", err)
			}
			defer pool.Close()

			if err := db.MigrateUp(ctx, pool, db.MigrateOptions{
				MigrationsFS: os.DirFS(migrationsDir),
				RiverSchema:  cfg.RiverSchema,
				Logger:       logger,
			}); err != nil {
				return err
			}

			logger.Info("database migrations applied",
				slog.String("migrations_dir", migrationsDir),
				slog.String("river_schema", cfg.RiverSchema),
			)
			return nil
		},
	}

	downCmd := &cobra.Command{
		Use:   "down",
		Short: "Roll back the most recently applied goose application migration",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if cfg.MigratorDatabaseURL.IsEmpty() {
				return errors.New("BAAS_MIGRATOR_DATABASE_URL is required to roll back migrations as baas_migrator")
			}
			if dirErr := validateMigrationsDir(migrationsDir); dirErr != nil {
				return dirErr
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			pool, err := db.NewPool(ctx, db.PoolConfig{
				DatabaseURL:    cfg.MigratorDatabaseURL,
				SimpleProtocol: cfg.DBSimpleProtocol,
				MaxConns:       4,
				MinConns:       1,
			})
			if err != nil {
				return fmt.Errorf("connect migrator database: %w", err)
			}
			defer pool.Close()

			if err := db.MigrateDown(ctx, pool, os.DirFS(migrationsDir)); err != nil {
				return err
			}

			logger.Info("rolled back latest goose migration", slog.String("migrations_dir", migrationsDir))
			return nil
		},
	}

	migrateCmd.AddCommand(upCmd, downCmd)
	return migrateCmd
}

func validateMigrationsDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("migrations directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("migrations path %q is not a directory", dir)
	}
	return nil
}
