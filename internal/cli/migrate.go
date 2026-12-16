package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/db"
)

func newMigrateCmd(rootOpts *rootOptions) *cobra.Command {
	var migrationsDir string

	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Run PostgreSQL goose and River schema migrations using bronze_migrator",
	}

	migrateCmd.PersistentFlags().StringVar(&migrationsDir, "dir", "", "Optional directory overriding embedded goose SQL migrations")

	upCmd := &cobra.Command{
		Use:   "up",
		Short: "Apply pending goose application migrations and River queue migrations",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if cfg.MigratorDatabaseURL.IsEmpty() {
				return errors.New("BRONZE_MIGRATOR_DATABASE_URL is required to run migrations as bronze_migrator")
			}
			migrationsFS, sourceLabel, err := resolveMigrationsFS(migrationsDir)
			if err != nil {
				return err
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
				MigrationsFS: migrationsFS,
				RiverSchema:  cfg.RiverSchema,
				Logger:       logger,
			}); err != nil {
				return err
			}

			logger.Info("database migrations applied",
				slog.String("migrations_source", sourceLabel),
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
				return errors.New("BRONZE_MIGRATOR_DATABASE_URL is required to roll back migrations as bronze_migrator")
			}
			migrationsFS, sourceLabel, err := resolveMigrationsFS(migrationsDir)
			if err != nil {
				return err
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

			if err := db.MigrateDown(ctx, pool, migrationsFS); err != nil {
				return err
			}

			logger.Info("rolled back latest goose migration", slog.String("migrations_source", sourceLabel))
			return nil
		},
	}

	migrateCmd.AddCommand(upCmd, downCmd)
	return migrateCmd
}

func resolveMigrationsFS(dir string) (fs.FS, string, error) {
	if dir == "" {
		return migrations.FS, "embedded", nil
	}
	if err := validateMigrationsDir(dir); err != nil {
		return nil, "", err
	}
	return os.DirFS(dir), dir, nil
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
