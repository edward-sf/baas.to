package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
)

// DefaultRiverSchema is the dedicated Postgres schema isolating River tables
// from tenant RLS policies and sqlc schema parsing.
const DefaultRiverSchema = "river"

// MigrateOptions configures goose and River schema migrations.
type MigrateOptions struct {
	MigrationsFS fs.FS
	RiverSchema  string
	Logger       *slog.Logger
}

// MigrateUp runs pending application migrations via goose and River queue
// migrations via rivermigrate inside the configured River schema.
// Both must be executed using the bronze_migrator role.
func MigrateUp(ctx context.Context, pool *pgxpool.Pool, opts MigrateOptions) error {
	if pool == nil {
		return errors.New("postgres pool must not be nil")
	}

	schema := strings.TrimSpace(opts.RiverSchema)
	if schema == "" {
		schema = DefaultRiverSchema
	}

	if err := runGooseUp(ctx, pool, opts.MigrationsFS); err != nil {
		return err
	}

	migrator, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{
		Schema: schema,
		Logger: opts.Logger,
	})
	if err != nil {
		return fmt.Errorf("create river migrator: %w", err)
	}

	if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return fmt.Errorf("apply river migrations in schema %q: %w", schema, err)
	}

	return nil
}

// MigrateDown rolls back the most recently applied goose application migration.
func MigrateDown(ctx context.Context, pool *pgxpool.Pool, migrationsFS fs.FS) error {
	if pool == nil {
		return errors.New("postgres pool must not be nil")
	}

	hasSQL, err := hasSQLMigrations(migrationsFS)
	if err != nil {
		return err
	}
	if !hasSQL {
		return nil
	}

	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() {
		_ = sqlDB.Close()
	}()

	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrationsFS)
	if err != nil {
		return fmt.Errorf("create goose provider: %w", err)
	}

	if _, err := provider.Down(ctx); err != nil {
		return fmt.Errorf("rollback goose migration: %w", err)
	}
	return nil
}

func runGooseUp(ctx context.Context, pool *pgxpool.Pool, migrationsFS fs.FS) error {
	hasSQL, err := hasSQLMigrations(migrationsFS)
	if err != nil {
		return err
	}
	if !hasSQL {
		return nil
	}

	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() {
		_ = sqlDB.Close()
	}()

	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrationsFS)
	if err != nil {
		return fmt.Errorf("create goose provider: %w", err)
	}

	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("apply goose migrations: %w", err)
	}
	return nil
}

func hasSQLMigrations(migrationsFS fs.FS) (bool, error) {
	if migrationsFS == nil {
		return false, nil
	}
	entries, err := fs.ReadDir(migrationsFS, ".")
	if err != nil {
		return false, fmt.Errorf("read migrations directory: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			return true, nil
		}
	}
	return false, nil
}
