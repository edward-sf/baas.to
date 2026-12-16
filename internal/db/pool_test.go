package db

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/living-metal/bronze/internal/config"
)

func TestParsePoolConfig(t *testing.T) {
	t.Parallel()

	cfg, err := ParsePoolConfig(PoolConfig{
		DatabaseURL:       config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable"),
		SimpleProtocol:    true,
		MaxConns:          15,
		MinConns:          3,
		MaxConnLifetime:   30 * time.Minute,
		MaxConnIdleTime:   5 * time.Minute,
		HealthCheckPeriod: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}

	if cfg.ConnConfig.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		t.Fatalf("DefaultQueryExecMode = %v, want %v", cfg.ConnConfig.DefaultQueryExecMode, pgx.QueryExecModeSimpleProtocol)
	}
	if cfg.MaxConns != 15 || cfg.MinConns != 3 {
		t.Fatalf("pool conns (min, max) = (%d, %d), want (3, 15)", cfg.MinConns, cfg.MaxConns)
	}
}

func TestParsePoolConfigPreservesDSNMinConnsWhenUnset(t *testing.T) {
	t.Parallel()

	cfg, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?pool_min_conns=4&pool_max_conns=12"),
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}
	if cfg.MinConns != 4 || cfg.MaxConns != 12 {
		t.Fatalf("DSN pool conns (min, max) = (%d, %d), want (4, 12)", cfg.MinConns, cfg.MaxConns)
	}
}

func TestParsePoolConfigValidationAndNoPasswordLeak(t *testing.T) {
	t.Parallel()

	if _, err := ParsePoolConfig(PoolConfig{}); err == nil {
		t.Fatal("expected error for empty DatabaseURL")
	}
	if _, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze"),
		MaxConns:    -1,
	}); err == nil {
		t.Fatal("expected error for negative MaxConns")
	}
	if _, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze"),
		MinConns:    -1,
	}); err == nil {
		t.Fatal("expected error for negative MinConns")
	}
	if _, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze"),
		MaxConns:    5,
		MinConns:    10,
	}); err == nil {
		t.Fatal("expected error when MinConns > MaxConns")
	}

	const syntheticPass = "synthetic_pw_%ZZ_must_not_leak"
	_, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:" + syntheticPass + "@127.0.0.1:5432/bronze"),
	})
	if err == nil {
		t.Fatal("expected error for malformed DatabaseURL")
	}
	if strings.Contains(err.Error(), "synthetic_pw") {
		t.Fatalf("ParsePoolConfig error leaked password: %q", err.Error())
	}
}

type failingFS struct{}

func (failingFS) Open(_ string) (fs.File, error) {
	return nil, fs.ErrPermission
}

func TestHasSQLMigrations(t *testing.T) {
	t.Parallel()

	has, err := hasSQLMigrations(nil)
	if err != nil || has {
		t.Fatalf("hasSQLMigrations(nil) = (%v, %v), want (false, nil)", has, err)
	}

	emptyFS := fstest.MapFS{
		".gitkeep": &fstest.MapFile{Data: []byte{}},
	}
	has, err = hasSQLMigrations(emptyFS)
	if err != nil || has {
		t.Fatalf("hasSQLMigrations(emptyFS) = (%v, %v), want (false, nil)", has, err)
	}

	populatedFS := fstest.MapFS{
		"00001_init.sql": &fstest.MapFile{Data: []byte("-- +goose Up\nSELECT 1;\n")},
	}
	has, err = hasSQLMigrations(populatedFS)
	if err != nil || !has {
		t.Fatalf("hasSQLMigrations(populatedFS) = (%v, %v), want (true, nil)", has, err)
	}

	if _, err := hasSQLMigrations(failingFS{}); err == nil {
		t.Fatal("expected error for unreadable migrations filesystem")
	}
	if _, err := hasSQLMigrations(os.DirFS("/nonexistent-bronze-migrations-dir")); err == nil {
		t.Fatal("expected error for nonexistent migrations directory")
	}
}

func TestMigrateNilPoolErrors(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if err := MigrateUp(ctx, nil, MigrateOptions{}); err == nil {
		t.Fatal("expected error for nil pool in MigrateUp")
	}
	if err := MigrateDown(ctx, nil, nil); err == nil {
		t.Fatal("expected error for nil pool in MigrateDown")
	}
}
