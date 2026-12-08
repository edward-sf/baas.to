package db

import (
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestParsePoolConfig(t *testing.T) {
	t.Parallel()

	cfg, err := ParsePoolConfig(PoolConfig{
		DatabaseURL:       "postgres://baas_app:dev@127.0.0.1:5432/baas?sslmode=disable",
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
		t.Fatalf("pool conns = (%d, %d), want (3, 15)", cfg.MinConns, cfg.MaxConns)
	}
}

func TestParsePoolConfigValidation(t *testing.T) {
	t.Parallel()

	if _, err := ParsePoolConfig(PoolConfig{}); err == nil {
		t.Fatal("expected error for empty DatabaseURL")
	}
	if _, err := ParsePoolConfig(PoolConfig{DatabaseURL: "://bad-url"}); err == nil {
		t.Fatal("expected error for invalid DatabaseURL")
	}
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
}
