// Package db manages PostgreSQL pgx/v5 connection pools, RLS tenant contexts, and schema migrations.
package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/config"
)

// DefaultConnectTimeout bounds startup TCP connection and ping checks in NewPool.
const DefaultConnectTimeout = 10 * time.Second

// PoolConfig configures a PostgreSQL pgxpool connection pool.
type PoolConfig struct {
	DatabaseURL       config.Secret
	SimpleProtocol    bool
	MaxConns          int32
	MinConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
	ConnectTimeout    time.Duration
}

// ParsePoolConfig parses and applies PoolConfig settings onto a pgxpool.Config.
// When SimpleProtocol is true, it enables pgx.QueryExecModeSimpleProtocol for
// compatibility with PgBouncer and other transaction poolers.
func ParsePoolConfig(cfg PoolConfig) (*pgxpool.Config, error) {
	if cfg.DatabaseURL.IsEmpty() {
		return nil, errors.New("database URL must not be empty")
	}
	if cfg.MaxConns < 0 {
		return nil, errors.New("max conns must not be negative")
	}
	if cfg.MinConns < 0 {
		return nil, errors.New("min conns must not be negative")
	}
	if cfg.MaxConns > 0 && cfg.MinConns > cfg.MaxConns {
		return nil, errors.New("min conns must not exceed max conns")
	}
	if cfg.ConnectTimeout < 0 {
		return nil, errors.New("connect timeout must not be negative")
	}

	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL.Value())
	if err != nil {
		// Never wrap raw pgconn/url parse errors that may embed unredacted credentials.
		return nil, errors.New("parse postgres config: invalid database connection string")
	}

	if cfg.SimpleProtocol {
		poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	}
	if cfg.MaxConns > 0 {
		poolCfg.MaxConns = cfg.MaxConns
	}
	if cfg.MinConns > 0 {
		poolCfg.MinConns = cfg.MinConns
	}
	if cfg.MaxConnLifetime > 0 {
		poolCfg.MaxConnLifetime = cfg.MaxConnLifetime
	}
	if cfg.MaxConnIdleTime > 0 {
		poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	}
	if cfg.HealthCheckPeriod > 0 {
		poolCfg.HealthCheckPeriod = cfg.HealthCheckPeriod
	}
	if cfg.ConnectTimeout > 0 {
		poolCfg.ConnConfig.ConnectTimeout = cfg.ConnectTimeout
	} else if poolCfg.ConnConfig.ConnectTimeout <= 0 {
		poolCfg.ConnConfig.ConnectTimeout = DefaultConnectTimeout
	}

	return poolCfg, nil
}

// NewPool creates and verifies a PostgreSQL connection pool using pgx/v5 with
// a bounded startup ping timeout.
func NewPool(ctx context.Context, cfg PoolConfig) (*pgxpool.Pool, error) {
	poolCfg, err := ParsePoolConfig(cfg)
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create postgres pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, poolCfg.ConnConfig.ConnectTimeout)
	defer cancel()

	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	return pool, nil
}
