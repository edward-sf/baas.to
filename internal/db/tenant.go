package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const txRollbackTimeout = 5 * time.Second

// Environment represents a strict tenant isolation environment.
type Environment string

const (
	// EnvSandbox isolates test/sandbox webhook traffic and ledger records.
	EnvSandbox Environment = "sandbox"
	// EnvLive isolates production/live webhook traffic and ledger records.
	EnvLive Environment = "live"
)

// Valid reports whether e is a supported tenant environment.
func (e Environment) Valid() bool {
	return e == EnvSandbox || e == EnvLive
}

// ParseEnvironment validates and normalizes an environment string.
func ParseEnvironment(raw string) (Environment, error) {
	env := Environment(strings.ToLower(strings.TrimSpace(raw)))
	if !env.Valid() {
		return "", fmt.Errorf("invalid environment %q: must be sandbox or live", raw)
	}
	return env, nil
}

// TenantContext carries the mandatory PostgreSQL RLS session variables for a transaction.
type TenantContext struct {
	TenantID    uuid.UUID
	Environment Environment
}

// Validate checks that TenantContext contains a non-nil tenant UUID and valid environment.
func (tc TenantContext) Validate() error {
	if tc.TenantID == uuid.Nil {
		return errors.New("tenant_id must not be nil")
	}
	if !tc.Environment.Valid() {
		return fmt.Errorf("invalid environment %q: must be sandbox or live", tc.Environment)
	}
	return nil
}

// NewID generates a time-ordered UUIDv7 identifier for high-write financial event tables.
func NewID() (uuid.UUID, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, fmt.Errorf("generate uuidv7: %w", err)
	}
	return id, nil
}

// SetTenantContext binds app.tenant_id and app.environment to the current
// PostgreSQL transaction using set_config(..., true) for PgBouncer safety.
func SetTenantContext(ctx context.Context, tx pgx.Tx, tc TenantContext) error {
	if tx == nil {
		return errors.New("transaction must not be nil")
	}
	if err := tc.Validate(); err != nil {
		return err
	}

	_, err := tx.Exec(
		ctx,
		"SELECT set_config('app.tenant_id', $1, true), set_config('app.environment', $2, true)",
		tc.TenantID.String(),
		string(tc.Environment),
	)
	if err != nil {
		return fmt.Errorf("set tenant rls context: %w", err)
	}
	return nil
}

// WithTenantTx opens an explicit pgx.Tx, applies transaction-local RLS context
// via SetTenantContext, executes fn, and commits if fn returns nil.
func WithTenantTx(ctx context.Context, pool *pgxpool.Pool, tc TenantContext, fn func(ctx context.Context, tx pgx.Tx) error) (retErr error) {
	if pool == nil {
		return errors.New("postgres pool must not be nil")
	}
	if fn == nil {
		return errors.New("transaction callback must not be nil")
	}
	if err := tc.Validate(); err != nil {
		return err
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tenant transaction: %w", err)
	}
	defer func() {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), txRollbackTimeout)
		defer cancel()
		if rbErr := tx.Rollback(rbCtx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) && retErr == nil {
			retErr = fmt.Errorf("rollback tenant transaction: %w", rbErr)
		}
	}()

	if err := SetTenantContext(ctx, tx, tc); err != nil {
		return err
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tenant transaction: %w", err)
	}
	return nil
}
