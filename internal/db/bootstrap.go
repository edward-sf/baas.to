package db

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RowQuerier is the minimal pgx query interface satisfied by *pgxpool.Pool,
// *pgx.Conn, and pgx.Tx for invoking pre-auth SECURITY DEFINER lookup functions.
type RowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// SourceContext is the narrow pre-auth ingestion context returned by
// public.resolve_source_context(UUID).
type SourceContext struct {
	SourceID                  uuid.UUID
	TenantID                  uuid.UUID
	Environment               Environment
	Provider                  string
	Status                    string
	SigningSecretCiphertext   []byte
	KeyVersion                int32
	SecondarySecretCiphertext []byte
	SecondaryKeyVersion       *int32
	ReplayWindowSeconds       int32
	Config                    []byte
	UpdatedAt                 time.Time
}

// LogValue implements slog.LogValuer, redacting encrypted secret bytes and raw config.
func (sc SourceContext) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("source_id", sc.SourceID.String()),
		slog.String("tenant_id", sc.TenantID.String()),
		slog.String("environment", string(sc.Environment)),
		slog.String("provider", sc.Provider),
		slog.String("status", sc.Status),
		slog.Int("key_version", int(sc.KeyVersion)),
		slog.Bool("has_secondary_secret", len(sc.SecondarySecretCiphertext) > 0),
		slog.Int("replay_window_seconds", int(sc.ReplayWindowSeconds)),
	)
}

// TenantContext returns the RLS TenantContext derived from the resolved source.
func (sc SourceContext) TenantContext() TenantContext {
	return TenantContext{
		TenantID:    sc.TenantID,
		Environment: sc.Environment,
	}
}

// AuthenticatedAPIKey is the narrow pre-auth API key metadata returned by
// public.authenticate_api_key(BYTEA).
type AuthenticatedAPIKey struct {
	APIKeyID    uuid.UUID
	TenantID    uuid.UUID
	Environment Environment
	Scopes      []string
	ExpiresAt   *time.Time
}

// HasScope reports whether the key grants the requested scope (or admin).
func (k AuthenticatedAPIKey) HasScope(scope string) bool {
	return slices.Contains(k.Scopes, "admin") || slices.Contains(k.Scopes, scope)
}

// TenantContext returns the RLS TenantContext derived from the authenticated key.
func (k AuthenticatedAPIKey) TenantContext() TenantContext {
	return TenantContext{
		TenantID:    k.TenantID,
		Environment: k.Environment,
	}
}

const resolveSourceContextQuery = `
SELECT
  source_id,
  tenant_id,
  environment,
  provider,
  status,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  replay_window_seconds,
  config,
  updated_at
FROM public.resolve_source_context($1)
`

// ResolveSourceContext resolves active inbound webhook source metadata prior to
// establishing tenant RLS context via the SECURITY DEFINER lookup function.
func ResolveSourceContext(ctx context.Context, q RowQuerier, sourceID uuid.UUID) (SourceContext, error) {
	if q == nil {
		return SourceContext{}, errors.New("row querier must not be nil")
	}
	if sourceID == uuid.Nil {
		return SourceContext{}, errors.New("source_id must not be nil")
	}

	var (
		sc     SourceContext
		rawEnv string
	)
	err := q.QueryRow(ctx, resolveSourceContextQuery, sourceID).Scan(
		&sc.SourceID,
		&sc.TenantID,
		&rawEnv,
		&sc.Provider,
		&sc.Status,
		&sc.SigningSecretCiphertext,
		&sc.KeyVersion,
		&sc.SecondarySecretCiphertext,
		&sc.SecondaryKeyVersion,
		&sc.ReplayWindowSeconds,
		&sc.Config,
		&sc.UpdatedAt,
	)
	if err != nil {
		return SourceContext{}, fmt.Errorf("resolve source context: %w", err)
	}

	env, err := ParseEnvironment(rawEnv)
	if err != nil {
		return SourceContext{}, fmt.Errorf("resolve source context: %w", err)
	}
	sc.Environment = env
	return sc, nil
}

const authKeyLookupSQL = `
SELECT
  api_key_id,
  tenant_id,
  environment,
  scopes,
  expires_at
FROM public.authenticate_api_key($1)
`

// AuthenticateAPIKey resolves an active, non-revoked, non-expired API key hash
// prior to establishing tenant RLS context via the SECURITY DEFINER lookup function.
func AuthenticateAPIKey(ctx context.Context, q RowQuerier, keyHash []byte) (AuthenticatedAPIKey, error) {
	if q == nil {
		return AuthenticatedAPIKey{}, errors.New("row querier must not be nil")
	}
	if len(keyHash) != 32 {
		return AuthenticatedAPIKey{}, errors.New("key_hash must be 32 bytes")
	}

	var (
		ak     AuthenticatedAPIKey
		rawEnv string
	)
	err := q.QueryRow(ctx, authKeyLookupSQL, keyHash).Scan(
		&ak.APIKeyID,
		&ak.TenantID,
		&rawEnv,
		&ak.Scopes,
		&ak.ExpiresAt,
	)
	if err != nil {
		return AuthenticatedAPIKey{}, fmt.Errorf("authenticate api key: %w", err)
	}

	env, err := ParseEnvironment(rawEnv)
	if err != nil {
		return AuthenticatedAPIKey{}, fmt.Errorf("authenticate api key: %w", err)
	}
	ak.Environment = env
	return ak, nil
}
