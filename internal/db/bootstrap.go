package db

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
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
// public.resolve_source_context(UUID). Sensitive secret ciphertexts and config
// are redacted across slog, fmt, and JSON serialization.
type SourceContext struct {
	SourceID                  uuid.UUID   `json:"source_id"`
	TenantID                  uuid.UUID   `json:"tenant_id"`
	Environment               Environment `json:"environment"`
	Provider                  string      `json:"provider"`
	Status                    string      `json:"status"`
	SigningSecretCiphertext   []byte      `json:"-"`
	KeyVersion                int32       `json:"key_version"`
	SecondarySecretCiphertext []byte      `json:"-"`
	SecondaryKeyVersion       *int32      `json:"secondary_key_version,omitempty"`
	ReplayWindowSeconds       int32       `json:"replay_window_seconds"`
	Config                    []byte      `json:"-"`
	UpdatedAt                 time.Time   `json:"updated_at"`
}

// String implements fmt.Stringer with redaction of ciphertexts and raw config.
func (sc SourceContext) String() string {
	return fmt.Sprintf(
		"SourceContext{source_id=%s tenant_id=%s env=%s provider=%s status=%s key_version=%d has_secondary=%t}",
		sc.SourceID, sc.TenantID, sc.Environment, sc.Provider, sc.Status, sc.KeyVersion, len(sc.SecondarySecretCiphertext) > 0,
	)
}

// GoString implements fmt.GoStringer with redaction of ciphertexts and raw config.
func (sc SourceContext) GoString() string {
	return sc.String()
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
// public.authenticate_api_key(TEXT). KeySalt and KeyHash are redacted from
// logs, fmt, and JSON serialization and verified in constant time in Go.
type AuthenticatedAPIKey struct {
	APIKeyID    uuid.UUID   `json:"api_key_id"`
	TenantID    uuid.UUID   `json:"tenant_id"`
	Environment Environment `json:"environment"`
	KeySalt     []byte      `json:"-"`
	KeyHash     []byte      `json:"-"`
	Scopes      []string    `json:"scopes"`
	ExpiresAt   *time.Time  `json:"expires_at,omitempty"`
}

// String implements fmt.Stringer with redaction of KeySalt and KeyHash.
func (k AuthenticatedAPIKey) String() string {
	return fmt.Sprintf(
		"AuthenticatedAPIKey{api_key_id=%s tenant_id=%s env=%s scopes=%v}",
		k.APIKeyID, k.TenantID, k.Environment, k.Scopes,
	)
}

// GoString implements fmt.GoStringer with redaction of KeySalt and KeyHash.
func (k AuthenticatedAPIKey) GoString() string {
	return k.String()
}

// LogValue implements slog.LogValuer with redaction of KeySalt and KeyHash.
func (k AuthenticatedAPIKey) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("api_key_id", k.APIKeyID.String()),
		slog.String("tenant_id", k.TenantID.String()),
		slog.String("environment", string(k.Environment)),
		slog.Any("scopes", k.Scopes),
	)
}

// VerifyHash performs a constant-time comparison between candidateHash and the
// stored salted digest.
func (k AuthenticatedAPIKey) VerifyHash(candidateHash []byte) bool {
	if len(k.KeyHash) == 0 || len(candidateHash) != len(k.KeyHash) {
		return false
	}
	return subtle.ConstantTimeCompare(candidateHash, k.KeyHash) == 1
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
  key_salt,
  key_hash,
  scopes,
  expires_at
FROM public.authenticate_api_key($1)
`

// AuthenticateAPIKey resolves an active, non-revoked, non-expired API key by its
// unique public prefix prior to establishing tenant RLS context. Callers must
// derive the salted hash using the returned KeySalt and verify via VerifyHash.
func AuthenticateAPIKey(ctx context.Context, q RowQuerier, keyPrefix string) (AuthenticatedAPIKey, error) {
	if q == nil {
		return AuthenticatedAPIKey{}, errors.New("row querier must not be nil")
	}
	prefix := strings.TrimSpace(keyPrefix)
	if prefix == "" {
		return AuthenticatedAPIKey{}, errors.New("key_prefix must not be empty")
	}

	var (
		ak     AuthenticatedAPIKey
		rawEnv string
	)
	err := q.QueryRow(ctx, authKeyLookupSQL, prefix).Scan(
		&ak.APIKeyID,
		&ak.TenantID,
		&rawEnv,
		&ak.KeySalt,
		&ak.KeyHash,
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
