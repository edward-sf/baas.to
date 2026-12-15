package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/jackc/pgx/v5"

	"github.com/edward-sf/baas.to/internal/crypto"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/logging"
)

// ErrUnauthorized indicates missing, malformed, unknown, revoked, expired, or mismatched API key credentials.
var ErrUnauthorized = errors.New("unauthorized")

// KeyAuthenticator verifies bearer API key credentials and resolves their tenant/environment/scope context.
type KeyAuthenticator interface {
	Authenticate(ctx context.Context, rawToken string) (db.AuthenticatedAPIKey, error)
}

// PostgresKeyAuthenticator resolves API keys through the narrow SECURITY DEFINER
// public.authenticate_api_key(TEXT) lookup function and verifies salted SHA-256 digests in constant time.
type PostgresKeyAuthenticator struct {
	querier db.RowQuerier
	now     func() time.Time
}

// NewPostgresKeyAuthenticator constructs an API key authenticator backed by Postgres.
func NewPostgresKeyAuthenticator(q db.RowQuerier) (*PostgresKeyAuthenticator, error) {
	if q == nil {
		return nil, errors.New("row querier must not be nil")
	}
	return &PostgresKeyAuthenticator{
		querier: q,
		now:     time.Now,
	}, nil
}

// Authenticate validates rawToken format, looks up active key metadata by public prefix,
// checks expiration, and verifies the salted SHA-256 hash in constant time.
func (a *PostgresKeyAuthenticator) Authenticate(ctx context.Context, rawToken string) (db.AuthenticatedAPIKey, error) {
	prefix, err := crypto.ParseAPIKeyPrefix(rawToken)
	if err != nil {
		return db.AuthenticatedAPIKey{}, ErrUnauthorized
	}

	authed, err := db.AuthenticateAPIKey(ctx, a.querier, prefix)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return db.AuthenticatedAPIKey{}, ErrUnauthorized
		}
		return db.AuthenticatedAPIKey{}, fmt.Errorf("authenticate api key lookup: %w", err)
	}

	now := a.now().UTC()
	if authed.ExpiresAt != nil && !authed.ExpiresAt.After(now) {
		return db.AuthenticatedAPIKey{}, ErrUnauthorized
	}

	candidateHash := crypto.HashAPIKey(authed.KeySalt, rawToken)
	if !authed.VerifyHash(candidateHash) {
		return db.AuthenticatedAPIKey{}, ErrUnauthorized
	}

	return authed, nil
}

func authenticateReadScope(
	ctx context.Context,
	auth KeyAuthenticator,
	authHeader string,
) (db.AuthenticatedAPIKey, error) {
	if auth == nil {
		return db.AuthenticatedAPIKey{}, huma.Error503ServiceUnavailable("api authentication is not configured")
	}

	token, ok := parseBearerToken(authHeader)
	if !ok {
		return db.AuthenticatedAPIKey{}, huma.Error401Unauthorized("missing or malformed Authorization bearer token")
	}

	authed, err := auth.Authenticate(ctx, token)
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return db.AuthenticatedAPIKey{}, huma.Error401Unauthorized("invalid or expired api key")
		}
		logging.FromContext(ctx).ErrorContext(ctx, "api key authentication lookup failed", slog.String("error", err.Error()))
		return db.AuthenticatedAPIKey{}, huma.Error500InternalServerError("failed to authenticate request")
	}

	if !authed.HasScope("read") {
		return db.AuthenticatedAPIKey{}, huma.Error403Forbidden("api key lacks required scope")
	}

	return authed, nil
}

func parseBearerToken(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) <= len("Bearer ") {
		return "", false
	}
	if !strings.EqualFold(trimmed[:len("Bearer ")], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(trimmed[len("Bearer "):])
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}
