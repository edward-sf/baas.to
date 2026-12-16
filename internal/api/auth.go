package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/logging"
)

// ErrUnauthorized indicates missing, malformed, unknown, revoked, expired, or mismatched API key credentials.
var ErrUnauthorized = errors.New("unauthorized")

type authenticatedAPIKeyContextKey struct{}

// KeyAuthenticator verifies bearer API key credentials and resolves their tenant/environment/scope context.
type KeyAuthenticator interface {
	Authenticate(ctx context.Context, rawToken string) (db.AuthenticatedAPIKey, error)
}

// PostgresKeyAuthenticator resolves API keys through the narrow SECURITY DEFINER
// public.authenticate_api_key(TEXT) lookup function and verifies keyed HMAC-SHA-256 digests in constant time.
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
// checks expiration, and verifies the keyed HMAC-SHA-256 digest in constant time.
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

func withAuthenticatedAPIKey(ctx context.Context, key db.AuthenticatedAPIKey) context.Context {
	return context.WithValue(ctx, authenticatedAPIKeyContextKey{}, key)
}

func authenticatedAPIKeyFromContext(ctx context.Context) (db.AuthenticatedAPIKey, bool) {
	key, ok := ctx.Value(authenticatedAPIKeyContextKey{}).(db.AuthenticatedAPIKey)
	return key, ok
}

func requiredScopeForAPIRequest(method, path string) (scope string, protected bool) {
	isReadMethod := method == http.MethodGet || method == http.MethodHead
	switch {
	case path == "/v1/routes" || strings.HasPrefix(path, "/v1/routes/"):
		if isReadMethod {
			return "read", true
		}
		return "admin", true
	case path == "/v1/dlq" || strings.HasPrefix(path, "/v1/dlq/"):
		if isReadMethod {
			return "read", true
		}
		return "replay", true
	case path == "/v1/events" || strings.HasPrefix(path, "/v1/events/"),
		path == "/v1/transactions" || strings.HasPrefix(path, "/v1/transactions/"),
		path == "/v1/deliveries" || strings.HasPrefix(path, "/v1/deliveries/"):
		if isReadMethod {
			return "read", true
		}
		return "admin", true
	default:
		return "", false
	}
}

// apiAuthMiddleware enforces Bearer API key authentication and endpoint-required scopes
// on protected /v1/* management and query paths before Huma parses or validates inputs.
func apiAuthMiddleware(auth KeyAuthenticator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requiredScope, protected := requiredScopeForAPIRequest(r.Method, r.URL.Path)
			if !protected {
				next.ServeHTTP(w, r)
				return
			}

			ctx := r.Context()
			logger := logging.FromContext(ctx)

			if auth == nil {
				writeProblem(w, logger, http.StatusServiceUnavailable, "Service Unavailable", "api authentication is not configured")
				return
			}

			token, ok := parseBearerToken(r.Header.Get("Authorization"))
			if !ok {
				w.Header().Set("WWW-Authenticate", `Bearer realm="bronze"`)
				writeProblem(w, logger, http.StatusUnauthorized, "Unauthorized", "missing or malformed Authorization bearer token")
				return
			}

			authed, err := auth.Authenticate(ctx, token)
			if err != nil {
				if errors.Is(err, ErrUnauthorized) {
					w.Header().Set("WWW-Authenticate", `Bearer realm="bronze"`)
					writeProblem(w, logger, http.StatusUnauthorized, "Unauthorized", "invalid or expired api key")
					return
				}
				logger.ErrorContext(ctx, "api key authentication lookup failed", slog.String("error", err.Error()))
				writeProblem(w, logger, http.StatusInternalServerError, "Internal Server Error", "failed to authenticate request")
				return
			}

			if !authed.HasScope(requiredScope) {
				writeProblem(w, logger, http.StatusForbidden, "Forbidden", "api key lacks required scope")
				return
			}

			next.ServeHTTP(w, r.WithContext(withAuthenticatedAPIKey(ctx, authed)))
		})
	}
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
