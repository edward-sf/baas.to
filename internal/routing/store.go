package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/ledger"
)

// Store defines the tenant-scoped routing CRUD and delivery/DLQ query interface used by HTTP API handlers.
type Store interface {
	CreateRoute(ctx context.Context, tenantCtx db.TenantContext, params CreateRouteParams) (CreatedRouteRecord, error)
	GetRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (RouteRecord, error)
	ListRoutes(ctx context.Context, tenantCtx db.TenantContext, filter RouteFilter) (RoutePage, error)
	UpdateRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID, params UpdateRouteParams) (RouteRecord, error)
	DeleteRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) error
	GetDeliveryAttempt(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (DeliveryAttemptRecord, error)
	ListDeliveryAttempts(ctx context.Context, tenantCtx db.TenantContext, filter DeliveryFilter) (DeliveryAttemptPage, error)
	GetDeadLetterEvent(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (DeadLetterEventRecord, error)
	ListDeadLetterEvents(ctx context.Context, tenantCtx db.TenantContext, filter DLQFilter) (DeadLetterEventPage, error)
}

// PostgresStore implements Store against PostgreSQL under bronze_app RLS via db.WithTenantTx.
type PostgresStore struct {
	pool    *pgxpool.Pool
	keyring *crypto.Keyring
}

// NewPostgresStore constructs a tenant-scoped PostgresStore.
// keyring is required for CreateRoute (AES-256-GCM signing secret encryption); when nil,
// read/update/delete operations still function while CreateRoute fails closed with ErrEncryptionNotConfigured.
func NewPostgresStore(pool *pgxpool.Pool, keyring *crypto.Keyring) (*PostgresStore, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	return &PostgresStore{
		pool:    pool,
		keyring: keyring,
	}, nil
}

// CreateRoute validates, encrypts the outbound signing secret with AES-256-GCM, and inserts
// a new downstream route under tenant/environment RLS.
func (s *PostgresStore) CreateRoute(ctx context.Context, tenantCtx db.TenantContext, params CreateRouteParams) (CreatedRouteRecord, error) {
	if s.keyring == nil {
		return CreatedRouteRecord{}, ErrEncryptionNotConfigured
	}
	if err := tenantCtx.Validate(); err != nil {
		return CreatedRouteRecord{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	name, err := ValidateRouteName(params.Name)
	if err != nil {
		return CreatedRouteRecord{}, err
	}
	targetURL, err := ValidateTargetURL(tenantCtx.Environment, params.TargetURL)
	if err != nil {
		return CreatedRouteRecord{}, err
	}

	status := params.Status
	if status == "" {
		status = RouteStatusActive
	}
	if stErr := status.Validate(); stErr != nil {
		return CreatedRouteRecord{}, stErr
	}

	payloadFmt := params.PayloadFormat
	if payloadFmt == "" {
		payloadFmt = PayloadFormatCanonical
	}
	if pfErr := payloadFmt.Validate(); pfErr != nil {
		return CreatedRouteRecord{}, pfErr
	}

	filter, err := ValidateFilter(params.Filter)
	if err != nil {
		return CreatedRouteRecord{}, err
	}
	headers, err := ValidateHeaders(params.Headers)
	if err != nil {
		return CreatedRouteRecord{}, err
	}

	maxAttempts := derefInt32(params.MaxAttempts, DefaultMaxAttempts)
	timeoutMs := derefInt32(params.TimeoutMs, DefaultTimeoutMs)
	backoffInitialMs := derefInt32(params.BackoffInitialMs, DefaultBackoffInitialMs)
	backoffMaxMs := derefInt32(params.BackoffMaxMs, DefaultBackoffMaxMs)
	rateLimitPerSec := derefInt32(params.RateLimitPerSec, 0)
	rateLimitBurst := derefInt32(params.RateLimitBurst, 0)
	if params.RateLimitBurst == nil && rateLimitPerSec > 0 {
		rateLimitBurst = rateLimitPerSec
	}
	cbEnabled := true
	if params.CircuitBreakerEnabled != nil {
		cbEnabled = *params.CircuitBreakerEnabled
	}
	cbFailureThreshold := derefInt32(params.CircuitBreakerFailureThreshold, DefaultCircuitBreakerFailureThreshold)
	cbOpenSeconds := derefInt32(params.CircuitBreakerOpenSeconds, DefaultCircuitBreakerOpenSeconds)
	cbHalfOpenMax := derefInt32(params.CircuitBreakerHalfOpenMaxRequests, DefaultCircuitBreakerHalfOpenMax)

	if polErr := ValidatePolicy(
		maxAttempts, timeoutMs, backoffInitialMs, backoffMaxMs,
		rateLimitPerSec, rateLimitBurst,
		cbFailureThreshold, cbOpenSeconds, cbHalfOpenMax,
	); polErr != nil {
		return CreatedRouteRecord{}, polErr
	}

	signingSecret := params.SigningSecret
	if signingSecret == "" {
		signingSecret, err = crypto.GenerateSigningSecret()
		if err != nil {
			return CreatedRouteRecord{}, fmt.Errorf("generate route signing secret: %w", err)
		}
	} else if secErr := ValidateSigningSecret(signingSecret); secErr != nil {
		return CreatedRouteRecord{}, secErr
	}

	routeID, err := db.NewID()
	if err != nil {
		return CreatedRouteRecord{}, fmt.Errorf("generate route id: %w", err)
	}

	aad := crypto.RouteSecretAAD(tenantCtx.TenantID, string(tenantCtx.Environment), routeID, s.keyring.ActiveVersion())
	secretBytes := []byte(signingSecret)
	ciphertext, keyVersion, err := s.keyring.Encrypt(secretBytes, aad)
	clear(secretBytes)
	if err != nil {
		return CreatedRouteRecord{}, fmt.Errorf("encrypt route signing secret: %w", err)
	}

	filterJSON, err := json.Marshal(filter)
	if err != nil {
		return CreatedRouteRecord{}, fmt.Errorf("marshal route filter: %w", err)
	}
	headersJSON, err := json.Marshal(headers)
	if err != nil {
		return CreatedRouteRecord{}, fmt.Errorf("marshal route headers: %w", err)
	}

	var row sqlcgen.Route
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		var qErr error
		row, qErr = sqlcgen.New(tx).CreateRoute(txCtx, sqlcgen.CreateRouteParams{
			ID:                                routeID,
			TenantID:                          tenantCtx.TenantID,
			Environment:                       string(tenantCtx.Environment),
			Name:                              name,
			TargetUrl:                         targetURL,
			Status:                            string(status),
			PayloadFormat:                     string(payloadFmt),
			Filter:                            filterJSON,
			Headers:                           headersJSON,
			SigningSecretCiphertext:           ciphertext,
			KeyVersion:                        keyVersion,
			MaxAttempts:                       maxAttempts,
			TimeoutMs:                         timeoutMs,
			BackoffInitialMs:                  backoffInitialMs,
			BackoffMaxMs:                      backoffMaxMs,
			RateLimitPerSec:                   rateLimitPerSec,
			RateLimitBurst:                    rateLimitBurst,
			CircuitBreakerEnabled:             cbEnabled,
			CircuitBreakerFailureThreshold:    cbFailureThreshold,
			CircuitBreakerOpenSeconds:         cbOpenSeconds,
			CircuitBreakerHalfOpenMaxRequests: cbHalfOpenMax,
		})
		return qErr
	}); txErr != nil {
		return CreatedRouteRecord{}, fmt.Errorf("create route: %w", txErr)
	}

	rec, err := mapRouteRow(row)
	if err != nil {
		return CreatedRouteRecord{}, err
	}
	return CreatedRouteRecord{
		RouteRecord:   rec,
		SigningSecret: signingSecret,
	}, nil
}

// GetRoute fetches a single route by ID within tenantCtx, returning ErrNotFound when absent.
func (s *PostgresStore) GetRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (RouteRecord, error) {
	var row sqlcgen.Route
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		var qErr error
		row, qErr = sqlcgen.New(tx).GetRouteByID(txCtx, id)
		return qErr
	}); txErr != nil {
		if errors.Is(txErr, pgx.ErrNoRows) {
			return RouteRecord{}, ErrNotFound
		}
		return RouteRecord{}, fmt.Errorf("get route %s: %w", id, txErr)
	}
	return mapRouteRow(row)
}

// ListRoutes returns a cursor-paginated page of routes scoped to tenantCtx.
func (s *PostgresStore) ListRoutes(ctx context.Context, tenantCtx db.TenantContext, filter RouteFilter) (RoutePage, error) {
	limit, err := ledger.NormalizePageLimit(filter.Limit)
	if err != nil {
		return RoutePage{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	query, args := buildListRoutesQuery(tenantCtx, filter, pageQueryLimit(limit))

	var rows []sqlcgen.Route
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		pgRows, qErr := tx.Query(txCtx, query, args...)
		if qErr != nil {
			return qErr
		}
		defer pgRows.Close()

		for pgRows.Next() {
			var r sqlcgen.Route
			if scanErr := pgRows.Scan(
				&r.ID,
				&r.TenantID,
				&r.Environment,
				&r.Name,
				&r.TargetUrl,
				&r.Status,
				&r.PayloadFormat,
				&r.Filter,
				&r.Headers,
				&r.KeyVersion,
				&r.SecondaryKeyVersion,
				&r.SecretRotatedAt,
				&r.MaxAttempts,
				&r.TimeoutMs,
				&r.BackoffInitialMs,
				&r.BackoffMaxMs,
				&r.RateLimitPerSec,
				&r.RateLimitBurst,
				&r.CircuitBreakerEnabled,
				&r.CircuitBreakerFailureThreshold,
				&r.CircuitBreakerOpenSeconds,
				&r.CircuitBreakerHalfOpenMaxRequests,
				&r.CreatedAt,
				&r.UpdatedAt,
			); scanErr != nil {
				return scanErr
			}
			rows = append(rows, r)
		}
		return pgRows.Err()
	}); txErr != nil {
		return RoutePage{}, fmt.Errorf("list routes: %w", txErr)
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]RouteRecord, len(rows))
	for i := range rows {
		rec, mErr := mapRouteRow(rows[i])
		if mErr != nil {
			return RoutePage{}, mErr
		}
		items[i] = rec
	}

	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = ledger.EncodeCursor(last.CreatedAt, last.ID)
	}

	return RoutePage{
		Data:       items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

// UpdateRoute applies partial updates to an existing route atomically under SELECT ... FOR UPDATE.
func (s *PostgresStore) UpdateRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID, params UpdateRouteParams) (RouteRecord, error) {
	if err := tenantCtx.Validate(); err != nil {
		return RouteRecord{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	var updated sqlcgen.Route
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		existing, getErr := q.GetRouteByIDForUpdate(txCtx, id)
		if getErr != nil {
			if errors.Is(getErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return getErr
		}

		name := existing.Name
		if params.Name != nil {
			var nErr error
			name, nErr = ValidateRouteName(*params.Name)
			if nErr != nil {
				return nErr
			}
		}

		targetURL := existing.TargetUrl
		if params.TargetURL != nil {
			var uErr error
			targetURL, uErr = ValidateTargetURL(tenantCtx.Environment, *params.TargetURL)
			if uErr != nil {
				return uErr
			}
		}

		status := existing.Status
		if params.Status != nil {
			if stErr := params.Status.Validate(); stErr != nil {
				return stErr
			}
			status = string(*params.Status)
		}

		payloadFmt := existing.PayloadFormat
		if params.PayloadFormat != nil {
			if pfErr := params.PayloadFormat.Validate(); pfErr != nil {
				return pfErr
			}
			payloadFmt = string(*params.PayloadFormat)
		}

		filterJSON := existing.Filter
		if params.Filter != nil {
			validatedFilter, fErr := ValidateFilter(*params.Filter)
			if fErr != nil {
				return fErr
			}
			var mErr error
			filterJSON, mErr = json.Marshal(validatedFilter)
			if mErr != nil {
				return fmt.Errorf("marshal route filter: %w", mErr)
			}
		}

		headersJSON := existing.Headers
		if params.Headers != nil {
			validatedHeaders, hErr := ValidateHeaders(*params.Headers)
			if hErr != nil {
				return hErr
			}
			var mErr error
			headersJSON, mErr = json.Marshal(validatedHeaders)
			if mErr != nil {
				return fmt.Errorf("marshal route headers: %w", mErr)
			}
		}

		maxAttempts := derefInt32(params.MaxAttempts, existing.MaxAttempts)
		timeoutMs := derefInt32(params.TimeoutMs, existing.TimeoutMs)
		backoffInitialMs := derefInt32(params.BackoffInitialMs, existing.BackoffInitialMs)
		backoffMaxMs := derefInt32(params.BackoffMaxMs, existing.BackoffMaxMs)
		rateLimitPerSec := derefInt32(params.RateLimitPerSec, existing.RateLimitPerSec)
		rateLimitBurst := derefInt32(params.RateLimitBurst, existing.RateLimitBurst)
		if params.RateLimitPerSec != nil && params.RateLimitBurst == nil {
			if rateLimitPerSec == 0 {
				rateLimitBurst = 0
			} else if rateLimitBurst < 1 {
				rateLimitBurst = rateLimitPerSec
			}
		}
		cbEnabled := existing.CircuitBreakerEnabled
		if params.CircuitBreakerEnabled != nil {
			cbEnabled = *params.CircuitBreakerEnabled
		}
		cbFailureThreshold := derefInt32(params.CircuitBreakerFailureThreshold, existing.CircuitBreakerFailureThreshold)
		cbOpenSeconds := derefInt32(params.CircuitBreakerOpenSeconds, existing.CircuitBreakerOpenSeconds)
		cbHalfOpenMax := derefInt32(params.CircuitBreakerHalfOpenMaxRequests, existing.CircuitBreakerHalfOpenMaxRequests)

		if polErr := ValidatePolicy(
			maxAttempts, timeoutMs, backoffInitialMs, backoffMaxMs,
			rateLimitPerSec, rateLimitBurst,
			cbFailureThreshold, cbOpenSeconds, cbHalfOpenMax,
		); polErr != nil {
			return polErr
		}

		var updErr error
		updated, updErr = q.UpdateRoute(txCtx, sqlcgen.UpdateRouteParams{
			ID:                                id,
			Name:                              name,
			TargetUrl:                         targetURL,
			Status:                            status,
			PayloadFormat:                     payloadFmt,
			Filter:                            filterJSON,
			Headers:                           headersJSON,
			MaxAttempts:                       maxAttempts,
			TimeoutMs:                         timeoutMs,
			BackoffInitialMs:                  backoffInitialMs,
			BackoffMaxMs:                      backoffMaxMs,
			RateLimitPerSec:                   rateLimitPerSec,
			RateLimitBurst:                    rateLimitBurst,
			CircuitBreakerEnabled:             cbEnabled,
			CircuitBreakerFailureThreshold:    cbFailureThreshold,
			CircuitBreakerOpenSeconds:         cbOpenSeconds,
			CircuitBreakerHalfOpenMaxRequests: cbHalfOpenMax,
		})
		return updErr
	}); txErr != nil {
		if errors.Is(txErr, ErrNotFound) || errors.Is(txErr, ErrInvalidInput) {
			return RouteRecord{}, txErr
		}
		return RouteRecord{}, fmt.Errorf("update route %s: %w", id, txErr)
	}

	return mapRouteRow(updated)
}

// DeleteRoute deletes an unused route within tenantCtx. Returns ErrNotFound when absent and
// ErrRouteInUse when immutable delivery_attempts or dead_letter_events still reference it.
func (s *PostgresStore) DeleteRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) error {
	txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		deleted, delErr := sqlcgen.New(tx).DeleteRouteByID(txCtx, id)
		if delErr != nil {
			return delErr
		}
		if deleted == 0 {
			return ErrNotFound
		}
		return nil
	})
	if txErr == nil {
		return nil
	}
	if errors.Is(txErr, ErrNotFound) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(txErr, &pgErr) && pgErr.Code == "23503" {
		return ErrRouteInUse
	}
	return fmt.Errorf("delete route %s: %w", id, txErr)
}

// GetDeliveryAttempt fetches a single delivery attempt by ID within tenantCtx.
func (s *PostgresStore) GetDeliveryAttempt(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (DeliveryAttemptRecord, error) {
	var row sqlcgen.DeliveryAttempt
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		var qErr error
		row, qErr = sqlcgen.New(tx).GetDeliveryAttemptByID(txCtx, sqlcgen.GetDeliveryAttemptByIDParams{
			TenantID:    tenantCtx.TenantID,
			Environment: string(tenantCtx.Environment),
			ID:          id,
		})
		return qErr
	}); txErr != nil {
		if errors.Is(txErr, pgx.ErrNoRows) {
			return DeliveryAttemptRecord{}, ErrNotFound
		}
		return DeliveryAttemptRecord{}, fmt.Errorf("get delivery attempt %s: %w", id, txErr)
	}
	return mapDeliveryAttemptRow(row), nil
}

// ListDeliveryAttempts returns a cursor-paginated page of immutable delivery attempts scoped to tenantCtx.
func (s *PostgresStore) ListDeliveryAttempts(ctx context.Context, tenantCtx db.TenantContext, filter DeliveryFilter) (DeliveryAttemptPage, error) {
	limit, err := ledger.NormalizePageLimit(filter.Limit)
	if err != nil {
		return DeliveryAttemptPage{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	query, args := buildListDeliveryAttemptsQuery(tenantCtx, filter, pageQueryLimit(limit))

	var rows []sqlcgen.DeliveryAttempt
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		pgRows, qErr := tx.Query(txCtx, query, args...)
		if qErr != nil {
			return qErr
		}
		defer pgRows.Close()

		for pgRows.Next() {
			var r sqlcgen.DeliveryAttempt
			if scanErr := pgRows.Scan(
				&r.ID,
				&r.CreatedAt,
				&r.TenantID,
				&r.Environment,
				&r.RouteID,
				&r.CanonicalEventID,
				&r.DeliveryID,
				&r.IdempotencyKey,
				&r.AttemptNumber,
				&r.Status,
				&r.HttpStatus,
				&r.LatencyMs,
				&r.ErrorCode,
				&r.ErrorMessage,
				&r.ResponseSnippet,
				&r.IsReplay,
			); scanErr != nil {
				return scanErr
			}
			rows = append(rows, r)
		}
		return pgRows.Err()
	}); txErr != nil {
		return DeliveryAttemptPage{}, fmt.Errorf("list delivery attempts: %w", txErr)
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]DeliveryAttemptRecord, len(rows))
	for i := range rows {
		items[i] = mapDeliveryAttemptRow(rows[i])
	}

	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = ledger.EncodeCursor(last.CreatedAt, last.ID)
	}

	return DeliveryAttemptPage{
		Data:       items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

// GetDeadLetterEvent fetches a single dead-letter event by ID within tenantCtx.
func (s *PostgresStore) GetDeadLetterEvent(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (DeadLetterEventRecord, error) {
	var row sqlcgen.DeadLetterEvent
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		var qErr error
		row, qErr = sqlcgen.New(tx).GetDeadLetterEventByID(txCtx, id)
		return qErr
	}); txErr != nil {
		if errors.Is(txErr, pgx.ErrNoRows) {
			return DeadLetterEventRecord{}, ErrNotFound
		}
		return DeadLetterEventRecord{}, fmt.Errorf("get dead-letter event %s: %w", id, txErr)
	}
	return mapDeadLetterEventRow(row), nil
}

// ListDeadLetterEvents returns a cursor-paginated page of dead-letter events scoped to tenantCtx.
func (s *PostgresStore) ListDeadLetterEvents(ctx context.Context, tenantCtx db.TenantContext, filter DLQFilter) (DeadLetterEventPage, error) {
	limit, err := ledger.NormalizePageLimit(filter.Limit)
	if err != nil {
		return DeadLetterEventPage{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	query, args := buildListDeadLetterEventsQuery(tenantCtx, filter, pageQueryLimit(limit))

	var rows []sqlcgen.DeadLetterEvent
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		pgRows, qErr := tx.Query(txCtx, query, args...)
		if qErr != nil {
			return qErr
		}
		defer pgRows.Close()

		for pgRows.Next() {
			var r sqlcgen.DeadLetterEvent
			if scanErr := pgRows.Scan(
				&r.ID,
				&r.TenantID,
				&r.Environment,
				&r.RouteID,
				&r.CanonicalEventID,
				&r.LastAttemptID,
				&r.LastAttemptCreatedAt,
				&r.Reason,
				&r.Status,
				&r.AttemptCount,
				&r.LastHttpStatus,
				&r.LastError,
				&r.ReplayCount,
				&r.ReplayedAt,
				&r.ResolvedAt,
				&r.CreatedAt,
				&r.UpdatedAt,
			); scanErr != nil {
				return scanErr
			}
			rows = append(rows, r)
		}
		return pgRows.Err()
	}); txErr != nil {
		return DeadLetterEventPage{}, fmt.Errorf("list dead-letter events: %w", txErr)
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]DeadLetterEventRecord, len(rows))
	for i := range rows {
		items[i] = mapDeadLetterEventRow(rows[i])
	}

	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = ledger.EncodeCursor(last.CreatedAt, last.ID)
	}

	return DeadLetterEventPage{
		Data:       items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

func buildListRoutesQuery(tenantCtx db.TenantContext, filter RouteFilter, pageLimit int32) (query string, args []any) {
	var b strings.Builder
	args = make([]any, 0, 8)
	args = append(args, tenantCtx.TenantID, string(tenantCtx.Environment))

	b.WriteString(`SELECT
  id, tenant_id, environment, name, target_url, status, payload_format,
  filter, headers, key_version, secondary_key_version, secret_rotated_at,
  max_attempts, timeout_ms, backoff_initial_ms, backoff_max_ms,
  rate_limit_per_sec, rate_limit_burst,
  circuit_breaker_enabled, circuit_breaker_failure_threshold,
  circuit_breaker_open_seconds, circuit_breaker_half_open_max_requests,
  created_at, updated_at
FROM public.routes
WHERE tenant_id = $1 AND environment = $2`)

	if filter.Status != nil {
		args = append(args, *filter.Status)
		b.WriteString(" AND status = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.PayloadFormat != nil {
		args = append(args, *filter.PayloadFormat)
		b.WriteString(" AND payload_format = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Cursor != nil {
		args = append(args, filter.Cursor.Time.UTC())
		tIdx := strconv.Itoa(len(args))
		args = append(args, filter.Cursor.ID)
		idIdx := strconv.Itoa(len(args))
		b.WriteString(" AND (created_at, id) < ($")
		b.WriteString(tIdx)
		b.WriteString("::timestamptz, $")
		b.WriteString(idIdx)
		b.WriteString("::uuid)")
	}

	args = append(args, pageLimit)
	b.WriteString(" ORDER BY created_at DESC, id DESC LIMIT $")
	b.WriteString(strconv.Itoa(len(args)))

	return b.String(), args
}

func buildListDeliveryAttemptsQuery(tenantCtx db.TenantContext, filter DeliveryFilter, pageLimit int32) (query string, args []any) {
	var b strings.Builder
	args = make([]any, 0, 11)
	args = append(args, tenantCtx.TenantID, string(tenantCtx.Environment))

	b.WriteString(`SELECT
  id, created_at, tenant_id, environment, route_id, canonical_event_id,
  delivery_id, idempotency_key, attempt_number, status, http_status,
  latency_ms, error_code, error_message, response_snippet, is_replay
FROM public.delivery_attempts
WHERE tenant_id = $1 AND environment = $2`)

	if filter.RouteID != nil {
		args = append(args, *filter.RouteID)
		b.WriteString(" AND route_id = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.CanonicalEventID != nil {
		args = append(args, *filter.CanonicalEventID)
		b.WriteString(" AND canonical_event_id = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Status != nil {
		args = append(args, *filter.Status)
		b.WriteString(" AND status = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.From != nil {
		args = append(args, filter.From.UTC())
		b.WriteString(" AND created_at >= $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.To != nil {
		args = append(args, filter.To.UTC())
		b.WriteString(" AND created_at <= $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Cursor != nil {
		args = append(args, filter.Cursor.Time.UTC())
		tIdx := strconv.Itoa(len(args))
		args = append(args, filter.Cursor.ID)
		idIdx := strconv.Itoa(len(args))
		b.WriteString(" AND (created_at, id) < ($")
		b.WriteString(tIdx)
		b.WriteString("::timestamptz, $")
		b.WriteString(idIdx)
		b.WriteString("::uuid)")
	}

	args = append(args, pageLimit)
	b.WriteString(" ORDER BY created_at DESC, id DESC LIMIT $")
	b.WriteString(strconv.Itoa(len(args)))

	return b.String(), args
}

func buildListDeadLetterEventsQuery(tenantCtx db.TenantContext, filter DLQFilter, pageLimit int32) (query string, args []any) {
	var b strings.Builder
	args = make([]any, 0, 12)
	args = append(args, tenantCtx.TenantID, string(tenantCtx.Environment))

	b.WriteString(`SELECT
  id, tenant_id, environment, route_id, canonical_event_id,
  last_attempt_id, last_attempt_created_at, reason, status,
  attempt_count, last_http_status, last_error, replay_count,
  replayed_at, resolved_at, created_at, updated_at
FROM public.dead_letter_events
WHERE tenant_id = $1 AND environment = $2`)

	if filter.RouteID != nil {
		args = append(args, *filter.RouteID)
		b.WriteString(" AND route_id = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.CanonicalEventID != nil {
		args = append(args, *filter.CanonicalEventID)
		b.WriteString(" AND canonical_event_id = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Status != nil {
		args = append(args, *filter.Status)
		b.WriteString(" AND status = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Reason != nil {
		args = append(args, *filter.Reason)
		b.WriteString(" AND reason = $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.From != nil {
		args = append(args, filter.From.UTC())
		b.WriteString(" AND created_at >= $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.To != nil {
		args = append(args, filter.To.UTC())
		b.WriteString(" AND created_at <= $")
		b.WriteString(strconv.Itoa(len(args)))
	}
	if filter.Cursor != nil {
		args = append(args, filter.Cursor.Time.UTC())
		tIdx := strconv.Itoa(len(args))
		args = append(args, filter.Cursor.ID)
		idIdx := strconv.Itoa(len(args))
		b.WriteString(" AND (created_at, id) < ($")
		b.WriteString(tIdx)
		b.WriteString("::timestamptz, $")
		b.WriteString(idIdx)
		b.WriteString("::uuid)")
	}

	args = append(args, pageLimit)
	b.WriteString(" ORDER BY created_at DESC, id DESC LIMIT $")
	b.WriteString(strconv.Itoa(len(args)))

	return b.String(), args
}

func mapRouteRow(r sqlcgen.Route) (RouteRecord, error) {
	var filter Filter
	if len(r.Filter) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(r.Filter)))
		dec.UseNumber()
		if err := dec.Decode(&filter); err != nil {
			return RouteRecord{}, fmt.Errorf("decode route %s filter: %w", r.ID, err)
		}
	}

	headers := map[string]string{}
	if len(r.Headers) > 0 {
		if err := json.Unmarshal(r.Headers, &headers); err != nil {
			return RouteRecord{}, fmt.Errorf("decode route %s headers: %w", r.ID, err)
		}
		if headers == nil {
			headers = map[string]string{}
		}
	}

	return RouteRecord{
		ID:                                r.ID,
		TenantID:                          r.TenantID,
		Environment:                       r.Environment,
		Name:                              r.Name,
		TargetURL:                         r.TargetUrl,
		Status:                            r.Status,
		PayloadFormat:                     r.PayloadFormat,
		Filter:                            filter,
		Headers:                           headers,
		KeyVersion:                        r.KeyVersion,
		HasSecondarySecret:                r.SecondaryKeyVersion != nil,
		SecretRotatedAt:                   utcTimePtr(r.SecretRotatedAt),
		MaxAttempts:                       r.MaxAttempts,
		TimeoutMs:                         r.TimeoutMs,
		BackoffInitialMs:                  r.BackoffInitialMs,
		BackoffMaxMs:                      r.BackoffMaxMs,
		RateLimitPerSec:                   r.RateLimitPerSec,
		RateLimitBurst:                    r.RateLimitBurst,
		CircuitBreakerEnabled:             r.CircuitBreakerEnabled,
		CircuitBreakerFailureThreshold:    r.CircuitBreakerFailureThreshold,
		CircuitBreakerOpenSeconds:         r.CircuitBreakerOpenSeconds,
		CircuitBreakerHalfOpenMaxRequests: r.CircuitBreakerHalfOpenMaxRequests,
		CreatedAt:                         r.CreatedAt.UTC(),
		UpdatedAt:                         r.UpdatedAt.UTC(),
	}, nil
}

func mapDeliveryAttemptRow(r sqlcgen.DeliveryAttempt) DeliveryAttemptRecord {
	return DeliveryAttemptRecord{
		ID:               r.ID,
		CreatedAt:        r.CreatedAt.UTC(),
		TenantID:         r.TenantID,
		Environment:      r.Environment,
		RouteID:          r.RouteID,
		CanonicalEventID: r.CanonicalEventID,
		DeliveryID:       r.DeliveryID,
		IdempotencyKey:   r.IdempotencyKey,
		AttemptNumber:    r.AttemptNumber,
		Status:           r.Status,
		HTTPStatus:       r.HttpStatus,
		LatencyMs:        r.LatencyMs,
		ErrorCode:        r.ErrorCode,
		ErrorMessage:     r.ErrorMessage,
		ResponseSnippet:  r.ResponseSnippet,
		IsReplay:         r.IsReplay,
	}
}

func mapDeadLetterEventRow(r sqlcgen.DeadLetterEvent) DeadLetterEventRecord {
	return DeadLetterEventRecord{
		ID:                   r.ID,
		TenantID:             r.TenantID,
		Environment:          r.Environment,
		RouteID:              r.RouteID,
		CanonicalEventID:     r.CanonicalEventID,
		LastAttemptID:        r.LastAttemptID,
		LastAttemptCreatedAt: utcTimePtr(r.LastAttemptCreatedAt),
		Reason:               r.Reason,
		Status:               r.Status,
		AttemptCount:         r.AttemptCount,
		LastHTTPStatus:       r.LastHttpStatus,
		LastError:            r.LastError,
		ReplayCount:          r.ReplayCount,
		ReplayedAt:           utcTimePtr(r.ReplayedAt),
		ResolvedAt:           utcTimePtr(r.ResolvedAt),
		CreatedAt:            r.CreatedAt.UTC(),
		UpdatedAt:            r.UpdatedAt.UTC(),
	}
}

func utcTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func pageQueryLimit(limit int) int32 {
	if limit < 1 {
		limit = 1
	}
	if limit > ledger.MaxPageLimit {
		limit = ledger.MaxPageLimit
	}
	return int32(limit + 1)
}

func derefInt32(ptr *int32, fallback int32) int32 {
	if ptr == nil {
		return fallback
	}
	return *ptr
}
