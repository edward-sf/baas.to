package ingest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/queue"
)

// ErrSourcePaused indicates the source exists but is currently paused by an operator.
// Inbound HTTP handlers reply 503 Service Unavailable with Retry-After so providers retry safely.
var ErrSourcePaused = errors.New("webhook source is paused")

// JobInserter is the minimal transactional River enqueue interface satisfied by *river.Client[pgx.Tx].
type JobInserter interface {
	InsertTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error)
}

// Store persists a verified inbound webhook atomically inside a tenant-scoped transaction.
type Store interface {
	PersistWebhook(ctx context.Context, params PersistParams) (PersistResult, error)
}

// PersistParams captures verified webhook inputs for single-transaction storage.
type PersistParams struct {
	TenantContext     db.TenantContext
	SourceID          uuid.UUID
	ExternalEventID   string
	Provider          string
	ProviderEventType string
	ScrubbedHeaders   []byte
	RawBody           []byte
	PayloadSHA256     []byte
	ContentType       string
	RequestID         string
}

// PersistResult reports whether the event was newly accepted or deduplicated.
type PersistResult struct {
	Duplicate  bool
	RawEventID uuid.UUID
}

// PostgresStore executes atomic raw_event_dedup + raw_events + river.InsertTx inside db.WithTenantTx.
type PostgresStore struct {
	pool        *pgxpool.Pool
	riverClient JobInserter
	now         func() time.Time
}

// NewPostgresStore constructs a transactional Postgres + River webhook store.
func NewPostgresStore(pool *pgxpool.Pool, riverClient JobInserter) (*PostgresStore, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if riverClient == nil {
		return nil, errors.New("river client must not be nil")
	}
	return &PostgresStore{
		pool:        pool,
		riverClient: riverClient,
		now:         time.Now,
	}, nil
}

// PersistWebhook runs SET LOCAL RLS context -> raw_event_dedup -> raw_events -> riverClient.InsertTx
// inside one atomic pgx.Tx.
func (s *PostgresStore) PersistWebhook(ctx context.Context, params PersistParams) (PersistResult, error) {
	rawEventID, err := db.NewID()
	if err != nil {
		return PersistResult{}, err
	}
	createdAt := s.now().UTC()

	var result PersistResult
	if err := db.WithTenantTx(ctx, s.pool, params.TenantContext, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)

		_, dedupErr := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        params.TenantContext.TenantID,
			Environment:     string(params.TenantContext.Environment),
			SourceID:        params.SourceID,
			ExternalEventID: params.ExternalEventID,
			RawEventID:      rawEventID,
		})
		if dedupErr != nil {
			if errors.Is(dedupErr, pgx.ErrNoRows) {
				result = PersistResult{Duplicate: true}
				return nil
			}
			return fmt.Errorf("insert raw_event_dedup: %w", dedupErr)
		}

		if _, rawErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                rawEventID,
			CreatedAt:         createdAt,
			TenantID:          params.TenantContext.TenantID,
			Environment:       string(params.TenantContext.Environment),
			SourceID:          params.SourceID,
			ExternalEventID:   params.ExternalEventID,
			Provider:          params.Provider,
			ProviderEventType: params.ProviderEventType,
			Headers:           params.ScrubbedHeaders,
			Payload:           params.RawBody,
			PayloadSha256:     params.PayloadSHA256,
			ContentType:       params.ContentType,
			RequestID:         params.RequestID,
		}); rawErr != nil {
			return fmt.Errorf("insert raw_events: %w", rawErr)
		}

		if _, jobErr := s.riverClient.InsertTx(txCtx, tx, queue.NormalizeRawEventArgs{
			TenantID:          params.TenantContext.TenantID,
			Environment:       string(params.TenantContext.Environment),
			SourceID:          params.SourceID,
			RawEventID:        rawEventID,
			RawEventCreatedAt: createdAt,
			Provider:          params.Provider,
			RequestID:         params.RequestID,
		}, nil); jobErr != nil {
			return fmt.Errorf("enqueue normalize_raw_event job: %w", jobErr)
		}

		result = PersistResult{
			Duplicate:  false,
			RawEventID: rawEventID,
		}
		return nil
	}); err != nil {
		return PersistResult{}, err
	}

	return result, nil
}

// Result is returned by Service.Ingest for accepted (202) and duplicate (200) webhooks.
type Result struct {
	Duplicate       bool      `json:"-"`
	Status          string    `json:"status" enum:"accepted,duplicate" doc:"Ingestion outcome (accepted for new events, duplicate for idempotent replays)."`
	SourceID        uuid.UUID `json:"source_id" format:"uuid" doc:"Source UUID that received the webhook."`
	ExternalEventID string    `json:"external_event_id" doc:"Provider-supplied idempotency event identifier."`
	RawEventID      string    `json:"raw_event_id,omitempty" format:"uuid" doc:"Persisted UUIDv7 raw_events identifier (present on 202 Accepted)."`
}

// Service coordinates cached source lookup, constant-time signature verification,
// rate-limited refresh on rotation mismatch, and single-tx zero-drop persistence.
type Service struct {
	cache *SourceCache
	store Store
	now   func() time.Time
}

// NewService constructs an ingestion Service from a SourceCache and Store.
func NewService(cache *SourceCache, store Store, now func() time.Time) (*Service, error) {
	if cache == nil {
		return nil, errors.New("source cache must not be nil")
	}
	if store == nil {
		return nil, errors.New("ingest store must not be nil")
	}
	if now == nil {
		now = time.Now
	}
	return &Service{
		cache: cache,
		store: store,
		now:   now,
	}, nil
}

// NewPostgresService wires a complete Postgres + River + Keyring ingestion Service.
func NewPostgresService(
	pool *pgxpool.Pool,
	riverClient JobInserter,
	keyring *crypto.Keyring,
	cacheOpts SourceCacheOptions,
) (*Service, error) {
	store, err := NewPostgresStore(pool, riverClient)
	if err != nil {
		return nil, err
	}
	if cacheOpts.Now != nil {
		store.now = cacheOpts.Now
	}

	resolver := func(ctx context.Context, sourceID uuid.UUID) (db.SourceContext, error) {
		return db.ResolveSourceContext(ctx, pool, sourceID)
	}
	cache, err := NewSourceCache(resolver, keyring, cacheOpts)
	if err != nil {
		return nil, err
	}

	return NewService(cache, store, cacheOpts.Now)
}

// Ingest verifies and atomically persists a raw webhook delivery.
func (s *Service) Ingest(ctx context.Context, sourceID uuid.UUID, headers http.Header, rawBody []byte) (Result, error) {
	if sourceID == uuid.Nil {
		return Result{}, ErrSourceNotFound
	}
	if len(rawBody) == 0 {
		return Result{}, fmt.Errorf("%w: empty body", ErrInvalidPayload)
	}

	cached, fromCache, err := s.cache.Get(ctx, sourceID)
	if err != nil {
		return Result{}, err
	}
	if cached.Context.Status == "paused" {
		return Result{}, ErrSourcePaused
	}

	now := s.now()
	verifyErr := s.verifyAgainstSource(cached, headers, rawBody, now)
	if errors.Is(verifyErr, ErrInvalidSignature) && fromCache {
		refreshed, didRefresh, refreshErr := s.cache.RefreshIfAllowed(ctx, sourceID)
		if refreshErr != nil {
			if errors.Is(refreshErr, ErrSourceNotFound) {
				return Result{}, ErrSourceNotFound
			}
			if errors.Is(refreshErr, context.Canceled) || errors.Is(refreshErr, context.DeadlineExceeded) {
				return Result{}, refreshErr
			}
			logging.FromContext(ctx).Warn("source secret refresh failed on signature mismatch",
				slog.String("source_id", sourceID.String()),
				slog.String("error", refreshErr.Error()),
			)
			// Keep 401 behavior on transient DB/key failures to avoid secret oracles.
			return Result{}, ErrInvalidSignature
		}
		if didRefresh {
			cached = refreshed
			if cached.Context.Status == "paused" {
				return Result{}, ErrSourcePaused
			}
			verifyErr = s.verifyAgainstSource(cached, headers, rawBody, now)
		}
	}
	if verifyErr != nil {
		return Result{}, verifyErr
	}

	meta, err := ExtractEventMetadata(cached.Context.Provider, headers, rawBody, cached.Context.Config)
	if err != nil {
		return Result{}, err
	}

	scrubbedHeaders, err := ScrubHeaders(headers)
	if err != nil {
		return Result{}, err
	}

	digest := sha256.Sum256(rawBody)

	persisted, err := s.store.PersistWebhook(ctx, PersistParams{
		TenantContext:     cached.Context.TenantContext(),
		SourceID:          cached.Context.SourceID,
		ExternalEventID:   meta.ExternalEventID,
		Provider:          cached.Context.Provider,
		ProviderEventType: meta.ProviderEventType,
		ScrubbedHeaders:   scrubbedHeaders,
		RawBody:           rawBody,
		PayloadSHA256:     digest[:],
		ContentType:       SanitizeContentType(headers.Get("Content-Type")),
		RequestID:         logging.RequestIDFromContext(ctx),
	})
	if err != nil {
		return Result{}, err
	}

	if persisted.Duplicate {
		return Result{
			Duplicate:       true,
			Status:          "duplicate",
			SourceID:        cached.Context.SourceID,
			ExternalEventID: meta.ExternalEventID,
		}, nil
	}

	return Result{
		Duplicate:       false,
		Status:          "accepted",
		SourceID:        cached.Context.SourceID,
		ExternalEventID: meta.ExternalEventID,
		RawEventID:      persisted.RawEventID.String(),
	}, nil
}

func (s *Service) verifyAgainstSource(cached CachedSource, headers http.Header, rawBody []byte, now time.Time) error {
	window := time.Duration(cached.Context.ReplayWindowSeconds) * time.Second
	return VerifySignature(
		cached.Context.Provider,
		headers,
		rawBody,
		cached.PrimarySecret,
		cached.SecondarySecret,
		window,
		cached.Context.Config,
		now,
	)
}
