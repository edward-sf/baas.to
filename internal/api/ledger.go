package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/domain"
	"github.com/edward-sf/baas.to/internal/ledger"
	"github.com/edward-sf/baas.to/internal/logging"
)

const bearerSecuritySchemeName = "bearerAuth"

// ListEventsInput defines query parameters for GET /v1/events.
type ListEventsInput struct {
	Authorization    string `header:"Authorization" hidden:"true"`
	Provider         string `query:"provider" doc:"Filter by webhook provider slug (e.g. stripe, custom_hmac)."`
	EventType        string `query:"event_type" doc:"Filter by canonical event type (e.g. payment.succeeded)."`
	ExternalObjectID string `query:"external_object_id" doc:"Filter by correlated provider object identifier."`
	From             string `query:"from" format:"date-time" doc:"Inclusive RFC3339 lower bound on occurred_at."`
	To               string `query:"to" format:"date-time" doc:"Inclusive RFC3339 upper bound on occurred_at."`
	Cursor           string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit            int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of events to return (1..100)."`
}

// ListEventsOutput is the response envelope for GET /v1/events.
type ListEventsOutput struct {
	Body ledger.EventPage
}

// GetEventInput defines path parameters for GET /v1/events/{id}.
type GetEventInput struct {
	Authorization string `header:"Authorization" hidden:"true"`
	ID            string `path:"id" format:"uuid" doc:"Canonical event UUIDv7 identifier."`
}

// GetEventOutput is the response envelope for GET /v1/events/{id}.
type GetEventOutput struct {
	Body ledger.CanonicalEventRecord
}

// ListTransactionsInput defines query parameters for GET /v1/transactions.
type ListTransactionsInput struct {
	Authorization    string `header:"Authorization" hidden:"true"`
	Provider         string `query:"provider" doc:"Filter by webhook provider slug (e.g. stripe, custom_hmac)."`
	Status           string `query:"status" enum:"pending,authorized,captured,settled,failed,canceled,reversed" doc:"Filter by projected transaction status."`
	Currency         string `query:"currency" minLength:"3" maxLength:"3" doc:"Filter by ISO-4217 3-letter currency code (e.g. USD, EUR, JPY)."`
	ExternalObjectID string `query:"external_object_id" doc:"Filter by provider object identifier."`
	From             string `query:"from" format:"date-time" doc:"Inclusive RFC3339 lower bound on last_occurred_at."`
	To               string `query:"to" format:"date-time" doc:"Inclusive RFC3339 upper bound on last_occurred_at."`
	Cursor           string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit            int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of transactions to return (1..100)."`
}

// ListTransactionsOutput is the response envelope for GET /v1/transactions.
type ListTransactionsOutput struct {
	Body ledger.TransactionPage
}

// GetTransactionInput defines path parameters for GET /v1/transactions/{id}.
type GetTransactionInput struct {
	Authorization string `header:"Authorization" hidden:"true"`
	ID            string `path:"id" format:"uuid" doc:"Transaction UUIDv7 identifier."`
}

// GetTransactionOutput is the response envelope for GET /v1/transactions/{id}.
type GetTransactionOutput struct {
	Body ledger.TransactionRecord
}

// ListTransactionEntriesInput defines path and pagination parameters for GET /v1/transactions/{id}/entries.
type ListTransactionEntriesInput struct {
	Authorization string `header:"Authorization" hidden:"true"`
	ID            string `path:"id" format:"uuid" doc:"Transaction UUIDv7 identifier."`
	Cursor        string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit         int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of ledger entries to return (1..100)."`
}

// ListTransactionEntriesOutput is the response envelope for GET /v1/transactions/{id}/entries.
type ListTransactionEntriesOutput struct {
	Body ledger.EntryPage
}

func (s *Server) registerLedgerRoutes(auth KeyAuthenticator, store ledger.QueryStore) {
	spec := s.Huma.OpenAPI()
	if spec.Components == nil {
		spec.Components = &huma.Components{}
	}
	if spec.Components.SecuritySchemes == nil {
		spec.Components.SecuritySchemes = make(map[string]*huma.SecurityScheme)
	}
	spec.Components.SecuritySchemes[bearerSecuritySchemeName] = &huma.SecurityScheme{
		Type:         "http",
		Scheme:       "bearer",
		BearerFormat: "opaque",
		Description:  "Tenant- and environment-scoped API key (baas_live_... or baas_test_...) with `read` or `admin` scope.",
	}

	bearerSecurity := []map[string][]string{
		{bearerSecuritySchemeName: {}},
	}

	huma.Register(s.Huma, huma.Operation{
		OperationID: "list-events",
		Method:      http.MethodGet,
		Path:        "/v1/events",
		Summary:     "List canonical financial events",
		Description: "Returns a cursor-paginated list of immutable normalized canonical events scoped to the authenticated tenant and environment.",
		Tags:        []string{"events"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *ListEventsInput) (*ListEventsOutput, error) {
		authed, authErr := authenticateReadScope(ctx, auth, input.Authorization)
		if authErr != nil {
			return nil, authErr
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("ledger query store is not configured")
		}

		filter, filterErr := buildEventFilter(input)
		if filterErr != nil {
			return nil, filterErr
		}

		page, err := store.ListCanonicalEvents(ctx, authed.TenantContext(), filter)
		if err != nil {
			logging.FromContext(ctx).ErrorContext(ctx, "list canonical events failed", slog.String("error", err.Error()))
			return nil, huma.Error500InternalServerError("failed to list canonical events")
		}
		return &ListEventsOutput{Body: page}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "get-event",
		Method:      http.MethodGet,
		Path:        "/v1/events/{id}",
		Summary:     "Get a canonical event by ID",
		Description: "Fetches a single immutable normalized canonical event scoped to the authenticated tenant and environment.",
		Tags:        []string{"events"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *GetEventInput) (*GetEventOutput, error) {
		authed, authErr := authenticateReadScope(ctx, auth, input.Authorization)
		if authErr != nil {
			return nil, authErr
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("ledger query store is not configured")
		}

		eventID, err := uuid.Parse(input.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("id must be a valid UUID")
		}

		rec, err := store.GetCanonicalEvent(ctx, authed.TenantContext(), eventID)
		if err != nil {
			if errors.Is(err, ledger.ErrNotFound) {
				return nil, huma.Error404NotFound("canonical event not found")
			}
			logging.FromContext(ctx).ErrorContext(ctx, "get canonical event failed", slog.String("error", err.Error()))
			return nil, huma.Error500InternalServerError("failed to load canonical event")
		}
		return &GetEventOutput{Body: rec}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "list-transactions",
		Method:      http.MethodGet,
		Path:        "/v1/transactions",
		Summary:     "List projected financial transactions",
		Description: "Returns a cursor-paginated list of materialized transaction state projections with exact int64 minor-unit totals.",
		Tags:        []string{"transactions"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *ListTransactionsInput) (*ListTransactionsOutput, error) {
		authed, authErr := authenticateReadScope(ctx, auth, input.Authorization)
		if authErr != nil {
			return nil, authErr
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("ledger query store is not configured")
		}

		filter, filterErr := buildTransactionFilter(input)
		if filterErr != nil {
			return nil, filterErr
		}

		page, err := store.ListTransactions(ctx, authed.TenantContext(), filter)
		if err != nil {
			logging.FromContext(ctx).ErrorContext(ctx, "list transactions failed", slog.String("error", err.Error()))
			return nil, huma.Error500InternalServerError("failed to list transactions")
		}
		return &ListTransactionsOutput{Body: page}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "get-transaction",
		Method:      http.MethodGet,
		Path:        "/v1/transactions/{id}",
		Summary:     "Get a projected transaction by ID",
		Description: "Fetches the current monotonic state projection of a single transaction scoped to the authenticated tenant and environment.",
		Tags:        []string{"transactions"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *GetTransactionInput) (*GetTransactionOutput, error) {
		authed, authErr := authenticateReadScope(ctx, auth, input.Authorization)
		if authErr != nil {
			return nil, authErr
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("ledger query store is not configured")
		}

		txID, err := uuid.Parse(input.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("id must be a valid UUID")
		}

		rec, err := store.GetTransaction(ctx, authed.TenantContext(), txID)
		if err != nil {
			if errors.Is(err, ledger.ErrNotFound) {
				return nil, huma.Error404NotFound("transaction not found")
			}
			logging.FromContext(ctx).ErrorContext(ctx, "get transaction failed", slog.String("error", err.Error()))
			return nil, huma.Error500InternalServerError("failed to load transaction")
		}
		return &GetTransactionOutput{Body: rec}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "list-transaction-entries",
		Method:      http.MethodGet,
		Path:        "/v1/transactions/{id}/entries",
		Summary:     "List immutable ledger entries for a transaction",
		Description: "Returns a cursor-paginated audit trail of append-only ledger entries belonging to a projected transaction.",
		Tags:        []string{"transactions"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *ListTransactionEntriesInput) (*ListTransactionEntriesOutput, error) {
		authed, authErr := authenticateReadScope(ctx, auth, input.Authorization)
		if authErr != nil {
			return nil, authErr
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("ledger query store is not configured")
		}

		txID, err := uuid.Parse(input.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("id must be a valid UUID")
		}

		var cur *ledger.Cursor
		if input.Cursor != "" {
			decoded, cErr := ledger.DecodeCursor(input.Cursor)
			if cErr != nil {
				return nil, huma.Error400BadRequest("invalid pagination cursor")
			}
			cur = &decoded
		}

		page, err := store.ListTransactionEntries(ctx, authed.TenantContext(), txID, ledger.PageParams{
			Cursor: cur,
			Limit:  input.Limit,
		})
		if err != nil {
			if errors.Is(err, ledger.ErrNotFound) {
				return nil, huma.Error404NotFound("transaction not found")
			}
			logging.FromContext(ctx).ErrorContext(ctx, "list transaction ledger entries failed", slog.String("error", err.Error()))
			return nil, huma.Error500InternalServerError("failed to list transaction entries")
		}
		return &ListTransactionEntriesOutput{Body: page}, nil
	})
}

func buildEventFilter(input *ListEventsInput) (ledger.EventFilter, error) {
	filter := ledger.EventFilter{
		Limit: input.Limit,
	}

	if input.Provider != "" {
		if err := domain.ValidateProviderSlug(input.Provider); err != nil {
			return ledger.EventFilter{}, huma.Error400BadRequest("invalid provider filter")
		}
		p := input.Provider
		filter.Provider = &p
	}
	if input.EventType != "" {
		if err := domain.EventType(input.EventType).Validate(); err != nil {
			return ledger.EventFilter{}, huma.Error400BadRequest("invalid event_type filter")
		}
		et := input.EventType
		filter.EventType = &et
	}
	if input.ExternalObjectID != "" {
		if err := validateQueryFilterText(input.ExternalObjectID); err != nil {
			return ledger.EventFilter{}, huma.Error400BadRequest("invalid external_object_id filter")
		}
		obj := input.ExternalObjectID
		filter.ExternalObjectID = &obj
	}

	fromTime, toTime, err := parseDateRange(input.From, input.To)
	if err != nil {
		return ledger.EventFilter{}, err
	}
	filter.From = fromTime
	filter.To = toTime

	if input.Cursor != "" {
		cur, cErr := ledger.DecodeCursor(input.Cursor)
		if cErr != nil {
			return ledger.EventFilter{}, huma.Error400BadRequest("invalid pagination cursor")
		}
		filter.Cursor = &cur
	}

	return filter, nil
}

func buildTransactionFilter(input *ListTransactionsInput) (ledger.TransactionFilter, error) {
	filter := ledger.TransactionFilter{
		Limit: input.Limit,
	}

	if input.Provider != "" {
		if err := domain.ValidateProviderSlug(input.Provider); err != nil {
			return ledger.TransactionFilter{}, huma.Error400BadRequest("invalid provider filter")
		}
		p := input.Provider
		filter.Provider = &p
	}
	if input.Status != "" {
		if err := domain.TransactionStatus(input.Status).Validate(); err != nil {
			return ledger.TransactionFilter{}, huma.Error400BadRequest("invalid status filter")
		}
		st := input.Status
		filter.Status = &st
	}
	if input.Currency != "" {
		cur, err := domain.ParseCurrency(input.Currency)
		if err != nil {
			return ledger.TransactionFilter{}, huma.Error400BadRequest("invalid ISO-4217 currency filter")
		}
		cs := string(cur)
		filter.Currency = &cs
	}
	if input.ExternalObjectID != "" {
		if err := validateQueryFilterText(input.ExternalObjectID); err != nil {
			return ledger.TransactionFilter{}, huma.Error400BadRequest("invalid external_object_id filter")
		}
		obj := input.ExternalObjectID
		filter.ExternalObjectID = &obj
	}

	fromTime, toTime, err := parseDateRange(input.From, input.To)
	if err != nil {
		return ledger.TransactionFilter{}, err
	}
	filter.From = fromTime
	filter.To = toTime

	if input.Cursor != "" {
		cur, cErr := ledger.DecodeCursor(input.Cursor)
		if cErr != nil {
			return ledger.TransactionFilter{}, huma.Error400BadRequest("invalid pagination cursor")
		}
		filter.Cursor = &cur
	}

	return filter, nil
}

func parseDateRange(rawFrom, rawTo string) (fromPtr, toPtr *time.Time, err error) {
	if rawFrom != "" {
		parsed, pErr := time.Parse(time.RFC3339Nano, rawFrom)
		if pErr != nil {
			return nil, nil, huma.Error400BadRequest("from must be a valid RFC3339 timestamp")
		}
		utc := parsed.UTC()
		fromPtr = &utc
	}
	if rawTo != "" {
		parsed, pErr := time.Parse(time.RFC3339Nano, rawTo)
		if pErr != nil {
			return nil, nil, huma.Error400BadRequest("to must be a valid RFC3339 timestamp")
		}
		utc := parsed.UTC()
		toPtr = &utc
	}
	if fromPtr != nil && toPtr != nil && fromPtr.After(*toPtr) {
		return nil, nil, huma.Error400BadRequest("from timestamp must not be after to timestamp")
	}
	return fromPtr, toPtr, nil
}

func validateQueryFilterText(val string) error {
	if strings.TrimSpace(val) != val || len(val) > domain.MaxExternalIDLength || !utf8.ValidString(val) {
		return errors.New("invalid filter value")
	}
	for i := range len(val) {
		if val[i] < 0x20 || val[i] == 0x7f {
			return errors.New("control character disallowed")
		}
	}
	return nil
}
