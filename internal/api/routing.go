package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/routing"
)

const maxRouteManagementBodyBytes int64 = 64 << 10 // 64 KiB

// CreateRouteRequestBody defines the JSON payload for POST /v1/routes.
type CreateRouteRequestBody struct {
	Name                              string            `json:"name" minLength:"1" maxLength:"128" doc:"Human-readable route name."`
	TargetURL                         string            `json:"target_url" format:"uri" maxLength:"2048" doc:"Downstream HTTP(S) destination URL (HTTPS required in live)."`
	Status                            string            `json:"status,omitempty" enum:"active,paused,disabled" default:"active" doc:"Initial operational status."`
	PayloadFormat                     string            `json:"payload_format,omitempty" enum:"canonical,raw,both" default:"canonical" doc:"Outbound payload format sent to target_url."`
	Filter                            routing.Filter    `json:"filter,omitempty" doc:"Declarative event filter predicate."`
	Headers                           map[string]string `json:"headers,omitempty" doc:"Optional static custom outbound HTTP headers (reserved/X-Bronze-* disallowed)."`
	SigningSecret                     string            `json:"signing_secret,omitempty" minLength:"16" maxLength:"256" doc:"Optional caller-supplied signing secret; omitted to auto-generate a 256-bit secret."`
	MaxAttempts                       *int32            `json:"max_attempts,omitempty" minimum:"1" maximum:"25" doc:"Maximum delivery attempts before DLQ escalation (default 8)."`
	TimeoutMs                         *int32            `json:"timeout_ms,omitempty" minimum:"500" maximum:"60000" doc:"Per-attempt outbound HTTP timeout in milliseconds (default 10000)."`
	BackoffInitialMs                  *int32            `json:"backoff_initial_ms,omitempty" minimum:"100" maximum:"300000" doc:"Initial exponential backoff delay in milliseconds (default 1000)."`
	BackoffMaxMs                      *int32            `json:"backoff_max_ms,omitempty" minimum:"100" maximum:"86400000" doc:"Maximum exponential backoff cap in milliseconds (default 3600000)."`
	RateLimitPerSec                   *int32            `json:"rate_limit_per_sec,omitempty" minimum:"0" maximum:"100000" doc:"Per-route delivery rate limit in req/sec (0 = unlimited)."`
	RateLimitBurst                    *int32            `json:"rate_limit_burst,omitempty" minimum:"0" maximum:"100000" doc:"Per-route burst size (defaults to rate_limit_per_sec when rate-limited)."`
	CircuitBreakerEnabled             *bool             `json:"circuit_breaker_enabled,omitempty" doc:"Enable per-route circuit breaker (default true)."`
	CircuitBreakerFailureThreshold    *int32            `json:"circuit_breaker_failure_threshold,omitempty" minimum:"1" maximum:"1000" doc:"Consecutive failures required to open circuit breaker (default 5)."`
	CircuitBreakerOpenSeconds         *int32            `json:"circuit_breaker_open_seconds,omitempty" minimum:"5" maximum:"86400" doc:"Cooldown duration in seconds before half-open probes (default 60)."`
	CircuitBreakerHalfOpenMaxRequests *int32            `json:"circuit_breaker_half_open_max_requests,omitempty" minimum:"1" maximum:"100" doc:"Max concurrent probe deliveries in half-open state (default 1)."`
}

// LogValue implements slog.LogValuer to redact SigningSecret from structured logs.
func (b CreateRouteRequestBody) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", b.Name),
		slog.String("target_url", b.TargetURL),
		slog.String("status", b.Status),
		slog.String("payload_format", b.PayloadFormat),
		slog.String("signing_secret", "[REDACTED]"),
	)
}

// String implements fmt.Stringer without exposing SigningSecret.
func (b CreateRouteRequestBody) String() string {
	return fmt.Sprintf("CreateRouteRequestBody{name=%q, target_url=%q, signing_secret=[REDACTED]}", b.Name, b.TargetURL)
}

// GoString implements fmt.GoStringer without exposing SigningSecret.
func (b CreateRouteRequestBody) GoString() string {
	return b.String()
}

// CreateRouteInput wraps the POST /v1/routes request body.
type CreateRouteInput struct {
	Body CreateRouteRequestBody
}

// CreateRouteOutput wraps the 201 Created response including the one-time signing secret.
type CreateRouteOutput struct {
	Body routing.CreatedRouteRecord
}

// ListRoutesInput defines query parameters for GET /v1/routes.
type ListRoutesInput struct {
	Status        string `query:"status" enum:"active,paused,disabled" doc:"Filter by route operational status."`
	PayloadFormat string `query:"payload_format" enum:"canonical,raw,both" doc:"Filter by outbound payload format."`
	Cursor        string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit         int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of routes to return (1..100)."`
}

// ListRoutesOutput is the response envelope for GET /v1/routes.
type ListRoutesOutput struct {
	Body routing.RoutePage
}

// GetRouteInput defines path parameters for GET /v1/routes/{id}.
type GetRouteInput struct {
	ID string `path:"id" format:"uuid" doc:"Route UUIDv7 identifier."`
}

// GetRouteOutput is the response envelope for GET /v1/routes/{id}.
type GetRouteOutput struct {
	Body routing.RouteRecord
}

// UpdateRouteRequestBody defines the partial JSON patch payload for PATCH /v1/routes/{id}.
type UpdateRouteRequestBody struct {
	Name                              *string            `json:"name,omitempty" minLength:"1" maxLength:"128" doc:"Updated human-readable route name."`
	TargetURL                         *string            `json:"target_url,omitempty" format:"uri" maxLength:"2048" doc:"Updated downstream HTTP(S) destination URL."`
	Status                            *string            `json:"status,omitempty" enum:"active,paused,disabled" doc:"Updated route status."`
	PayloadFormat                     *string            `json:"payload_format,omitempty" enum:"canonical,raw,both" doc:"Updated payload format."`
	Filter                            *routing.Filter    `json:"filter,omitempty" doc:"Replacement declarative event filter predicate."`
	Headers                           *map[string]string `json:"headers,omitempty" doc:"Replacement static custom outbound HTTP headers."`
	MaxAttempts                       *int32             `json:"max_attempts,omitempty" minimum:"1" maximum:"25" doc:"Updated maximum delivery attempts."`
	TimeoutMs                         *int32             `json:"timeout_ms,omitempty" minimum:"500" maximum:"60000" doc:"Updated per-attempt timeout in milliseconds."`
	BackoffInitialMs                  *int32             `json:"backoff_initial_ms,omitempty" minimum:"100" maximum:"300000" doc:"Updated initial backoff delay in milliseconds."`
	BackoffMaxMs                      *int32             `json:"backoff_max_ms,omitempty" minimum:"100" maximum:"86400000" doc:"Updated maximum backoff delay cap in milliseconds."`
	RateLimitPerSec                   *int32             `json:"rate_limit_per_sec,omitempty" minimum:"0" maximum:"100000" doc:"Updated rate limit in req/sec (0 = unlimited)."`
	RateLimitBurst                    *int32             `json:"rate_limit_burst,omitempty" minimum:"0" maximum:"100000" doc:"Updated burst size."`
	CircuitBreakerEnabled             *bool              `json:"circuit_breaker_enabled,omitempty" doc:"Enable or disable the per-route circuit breaker."`
	CircuitBreakerFailureThreshold    *int32             `json:"circuit_breaker_failure_threshold,omitempty" minimum:"1" maximum:"1000" doc:"Updated consecutive failure threshold."`
	CircuitBreakerOpenSeconds         *int32             `json:"circuit_breaker_open_seconds,omitempty" minimum:"5" maximum:"86400" doc:"Updated circuit-open cooldown in seconds."`
	CircuitBreakerHalfOpenMaxRequests *int32             `json:"circuit_breaker_half_open_max_requests,omitempty" minimum:"1" maximum:"100" doc:"Updated max half-open probe requests."`
}

// UpdateRouteInput combines path ID and partial patch body for PATCH /v1/routes/{id}.
type UpdateRouteInput struct {
	ID   string `path:"id" format:"uuid" doc:"Route UUIDv7 identifier."`
	Body UpdateRouteRequestBody
}

// UpdateRouteOutput is the response envelope for PATCH /v1/routes/{id}.
type UpdateRouteOutput struct {
	Body routing.RouteRecord
}

// DeleteRouteInput defines path parameters for DELETE /v1/routes/{id}.
type DeleteRouteInput struct {
	ID string `path:"id" format:"uuid" doc:"Route UUIDv7 identifier."`
}

// ListDeliveriesInput defines query parameters for GET /v1/deliveries.
type ListDeliveriesInput struct {
	RouteID          string `query:"route_id" format:"uuid" doc:"Filter by target route UUID."`
	CanonicalEventID string `query:"canonical_event_id" format:"uuid" doc:"Filter by canonical event UUID."`
	Status           string `query:"status" enum:"succeeded,failed,rate_limited,circuit_open" doc:"Filter by delivery attempt status."`
	From             string `query:"from" format:"date-time" doc:"Inclusive RFC3339 lower bound on created_at."`
	To               string `query:"to" format:"date-time" doc:"Inclusive RFC3339 upper bound on created_at."`
	Cursor           string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit            int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of delivery attempts to return (1..100)."`
}

// ListDeliveriesOutput is the response envelope for GET /v1/deliveries.
type ListDeliveriesOutput struct {
	Body routing.DeliveryAttemptPage
}

// GetDeliveryInput defines path parameters for GET /v1/deliveries/{id}.
type GetDeliveryInput struct {
	ID string `path:"id" format:"uuid" doc:"Delivery attempt UUIDv7 identifier."`
}

// GetDeliveryOutput is the response envelope for GET /v1/deliveries/{id}.
type GetDeliveryOutput struct {
	Body routing.DeliveryAttemptRecord
}

// ListDLQInput defines query parameters for GET /v1/dlq.
type ListDLQInput struct {
	RouteID          string `query:"route_id" format:"uuid" doc:"Filter by target route UUID."`
	CanonicalEventID string `query:"canonical_event_id" format:"uuid" doc:"Filter by canonical event UUID."`
	Status           string `query:"status" enum:"open,replayed,ignored" doc:"Filter by DLQ resolution status."`
	Reason           string `query:"reason" enum:"max_attempts_exhausted,non_retryable_4xx,circuit_open,ssrf_blocked,redirect_blocked,payload_error,worker_panic" doc:"Filter by DLQ escalation reason."`
	From             string `query:"from" format:"date-time" doc:"Inclusive RFC3339 lower bound on created_at."`
	To               string `query:"to" format:"date-time" doc:"Inclusive RFC3339 upper bound on created_at."`
	Cursor           string `query:"cursor" doc:"Opaque pagination cursor returned by a previous response."`
	Limit            int    `query:"limit" minimum:"1" maximum:"100" default:"50" doc:"Maximum number of dead-letter events to return (1..100)."`
}

// ListDLQOutput is the response envelope for GET /v1/dlq.
type ListDLQOutput struct {
	Body routing.DeadLetterEventPage
}

// GetDLQInput defines path parameters for GET /v1/dlq/{id}.
type GetDLQInput struct {
	ID string `path:"id" format:"uuid" doc:"Dead-letter event UUIDv7 identifier."`
}

// GetDLQOutput is the response envelope for GET /v1/dlq/{id}.
type GetDLQOutput struct {
	Body routing.DeadLetterEventRecord
}

func (s *Server) registerRoutingRoutes(store routing.Store) {
	bearerSecurity := []map[string][]string{
		{bearerSecuritySchemeName: {}},
	}

	huma.Register(s.Huma, huma.Operation{
		OperationID:   "create-route",
		Method:        http.MethodPost,
		Path:          "/v1/routes",
		Summary:       "Create a downstream webhook route",
		Description:   "Creates a tenant- and environment-scoped outbound webhook destination with encrypted signing secret, declarative filter rules, retry policy, rate limit, and circuit breaker settings. Requires `admin` scope.",
		Tags:          []string{"routes"},
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  maxRouteManagementBodyBytes,
		Security:      bearerSecurity,
		Errors:        []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *CreateRouteInput) (*CreateRouteOutput, error) {
		authed, ok := authenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("routing store is not configured")
		}

		created, err := store.CreateRoute(ctx, authed.TenantContext(), routing.CreateRouteParams{
			Name:                              input.Body.Name,
			TargetURL:                         input.Body.TargetURL,
			Status:                            routing.RouteStatus(input.Body.Status),
			PayloadFormat:                     routing.PayloadFormat(input.Body.PayloadFormat),
			Filter:                            input.Body.Filter,
			Headers:                           input.Body.Headers,
			SigningSecret:                     input.Body.SigningSecret,
			MaxAttempts:                       input.Body.MaxAttempts,
			TimeoutMs:                         input.Body.TimeoutMs,
			BackoffInitialMs:                  input.Body.BackoffInitialMs,
			BackoffMaxMs:                      input.Body.BackoffMaxMs,
			RateLimitPerSec:                   input.Body.RateLimitPerSec,
			RateLimitBurst:                    input.Body.RateLimitBurst,
			CircuitBreakerEnabled:             input.Body.CircuitBreakerEnabled,
			CircuitBreakerFailureThreshold:    input.Body.CircuitBreakerFailureThreshold,
			CircuitBreakerOpenSeconds:         input.Body.CircuitBreakerOpenSeconds,
			CircuitBreakerHalfOpenMaxRequests: input.Body.CircuitBreakerHalfOpenMaxRequests,
		})
		if err != nil {
			return nil, mapRoutingError(ctx, "create route", err)
		}
		return &CreateRouteOutput{Body: created}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "list-routes",
		Method:      http.MethodGet,
		Path:        "/v1/routes",
		Summary:     "List downstream webhook routes",
		Description: "Returns a cursor-paginated list of routes scoped to the authenticated tenant and environment. Never exposes signing secrets.",
		Tags:        []string{"routes"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *ListRoutesInput) (*ListRoutesOutput, error) {
		authed, ok := authenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("routing store is not configured")
		}

		filter, filterErr := buildRouteFilter(input)
		if filterErr != nil {
			return nil, filterErr
		}

		page, err := store.ListRoutes(ctx, authed.TenantContext(), filter)
		if err != nil {
			return nil, mapRoutingError(ctx, "list routes", err)
		}
		return &ListRoutesOutput{Body: page}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "get-route",
		Method:      http.MethodGet,
		Path:        "/v1/routes/{id}",
		Summary:     "Get a downstream webhook route by ID",
		Description: "Fetches a single route configuration scoped to the authenticated tenant and environment without exposing signing secrets.",
		Tags:        []string{"routes"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *GetRouteInput) (*GetRouteOutput, error) {
		authed, ok := authenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("routing store is not configured")
		}

		routeID, err := uuid.Parse(input.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("id must be a valid UUID")
		}

		rec, err := store.GetRoute(ctx, authed.TenantContext(), routeID)
		if err != nil {
			return nil, mapRoutingError(ctx, "get route", err)
		}
		return &GetRouteOutput{Body: rec}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID:  "update-route",
		Method:       http.MethodPatch,
		Path:         "/v1/routes/{id}",
		Summary:      "Update a downstream webhook route",
		Description:  "Applies partial updates to a route atomically under row lock. Requires `admin` scope.",
		Tags:         []string{"routes"},
		MaxBodyBytes: maxRouteManagementBodyBytes,
		Security:     bearerSecurity,
		Errors:       []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *UpdateRouteInput) (*UpdateRouteOutput, error) {
		authed, ok := authenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("routing store is not configured")
		}

		routeID, err := uuid.Parse(input.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("id must be a valid UUID")
		}

		params := routing.UpdateRouteParams{
			Name:                              input.Body.Name,
			TargetURL:                         input.Body.TargetURL,
			Filter:                            input.Body.Filter,
			Headers:                           input.Body.Headers,
			MaxAttempts:                       input.Body.MaxAttempts,
			TimeoutMs:                         input.Body.TimeoutMs,
			BackoffInitialMs:                  input.Body.BackoffInitialMs,
			BackoffMaxMs:                      input.Body.BackoffMaxMs,
			RateLimitPerSec:                   input.Body.RateLimitPerSec,
			RateLimitBurst:                    input.Body.RateLimitBurst,
			CircuitBreakerEnabled:             input.Body.CircuitBreakerEnabled,
			CircuitBreakerFailureThreshold:    input.Body.CircuitBreakerFailureThreshold,
			CircuitBreakerOpenSeconds:         input.Body.CircuitBreakerOpenSeconds,
			CircuitBreakerHalfOpenMaxRequests: input.Body.CircuitBreakerHalfOpenMaxRequests,
		}
		if input.Body.Status != nil {
			st := routing.RouteStatus(*input.Body.Status)
			params.Status = &st
		}
		if input.Body.PayloadFormat != nil {
			pf := routing.PayloadFormat(*input.Body.PayloadFormat)
			params.PayloadFormat = &pf
		}

		rec, err := store.UpdateRoute(ctx, authed.TenantContext(), routeID, params)
		if err != nil {
			return nil, mapRoutingError(ctx, "update route", err)
		}
		return &UpdateRouteOutput{Body: rec}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID:   "delete-route",
		Method:        http.MethodDelete,
		Path:          "/v1/routes/{id}",
		Summary:       "Delete an unused downstream webhook route",
		Description:   "Deletes a route that has no delivery_attempts or dead_letter_events history; returns 409 Conflict if referenced by audit history (disable via PATCH instead). Requires `admin` scope.",
		Tags:          []string{"routes"},
		DefaultStatus: http.StatusNoContent,
		Security:      bearerSecurity,
		Errors:        []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *DeleteRouteInput) (*struct{}, error) {
		authed, ok := authenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("routing store is not configured")
		}

		routeID, err := uuid.Parse(input.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("id must be a valid UUID")
		}

		if err := store.DeleteRoute(ctx, authed.TenantContext(), routeID); err != nil {
			return nil, mapRoutingError(ctx, "delete route", err)
		}
		return nil, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "list-deliveries",
		Method:      http.MethodGet,
		Path:        "/v1/deliveries",
		Summary:     "List outbound webhook delivery attempts",
		Description: "Returns a cursor-paginated audit log of immutable delivery attempts scoped to the authenticated tenant and environment.",
		Tags:        []string{"deliveries"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *ListDeliveriesInput) (*ListDeliveriesOutput, error) {
		authed, ok := authenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("routing store is not configured")
		}

		filter, filterErr := buildDeliveryFilter(input)
		if filterErr != nil {
			return nil, filterErr
		}

		page, err := store.ListDeliveryAttempts(ctx, authed.TenantContext(), filter)
		if err != nil {
			return nil, mapRoutingError(ctx, "list delivery attempts", err)
		}
		return &ListDeliveriesOutput{Body: page}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "get-delivery",
		Method:      http.MethodGet,
		Path:        "/v1/deliveries/{id}",
		Summary:     "Get a delivery attempt by ID",
		Description: "Fetches a single immutable delivery attempt trace scoped to the authenticated tenant and environment.",
		Tags:        []string{"deliveries"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *GetDeliveryInput) (*GetDeliveryOutput, error) {
		authed, ok := authenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("routing store is not configured")
		}

		attemptID, err := uuid.Parse(input.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("id must be a valid UUID")
		}

		rec, err := store.GetDeliveryAttempt(ctx, authed.TenantContext(), attemptID)
		if err != nil {
			return nil, mapRoutingError(ctx, "get delivery attempt", err)
		}
		return &GetDeliveryOutput{Body: rec}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "list-dlq",
		Method:      http.MethodGet,
		Path:        "/v1/dlq",
		Summary:     "List dead-letter queue events",
		Description: "Returns a cursor-paginated list of dead-letter events scoped to the authenticated tenant and environment with route, status, reason, and time-range filtering.",
		Tags:        []string{"dlq"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *ListDLQInput) (*ListDLQOutput, error) {
		authed, ok := authenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("routing store is not configured")
		}

		filter, filterErr := buildDLQFilter(input)
		if filterErr != nil {
			return nil, filterErr
		}

		page, err := store.ListDeadLetterEvents(ctx, authed.TenantContext(), filter)
		if err != nil {
			return nil, mapRoutingError(ctx, "list dead-letter events", err)
		}
		return &ListDLQOutput{Body: page}, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "get-dlq",
		Method:      http.MethodGet,
		Path:        "/v1/dlq/{id}",
		Summary:     "Get a dead-letter event by ID",
		Description: "Fetches a single dead-letter event record scoped to the authenticated tenant and environment.",
		Tags:        []string{"dlq"},
		Security:    bearerSecurity,
		Errors:      []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *GetDLQInput) (*GetDLQOutput, error) {
		authed, ok := authenticatedAPIKeyFromContext(ctx)
		if !ok {
			return nil, huma.Error401Unauthorized("missing authenticated api key context")
		}
		if store == nil {
			return nil, huma.Error503ServiceUnavailable("routing store is not configured")
		}

		dlqID, err := uuid.Parse(input.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("id must be a valid UUID")
		}

		rec, err := store.GetDeadLetterEvent(ctx, authed.TenantContext(), dlqID)
		if err != nil {
			return nil, mapRoutingError(ctx, "get dead-letter event", err)
		}
		return &GetDLQOutput{Body: rec}, nil
	})
}

func buildRouteFilter(input *ListRoutesInput) (routing.RouteFilter, error) {
	filter := routing.RouteFilter{
		Limit: input.Limit,
	}
	if input.Status != "" {
		if err := routing.RouteStatus(input.Status).Validate(); err != nil {
			return routing.RouteFilter{}, huma.Error400BadRequest("invalid route status filter")
		}
		st := input.Status
		filter.Status = &st
	}
	if input.PayloadFormat != "" {
		if err := routing.PayloadFormat(input.PayloadFormat).Validate(); err != nil {
			return routing.RouteFilter{}, huma.Error400BadRequest("invalid payload_format filter")
		}
		pf := input.PayloadFormat
		filter.PayloadFormat = &pf
	}
	if input.Cursor != "" {
		cur, err := ledger.DecodeCursor(input.Cursor)
		if err != nil {
			return routing.RouteFilter{}, huma.Error400BadRequest("invalid pagination cursor")
		}
		filter.Cursor = &cur
	}
	return filter, nil
}

func buildDeliveryFilter(input *ListDeliveriesInput) (routing.DeliveryFilter, error) {
	filter := routing.DeliveryFilter{
		Limit: input.Limit,
	}
	if input.RouteID != "" {
		id, err := uuid.Parse(input.RouteID)
		if err != nil {
			return routing.DeliveryFilter{}, huma.Error400BadRequest("route_id must be a valid UUID")
		}
		filter.RouteID = &id
	}
	if input.CanonicalEventID != "" {
		id, err := uuid.Parse(input.CanonicalEventID)
		if err != nil {
			return routing.DeliveryFilter{}, huma.Error400BadRequest("canonical_event_id must be a valid UUID")
		}
		filter.CanonicalEventID = &id
	}
	if input.Status != "" {
		if err := routing.DeliveryStatus(input.Status).Validate(); err != nil {
			return routing.DeliveryFilter{}, huma.Error400BadRequest("invalid delivery status filter")
		}
		st := input.Status
		filter.Status = &st
	}
	fromTime, toTime, err := parseDateRange(input.From, input.To)
	if err != nil {
		return routing.DeliveryFilter{}, err
	}
	filter.From = fromTime
	filter.To = toTime

	if input.Cursor != "" {
		cur, cErr := ledger.DecodeCursor(input.Cursor)
		if cErr != nil {
			return routing.DeliveryFilter{}, huma.Error400BadRequest("invalid pagination cursor")
		}
		filter.Cursor = &cur
	}
	return filter, nil
}

func buildDLQFilter(input *ListDLQInput) (routing.DLQFilter, error) {
	filter := routing.DLQFilter{
		Limit: input.Limit,
	}
	if input.RouteID != "" {
		id, err := uuid.Parse(input.RouteID)
		if err != nil {
			return routing.DLQFilter{}, huma.Error400BadRequest("route_id must be a valid UUID")
		}
		filter.RouteID = &id
	}
	if input.CanonicalEventID != "" {
		id, err := uuid.Parse(input.CanonicalEventID)
		if err != nil {
			return routing.DLQFilter{}, huma.Error400BadRequest("canonical_event_id must be a valid UUID")
		}
		filter.CanonicalEventID = &id
	}
	if input.Status != "" {
		if err := routing.DLQStatus(input.Status).Validate(); err != nil {
			return routing.DLQFilter{}, huma.Error400BadRequest("invalid dlq status filter")
		}
		st := input.Status
		filter.Status = &st
	}
	if input.Reason != "" {
		if err := routing.DLQReason(input.Reason).Validate(); err != nil {
			return routing.DLQFilter{}, huma.Error400BadRequest("invalid dlq reason filter")
		}
		rs := input.Reason
		filter.Reason = &rs
	}
	fromTime, toTime, err := parseDateRange(input.From, input.To)
	if err != nil {
		return routing.DLQFilter{}, err
	}
	filter.From = fromTime
	filter.To = toTime

	if input.Cursor != "" {
		cur, cErr := ledger.DecodeCursor(input.Cursor)
		if cErr != nil {
			return routing.DLQFilter{}, huma.Error400BadRequest("invalid pagination cursor")
		}
		filter.Cursor = &cur
	}
	return filter, nil
}

func mapRoutingError(ctx context.Context, op string, err error) error {
	switch {
	case errors.Is(err, routing.ErrInvalidInput):
		return huma.Error400BadRequest(err.Error())
	case errors.Is(err, routing.ErrNotFound):
		return huma.Error404NotFound("requested routing resource not found")
	case errors.Is(err, routing.ErrRouteInUse):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, routing.ErrEncryptionNotConfigured):
		return huma.Error503ServiceUnavailable("route encryption key is not configured")
	default:
		logging.FromContext(ctx).ErrorContext(ctx, op+" failed", slog.String("error", err.Error()))
		return huma.Error500InternalServerError("failed to " + op)
	}
}
