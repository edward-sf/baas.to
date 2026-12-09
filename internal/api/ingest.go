package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/ingest"
	"github.com/edward-sf/baas.to/internal/logging"
)

const (
	defaultMaxIngestBodyBytes int64 = 1 << 20 // 1 MiB
	pausedRetryAfterSeconds         = "60"
)

// Ingester verifies and atomically persists a raw inbound webhook payload.
type Ingester interface {
	Ingest(ctx context.Context, sourceID uuid.UUID, headers http.Header, rawBody []byte) (ingest.Result, error)
}

func (s *Server) registerIngestRoute(ingester Ingester, maxBodyBytes int64) {
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultMaxIngestBodyBytes
	}

	// Mount directly on plain chi (outside Huma's JSON binder) so HMAC verification
	// inspects exact wire bytes and oversized bodies fail with 413 via MaxBytesReader.
	s.Router.Post("/v1/ingest/{source_id}", handleIngest(ingester, maxBodyBytes))

	// Register the operation explicitly on Huma's OpenAPI 3.1 document.
	s.registerIngestOpenAPI()
}

func handleIngest(ingester Ingester, maxBodyBytes int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		logger := logging.FromContext(ctx)

		if ingester == nil {
			writeProblem(w, logger, http.StatusServiceUnavailable, "Service Unavailable", "webhook ingestion is not configured")
			return
		}

		rawSourceID := chi.URLParam(r, "source_id")
		sourceID, err := uuid.Parse(rawSourceID)
		if err != nil {
			writeProblem(w, logger, http.StatusBadRequest, "Bad Request", "source_id must be a valid UUID")
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeProblem(w, logger, http.StatusRequestEntityTooLarge, "Payload Too Large", "webhook payload exceeds maximum allowed size")
				return
			}
			writeProblem(w, logger, http.StatusBadRequest, "Bad Request", "failed to read request body")
			return
		}

		result, err := ingester.Ingest(ctx, sourceID, r.Header, rawBody)
		if err != nil {
			writeIngestError(w, logger, err)
			return
		}

		status := http.StatusAccepted
		if result.Duplicate {
			status = http.StatusOK
		}
		writeJSON(w, logger, status, result)
	}
}

func writeIngestError(w http.ResponseWriter, logger *slog.Logger, err error) {
	switch {
	case errors.Is(err, ingest.ErrSourceNotFound):
		writeProblem(w, logger, http.StatusNotFound, "Not Found", "webhook source not found")
	case errors.Is(err, ingest.ErrSourcePaused):
		w.Header().Set("Retry-After", pausedRetryAfterSeconds)
		writeProblem(w, logger, http.StatusServiceUnavailable, "Service Unavailable", "webhook source is temporarily paused")
	case errors.Is(err, ingest.ErrTimestampExpired):
		writeProblem(w, logger, http.StatusUnauthorized, "Unauthorized", "webhook timestamp is outside replay tolerance")
	case errors.Is(err, ingest.ErrInvalidSignature):
		writeProblem(w, logger, http.StatusUnauthorized, "Unauthorized", "webhook signature verification failed")
	case errors.Is(err, ingest.ErrInvalidPayload):
		writeProblem(w, logger, http.StatusBadRequest, "Bad Request", "webhook payload is malformed or missing event id")
	case errors.Is(err, ingest.ErrUnsupportedProvider):
		writeProblem(w, logger, http.StatusUnprocessableEntity, "Unprocessable Entity", "source provider is not supported")
	default:
		logger.Error("webhook ingestion failed", slog.String("error", err.Error()))
		writeProblem(w, logger, http.StatusInternalServerError, "Internal Server Error", "failed to ingest webhook")
	}
}

func writeJSON(w http.ResponseWriter, logger *slog.Logger, status int, payload any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, writeErr := w.Write(encoded); writeErr != nil {
		logger.Warn("failed to write ingest response", slog.String("error", writeErr.Error()))
	}
}

func writeProblem(w http.ResponseWriter, logger *slog.Logger, status int, title, detail string) {
	encoded, err := json.Marshal(struct {
		Title  string `json:"title"`
		Status int    `json:"status"`
		Detail string `json:"detail"`
	}{
		Title:  title,
		Status: status,
		Detail: detail,
	})
	if err != nil {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	if _, writeErr := w.Write(encoded); writeErr != nil {
		logger.Warn("failed to write problem response", slog.String("error", writeErr.Error()))
	}
}

func (s *Server) registerIngestOpenAPI() {
	oa := s.Huma.OpenAPI()

	ingestResultSchema := &huma.Schema{
		Type: huma.TypeObject,
		Properties: map[string]*huma.Schema{
			"status": {
				Type:        huma.TypeString,
				Enum:        []any{"accepted", "duplicate"},
				Description: "Ingestion outcome (accepted for new events, duplicate for idempotent replays).",
			},
			"source_id": {
				Type:        huma.TypeString,
				Format:      "uuid",
				Description: "Source UUID that received the webhook.",
			},
			"external_event_id": {
				Type:        huma.TypeString,
				Description: "Provider-supplied idempotency event identifier.",
			},
			"raw_event_id": {
				Type:        huma.TypeString,
				Format:      "uuid",
				Description: "Persisted UUIDv7 raw_events identifier (present on 202 Accepted).",
			},
		},
		Required:             []string{"status", "source_id", "external_event_id"},
		AdditionalProperties: false,
	}

	errorRef := &huma.Schema{Ref: "#/components/schemas/ErrorModel"}
	problemResp := func(desc string) *huma.Response {
		return &huma.Response{
			Description: desc,
			Content: map[string]*huma.MediaType{
				"application/problem+json": {Schema: errorRef},
			},
		}
	}

	oa.AddOperation(&huma.Operation{
		OperationID: "ingest-webhook",
		Method:      http.MethodPost,
		Path:        "/v1/ingest/{source_id}",
		Summary:     "Ingest provider webhook",
		Description: "Verifies exact raw wire bytes with constant-time HMAC signature and replay-window validation, then atomically persists raw_event_dedup, append-only raw_events, and a River normalization job in a single Postgres transaction.",
		Tags:        []string{"ingestion"},
		Parameters: []*huma.Param{
			{
				Name:        "source_id",
				In:          "path",
				Required:    true,
				Description: "Webhook source UUID.",
				Schema:      &huma.Schema{Type: huma.TypeString, Format: "uuid"},
			},
			{
				Name:        "Stripe-Signature",
				In:          "header",
				Required:    false,
				Description: "Stripe webhook signature header (t=<unix>,v1=<hex>) for stripe sources.",
				Schema:      &huma.Schema{Type: huma.TypeString},
			},
			{
				Name:        "X-Webhook-Signature",
				In:          "header",
				Required:    false,
				Description: "HMAC-SHA256 hex signature (optionally prefixed with sha256=) for custom_hmac sources.",
				Schema:      &huma.Schema{Type: huma.TypeString},
			},
			{
				Name:        "X-Webhook-Timestamp",
				In:          "header",
				Required:    false,
				Description: "Unix seconds or RFC3339 timestamp for custom_hmac replay-window validation.",
				Schema:      &huma.Schema{Type: huma.TypeString},
			},
		},
		RequestBody: &huma.RequestBody{
			Required:    true,
			Description: "Raw signed JSON webhook payload verified over exact wire bytes.",
			Content: map[string]*huma.MediaType{
				"application/json": {
					Schema: &huma.Schema{Type: huma.TypeObject},
				},
			},
		},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "Duplicate webhook acknowledged idempotently without re-enqueuing.",
				Content: map[string]*huma.MediaType{
					"application/json": {Schema: ingestResultSchema},
				},
			},
			"202": {
				Description: "Webhook verified and durably queued in a single transaction.",
				Content: map[string]*huma.MediaType{
					"application/json": {Schema: ingestResultSchema},
				},
			},
			"400": problemResp("Malformed source_id, invalid JSON body, or missing/oversized external event ID."),
			"401": problemResp("Missing, invalid, or expired webhook signature/timestamp."),
			"404": problemResp("Webhook source not found, disabled, or tenant suspended."),
			"413": problemResp("Webhook payload exceeds maximum allowed size."),
			"503": problemResp("Webhook source is temporarily paused (Retry-After set) or ingestion service unavailable."),
		},
	})
}
