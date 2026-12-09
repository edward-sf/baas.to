// Package api wires the chi HTTP router, Huma OpenAPI 3.1 API, and system probes.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/edward-sf/baas.to/internal/config"
	"github.com/edward-sf/baas.to/internal/logging"
)

const (
	// APITitle is the OpenAPI 3.1 document title.
	APITitle = "baas.to API"
	// APIVersion is the stable OpenAPI specification version.
	APIVersion = "0.1.0"
)

// ReadinessChecker verifies whether backend dependencies (e.g., PostgreSQL)
// are ready to serve traffic.
type ReadinessChecker interface {
	Ready(ctx context.Context) error
}

// ReadinessCheckFunc adapts a function into a ReadinessChecker.
type ReadinessCheckFunc func(ctx context.Context) error

// Ready invokes f(ctx).
func (f ReadinessCheckFunc) Ready(ctx context.Context) error {
	return f(ctx)
}

// Options configures the HTTP API server.
type Options struct {
	Logger             *slog.Logger
	Readiness          ReadinessChecker
	Ingester           Ingester
	MaxIngestBodyBytes int64
}

// Server wraps the chi router and Huma OpenAPI 3.1 instance.
type Server struct {
	Router chi.Router
	Huma   huma.API
}

// HealthOutput is the response schema for GET /healthz.
type HealthOutput struct {
	Body struct {
		Status string `json:"status" example:"ok" doc:"Liveness status indicator"`
	}
}

// ReadyOutput is the response schema for GET /readyz.
type ReadyOutput struct {
	Body struct {
		Status string `json:"status" example:"ready" doc:"Readiness status indicator"`
	}
}

// New constructs the HTTP router and registers Huma OpenAPI 3.1 operations.
func New(opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(requestLoggerMiddleware(logger))
	r.Use(middleware.Recoverer)

	humaCfg := huma.DefaultConfig(APITitle, APIVersion)
	humaCfg.Info.Description = "Open-source financial webhook hub with zero-drop Postgres ingestion, canonical ledger recording, and SSRF-safe fan-out routing."

	humaAPI := humachi.New(r, humaCfg)

	s := &Server{
		Router: r,
		Huma:   humaAPI,
	}

	s.registerSystemRoutes(opts.Readiness)
	s.registerIngestRoute(opts.Ingester, opts.MaxIngestBodyBytes)

	return s
}

func (s *Server) registerSystemRoutes(readiness ReadinessChecker) {
	huma.Register(s.Huma, huma.Operation{
		OperationID: "get-healthz",
		Method:      http.MethodGet,
		Path:        "/healthz",
		Summary:     "Liveness probe",
		Description: "Reports whether the baas HTTP process is alive.",
		Tags:        []string{"system"},
	}, func(_ context.Context, _ *struct{}) (*HealthOutput, error) {
		out := &HealthOutput{}
		out.Body.Status = "ok"
		return out, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "get-readyz",
		Method:      http.MethodGet,
		Path:        "/readyz",
		Summary:     "Readiness probe",
		Description: "Verifies connectivity to required dependencies before accepting traffic.",
		Tags:        []string{"system"},
	}, func(ctx context.Context, _ *struct{}) (*ReadyOutput, error) {
		if readiness == nil {
			logging.FromContext(ctx).Warn("readiness check failed: dependencies not configured")
			return nil, huma.Error503ServiceUnavailable("service dependencies are not configured")
		}
		if err := readiness.Ready(ctx); err != nil {
			logging.FromContext(ctx).Warn("readiness check failed", slog.String("error", err.Error()))
			return nil, huma.Error503ServiceUnavailable("service dependencies are not ready")
		}

		out := &ReadyOutput{}
		out.Body.Status = "ready"
		return out, nil
	})
}

// OpenAPIJSON serializes the Huma OpenAPI 3.1 specification as deterministic,
// pretty-printed JSON with a trailing newline.
func (s *Server) OpenAPIJSON() ([]byte, error) {
	raw, err := json.MarshalIndent(s.Huma.OpenAPI(), "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal openapi spec: %w", err)
	}
	return append(raw, '\n'), nil
}

// NewHTTPServer builds an *http.Server with explicit timeouts from cfg.
func NewHTTPServer(addr string, handler http.Handler, cfg config.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}
}

func requestLoggerMiddleware(base *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			reqID := middleware.GetReqID(r.Context())
			reqLogger := base.With(slog.String("request_id", reqID))

			ctx := logging.WithRequestID(r.Context(), reqID)
			ctx = logging.WithLogger(ctx, reqLogger)

			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r.WithContext(ctx))

			status := ww.Status()
			if status == 0 {
				status = http.StatusOK
			}

			// Never log raw bodies, Authorization headers, or webhook signatures.
			reqLogger.Info("http request completed",
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", status),
				slog.Int("bytes", ww.BytesWritten()),
				slog.Duration("duration", time.Since(start)),
			)
		})
	}
}
