package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/edward-sf/baas.to/internal/config"
	"github.com/edward-sf/baas.to/internal/logging"
)

func TestHealthzAndReadyz(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	srv := New(Options{
		Logger: logger,
		Readiness: ReadinessCheckFunc(func(_ context.Context) error {
			return nil
		}),
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("GET /healthz body = %s, want status ok", rec.Body.String())
	}

	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /readyz status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), `"status":"ready"`) {
		t.Fatalf("GET /readyz body = %s, want status ready", rec.Body.String())
	}
}

func TestReadyzReturns503OnDependencyError(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	srv := New(Options{
		Logger: logger,
		Readiness: ReadinessCheckFunc(func(_ context.Context) error {
			return errors.New("postgres unreachable")
		}),
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}

func TestReadyzFailsClosedWhenNil(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	srv := New(Options{Logger: logger})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz with nil readiness status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}

func TestRequestLoggerDoesNotLeakAuthHeaders(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	srv := New(Options{Logger: logger})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
	req.Header.Set("Authorization", "Bearer synthetic_secret_token_do_not_log")
	req.Header.Set("Stripe-Signature", "t=12345,v1=synthetic_sig_do_not_log")
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)

	logged := logBuf.String()
	if strings.Contains(logged, "synthetic_secret_token_do_not_log") || strings.Contains(logged, "synthetic_sig_do_not_log") {
		t.Fatalf("request logs leaked sensitive headers: %s", logged)
	}
}

func TestOpenAPIJSON(t *testing.T) {
	t.Parallel()

	srv := New(Options{})
	specBytes, err := srv.OpenAPIJSON()
	if err != nil {
		t.Fatalf("OpenAPIJSON() error = %v", err)
	}

	var doc struct {
		OpenAPI string         `json:"openapi"`
		Info    map[string]any `json:"info"`
		Paths   map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(specBytes, &doc); err != nil {
		t.Fatalf("json.Unmarshal(spec) error = %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1.") {
		t.Fatalf("openapi version = %q, want 3.1.x", doc.OpenAPI)
	}
	if _, ok := doc.Paths["/healthz"]; !ok {
		t.Fatal("OpenAPI spec missing /healthz path")
	}
	if _, ok := doc.Paths["/readyz"]; !ok {
		t.Fatal("OpenAPI spec missing /readyz path")
	}
}

func TestNewHTTPServerTimeouts(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	httpSrv := NewHTTPServer(cfg.HTTPAddr, http.NotFoundHandler(), cfg)
	if httpSrv.ReadHeaderTimeout != cfg.ReadHeaderTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", httpSrv.ReadHeaderTimeout, cfg.ReadHeaderTimeout)
	}
	if httpSrv.ReadTimeout != cfg.ReadTimeout {
		t.Fatalf("ReadTimeout = %v, want %v", httpSrv.ReadTimeout, cfg.ReadTimeout)
	}
	if httpSrv.WriteTimeout != cfg.WriteTimeout {
		t.Fatalf("WriteTimeout = %v, want %v", httpSrv.WriteTimeout, cfg.WriteTimeout)
	}
	if httpSrv.IdleTimeout != cfg.IdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", httpSrv.IdleTimeout, cfg.IdleTimeout)
	}
}
