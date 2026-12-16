package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/logging"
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

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("GET /healthz body = %s, want status ok", rec.Body.String())
	}
	if gotID := rec.Header().Get(RequestIDHeader); gotID == "" {
		t.Fatal("GET /healthz missing echoed X-Request-Id header")
	}

	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil)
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

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil)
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

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz with nil readiness status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}

func TestHardenedRequestIDAndPanicRecovery(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	srv := New(Options{Logger: logger})
	srv.Router.Get("/test-panic", func(_ http.ResponseWriter, _ *http.Request) {
		panic("synthetic_secret_panic_value_must_not_log")
	})
	srv.Router.Get("/test-abort", func(_ http.ResponseWriter, _ *http.Request) {
		panic(http.ErrAbortHandler)
	})
	srv.Router.Get("/test-abort-wrapped", func(_ http.ResponseWriter, _ *http.Request) {
		panic(fmt.Errorf("synthetic_abort_secret_context: %w", http.ErrAbortHandler))
	})

	// 1. Valid client X-Request-Id is preserved and echoed.
	reqValid := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
	reqValid.Header.Set(RequestIDHeader, "trace-abc_123:node/1.0")
	recValid := httptest.NewRecorder()
	srv.Router.ServeHTTP(recValid, reqValid)
	if got := recValid.Header().Get(RequestIDHeader); got != "trace-abc_123:node/1.0" {
		t.Fatalf("echoed valid X-Request-Id = %q, want trace-abc_123:node/1.0", got)
	}

	// 2. Malicious / non-UTF-8 / oversized X-Request-Id is replaced with a fresh UUIDv7.
	for _, badID := range []string{"bad id with spaces", "bad\xffutf8", strings.Repeat("a", maxRequestIDLen+1), "bad;semicolon"} {
		reqBad := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
		reqBad.Header.Set(RequestIDHeader, badID)
		recBad := httptest.NewRecorder()
		srv.Router.ServeHTTP(recBad, reqBad)
		got := recBad.Header().Get(RequestIDHeader)
		parsed, parseErr := uuid.Parse(got)
		if parseErr != nil || parsed.Version() != 7 {
			t.Fatalf("invalid X-Request-Id %q was replaced with %q (err=%v), want UUIDv7", badID, got, parseErr)
		}
	}

	// 3. Handler panic returns 500 problem+json, logs structured JSON panic_type + panic_site, and redacts raw panic value.
	logBuf.Reset()
	reqPanic := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/test-panic", nil)
	reqPanic.Header.Set(RequestIDHeader, "req-panic-check")
	recPanic := httptest.NewRecorder()
	srv.Router.ServeHTTP(recPanic, reqPanic)

	if recPanic.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", recPanic.Code)
	}
	if recPanic.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("panic Content-Type = %q, want application/problem+json", recPanic.Header().Get("Content-Type"))
	}
	if recPanic.Header().Get(RequestIDHeader) != "req-panic-check" {
		t.Fatalf("panic echoed X-Request-Id = %q, want req-panic-check", recPanic.Header().Get(RequestIDHeader))
	}
	logged := logBuf.String()
	if strings.Contains(logged, "synthetic_secret_panic_value") {
		t.Fatalf("panic log leaked raw panic value: %s", logged)
	}
	if !strings.Contains(logged, `"msg":"http handler panicked"`) ||
		!strings.Contains(logged, `"request_id":"req-panic-check"`) ||
		!strings.Contains(logged, `"panic_type":"string"`) ||
		!strings.Contains(logged, `"panic_site":"`) ||
		!strings.Contains(logged, `api_test.go:`) {
		t.Fatalf("panic log missing structured JSON fields: %s", logged)
	}

	// 4. Both bare and wrapped http.ErrAbortHandler must re-panic as the bare sentinel
	// so net/http suppresses stderr logging and never leaks wrapper context.
	for _, target := range []string{"/test-abort", "/test-abort-wrapped"} {
		func(path string) {
			defer func() {
				r := recover()
				recErr, ok := r.(error)
				if !ok || !errors.Is(recErr, http.ErrAbortHandler) || recErr.Error() != http.ErrAbortHandler.Error() {
					t.Fatalf("%s recovered %v, want bare http.ErrAbortHandler sentinel", path, r)
				}
			}()
			reqAbort := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
			srv.Router.ServeHTTP(httptest.NewRecorder(), reqAbort)
		}(target)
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

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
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
		OpenAPI string `json:"openapi"`
		Paths   map[string]map[string]struct {
			Responses map[string]any `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(specBytes, &doc); err != nil {
		t.Fatalf("json.Unmarshal(spec) error = %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1.") {
		t.Fatalf("openapi version = %q, want 3.1.x", doc.OpenAPI)
	}
	if _, ok := doc.Paths["/healthz"]["get"]; !ok {
		t.Fatal("OpenAPI spec missing GET /healthz path")
	}
	readyOp, ok := doc.Paths["/readyz"]["get"]
	if !ok {
		t.Fatal("OpenAPI spec missing GET /readyz path")
	}
	if _, has503 := readyOp.Responses["503"]; !has503 {
		t.Fatal("OpenAPI GET /readyz missing explicit 503 response")
	}
}

func TestNewHTTPServerTimeouts(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	cfg := config.Defaults()
	httpSrv := NewHTTPServer(cfg.HTTPAddr, http.NotFoundHandler(), cfg, logger)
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
	if httpSrv.ErrorLog == nil {
		t.Fatal("httpSrv.ErrorLog = nil, want slog-backed logger")
	}
	httpSrv.ErrorLog.Print("synthetic http error")
	if !strings.Contains(logBuf.String(), `"level":"WARN"`) || !strings.Contains(logBuf.String(), `"msg":"synthetic http error"`) {
		t.Fatalf("httpSrv.ErrorLog did not emit structured JSON WARN log: %s", logBuf.String())
	}
}
