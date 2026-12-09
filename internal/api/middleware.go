package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/logging"
)

const (
	// RequestIDHeader is the canonical HTTP correlation header accepted and echoed on responses.
	RequestIDHeader = "X-Request-Id"
	maxRequestIDLen = 128
)

// isValidRequestID accepts only bounded, printable, injection-safe ASCII characters
// ([A-Za-z0-9._:/-]) so client-supplied IDs are safe in logs, HTTP headers, and Postgres TEXT.
func isValidRequestID(s string) bool {
	if s == "" || len(s) > maxRequestIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isSafePunct := c == '-' || c == '_' || c == '.' || c == ':' || c == '/'
		if !isAlphaNum && !isSafePunct {
			return false
		}
	}
	return true
}

func resolveRequestID(r *http.Request) string {
	candidate := strings.TrimSpace(r.Header.Get(RequestIDHeader))
	if isValidRequestID(candidate) {
		return candidate
	}
	if id, err := uuid.NewV7(); err == nil {
		return id.String()
	}
	return uuid.New().String()
}

// requestContextAndLoggingMiddleware enforces a hardened X-Request-Id on every
// request/response, attaches a scoped slog.Logger to context, recovers panics
// cleanly via structured JSON logging (without raw stderr stack dumps or secret leaks),
// and emits structured request completion logs.
func requestContextAndLoggingMiddleware(base *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			reqID := resolveRequestID(r)
			reqLogger := base.With(slog.String("request_id", reqID))

			w.Header().Set(RequestIDHeader, reqID)

			ctx := logging.WithRequestID(r.Context(), reqID)
			ctx = logging.WithLogger(ctx, reqLogger)

			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)

			defer func() {
				if rvr := recover(); rvr != nil {
					if err, ok := rvr.(error); ok && errors.Is(err, http.ErrAbortHandler) {
						panic(rvr)
					}
					// Log only panic type (not raw value) to avoid leaking secrets or PII.
					reqLogger.Error("http handler panicked",
						slog.String("method", r.Method),
						slog.String("path", r.URL.Path),
						slog.String("panic_type", fmt.Sprintf("%T", rvr)),
					)
					if ww.Status() == 0 {
						writeProblem(ww, reqLogger, http.StatusInternalServerError, "Internal Server Error", "internal server error")
					}
				}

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
			}()

			next.ServeHTTP(ww, r.WithContext(ctx))
		})
	}
}
