package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestNewJSONLogger(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger, err := New(&buf, "debug", "json")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	logger.Debug("hello", slog.String("component", "test"))

	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("json.Unmarshal() error = %v (output=%q)", err, buf.String())
	}
	if record["msg"] != "hello" || record["component"] != "test" {
		t.Fatalf("unexpected log record: %#v", record)
	}
}

func TestNewTextLogger(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger, err := New(&buf, "warn", "text")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	logger.Info("filtered")
	if buf.Len() != 0 {
		t.Fatalf("expected info log to be filtered at warn level, got %q", buf.String())
	}

	logger.Warn("visible")
	if !strings.Contains(buf.String(), "visible") {
		t.Fatalf("expected warn log output, got %q", buf.String())
	}
}

func TestNewInvalidOptions(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	if _, err := New(&buf, "invalid", "json"); err == nil {
		t.Fatal("expected error for invalid log level")
	}
	if _, err := New(&buf, "info", "yaml"); err == nil {
		t.Fatal("expected error for invalid log format")
	}
}

func TestContextHelpers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if got := RequestIDFromContext(ctx); got != "" {
		t.Fatalf("RequestIDFromContext(empty) = %q, want empty", got)
	}

	var buf bytes.Buffer
	logger, err := New(&buf, "info", "json")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx = WithLogger(ctx, logger)
	ctx = WithRequestID(ctx, "req-123")

	if got := FromContext(ctx); got != logger {
		t.Fatal("FromContext did not return attached logger")
	}
	if got := RequestIDFromContext(ctx); got != "req-123" {
		t.Fatalf("RequestIDFromContext() = %q, want %q", got, "req-123")
	}
}
