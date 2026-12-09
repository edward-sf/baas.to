package ui

import "testing"

func TestIsReservedPath(t *testing.T) {
	t.Parallel()

	reserved := []string{
		"/v1",
		"/v1/ingest/src_123",
		"/v1/transactions",
		"/healthz",
		"/readyz",
		"/metrics",
	}
	for _, p := range reserved {
		if !IsReservedPath(p) {
			t.Errorf("IsReservedPath(%q) = false, want true", p)
		}
	}

	spaPaths := []string{
		"/",
		"/events",
		"/dlq",
		"/v10/other",
	}
	for _, p := range spaPaths {
		if IsReservedPath(p) {
			t.Errorf("IsReservedPath(%q) = true, want false", p)
		}
	}
}

func TestDefaultBuildDisablesEmbeddedUI(t *testing.T) {
	t.Parallel()

	if Enabled() {
		t.Fatal("Enabled() = true in default build, want false")
	}
	if Handler() != nil {
		t.Fatal("Handler() != nil in default build, want nil")
	}
}
