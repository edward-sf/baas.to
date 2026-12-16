package routing

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
)

func TestRouteValidationAndLogRedaction(t *testing.T) {
	t.Parallel()

	// Route names
	if got, err := ValidateRouteName("  Ledger Sink  "); err != nil || got != "Ledger Sink" {
		t.Fatalf("ValidateRouteName() = (%q, %v)", got, err)
	}
	for _, badName := range []string{"", "   ", "bad\nname", strings.Repeat("a", maxRouteNameLen+1)} {
		if _, err := ValidateRouteName(badName); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateRouteName(%q) err = %v, want ErrInvalidInput", badName, err)
		}
	}

	// Target URLs: live requires HTTPS; sandbox permits HTTP and HTTPS; uppercase schemes normalize to lowercase.
	if got, err := ValidateTargetURL(db.EnvLive, "HTTPS://hooks.example.com:8443/v1/Events?a=1"); err != nil || got != "https://hooks.example.com:8443/v1/Events?a=1" {
		t.Fatalf("ValidateTargetURL(live, HTTPS) = (%q, %v)", got, err)
	}
	if _, err := ValidateTargetURL(db.EnvLive, "http://hooks.example.com/v1/events"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ValidateTargetURL(live, http) err = %v, want ErrInvalidInput", err)
	}
	if got, err := ValidateTargetURL(db.EnvSandbox, "HTTP://hooks.example.com:8080/v1/events"); err != nil || got != "http://hooks.example.com:8080/v1/events" {
		t.Fatalf("ValidateTargetURL(sandbox, HTTP) = (%q, %v)", got, err)
	}
	for _, badURL := range []string{
		"",
		" https://hooks.example.com",
		"ftp://hooks.example.com/file",
		"https://user:pass@hooks.example.com/v1",
		"https://hooks.example.com/v1#frag",
		"https://hooks.example.com/v1#",
		"https:///missing-host",
		"https://hooks.example.com/\r\nbad",
		"https://hooks.example.com:/v1",
		"https://hooks.example.com:0/v1",
		"https://hooks.example.com:70000/v1",
	} {
		if _, err := ValidateTargetURL(db.EnvSandbox, badURL); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateTargetURL(sandbox, %q) err = %v, want ErrInvalidInput", badURL, err)
		}
	}

	// Custom outbound headers
	hdrs, err := ValidateHeaders(map[string]string{"X-Custom-Tenant": "acme-1"})
	if err != nil || hdrs["X-Custom-Tenant"] != "acme-1" {
		t.Fatalf("ValidateHeaders(valid) = (%v, %v)", hdrs, err)
	}
	for _, badHdrs := range []map[string]string{
		{"Host": "evil.example.com"},
		{"X-Bronze-Signature": "spoof"},
		{"Proxy-Authorization": "Basic abc"},
		{"Content-Type": "text/plain"},
		{"Content-Encoding": "gzip"},
		{"Expect": "100-continue"},
		{"X-Dup": "1", "x-dup": "2"},
		{"X-CRLF": "val\r\nInjected: 1"},
		{"Bad Name": "val"},
	} {
		if _, hErr := ValidateHeaders(badHdrs); !errors.Is(hErr, ErrInvalidInput) {
			t.Fatalf("ValidateHeaders(%v) err = %v, want ErrInvalidInput", badHdrs, hErr)
		}
	}

	// Declarative filters (zero floats, int64 minor units, wildcard patterns, ISO-4217 normalization)
	minAmt := int64(100)
	maxAmt := int64(50000)
	validFilter, err := ValidateFilter(Filter{
		Providers:      []string{"stripe", "stripe"},
		EventTypes:     []string{"payment.*", "charge.refunded", "*"},
		Currencies:     []string{"usd", "EUR", "USD"},
		MinAmountMinor: &minAmt,
		MaxAmountMinor: &maxAmt,
		Metadata:       map[string]string{"region": "us-west"},
	})
	if err != nil {
		t.Fatalf("ValidateFilter(valid) error = %v", err)
	}
	if len(validFilter.Providers) != 1 || len(validFilter.Currencies) != 2 || validFilter.Currencies[0] != "USD" {
		t.Fatalf("unexpected normalized filter: %+v", validFilter)
	}

	negAmt := int64(-1)
	if _, fErr := ValidateFilter(Filter{MinAmountMinor: &negAmt}); !errors.Is(fErr, ErrInvalidInput) {
		t.Fatalf("negative min_amount_minor err = %v, want ErrInvalidInput", fErr)
	}
	if _, fErr := ValidateFilter(Filter{MinAmountMinor: &maxAmt, MaxAmountMinor: &minAmt}); !errors.Is(fErr, ErrInvalidInput) {
		t.Fatalf("min > max err = %v, want ErrInvalidInput", fErr)
	}
	for _, badPat := range []string{"", "payment.**", "*.succeeded", "BAD.EVENT", "payment."} {
		if pErr := ValidateEventTypePattern(badPat); !errors.Is(pErr, ErrInvalidInput) {
			t.Fatalf("ValidateEventTypePattern(%q) err = %v, want ErrInvalidInput", badPat, pErr)
		}
	}

	// Policy bounds
	if pErr := ValidatePolicy(8, 10000, 1000, 60000, 10, 10, 5, 60, 1); pErr != nil {
		t.Fatalf("ValidatePolicy(valid) error = %v", pErr)
	}
	if pErr := ValidatePolicy(8, 10000, 5000, 1000, 0, 0, 5, 60, 1); !errors.Is(pErr, ErrInvalidInput) {
		t.Fatalf("backoff_max < backoff_initial err = %v, want ErrInvalidInput", pErr)
	}
	if pErr := ValidatePolicy(8, 10000, 1000, 60000, 10, 0, 5, 60, 1); !errors.Is(pErr, ErrInvalidInput) {
		t.Fatalf("rate_limit_per_sec > 0 with burst 0 err = %v, want ErrInvalidInput", pErr)
	}
	if pErr := ValidatePolicy(8, 10000, 1000, 60000, 0, 50, 5, 60, 1); !errors.Is(pErr, ErrInvalidInput) {
		t.Fatalf("rate_limit_per_sec == 0 with burst > 0 err = %v, want ErrInvalidInput", pErr)
	}

	// Log/String/GoString redaction on signing secrets
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	secretVal := "brz_sig_synthetic_never_log_me_1234567890"
	createdRec := CreatedRouteRecord{
		RouteRecord:   RouteRecord{ID: uuid.Must(uuid.NewV7()), TenantID: uuid.Must(uuid.NewV7()), Environment: "live", Name: "Sink"},
		SigningSecret: secretVal,
	}
	createParams := CreateRouteParams{
		Name:          "Sink",
		TargetURL:     "https://hooks.example.com/v1",
		SigningSecret: secretVal,
	}
	logger.Info("test", slog.Any("created", createdRec), slog.Any("params", createParams))
	for _, out := range []string{buf.String(), createdRec.String(), createdRec.GoString(), createParams.String(), createParams.GoString()} {
		if strings.Contains(out, secretVal) {
			t.Fatalf("signing secret leaked into formatted output: %s", out)
		}
	}
}
