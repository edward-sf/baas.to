package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestSecretRedaction(t *testing.T) {
	t.Parallel()

	const syntheticCredential = "postgres://bronze_app:synthetic_not_a_real_credential@localhost:5432/bronze"
	secret := Secret(syntheticCredential)

	if got := secret.Value(); got != syntheticCredential {
		t.Fatalf("Value() = %q, want %q", got, syntheticCredential)
	}
	if secret.IsEmpty() {
		t.Fatal("IsEmpty() = true, want false")
	}

	if got := secret.String(); strings.Contains(got, "synthetic") || got != redactedValue {
		t.Fatalf("secret.String() = %q, want %q", got, redactedValue)
	}
	if got := fmt.Sprintf("%#v", secret); strings.Contains(got, "synthetic") {
		t.Fatalf("GoString leaked secret: %q", got)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("config loaded", slog.Any("database_url", secret))
	if strings.Contains(logBuf.String(), "synthetic") {
		t.Fatalf("slog output leaked secret: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), redactedValue) {
		t.Fatalf("slog output missing redaction marker: %s", logBuf.String())
	}

	// Verify logging an entire Config struct in JSON and text never leaks credentials.
	cfg := Defaults()
	cfg.DatabaseURL = secret
	cfg.MigratorDatabaseURL = Secret("postgres://bronze_migrator:synthetic_migrator_secret@localhost:5432/bronze")
	cfg.EncryptionKey = Secret("synthetic_encryption_key_do_not_log")
	cfg.RedisURL = Secret("redis://:synthetic_redis_secret@localhost:6379/0")

	var structJSONBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&structJSONBuf, nil)).Info("full config", slog.Any("config", cfg))
	if strings.Contains(structJSONBuf.String(), "synthetic_") {
		t.Fatalf("slog JSON struct output leaked secret: %s", structJSONBuf.String())
	}

	var structTextBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&structTextBuf, nil)).Info("full config", slog.Any("config", cfg))
	if strings.Contains(structTextBuf.String(), "synthetic_") {
		t.Fatalf("slog text struct output leaked secret: %s", structTextBuf.String())
	}

	encoded, err := json.Marshal(struct {
		DatabaseURL Secret `json:"database_url"`
		Empty       Secret `json:"empty"`
	}{
		DatabaseURL: secret,
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if strings.Contains(string(encoded), "synthetic") {
		t.Fatalf("json.Marshal leaked secret: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"database_url":"[REDACTED]"`) {
		t.Fatalf("json.Marshal unexpected output: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"empty":""`) {
		t.Fatalf("json.Marshal unexpected empty secret output: %s", encoded)
	}
}

func TestLoadFromLookup(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		"BRONZE_HTTP_ADDR":               "127.0.0.1:9090",
		"BRONZE_LOG_LEVEL":               "DEBUG",
		"BRONZE_LOG_FORMAT":              "TEXT",
		"BRONZE_DATABASE_URL":            "postgres://bronze_app:dev@127.0.0.1:5432/bronze",
		"BRONZE_DB_SIMPLE_PROTOCOL":      "true",
		"BRONZE_DB_MAX_CONNS":            "30",
		"BRONZE_DB_MIN_CONNS":            "5",
		"BRONZE_RIVER_SCHEMA":            "river_custom",
		"BRONZE_RIVER_POLL_ONLY":         "true",
		"BRONZE_HTTP_READ_TIMEOUT":       "20s",
		"BRONZE_MAX_INGEST_BODY_BYTES":   "2097152",
		"BRONZE_ENCRYPTION_KEY":          "synthetic_key_value",
		"BRONZE_ENCRYPTION_KEY_VERSION":  "2",
		"BRONZE_SOURCE_CACHE_TTL":        "90s",
		"BRONZE_SOURCE_REFRESH_COOLDOWN": "10s",
	}

	cfg, err := Load(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.HTTPAddr != "127.0.0.1:9090" {
		t.Errorf("HTTPAddr = %q, want %q", cfg.HTTPAddr, "127.0.0.1:9090")
	}
	if cfg.LogLevel != "debug" || cfg.LogFormat != "text" {
		t.Errorf("log config = (%q, %q), want (debug, text)", cfg.LogLevel, cfg.LogFormat)
	}
	if !cfg.DBSimpleProtocol || !cfg.RiverPollOnly {
		t.Errorf("pool/poll flags = (%v, %v), want (true, true)", cfg.DBSimpleProtocol, cfg.RiverPollOnly)
	}
	if cfg.DBMinConns != 5 || cfg.DBMaxConns != 30 {
		t.Errorf("DB conns (min, max) = (%d, %d), want (5, 30)", cfg.DBMinConns, cfg.DBMaxConns)
	}
	if cfg.RiverSchema != "river_custom" {
		t.Errorf("RiverSchema = %q, want %q", cfg.RiverSchema, "river_custom")
	}
	if cfg.ReadTimeout != 20*time.Second {
		t.Errorf("ReadTimeout = %v, want 20s", cfg.ReadTimeout)
	}
	if cfg.MaxIngestBodyBytes != 2097152 {
		t.Errorf("MaxIngestBodyBytes = %d, want 2097152", cfg.MaxIngestBodyBytes)
	}
	if cfg.EncryptionKey.Value() != "synthetic_key_value" || cfg.EncryptionKeyVersion != 2 {
		t.Errorf("encryption config = (empty=%v, version=%d), want (false, 2)", cfg.EncryptionKey.IsEmpty(), cfg.EncryptionKeyVersion)
	}
	if cfg.SourceCacheTTL != 90*time.Second || cfg.SourceRefreshCooldown != 10*time.Second {
		t.Errorf("cache durations = (%v, %v), want (90s, 10s)", cfg.SourceCacheTTL, cfg.SourceRefreshCooldown)
	}
}

func TestLoadValidationErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "invalid log level",
			env:  map[string]string{"BRONZE_LOG_LEVEL": "trace"},
		},
		{
			name: "warning alias rejected",
			env:  map[string]string{"BRONZE_LOG_LEVEL": "warning"},
		},
		{
			name: "invalid log format",
			env:  map[string]string{"BRONZE_LOG_FORMAT": "xml"},
		},
		{
			name: "invalid bool",
			env:  map[string]string{"BRONZE_DB_SIMPLE_PROTOCOL": "notabool"},
		},
		{
			name: "min conns greater than max conns",
			env:  map[string]string{"BRONZE_DB_MIN_CONNS": "25", "BRONZE_DB_MAX_CONNS": "10"},
		},
		{
			name: "non-positive timeout",
			env:  map[string]string{"BRONZE_HTTP_READ_TIMEOUT": "0s"},
		},
		{
			name: "unsafe river schema",
			env:  map[string]string{"BRONZE_RIVER_SCHEMA": "river;DROP SCHEMA public"},
		},
		{
			name: "uppercase river schema",
			env:  map[string]string{"BRONZE_RIVER_SCHEMA": "River"},
		},
		{
			name: "non-positive encryption key version",
			env:  map[string]string{"BRONZE_ENCRYPTION_KEY_VERSION": "0"},
		},
		{
			name: "non-positive source cache ttl",
			env:  map[string]string{"BRONZE_SOURCE_CACHE_TTL": "0s"},
		},
		{
			name: "negative source refresh cooldown",
			env:  map[string]string{"BRONZE_SOURCE_REFRESH_COOLDOWN": "-1s"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Load(func(k string) (string, bool) {
				v, ok := tc.env[k]
				return v, ok
			})
			if err == nil {
				t.Fatalf("Load() succeeded, want error for %s", tc.name)
			}
		})
	}
}
