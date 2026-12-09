package db

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/config"
)

func TestEnvironmentParsing(t *testing.T) {
	t.Parallel()

	env, err := ParseEnvironment("SANDBOX")
	if err != nil || env != EnvSandbox {
		t.Fatalf("ParseEnvironment(SANDBOX) = (%q, %v), want (%q, nil)", env, err, EnvSandbox)
	}
	env, err = ParseEnvironment(" live ")
	if err != nil || env != EnvLive {
		t.Fatalf("ParseEnvironment(live) = (%q, %v), want (%q, nil)", env, err, EnvLive)
	}
	if _, err := ParseEnvironment("staging"); err == nil {
		t.Fatal("expected error for invalid environment")
	}
}

func TestTenantContextValidation(t *testing.T) {
	t.Parallel()

	id, err := NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	if id.Version() != 7 {
		t.Fatalf("NewID() UUID version = %d, want 7", id.Version())
	}

	if err := (TenantContext{TenantID: id, Environment: EnvLive}).Validate(); err != nil {
		t.Fatalf("valid TenantContext returned error: %v", err)
	}
	if err := (TenantContext{TenantID: uuid.Nil, Environment: EnvLive}).Validate(); err == nil {
		t.Fatal("expected error for nil TenantID")
	}
	if err := (TenantContext{TenantID: id, Environment: Environment("dev")}).Validate(); err == nil {
		t.Fatal("expected error for invalid Environment")
	}
}

func TestTenantTxAndBootstrapInputValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	id, err := NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	tc := TenantContext{TenantID: id, Environment: EnvSandbox}

	if err := SetTenantContext(ctx, nil, tc); err == nil {
		t.Fatal("expected error for nil tx in SetTenantContext")
	}
	if err := WithTenantTx(ctx, nil, tc, nil); err == nil {
		t.Fatal("expected error for nil pool in WithTenantTx")
	}
	if _, err := ResolveSourceContext(ctx, nil, id); err == nil {
		t.Fatal("expected error for nil querier in ResolveSourceContext")
	}
	if _, err := AuthenticateAPIKey(ctx, nil, make([]byte, 32)); err == nil {
		t.Fatal("expected error for nil querier in AuthenticateAPIKey")
	}
	if _, err := AuthenticateAPIKey(ctx, nil, []byte("short")); err == nil {
		t.Fatal("expected error for invalid key hash length")
	}
}

func TestSourceContextLogRedactionAndScopes(t *testing.T) {
	t.Parallel()

	id, err := NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	tenantID, err := NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}

	sc := SourceContext{
		SourceID:                  id,
		TenantID:                  tenantID,
		Environment:               EnvLive,
		Provider:                  "stripe",
		Status:                    "active",
		SigningSecretCiphertext:   []byte("synthetic_ciphertext_do_not_log"),
		KeyVersion:                1,
		SecondarySecretCiphertext: []byte("synthetic_secondary_do_not_log"),
		ReplayWindowSeconds:       300,
		Config:                    []byte(`{"secret_field":"do_not_log"}`),
	}

	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("resolved source", slog.Any("source", sc))
	logged := buf.String()
	if strings.Contains(logged, "do_not_log") {
		t.Fatalf("SourceContext LogValue leaked sensitive bytes: %s", logged)
	}
	if !strings.Contains(logged, id.String()) || !strings.Contains(logged, `"has_secondary_secret":true`) {
		t.Fatalf("SourceContext LogValue missing expected safe fields: %s", logged)
	}

	if got := sc.TenantContext(); got.TenantID != tenantID || got.Environment != EnvLive {
		t.Fatalf("TenantContext() = %+v, want tenant=%s env=live", got, tenantID)
	}

	readKey := AuthenticatedAPIKey{
		APIKeyID:    id,
		TenantID:    tenantID,
		Environment: EnvSandbox,
		Scopes:      []string{"read", "replay"},
	}
	if !readKey.HasScope("read") || !readKey.HasScope("replay") || readKey.HasScope("admin") {
		t.Fatalf("unexpected HasScope results for readKey: %+v", readKey.Scopes)
	}

	adminKey := AuthenticatedAPIKey{Scopes: []string{"admin"}}
	if !adminKey.HasScope("ingest") || !adminKey.HasScope("replay") {
		t.Fatal("admin scope should imply all scopes")
	}
}

func TestParsePoolConfigConnectTimeout(t *testing.T) {
	t.Parallel()

	cfg, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://baas_app:dev@127.0.0.1:5432/baas?sslmode=disable"),
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}
	if cfg.ConnConfig.ConnectTimeout != DefaultConnectTimeout {
		t.Fatalf("default ConnectTimeout = %v, want %v", cfg.ConnConfig.ConnectTimeout, DefaultConnectTimeout)
	}

	custom, err := ParsePoolConfig(PoolConfig{
		DatabaseURL:    config.Secret("postgres://baas_app:dev@127.0.0.1:5432/baas?sslmode=disable"),
		ConnectTimeout: 4 * time.Second,
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}
	if custom.ConnConfig.ConnectTimeout != 4*time.Second {
		t.Fatalf("custom ConnectTimeout = %v, want 4s", custom.ConnConfig.ConnectTimeout)
	}

	if _, err := ParsePoolConfig(PoolConfig{
		DatabaseURL:    config.Secret("postgres://baas_app:dev@127.0.0.1:5432/baas?sslmode=disable"),
		ConnectTimeout: -1 * time.Second,
	}); err == nil {
		t.Fatal("expected error for negative ConnectTimeout")
	}
}
