package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/config"
)

type stubRow struct{ err error }

func (r stubRow) Scan(_ ...any) error { return r.err }

type stubQuerier struct{ err error }

func (q stubQuerier) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row {
	return stubRow(q)
}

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

	ctx := t.Context()
	id, err := NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	tc := TenantContext{TenantID: id, Environment: EnvSandbox}
	noopFn := func(_ context.Context, _ pgx.Tx) error { return nil }

	if err := SetTenantContext(ctx, nil, tc); err == nil || !strings.Contains(err.Error(), "transaction") {
		t.Fatalf("SetTenantContext(nil tx) err = %v, want transaction error", err)
	}
	if err := WithTenantTx(ctx, nil, tc, noopFn); err == nil || !strings.Contains(err.Error(), "pool") {
		t.Fatalf("WithTenantTx(nil pool) err = %v, want pool error", err)
	}
	if err := WithTenantTx(ctx, &pgxpool.Pool{}, tc, nil); err == nil || !strings.Contains(err.Error(), "callback") {
		t.Fatalf("WithTenantTx(nil callback) err = %v, want callback error", err)
	}
	if err := WithTenantTx(ctx, &pgxpool.Pool{}, TenantContext{TenantID: uuid.Nil, Environment: EnvLive}, noopFn); err == nil || !strings.Contains(err.Error(), "tenant_id") {
		t.Fatalf("WithTenantTx(invalid tc) err = %v, want tenant_id error", err)
	}

	q := stubQuerier{err: errors.New("should not query")}
	if _, err := ResolveSourceContext(ctx, nil, id); err == nil || !strings.Contains(err.Error(), "querier") {
		t.Fatalf("ResolveSourceContext(nil q) err = %v, want querier error", err)
	}
	if _, err := ResolveSourceContext(ctx, q, uuid.Nil); err == nil || !strings.Contains(err.Error(), "source_id") {
		t.Fatalf("ResolveSourceContext(nil id) err = %v, want source_id error", err)
	}
	if _, err := AuthenticateAPIKey(ctx, nil, "brz_live_aaaa"); err == nil || !strings.Contains(err.Error(), "querier") {
		t.Fatalf("AuthenticateAPIKey(nil q) err = %v, want querier error", err)
	}
	if _, err := AuthenticateAPIKey(ctx, q, "   "); err == nil || !strings.Contains(err.Error(), "key_prefix") {
		t.Fatalf("AuthenticateAPIKey(blank prefix) err = %v, want key_prefix error", err)
	}
}

func TestBootstrapRedactionAndVerifyHash(t *testing.T) {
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
	for _, rendered := range []string{buf.String(), sc.String(), fmt.Sprintf("%#v", sc)} {
		if strings.Contains(rendered, "do_not_log") {
			t.Fatalf("SourceContext leaked sensitive bytes: %s", rendered)
		}
	}
	rawJSON, err := json.Marshal(sc)
	if err != nil {
		t.Fatalf("json.Marshal(SourceContext) error = %v", err)
	}
	if strings.Contains(string(rawJSON), "do_not_log") || strings.Contains(string(rawJSON), "SigningSecretCiphertext") {
		t.Fatalf("SourceContext JSON leaked sensitive fields: %s", rawJSON)
	}

	if got := sc.TenantContext(); got.TenantID != tenantID || got.Environment != EnvLive {
		t.Fatalf("TenantContext() = %+v, want tenant=%s env=live", got, tenantID)
	}

	ak := AuthenticatedAPIKey{
		APIKeyID:    id,
		TenantID:    tenantID,
		Environment: EnvSandbox,
		KeySalt:     []byte("synthetic_salt_do_not_log"),
		KeyHash:     []byte("0123456789abcdef0123456789abcdef"),
		Scopes:      []string{"read", "replay"},
	}

	var akBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&akBuf, nil)).Info("authed key", slog.Any("key", ak))
	akJSON, err := json.Marshal(ak)
	if err != nil {
		t.Fatalf("json.Marshal(AuthenticatedAPIKey) error = %v", err)
	}
	for _, rendered := range []string{akBuf.String(), ak.String(), fmt.Sprintf("%#v", ak), string(akJSON)} {
		if strings.Contains(rendered, "do_not_log") || strings.Contains(rendered, "0123456789abcdef") {
			t.Fatalf("AuthenticatedAPIKey leaked salt/hash: %s", rendered)
		}
	}

	if !ak.VerifyHash([]byte("0123456789abcdef0123456789abcdef")) {
		t.Fatal("VerifyHash returned false for matching digest")
	}
	if ak.VerifyHash([]byte("wrong_length")) || ak.VerifyHash([]byte("0123456789abcdef0123456789abcdeX")) {
		t.Fatal("VerifyHash returned true for non-matching digest")
	}
	if !ak.HasScope("read") || !ak.HasScope("replay") || ak.HasScope("admin") {
		t.Fatalf("unexpected HasScope results for ak: %+v", ak.Scopes)
	}

	adminKey := AuthenticatedAPIKey{Scopes: []string{"admin"}}
	if !adminKey.HasScope("ingest") || !adminKey.HasScope("replay") {
		t.Fatal("admin scope should imply all scopes")
	}
}

func TestParsePoolConfigConnectTimeout(t *testing.T) {
	t.Parallel()

	cfg, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable"),
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}
	if cfg.ConnConfig.ConnectTimeout != DefaultConnectTimeout {
		t.Fatalf("default ConnectTimeout = %v, want %v", cfg.ConnConfig.ConnectTimeout, DefaultConnectTimeout)
	}

	dsnTimeout, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable&connect_timeout=7"),
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig(dsn connect_timeout) error = %v", err)
	}
	if dsnTimeout.ConnConfig.ConnectTimeout != 7*time.Second {
		t.Fatalf("DSN ConnectTimeout = %v, want 7s", dsnTimeout.ConnConfig.ConnectTimeout)
	}

	custom, err := ParsePoolConfig(PoolConfig{
		DatabaseURL:    config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable&connect_timeout=7"),
		ConnectTimeout: 4 * time.Second,
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}
	if custom.ConnConfig.ConnectTimeout != 4*time.Second {
		t.Fatalf("custom ConnectTimeout = %v, want 4s", custom.ConnConfig.ConnectTimeout)
	}

	if _, err := ParsePoolConfig(PoolConfig{
		DatabaseURL:    config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable"),
		ConnectTimeout: -1 * time.Second,
	}); err == nil {
		t.Fatal("expected error for negative ConnectTimeout")
	}
}
