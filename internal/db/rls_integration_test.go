package db_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edward-sf/baas.to/db/migrations"
	"github.com/edward-sf/baas.to/internal/config"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/db/sqlcgen"
	"github.com/edward-sf/baas.to/internal/queue"
)

type testPools struct {
	migrator *pgxpool.Pool
	app      *pgxpool.Pool
	appURL   config.Secret
}

func setupIntegrationPools(t *testing.T) testPools {
	t.Helper()

	migratorURL := os.Getenv("BAAS_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BAAS_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BAAS_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BAAS_REQUIRE_DB_TESTS=1 but BAAS_TEST_MIGRATOR_DATABASE_URL or BAAS_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres RLS integration tests: set BAAS_TEST_MIGRATOR_DATABASE_URL and BAAS_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()

	migratorPool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL: config.Secret(migratorURL),
		MaxConns:    4,
		MinConns:    1,
	})
	if err != nil {
		t.Fatalf("connect migrator pool: %v", err)
	}
	t.Cleanup(migratorPool.Close)

	if migrateErr := db.MigrateUp(ctx, migratorPool, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); migrateErr != nil {
		t.Fatalf("MigrateUp() error = %v", migrateErr)
	}

	appPool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL: config.Secret(appURL),
		MaxConns:    8,
		MinConns:    1,
	})
	if err != nil {
		t.Fatalf("connect baas_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

	// Verify tests actually execute under non-superuser, NOBYPASSRLS baas_app.
	var (
		roleName  string
		bypassRLS bool
		superUser bool
	)
	if roleErr := appPool.QueryRow(
		ctx,
		"SELECT current_user, rolbypassrls, rolsuper FROM pg_roles WHERE rolname = current_user",
	).Scan(&roleName, &bypassRLS, &superUser); roleErr != nil {
		t.Fatalf("inspect app role: %v", roleErr)
	}
	if roleName != "baas_app" || bypassRLS || superUser {
		t.Fatalf("RLS tests must run as baas_app (NOBYPASSRLS, NOSUPERUSER); got role=%q bypassrls=%v superuser=%v", roleName, bypassRLS, superUser)
	}

	return testPools{
		migrator: migratorPool,
		app:      appPool,
		appURL:   config.Secret(appURL),
	}
}

func mustNewID(t *testing.T) uuid.UUID {
	t.Helper()
	id, err := db.NewID()
	if err != nil {
		t.Fatalf("db.NewID() error = %v", err)
	}
	return id
}

func syntheticHash(seed string) []byte {
	sum := sha256.Sum256([]byte(seed))
	return sum[:]
}

func seedTenantAndSource(
	ctx context.Context,
	t *testing.T,
	pool *pgxpool.Pool,
	tenantID uuid.UUID,
	env db.Environment,
	slug string,
	createTenant bool,
) (sourceID, keyID uuid.UUID) {
	t.Helper()

	tc := db.TenantContext{TenantID: tenantID, Environment: env}
	sourceID = mustNewID(t)
	keyID = mustNewID(t)

	prefix := "baas_test_synth001"
	if env == db.EnvLive {
		prefix = "baas_live_synth001"
	}

	if err := db.WithTenantTx(ctx, pool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if createTenant {
			if _, createErr := q.CreateTenant(txCtx, sqlcgen.CreateTenantParams{
				ID:     tenantID,
				Name:   "Tenant " + slug,
				Slug:   slug,
				Status: "active",
			}); createErr != nil {
				return fmt.Errorf("create tenant: %w", createErr)
			}
		}

		if _, keyErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          keyID,
			TenantID:    tenantID,
			Environment: string(env),
			Name:        "Primary Key " + string(env),
			KeyPrefix:   prefix,
			KeySalt:     []byte("0123456789abcdef"),
			KeyHash:     syntheticHash(fmt.Sprintf("key:%s:%s:%s", tenantID, env, keyID)),
			Scopes:      []string{"read", "ingest"},
		}); keyErr != nil {
			return fmt.Errorf("create api key: %w", keyErr)
		}

		if _, srcErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tenantID,
			Environment:             string(env),
			Name:                    "Stripe " + string(env),
			Provider:                "stripe",
			Status:                  "active",
			SigningSecretCiphertext: []byte("synthetic_aes256gcm_ciphertext_bytes"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{"mode":"synthetic"}`),
		}); srcErr != nil {
			return fmt.Errorf("create source: %w", srcErr)
		}

		return nil
	}); err != nil {
		t.Fatalf("seedTenantAndSource(%s, %s) failed: %v", slug, env, err)
	}

	return sourceID, keyID
}

func TestRLSIntegration_ForceRLSAndMigrationRoundTrip(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	// Verify Down -> Up round-trip works cleanly under baas_migrator.
	if err := db.MigrateDown(ctx, pools.migrator, migrations.FS); err != nil {
		t.Fatalf("MigrateDown() error = %v", err)
	}
	if err := db.MigrateUp(ctx, pools.migrator, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); err != nil {
		t.Fatalf("MigrateUp() after down error = %v", err)
	}

	tables := []string{"tenants", "api_keys", "sources", "raw_event_dedup", "raw_events"}
	for _, table := range tables {
		var rlsEnabled, rlsForced bool
		if err := pools.migrator.QueryRow(ctx, `
			SELECT c.relrowsecurity, c.relforcerowsecurity
			FROM pg_class c
			INNER JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'public' AND c.relname = $1
		`, table).Scan(&rlsEnabled, &rlsForced); err != nil {
			t.Fatalf("inspect RLS flags for %s: %v", table, err)
		}
		if !rlsEnabled || !rlsForced {
			t.Fatalf("table %s RLS flags = (enabled=%v, forced=%v), want (true, true)", table, rlsEnabled, rlsForced)
		}
	}

	var triggerCount int
	if err := pools.migrator.QueryRow(ctx, `
		SELECT count(*)
		FROM pg_trigger t
		INNER JOIN pg_class c ON c.oid = t.tgrelid
		WHERE c.relname = 'raw_events'
		  AND t.tgname = 'trg_raw_events_append_only'
		  AND NOT t.tgisinternal
	`).Scan(&triggerCount); err != nil {
		t.Fatalf("inspect append-only trigger: %v", err)
	}
	if triggerCount != 1 {
		t.Fatalf("trg_raw_events_append_only count = %d, want 1", triggerCount)
	}
}

func TestRLSIntegration_FailClosedCrossTenantAndCrossEnv(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantA := mustNewID(t)
	tenantB := mustNewID(t)
	slugA := "tenant-a-" + tenantA.String()[24:]
	slugB := "tenant-b-" + tenantB.String()[24:]

	sourceALive, keyALive := seedTenantAndSource(ctx, t, pools.app, tenantA, db.EnvLive, slugA, true)
	sourceASandbox, keyASandbox := seedTenantAndSource(ctx, t, pools.app, tenantA, db.EnvSandbox, slugA, false)
	sourceBLive, keyBLive := seedTenantAndSource(ctx, t, pools.app, tenantB, db.EnvLive, slugB, true)

	// Insert raw events into each slice.
	insertEvent := func(tenantID uuid.UUID, env db.Environment, sourceID uuid.UUID, extID string) uuid.UUID {
		rawID := mustNewID(t)
		tc := db.TenantContext{TenantID: tenantID, Environment: env}
		payload := []byte(`{"id":"` + extID + `","amount_minor":1999,"currency":"USD"}`)
		if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
			q := sqlcgen.New(tx)
			if _, dedupErr := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
				TenantID:        tenantID,
				Environment:     string(env),
				SourceID:        sourceID,
				ExternalEventID: extID,
				RawEventID:      rawID,
			}); dedupErr != nil {
				return dedupErr
			}
			_, insertErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
				ID:                rawID,
				CreatedAt:         time.Now().UTC(),
				TenantID:          tenantID,
				Environment:       string(env),
				SourceID:          sourceID,
				ExternalEventID:   extID,
				Provider:          "stripe",
				ProviderEventType: "payment_intent.succeeded",
				Headers:           []byte(`{"content-type":"application/json"}`),
				Payload:           payload,
				PayloadSha256:     syntheticHash(string(payload)),
				ContentType:       "application/json",
				RequestID:         "req-rls-test",
			})
			return insertErr
		}); txErr != nil {
			t.Fatalf("insertEvent(%s, %s) failed: %v", tenantID, env, txErr)
		}
		return rawID
	}

	eventALive := insertEvent(tenantA, db.EnvLive, sourceALive, "evt_a_live_001")
	eventASandbox := insertEvent(tenantA, db.EnvSandbox, sourceASandbox, "evt_a_sandbox_001")
	eventBLive := insertEvent(tenantB, db.EnvLive, sourceBLive, "evt_b_live_001")

	// 1. Fail-closed on unset context across all 5 tables.
	allTables := []string{"tenants", "api_keys", "sources", "raw_event_dedup", "raw_events"}
	for _, table := range allTables {
		var count int
		if scanErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM public."+table).Scan(&count); scanErr != nil {
			t.Fatalf("unset-context SELECT on %s returned error: %v", table, scanErr)
		}
		if count != 0 {
			t.Fatalf("unset-context SELECT on %s returned %d rows, want 0 (fail-closed)", table, count)
		}
	}

	// 2. Fail-closed on empty-string reset context (simulating PgBouncer RESET).
	resetTx, err := pools.app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin reset tx: %v", err)
	}
	defer func() {
		if rbErr := resetTx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			t.Errorf("rollback reset tx: %v", rbErr)
		}
	}()
	if _, execErr := resetTx.Exec(ctx, "SELECT set_config('app.tenant_id', '', true), set_config('app.environment', '', true)"); execErr != nil {
		t.Fatalf("reset set_config: %v", execErr)
	}
	for _, table := range allTables {
		var count int
		if scanErr := resetTx.QueryRow(ctx, "SELECT count(*) FROM public."+table).Scan(&count); scanErr != nil {
			t.Fatalf("empty-context SELECT on %s returned error (NULLIF guard broken?): %v", table, scanErr)
		}
		if count != 0 {
			t.Fatalf("empty-context SELECT on %s returned %d rows, want 0", table, count)
		}
	}

	// 3. Cross-tenant isolation: Tenant A (live) must NOT see Tenant B (live) or Tenant A (sandbox).
	tcALive := db.TenantContext{TenantID: tenantA, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, pools.app, tcALive, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)

		if _, qErr := q.GetTenantByID(txCtx, tenantB); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A saw Tenant B: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetSourceByID(txCtx, sourceBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant B source: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetSourceByID(txCtx, sourceASandbox); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant A (sandbox) source: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetAPIKeyByID(txCtx, keyBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant B key: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetAPIKeyByID(txCtx, keyASandbox); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant A (sandbox) key: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetRawEventByID(txCtx, eventBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant B raw event: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetRawEventByID(txCtx, eventASandbox); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant A (sandbox) raw event: err=%v, want ErrNoRows", qErr)
		}

		// Verify Tenant A (live) DOES see its own rows.
		gotEvent, qErr := q.GetRawEventByID(txCtx, eventALive)
		if qErr != nil {
			t.Fatalf("Tenant A (live) failed to read own event: %v", qErr)
		}
		if gotEvent.ID != eventALive || gotEvent.SourceID != sourceALive {
			t.Fatalf("unexpected own event: %+v", gotEvent)
		}

		// Cross-tenant mutation attempt must affect 0 rows.
		if _, qErr := q.RevokeAPIKey(txCtx, keyBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A revoked Tenant B key: err=%v, want ErrNoRows", qErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("Tenant A live assertions failed: %v", txErr)
	}

	// 4. Cross-tenant INSERT spoof attempt must fail with RLS violation (42501).
	spoofTenantErr := db.WithTenantTx(ctx, pools.app, tcALive, func(txCtx context.Context, tx pgx.Tx) error {
		_, insertErr := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      mustNewID(t),
			TenantID:                tenantB,
			Environment:             string(db.EnvLive),
			Name:                    "Spoofed Source",
			Provider:                "stripe",
			Status:                  "active",
			SigningSecretCiphertext: []byte("synthetic_ciphertext"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return insertErr
	})
	assertPGErrorCode(t, spoofTenantErr, "42501", "cross-tenant INSERT")

	// 5. Cross-environment INSERT spoof attempt must fail with RLS violation (42501).
	tcASandbox := db.TenantContext{TenantID: tenantA, Environment: db.EnvSandbox}
	spoofEnvErr := db.WithTenantTx(ctx, pools.app, tcASandbox, func(txCtx context.Context, tx pgx.Tx) error {
		_, insertErr := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      mustNewID(t),
			TenantID:                tenantA,
			Environment:             string(db.EnvLive),
			Name:                    "Cross-Env Spoofed Source",
			Provider:                "stripe",
			Status:                  "active",
			SigningSecretCiphertext: []byte("synthetic_ciphertext"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return insertErr
	})
	assertPGErrorCode(t, spoofEnvErr, "42501", "cross-env INSERT")

	// 6. Verify Tenant A (sandbox) sees its own key/source/event and not live.
	if txErr := db.WithTenantTx(ctx, pools.app, tcASandbox, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, qErr := q.GetAPIKeyByID(txCtx, keyASandbox); qErr != nil {
			t.Fatalf("Tenant A (sandbox) failed to read own key: %v", qErr)
		}
		if _, qErr := q.GetAPIKeyByID(txCtx, keyALive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (sandbox) saw live key: err=%v, want ErrNoRows", qErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("Tenant A sandbox assertions failed: %v", txErr)
	}
}

func TestRLSIntegration_AppendOnlyDedupAndRiverTx(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantID := mustNewID(t)
	slug := "tenant-dedup-" + tenantID.String()[24:]
	sourceID, _ := seedTenantAndSource(ctx, t, pools.app, tenantID, db.EnvLive, slug, true)
	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}

	riverClient, err := queue.NewInsertOnlyClient(pools.app, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	rawID := mustNewID(t)
	extID := "evt_dedup_atomic_001"
	payload := []byte(`{"id":"evt_dedup_atomic_001","amount_minor":5000,"currency":"USD"}`)

	// Single atomic tx: set_config + raw_event_dedup + raw_events + riverClient.InsertTx.
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, dedupErr := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        tenantID,
			Environment:     string(db.EnvLive),
			SourceID:        sourceID,
			ExternalEventID: extID,
			RawEventID:      rawID,
		}); dedupErr != nil {
			return fmt.Errorf("dedup insert: %w", dedupErr)
		}

		if _, rawErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                rawID,
			CreatedAt:         time.Now().UTC(),
			TenantID:          tenantID,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			ExternalEventID:   extID,
			Provider:          "stripe",
			ProviderEventType: "charge.succeeded",
			Headers:           []byte(`{}`),
			Payload:           payload,
			PayloadSha256:     syntheticHash(string(payload)),
			ContentType:       "application/json",
			RequestID:         "req-atomic-tx",
		}); rawErr != nil {
			return fmt.Errorf("raw_event insert: %w", rawErr)
		}

		if _, jobErr := riverClient.InsertTx(txCtx, tx, queue.NoopJobArgs{}, nil); jobErr != nil {
			return fmt.Errorf("river InsertTx: %w", jobErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("atomic ingest tx failed: %v", txErr)
	}

	// Duplicate delivery hits ON CONFLICT DO NOTHING -> pgx.ErrNoRows.
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, dedupErr := sqlcgen.New(tx).InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        tenantID,
			Environment:     string(db.EnvLive),
			SourceID:        sourceID,
			ExternalEventID: extID,
			RawEventID:      mustNewID(t),
		})
		if !errors.Is(dedupErr, pgx.ErrNoRows) {
			t.Fatalf("duplicate InsertRawEventDedup err = %v, want pgx.ErrNoRows", dedupErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("duplicate check tx failed: %v", txErr)
	}

	// Append-only enforcement: UPDATE and DELETE on raw_events must fail as baas_app (42501).
	updateErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, "UPDATE public.raw_events SET request_id = 'tampered' WHERE id = $1", rawID)
		return execErr
	})
	assertPGErrorCode(t, updateErr, "42501", "UPDATE raw_events as baas_app")

	deleteErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, "DELETE FROM public.raw_events WHERE id = $1", rawID)
		return execErr
	})
	assertPGErrorCode(t, deleteErr, "42501", "DELETE raw_events as baas_app")
}

func TestRLSIntegration_SecurityDefinerBootstrapAndSimpleProtocol(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantID := mustNewID(t)
	slug := "tenant-boot-" + tenantID.String()[24:]
	sourceID, _ := seedTenantAndSource(ctx, t, pools.app, tenantID, db.EnvLive, slug, true)

	// Insert an active key, a revoked key, and an expired key under tenant context.
	activeHash := syntheticHash("active-key-" + tenantID.String())
	revokedHash := syntheticHash("revoked-key-" + tenantID.String())
	expiredHash := syntheticHash("expired-key-" + tenantID.String())
	pastTime := time.Now().UTC().Add(-1 * time.Hour)

	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, activeErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          mustNewID(t),
			TenantID:    tenantID,
			Environment: string(db.EnvLive),
			Name:        "Active Key",
			KeyPrefix:   "baas_live_aaaa",
			KeySalt:     []byte("0123456789abcdef"),
			KeyHash:     activeHash,
			Scopes:      []string{"ingest", "read"},
		}); activeErr != nil {
			return activeErr
		}

		revokedKey, createErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          mustNewID(t),
			TenantID:    tenantID,
			Environment: string(db.EnvLive),
			Name:        "Revoked Key",
			KeyPrefix:   "baas_live_bbbb",
			KeySalt:     []byte("0123456789abcdef"),
			KeyHash:     revokedHash,
			Scopes:      []string{"read"},
		})
		if createErr != nil {
			return createErr
		}
		if _, revokeErr := q.RevokeAPIKey(txCtx, revokedKey.ID); revokeErr != nil {
			return revokeErr
		}

		_, expiredErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          mustNewID(t),
			TenantID:    tenantID,
			Environment: string(db.EnvLive),
			Name:        "Expired Key",
			KeyPrefix:   "baas_live_cccc",
			KeySalt:     []byte("0123456789abcdef"),
			KeyHash:     expiredHash,
			Scopes:      []string{"read"},
			ExpiresAt:   &pastTime,
		})
		return expiredErr
	}); txErr != nil {
		t.Fatalf("seed bootstrap keys failed: %v", txErr)
	}

	// Connect as baas_app using PgBouncer-compatible QueryExecModeSimpleProtocol.
	simplePool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL:    pools.appURL,
		SimpleProtocol: true,
		MaxConns:       4,
		MinConns:       1,
	})
	if err != nil {
		t.Fatalf("create simple-protocol pool: %v", err)
	}
	defer simplePool.Close()

	// Pre-auth SECURITY DEFINER lookups succeed with NO tenant RLS context set.
	resolved, err := db.ResolveSourceContext(ctx, simplePool, sourceID)
	if err != nil {
		t.Fatalf("ResolveSourceContext() error = %v", err)
	}
	if resolved.TenantID != tenantID || resolved.Environment != db.EnvLive || resolved.Provider != "stripe" {
		t.Fatalf("unexpected resolved source: %+v", resolved)
	}

	if _, missingErr := db.ResolveSourceContext(ctx, simplePool, mustNewID(t)); !errors.Is(missingErr, pgx.ErrNoRows) {
		t.Fatalf("unknown source ResolveSourceContext err = %v, want ErrNoRows", missingErr)
	}

	authed, err := db.AuthenticateAPIKey(ctx, simplePool, activeHash)
	if err != nil {
		t.Fatalf("AuthenticateAPIKey(active) error = %v", err)
	}
	if authed.TenantID != tenantID || authed.Environment != db.EnvLive || !authed.HasScope("ingest") {
		t.Fatalf("unexpected authenticated key: %+v", authed)
	}

	if _, revErr := db.AuthenticateAPIKey(ctx, simplePool, revokedHash); !errors.Is(revErr, pgx.ErrNoRows) {
		t.Fatalf("revoked key AuthenticateAPIKey err = %v, want ErrNoRows", revErr)
	}
	if _, expErr := db.AuthenticateAPIKey(ctx, simplePool, expiredHash); !errors.Is(expErr, pgx.ErrNoRows) {
		t.Fatalf("expired key AuthenticateAPIKey err = %v, want ErrNoRows", expErr)
	}

	// Verify WithTenantTx + sqlcgen also works over SimpleProtocol.
	if txErr := db.WithTenantTx(ctx, simplePool, authed.TenantContext(), func(txCtx context.Context, tx pgx.Tx) error {
		sources, listErr := sqlcgen.New(tx).ListSources(txCtx)
		if listErr != nil {
			return listErr
		}
		if len(sources) != 1 || sources[0].ID != sourceID {
			t.Fatalf("ListSources over SimpleProtocol = %+v, want 1 source %s", sources, sourceID)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("WithTenantTx over SimpleProtocol failed: %v", txErr)
	}
}

func assertPGErrorCode(t *testing.T, err error, wantCode, label string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s succeeded, want Postgres SQLSTATE %s", label, wantCode)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("%s error = %T (%v), want *pgconn.PgError with SQLSTATE %s", label, err, err, wantCode)
	}
	if pgErr.Code != wantCode {
		t.Fatalf("%s SQLSTATE = %q (%s), want %q", label, pgErr.Code, pgErr.Message, wantCode)
	}
}
