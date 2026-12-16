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

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/queue"
)

type testPools struct {
	migrator *pgxpool.Pool
	app      *pgxpool.Pool
	appURL   config.Secret
}

func setupIntegrationPools(t *testing.T) testPools {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres RLS integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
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
		t.Fatalf("connect bronze_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

	// Verify tests actually execute under non-superuser, NOBYPASSRLS bronze_app.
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
	if roleName != "bronze_app" || bypassRLS || superUser {
		t.Fatalf("RLS tests must run as bronze_app (NOBYPASSRLS, NOSUPERUSER); got role=%q bypassrls=%v superuser=%v", roleName, bypassRLS, superUser)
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

func syntheticSaltedHash(salt []byte, raw string) []byte {
	h := sha256.New()
	_, _ = h.Write(salt)
	_, _ = h.Write([]byte(raw))
	return h.Sum(nil)
}

func syntheticSHA256(seed string) []byte {
	sum := sha256.Sum256([]byte(seed))
	return sum[:]
}

func provisionTenant(ctx context.Context, t *testing.T, migratorPool *pgxpool.Pool, tenantID uuid.UUID, slug string) {
	t.Helper()
	if _, err := sqlcgen.New(migratorPool).CreateTenant(ctx, sqlcgen.CreateTenantParams{
		ID:     tenantID,
		Name:   "Tenant " + slug,
		Slug:   slug,
		Status: "active",
	}); err != nil {
		t.Fatalf("provisionTenant(%s) failed: %v", slug, err)
	}
}

func seedTenantEnvResources(
	ctx context.Context,
	t *testing.T,
	appPool *pgxpool.Pool,
	tenantID uuid.UUID,
	env db.Environment,
	prefixSuffix string,
) (sourceID, keyID uuid.UUID, keyPrefix string) {
	t.Helper()

	tc := db.TenantContext{TenantID: tenantID, Environment: env}
	sourceID = mustNewID(t)
	keyID = mustNewID(t)

	keyPrefix = "brz_test_" + prefixSuffix
	if env == db.EnvLive {
		keyPrefix = "brz_live_" + prefixSuffix
	}
	salt := []byte("0123456789abcdef")

	if err := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, keyErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          keyID,
			TenantID:    tenantID,
			Environment: string(env),
			Name:        "Primary Key " + string(env),
			KeyPrefix:   keyPrefix,
			KeySalt:     salt,
			KeyHash:     syntheticSaltedHash(salt, "raw:"+keyPrefix),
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
		t.Fatalf("seedTenantEnvResources(%s, %s) failed: %v", tenantID, env, err)
	}

	return sourceID, keyID, keyPrefix
}

func TestRLSIntegration_ForceRLSAndMigrationRoundTrip(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	// Verify Down -> Up round-trip works cleanly under bronze_migrator.
	if err := db.MigrateDown(ctx, pools.migrator, migrations.FS); err != nil {
		t.Fatalf("MigrateDown() error = %v", err)
	}
	if err := db.MigrateUp(ctx, pools.migrator, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); err != nil {
		t.Fatalf("MigrateUp() after down error = %v", err)
	}

	tables := []string{
		"tenants", "api_keys", "sources", "raw_event_dedup", "raw_events",
		"canonical_events", "ledger_entries", "transactions",
		"routes", "delivery_attempts", "dead_letter_events",
	}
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

	// Verify River schema tables are isolated from tenant RLS.
	var riverRLSEnabled bool
	if err := pools.migrator.QueryRow(ctx, `
		SELECT c.relrowsecurity
		FROM pg_class c
		INNER JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'river' AND c.relname = 'river_job'
	`).Scan(&riverRLSEnabled); err != nil {
		t.Fatalf("inspect river.river_job RLS flag: %v", err)
	}
	if riverRLSEnabled {
		t.Fatal("river.river_job must not have tenant RLS enabled")
	}
}

func TestRLSIntegration_FailClosedCrossTenantAndCrossEnv(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantA := mustNewID(t)
	tenantB := mustNewID(t)
	slugA := "tenant-a-" + tenantA.String()[24:]
	slugB := "tenant-b-" + tenantB.String()[24:]

	provisionTenant(ctx, t, pools.migrator, tenantA, slugA)
	provisionTenant(ctx, t, pools.migrator, tenantB, slugB)

	sourceALive, keyALive, _ := seedTenantEnvResources(ctx, t, pools.app, tenantA, db.EnvLive, "aaaa")
	sourceASandbox, keyASandbox, _ := seedTenantEnvResources(ctx, t, pools.app, tenantA, db.EnvSandbox, "bbbb")
	sourceBLive, keyBLive, _ := seedTenantEnvResources(ctx, t, pools.app, tenantB, db.EnvLive, "cccc")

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
				PayloadSha256:     syntheticSHA256(string(payload)),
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

	allTables := []string{"tenants", "api_keys", "sources", "raw_event_dedup", "raw_events"}

	// 1. Fail-closed on unset context across all 5 tables (SELECT = 0, INSERT rejected).
	for _, table := range allTables {
		var count int
		if scanErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM public."+table).Scan(&count); scanErr != nil {
			t.Fatalf("unset-context SELECT on %s returned error: %v", table, scanErr)
		}
		if count != 0 {
			t.Fatalf("unset-context SELECT on %s returned %d rows, want 0 (fail-closed)", table, count)
		}
	}

	_, unsetInsertErr := sqlcgen.New(pools.app).CreateSource(ctx, sqlcgen.CreateSourceParams{
		ID:                      mustNewID(t),
		TenantID:                tenantA,
		Environment:             string(db.EnvLive),
		Name:                    "Unset Context Source",
		Provider:                "stripe",
		Status:                  "active",
		SigningSecretCiphertext: []byte("synthetic_ciphertext"),
		KeyVersion:              1,
		ReplayWindowSeconds:     300,
		Config:                  []byte(`{}`),
	})
	assertPGErrorCode(t, unsetInsertErr, "42501", "unset-context INSERT into sources")

	// 2. Fail-closed on empty-string reset context (simulating PgBouncer RESET) and invalid app.environment.
	for _, tcCase := range []struct {
		name string
		tid  string
		env  string
	}{
		{name: "empty strings", tid: "", env: ""},
		{name: "invalid environment", tid: tenantA.String(), env: "staging"},
	} {
		t.Run(tcCase.name, func(t *testing.T) {
			checkTx, txErr := pools.app.Begin(ctx)
			if txErr != nil {
				t.Fatalf("begin %s tx: %v", tcCase.name, txErr)
			}
			defer func() {
				if rbErr := checkTx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
					t.Errorf("rollback %s tx: %v", tcCase.name, rbErr)
				}
			}()
			if _, execErr := checkTx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true), set_config('app.environment', $2, true)", tcCase.tid, tcCase.env); execErr != nil {
				t.Fatalf("%s set_config: %v", tcCase.name, execErr)
			}
			for _, table := range allTables {
				var count int
				if scanErr := checkTx.QueryRow(ctx, "SELECT count(*) FROM public."+table).Scan(&count); scanErr != nil {
					t.Fatalf("%s SELECT on %s returned error: %v", tcCase.name, table, scanErr)
				}
				if count != 0 {
					t.Fatalf("%s SELECT on %s returned %d rows, want 0", tcCase.name, table, count)
				}
			}
		})
	}

	// 3. Cross-tenant & cross-env isolation across all 5 tables (including raw_event_dedup).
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
		if _, qErr := q.GetRawEventDedup(txCtx, sqlcgen.GetRawEventDedupParams{
			TenantID:        tenantB,
			SourceID:        sourceBLive,
			ExternalEventID: "evt_b_live_001",
		}); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant B raw_event_dedup: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetRawEventDedup(txCtx, sqlcgen.GetRawEventDedupParams{
			TenantID:        tenantA,
			SourceID:        sourceASandbox,
			ExternalEventID: "evt_a_sandbox_001",
		}); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant A (sandbox) raw_event_dedup: err=%v, want ErrNoRows", qErr)
		}

		// Verify Tenant A (live) DOES see its own rows.
		if gotTenant, qErr := q.GetTenantByID(txCtx, tenantA); qErr != nil || gotTenant.ID != tenantA {
			t.Fatalf("Tenant A failed to read own tenant: got=%+v err=%v", gotTenant, qErr)
		}
		gotEvent, qErr := q.GetRawEventByID(txCtx, eventALive)
		if qErr != nil || gotEvent.ID != eventALive || gotEvent.SourceID != sourceALive {
			t.Fatalf("Tenant A (live) own event = (%+v, %v)", gotEvent, qErr)
		}

		// Cross-tenant mutation attempts must affect 0 rows.
		if _, qErr := q.RevokeAPIKey(txCtx, keyBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A revoked Tenant B key: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.ClearSecondarySourceSecret(txCtx, sourceBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A cleared Tenant B secondary source secret: err=%v, want ErrNoRows", qErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("Tenant A live assertions failed: %v", txErr)
	}

	// 4. Sandbox session must NOT mutate public.tenants (prevents sandbox -> live DoS / self-unsuspension).
	tcASandbox := db.TenantContext{TenantID: tenantA, Environment: db.EnvSandbox}
	tenantUpdateErr := db.WithTenantTx(ctx, pools.app, tcASandbox, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, "UPDATE public.tenants SET status = 'suspended' WHERE id = $1", tenantA)
		return execErr
	})
	assertPGErrorCode(t, tenantUpdateErr, "42501", "sandbox UPDATE public.tenants as bronze_app")

	tenantInsertErr := db.WithTenantTx(ctx, pools.app, tcASandbox, func(txCtx context.Context, tx pgx.Tx) error {
		_, insertErr := sqlcgen.New(tx).CreateTenant(txCtx, sqlcgen.CreateTenantParams{
			ID:     mustNewID(t),
			Name:   "Rogue Tenant",
			Slug:   "rogue-tenant-001",
			Status: "active",
		})
		return insertErr
	})
	assertPGErrorCode(t, tenantInsertErr, "42501", "INSERT public.tenants as bronze_app")

	// 5. Cross-tenant & cross-environment INSERT spoofs (sources and raw_event_dedup) fail with 42501.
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
	assertPGErrorCode(t, spoofTenantErr, "42501", "cross-tenant INSERT sources")

	spoofEnvDedupErr := db.WithTenantTx(ctx, pools.app, tcASandbox, func(txCtx context.Context, tx pgx.Tx) error {
		_, insertErr := sqlcgen.New(tx).InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        tenantA,
			Environment:     string(db.EnvLive),
			SourceID:        sourceALive,
			ExternalEventID: "evt_spoof_env_001",
			RawEventID:      mustNewID(t),
		})
		return insertErr
	})
	assertPGErrorCode(t, spoofEnvDedupErr, "42501", "cross-env INSERT raw_event_dedup")

	// 6. bronze_app must have no DELETE privilege on any of the 5 tables.
	for _, table := range allTables {
		delErr := db.WithTenantTx(ctx, pools.app, tcALive, func(txCtx context.Context, tx pgx.Tx) error {
			_, execErr := tx.Exec(txCtx, "DELETE FROM public."+table)
			return execErr
		})
		assertPGErrorCode(t, delErr, "42501", "DELETE public."+table+" as bronze_app")
	}

	// 7. Tenant A (sandbox) sees its own rows and not live.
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
	provisionTenant(ctx, t, pools.migrator, tenantID, slug)
	sourceID, _, _ := seedTenantEnvResources(ctx, t, pools.app, tenantID, db.EnvLive, "dddd")
	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}

	riverClient, err := queue.NewInsertOnlyClient(pools.app, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	rawID := mustNewID(t)
	extID := "evt_dedup_atomic_001"
	payload := []byte(`{"id":"evt_dedup_atomic_001","amount_minor":5000,"currency":"USD"}`)

	// 1. Single atomic tx: set_config + raw_event_dedup + raw_events + riverClient.InsertTx.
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
			PayloadSha256:     syntheticSHA256(string(payload)),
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

	// 2. Atomic rollback verification: returning an error rolls back dedup, raw_events, and river_job together.
	var jobsBefore int
	if scanErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM river.river_job").Scan(&jobsBefore); scanErr != nil {
		t.Fatalf("count river jobs before rollback: %v", scanErr)
	}
	rbRawID := mustNewID(t)
	rbExtID := "evt_rollback_atomic_001"
	rollbackSentinel := errors.New("intentional rollback")
	rbErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, dedupErr := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        tenantID,
			Environment:     string(db.EnvLive),
			SourceID:        sourceID,
			ExternalEventID: rbExtID,
			RawEventID:      rbRawID,
		}); dedupErr != nil {
			return dedupErr
		}
		if _, rawErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                rbRawID,
			CreatedAt:         time.Now().UTC(),
			TenantID:          tenantID,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			ExternalEventID:   rbExtID,
			Provider:          "stripe",
			ProviderEventType: "charge.succeeded",
			Headers:           []byte(`{}`),
			Payload:           payload,
			PayloadSha256:     syntheticSHA256(string(payload)),
			ContentType:       "application/json",
			RequestID:         "req-rollback",
		}); rawErr != nil {
			return rawErr
		}
		if _, jobErr := riverClient.InsertTx(txCtx, tx, queue.NoopJobArgs{}, nil); jobErr != nil {
			return jobErr
		}
		return rollbackSentinel
	})
	if !errors.Is(rbErr, rollbackSentinel) {
		t.Fatalf("rollback tx err = %v, want %v", rbErr, rollbackSentinel)
	}

	var jobsAfter int
	if scanErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM river.river_job").Scan(&jobsAfter); scanErr != nil {
		t.Fatalf("count river jobs after rollback: %v", scanErr)
	}
	if jobsAfter != jobsBefore {
		t.Fatalf("river_job count after rollback = %d, want %d", jobsAfter, jobsBefore)
	}
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, qErr := q.GetRawEventByID(txCtx, rbRawID); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("rolled-back raw_event still exists: err=%v", qErr)
		}
		if _, qErr := q.GetRawEventDedup(txCtx, sqlcgen.GetRawEventDedupParams{
			TenantID:        tenantID,
			SourceID:        sourceID,
			ExternalEventID: rbExtID,
		}); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("rolled-back raw_event_dedup still exists: err=%v", qErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify rollback state failed: %v", txErr)
	}

	// 3. Duplicate delivery hits ON CONFLICT DO NOTHING -> pgx.ErrNoRows.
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

	// 4. Append-only enforcement: bronze_app blocked by GRANT (42501); bronze_migrator (table owner) blocked by statement trigger (55000).
	updateErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, "UPDATE public.raw_events SET request_id = 'tampered' WHERE id = $1", rawID)
		return execErr
	})
	assertPGErrorCode(t, updateErr, "42501", "UPDATE raw_events as bronze_app")

	deleteErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, "DELETE FROM public.raw_events WHERE id = $1", rawID)
		return execErr
	})
	assertPGErrorCode(t, deleteErr, "42501", "DELETE raw_events as bronze_app")

	_, ownerUpdateErr := pools.migrator.Exec(ctx, "UPDATE public.raw_events SET request_id = 'tampered' WHERE id = $1", rawID)
	assertPGErrorCode(t, ownerUpdateErr, "55000", "UPDATE raw_events as bronze_migrator (append-only trigger)")

	_, ownerDeleteErr := pools.migrator.Exec(ctx, "DELETE FROM public.raw_events WHERE id = $1", rawID)
	assertPGErrorCode(t, ownerDeleteErr, "55000", "DELETE raw_events as bronze_migrator (append-only trigger)")

	_, ownerTruncateErr := pools.migrator.Exec(ctx, "TRUNCATE public.raw_events CASCADE")
	assertPGErrorCode(t, ownerTruncateErr, "55000", "TRUNCATE raw_events as bronze_migrator (append-only trigger)")
}

func TestRLSIntegration_SecurityDefinerBootstrapAndSimpleProtocol(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantID := mustNewID(t)
	slug := "tenant-boot-" + tenantID.String()[24:]
	provisionTenant(ctx, t, pools.migrator, tenantID, slug)
	sourceID, _, _ := seedTenantEnvResources(ctx, t, pools.app, tenantID, db.EnvLive, "eeee")

	activeSalt := []byte("0123456789abcdef")
	activeHash := syntheticSaltedHash(activeSalt, "active-secret")
	revokedHash := syntheticSaltedHash(activeSalt, "revoked-secret")
	expiredHash := syntheticSaltedHash(activeSalt, "expired-secret")
	pastTime := time.Now().UTC().Add(-1 * time.Hour)

	pausedSourceID := mustNewID(t)
	disabledSourceID := mustNewID(t)
	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)

		// Rotate source secrets so both primary (v2) and secondary (v1) ciphertexts are populated.
		if _, rotErr := q.RotateSourceSecrets(txCtx, sqlcgen.RotateSourceSecretsParams{
			ID:                      sourceID,
			SigningSecretCiphertext: []byte("synthetic_v2_primary_ciphertext"),
			KeyVersion:              2,
		}); rotErr != nil {
			return fmt.Errorf("rotate source secrets: %w", rotErr)
		}

		// Create a paused source (returned for 503 Retry-After) and a disabled source (hidden / 404).
		if _, pausedErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      pausedSourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Paused Source",
			Provider:                "stripe",
			Status:                  "paused",
			SigningSecretCiphertext: []byte("synthetic_paused_ciphertext"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); pausedErr != nil {
			return fmt.Errorf("create paused source: %w", pausedErr)
		}

		if _, disabledErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      disabledSourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Disabled Source",
			Provider:                "stripe",
			Status:                  "disabled",
			SigningSecretCiphertext: []byte("synthetic_disabled_ciphertext"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); disabledErr != nil {
			return fmt.Errorf("create disabled source: %w", disabledErr)
		}

		if _, activeErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          mustNewID(t),
			TenantID:    tenantID,
			Environment: string(db.EnvLive),
			Name:        "Active Key",
			KeyPrefix:   "brz_live_ffff",
			KeySalt:     activeSalt,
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
			KeyPrefix:   "brz_live_gggg",
			KeySalt:     activeSalt,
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
			KeyPrefix:   "brz_live_hhhh",
			KeySalt:     activeSalt,
			KeyHash:     expiredHash,
			Scopes:      []string{"read"},
			ExpiresAt:   &pastTime,
		})
		return expiredErr
	}); txErr != nil {
		t.Fatalf("seed bootstrap fixtures failed: %v", txErr)
	}

	// Connect as bronze_app using PgBouncer-compatible QueryExecModeSimpleProtocol.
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

	// 1. ResolveSourceContext returns dual-secret rotated metadata with NO tenant context set.
	resolved, err := db.ResolveSourceContext(ctx, simplePool, sourceID)
	if err != nil {
		t.Fatalf("ResolveSourceContext() error = %v", err)
	}
	if resolved.TenantID != tenantID || resolved.Environment != db.EnvLive || resolved.Provider != "stripe" {
		t.Fatalf("unexpected resolved source: %s", resolved)
	}
	if resolved.KeyVersion != 2 || resolved.SecondaryKeyVersion == nil || *resolved.SecondaryKeyVersion != 1 {
		t.Fatalf("rotated key versions = (primary=%d, secondary=%v), want (2, 1)", resolved.KeyVersion, resolved.SecondaryKeyVersion)
	}
	if string(resolved.SigningSecretCiphertext) != "synthetic_v2_primary_ciphertext" ||
		string(resolved.SecondarySecretCiphertext) != "synthetic_aes256gcm_ciphertext_bytes" {
		t.Fatal("rotated primary/secondary ciphertexts did not match expected values")
	}

	// Unknown and disabled sources return ErrNoRows; paused source returns status="paused" for 503 Retry-After.
	if _, missingErr := db.ResolveSourceContext(ctx, simplePool, mustNewID(t)); !errors.Is(missingErr, pgx.ErrNoRows) {
		t.Fatalf("unknown source ResolveSourceContext err = %v, want ErrNoRows", missingErr)
	}
	if _, disabledErr := db.ResolveSourceContext(ctx, simplePool, disabledSourceID); !errors.Is(disabledErr, pgx.ErrNoRows) {
		t.Fatalf("disabled source ResolveSourceContext err = %v, want ErrNoRows", disabledErr)
	}
	pausedResolved, pausedErr := db.ResolveSourceContext(ctx, simplePool, pausedSourceID)
	if pausedErr != nil || pausedResolved.Status != "paused" {
		t.Fatalf("paused source ResolveSourceContext = (%s, %v), want status=paused", pausedResolved, pausedErr)
	}

	// 2. AuthenticateAPIKey by unique prefix returns salt + hash for constant-time Go verification.
	authed, err := db.AuthenticateAPIKey(ctx, simplePool, "brz_live_ffff")
	if err != nil {
		t.Fatalf("AuthenticateAPIKey(active) error = %v", err)
	}
	if authed.TenantID != tenantID || authed.Environment != db.EnvLive || !authed.HasScope("ingest") {
		t.Fatalf("unexpected authenticated key: %s", authed)
	}
	if !authed.VerifyHash(syntheticSaltedHash(authed.KeySalt, "active-secret")) {
		t.Fatal("VerifyHash failed for valid salted API key")
	}
	if authed.VerifyHash(syntheticSaltedHash(authed.KeySalt, "wrong-secret")) {
		t.Fatal("VerifyHash succeeded for invalid API key")
	}

	if _, revErr := db.AuthenticateAPIKey(ctx, simplePool, "brz_live_gggg"); !errors.Is(revErr, pgx.ErrNoRows) {
		t.Fatalf("revoked key AuthenticateAPIKey err = %v, want ErrNoRows", revErr)
	}
	if _, expErr := db.AuthenticateAPIKey(ctx, simplePool, "brz_live_hhhh"); !errors.Is(expErr, pgx.ErrNoRows) {
		t.Fatalf("expired key AuthenticateAPIKey err = %v, want ErrNoRows", expErr)
	}

	// 3. Verify WithTenantTx + sqlcgen also works over SimpleProtocol.
	if txErr := db.WithTenantTx(ctx, simplePool, authed.TenantContext(), func(txCtx context.Context, tx pgx.Tx) error {
		sources, listErr := sqlcgen.New(tx).ListSources(txCtx)
		if listErr != nil {
			return listErr
		}
		if len(sources) != 3 {
			t.Fatalf("ListSources over SimpleProtocol len = %d, want 3", len(sources))
		}
		return nil
	}); txErr != nil {
		t.Fatalf("WithTenantTx over SimpleProtocol failed: %v", txErr)
	}

	// 4. Suspending the tenant (via bronze_migrator) immediately blocks both bootstrap lookups.
	if _, suspErr := pools.migrator.Exec(ctx, "UPDATE public.tenants SET status = 'suspended' WHERE id = $1", tenantID); suspErr != nil {
		t.Fatalf("suspend tenant: %v", suspErr)
	}
	if _, srcErr := db.ResolveSourceContext(ctx, simplePool, sourceID); !errors.Is(srcErr, pgx.ErrNoRows) {
		t.Fatalf("suspended tenant ResolveSourceContext err = %v, want ErrNoRows", srcErr)
	}
	if _, keyErr := db.AuthenticateAPIKey(ctx, simplePool, "brz_live_ffff"); !errors.Is(keyErr, pgx.ErrNoRows) {
		t.Fatalf("suspended tenant AuthenticateAPIKey err = %v, want ErrNoRows", keyErr)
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
