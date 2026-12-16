package ledger_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/queue"
)

func setupLedgerTestPools(t *testing.T) (migratorPool, appPool *pgxpool.Pool) {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres ledger integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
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

	if mErr := db.MigrateUp(ctx, migratorPool, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); mErr != nil {
		t.Fatalf("MigrateUp() error = %v", mErr)
	}

	appPool, err = db.NewPool(ctx, db.PoolConfig{
		DatabaseURL: config.Secret(appURL),
		MaxConns:    8,
		MinConns:    1,
	})
	if err != nil {
		t.Fatalf("connect bronze_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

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
		t.Fatalf("ledger integration tests must run as bronze_app (NOBYPASSRLS, NOSUPERUSER); got role=%q bypassrls=%v superuser=%v", roleName, bypassRLS, superUser)
	}

	return migratorPool, appPool
}

func mustID(t *testing.T) uuid.UUID {
	t.Helper()
	id, err := db.NewID()
	if err != nil {
		t.Fatalf("db.NewID() error = %v", err)
	}
	return id
}

func insertRawWebhook(
	ctx context.Context,
	t *testing.T,
	appPool *pgxpool.Pool,
	tenantCtx db.TenantContext,
	sourceID uuid.UUID,
	provider string,
	extEventID string,
	providerEventType string,
	body []byte,
	createdAt time.Time,
) queue.NormalizeRawEventArgs {
	t.Helper()

	rawID := mustID(t)
	sum := sha256.Sum256(body)
	if err := db.WithTenantTx(ctx, appPool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, dErr := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        tenantCtx.TenantID,
			Environment:     string(tenantCtx.Environment),
			SourceID:        sourceID,
			ExternalEventID: extEventID,
			RawEventID:      rawID,
		}); dErr != nil {
			return dErr
		}
		_, rErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                rawID,
			CreatedAt:         createdAt.UTC(),
			TenantID:          tenantCtx.TenantID,
			Environment:       string(tenantCtx.Environment),
			SourceID:          sourceID,
			ExternalEventID:   extEventID,
			Provider:          provider,
			ProviderEventType: providerEventType,
			Headers:           []byte(`{}`),
			Payload:           body,
			PayloadSha256:     sum[:],
			ContentType:       "application/json",
			RequestID:         "req_syn_" + extEventID,
		})
		return rErr
	}); err != nil {
		t.Fatalf("insertRawWebhook(%s) error = %v", extEventID, err)
	}

	return queue.NormalizeRawEventArgs{
		TenantID:          tenantCtx.TenantID,
		Environment:       string(tenantCtx.Environment),
		SourceID:          sourceID,
		RawEventID:        rawID,
		RawEventCreatedAt: createdAt.UTC(),
		Provider:          provider,
		RequestID:         "req_syn_" + extEventID,
	}
}

func TestLedgerIntegrationNormalizationProjectionRLSAndAPIs(t *testing.T) {
	migratorPool, appPool := setupLedgerTestPools(t)
	ctx := t.Context()

	tenantA := mustID(t)
	tenantB := mustID(t)
	for _, tc := range []struct {
		id   uuid.UUID
		slug string
	}{
		{id: tenantA, slug: "ledger-a-" + tenantA.String()[:8]},
		{id: tenantB, slug: "ledger-b-" + tenantB.String()[:8]},
	} {
		if _, err := sqlcgen.New(migratorPool).CreateTenant(ctx, sqlcgen.CreateTenantParams{
			ID:     tc.id,
			Name:   "Tenant " + tc.slug,
			Slug:   tc.slug,
			Status: "active",
		}); err != nil {
			t.Fatalf("CreateTenant(%s) error = %v", tc.slug, err)
		}
	}

	tenantALive := db.TenantContext{TenantID: tenantA, Environment: db.EnvLive}
	tenantASandbox := db.TenantContext{TenantID: tenantA, Environment: db.EnvSandbox}
	tenantBLive := db.TenantContext{TenantID: tenantB, Environment: db.EnvLive}

	// Provision Stripe + Custom HMAC sources under tenantA/live and API keys across tenants & environments.
	stripeSourceID := mustID(t)
	customSourceID := mustID(t)
	customCfg := []byte(`{
		"timestamp_header": "",
		"mapping": {
			"external_event_id": "$.event_id",
			"event_type": "$.kind",
			"external_object_id": "$.wire_id",
			"occurred_at": "$.ts",
			"amount_minor": "$.amount_minor",
			"default_currency": "EUR",
			"default_direction": "credit",
			"default_status": "settled"
		}
	}`)

	if err := db.WithTenantTx(ctx, appPool, tenantALive, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, err := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      stripeSourceID,
			TenantID:                tenantA,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Live",
			Provider:                "stripe",
			Status:                  "active",
			SigningSecretCiphertext: []byte("synthetic_ciphertext_stripe"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); err != nil {
			return err
		}
		_, err := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      customSourceID,
			TenantID:                tenantA,
			Environment:             string(db.EnvLive),
			Name:                    "Partner Wire",
			Provider:                "custom_hmac",
			Status:                  "active",
			SigningSecretCiphertext: []byte("synthetic_ciphertext_custom"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  customCfg,
		})
		return err
	}); err != nil {
		t.Fatalf("provision sources error = %v", err)
	}

	provisionAPIKey := func(tCtx db.TenantContext, scopes []string) string {
		t.Helper()
		plain, prefix, salt, hash, err := crypto.GenerateAPIKey(string(tCtx.Environment))
		if err != nil {
			t.Fatalf("GenerateAPIKey() error = %v", err)
		}
		if err := db.WithTenantTx(ctx, appPool, tCtx, func(txCtx context.Context, tx pgx.Tx) error {
			_, cErr := sqlcgen.New(tx).CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
				ID:          mustID(t),
				TenantID:    tCtx.TenantID,
				Environment: string(tCtx.Environment),
				Name:        "Test Key",
				KeyPrefix:   prefix,
				KeySalt:     salt,
				KeyHash:     hash,
				Scopes:      scopes,
			})
			return cErr
		}); err != nil {
			t.Fatalf("CreateAPIKey() error = %v", err)
		}
		return plain
	}

	keyALiveRead := provisionAPIKey(tenantALive, []string{"read"})
	keyALiveIngest := provisionAPIKey(tenantALive, []string{"ingest"})
	keyASandboxRead := provisionAPIKey(tenantASandbox, []string{"read"})
	keyBLiveRead := provisionAPIKey(tenantBLive, []string{"read"})

	// Build insert-only River client + Normalizer with a live FanOutPlanner enqueueing DeliverEventArgs via InsertManyTx.
	riverClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}
	registry, err := ingest.NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}

	routeID := mustID(t)
	failFanOut := false
	planner := ledger.FanOutPlannerFunc(func(_ context.Context, _ pgx.Tx, ev domain.CanonicalEvent) ([]river.InsertManyParams, error) {
		if failFanOut {
			return nil, errors.New("synthetic fan-out planner failure")
		}
		return []river.InsertManyParams{
			{
				Args: queue.DeliverEventArgs{
					TenantID:         ev.TenantID,
					Environment:      string(ev.Environment),
					CanonicalEventID: ev.ID,
					RouteID:          routeID,
				},
			},
		}, nil
	})
	normalizer, err := ledger.NewNormalizer(appPool, registry, riverClient, planner)
	if err != nil {
		t.Fatalf("NewNormalizer() error = %v", err)
	}

	baseTime := time.Date(2025, 5, 1, 10, 0, 0, 0, time.UTC)

	// 1. Ingest & normalize a realistic Stripe sequence on pi_syn_int_1:
	//    - payment_intent.succeeded (5000 USD)
	//    - charge.succeeded (dual subscription 5000 USD + 145 USD fee) -> amount_minor stays 5000!
	//    - late out-of-order payment_intent.created (pending, earlier timestamp) -> status stays settled!
	//    - partial refund 1 (1500 USD) -> refunded_amount_minor = 1500, status = settled
	//    - full refund 2 (3500 USD, total 5000) -> refunded_amount_minor = 5000, status = reversed
	//    Plus 1 Custom HMAC EUR wire settled event.
	jobs := []queue.NormalizeRawEventArgs{
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_int_pi_ok", "payment_intent.succeeded",
			[]byte(`{"id":"evt_int_pi_ok","object":"event","type":"payment_intent.succeeded","created":1746093600,"data":{"object":{"id":"pi_syn_int_1","object":"payment_intent","amount":5000,"amount_received":5000,"currency":"usd","status":"succeeded","created":1746093600}}}`),
			baseTime),
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_int_ch_ok", "charge.succeeded",
			[]byte(`{"id":"evt_int_ch_ok","object":"event","type":"charge.succeeded","created":1746093602,"data":{"object":{"id":"ch_syn_int_1","object":"charge","amount":5000,"amount_captured":5000,"currency":"usd","captured":true,"paid":true,"payment_intent":"pi_syn_int_1","balance_transaction":{"id":"txn_syn_1","fee":145,"currency":"usd"},"status":"succeeded","created":1746093602}}}`),
			baseTime.Add(2*time.Second)),
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_int_pi_late", "payment_intent.created",
			[]byte(`{"id":"evt_int_pi_late","object":"event","type":"payment_intent.created","created":1746093590,"data":{"object":{"id":"pi_syn_int_1","object":"payment_intent","amount":5000,"currency":"usd","status":"requires_payment_method","created":1746093590}}}`),
			baseTime.Add(3*time.Second)),
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_int_ref_1", "charge.refunded",
			[]byte(`{"id":"evt_int_ref_1","object":"event","type":"charge.refunded","created":1746093610,"data":{"object":{"id":"ch_syn_int_1","object":"charge","amount":5000,"amount_captured":5000,"amount_refunded":1500,"refunded":false,"currency":"usd","payment_intent":"pi_syn_int_1","created":1746093602},"previous_attributes":{"amount_refunded":0}}}`),
			baseTime.Add(10*time.Second)),
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_int_ref_2", "charge.refunded",
			[]byte(`{"id":"evt_int_ref_2","object":"event","type":"charge.refunded","created":1746093620,"data":{"object":{"id":"ch_syn_int_1","object":"charge","amount":5000,"amount_captured":5000,"amount_refunded":5000,"refunded":true,"currency":"usd","payment_intent":"pi_syn_int_1","created":1746093602},"previous_attributes":{"amount_refunded":1500}}}`),
			baseTime.Add(20*time.Second)),
		insertRawWebhook(ctx, t, appPool, tenantALive, customSourceID, "custom_hmac", "evt_int_wire_1", "transfer.created",
			[]byte(`{"event_id":"evt_int_wire_1","kind":"transfer.created","wire_id":"wire_syn_int_99","ts":"2025-05-01T10:01:00Z","amount_minor":75000}`),
			baseTime.Add(60*time.Second)),
	}

	for _, job := range jobs {
		if normErr := normalizer.NormalizeRawEvent(ctx, job); normErr != nil {
			t.Fatalf("NormalizeRawEvent(%s) error = %v", job.RawEventID, normErr)
		}
	}

	// 2. River at-least-once safety: re-running NormalizeRawEvent for evt_int_ref_1 must be a clean no-op
	// (no duplicate canonical_events, no duplicate ledger_entries, no doubled refunded_amount_minor, no extra fan-out job).
	if replayErr := normalizer.NormalizeRawEvent(ctx, jobs[3]); replayErr != nil {
		t.Fatalf("NormalizeRawEvent(at-least-once replay) error = %v", replayErr)
	}

	// Verify exact count of enqueued routing.deliver_event River jobs (6 unique canonical events, not 7!).
	var fanOutCount int
	if qErr := appPool.QueryRow(ctx,
		`SELECT count(*) FROM river.river_job WHERE kind = $1 AND args->>'route_id' = $2`,
		queue.DeliverEventKind, routeID.String(),
	).Scan(&fanOutCount); qErr != nil {
		t.Fatalf("count river fan-out jobs: %v", qErr)
	}
	if fanOutCount != len(jobs) {
		t.Fatalf("fan-out river job count = %d, want %d", fanOutCount, len(jobs))
	}

	// 3. Atomic rollback check: if FanOutPlanner fails, canonical_events/ledger_entries/transactions all roll back.
	rollbackJob := insertRawWebhook(ctx, t, appPool, tenantALive, customSourceID, "custom_hmac", "evt_int_rollback", "transfer.created",
		[]byte(`{"event_id":"evt_int_rollback","kind":"transfer.created","wire_id":"wire_syn_rollback","ts":"2025-05-01T10:02:00Z","amount_minor":9900}`),
		baseTime.Add(120*time.Second))
	failFanOut = true
	if rbErr := normalizer.NormalizeRawEvent(ctx, rollbackJob); rbErr == nil {
		t.Fatal("expected error when FanOutPlanner fails")
	}
	failFanOut = false

	// 4. Deterministic unparseable payload cancels the River job cleanly (*river.JobCancelError).
	badJob := insertRawWebhook(ctx, t, appPool, tenantALive, customSourceID, "custom_hmac", "evt_int_bad_float", "transfer.created",
		[]byte(`{"event_id":"evt_int_bad_float","kind":"transfer.created","wire_id":"wire_bad","ts":"2025-05-01T10:03:00Z","amount_minor":19.99}`),
		baseTime.Add(180*time.Second))
	badErr := normalizer.NormalizeRawEvent(ctx, badJob)
	var cancelErr *river.JobCancelError
	if !errors.As(badErr, &cancelErr) {
		t.Fatalf("expected *river.JobCancelError for floating-point amount payload, got %v", badErr)
	}

	// 4b. Non-financial Stripe event (account.updated) persists in canonical_events with 0 ledger entries and 0 transactions.
	nonFinJob := insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_int_acct_upd", "account.updated",
		[]byte(`{"id":"evt_int_acct_upd","object":"event","type":"account.updated","created":1746093690,"data":{"object":{"id":"acct_syn_nonfin_1","object":"account","charges_enabled":true,"payouts_enabled":true}}}`),
		baseTime.Add(90*time.Second))
	if nfErr := normalizer.NormalizeRawEvent(ctx, nonFinJob); nfErr != nil {
		t.Fatalf("NormalizeRawEvent(non-financial account.updated) error = %v", nfErr)
	}

	// 4c. Out-of-order compensating credits in Postgres:
	//     - refund.failed (credit 2000) arriving BEFORE charge.refunded (debit 2000) -> exact commutative refunded_amount_minor = 0!
	//     - charge.dispute.closed (won, credit 1500) arriving BEFORE charge.dispute.created (debit 1500) -> exact commutative disputed_amount_minor = 0!
	oooJobs := []queue.NormalizeRawEventArgs{
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_ooo_pi_settle", "payment_intent.succeeded",
			[]byte(`{"id":"evt_ooo_pi_settle","object":"event","type":"payment_intent.succeeded","created":1746093700,"data":{"object":{"id":"pi_syn_ooo_comm","object":"payment_intent","amount":8000,"amount_received":8000,"currency":"usd","status":"succeeded","created":1746093700}}}`),
			baseTime.Add(100*time.Second)),
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_ooo_ref_failed_first", "refund.failed",
			[]byte(`{"id":"evt_ooo_ref_failed_first","object":"event","type":"refund.failed","created":1746093705,"data":{"object":{"id":"re_syn_ooo_1","object":"refund","amount":2000,"currency":"usd","payment_intent":"pi_syn_ooo_comm","charge":"ch_syn_ooo_comm","status":"failed","created":1746093705}}}`),
			baseTime.Add(105*time.Second)),
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_ooo_ref_debit_second", "charge.refunded",
			[]byte(`{"id":"evt_ooo_ref_debit_second","object":"event","type":"charge.refunded","created":1746093704,"data":{"object":{"id":"ch_syn_ooo_comm","object":"charge","amount":8000,"amount_captured":8000,"amount_refunded":2000,"refunded":false,"currency":"usd","payment_intent":"pi_syn_ooo_comm","created":1746093700},"previous_attributes":{"amount_refunded":0}}}`),
			baseTime.Add(106*time.Second)),
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_ooo_dp_won_first", "charge.dispute.closed",
			[]byte(`{"id":"evt_ooo_dp_won_first","object":"event","type":"charge.dispute.closed","created":1746093708,"data":{"object":{"id":"dp_syn_ooo_1","object":"dispute","amount":1500,"currency":"usd","payment_intent":"pi_syn_ooo_comm","charge":"ch_syn_ooo_comm","status":"won","created":1746093708}}}`),
			baseTime.Add(108*time.Second)),
		insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_ooo_dp_created_second", "charge.dispute.created",
			[]byte(`{"id":"evt_ooo_dp_created_second","object":"event","type":"charge.dispute.created","created":1746093707,"data":{"object":{"id":"dp_syn_ooo_1","object":"dispute","amount":1500,"currency":"usd","payment_intent":"pi_syn_ooo_comm","charge":"ch_syn_ooo_comm","status":"needs_response","created":1746093707}}}`),
			baseTime.Add(109*time.Second)),
	}
	for _, j := range oooJobs {
		if jErr := normalizer.NormalizeRawEvent(ctx, j); jErr != nil {
			t.Fatalf("NormalizeRawEvent(ooo %s) error = %v", j.RawEventID, jErr)
		}
	}

	// 4d. Concurrent normalization of two distinct raw events targeting the SAME external_object_id
	//     exercises InsertTransactionIfNotExists conflict -> SELECT ... FOR UPDATE locking cleanly.
	concJob1 := insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_conc_pi_ok", "payment_intent.succeeded",
		[]byte(`{"id":"evt_conc_pi_ok","object":"event","type":"payment_intent.succeeded","created":1746093800,"data":{"object":{"id":"pi_syn_concurrent","object":"payment_intent","amount":4500,"amount_received":4500,"currency":"usd","status":"succeeded","created":1746093800}}}`),
		baseTime.Add(200*time.Second))
	concJob2 := insertRawWebhook(ctx, t, appPool, tenantALive, stripeSourceID, "stripe", "evt_conc_ref_1", "charge.refunded",
		[]byte(`{"id":"evt_conc_ref_1","object":"event","type":"charge.refunded","created":1746093805,"data":{"object":{"id":"ch_syn_conc","object":"charge","amount":4500,"amount_captured":4500,"amount_refunded":1200,"refunded":false,"currency":"usd","payment_intent":"pi_syn_concurrent","created":1746093800},"previous_attributes":{"amount_refunded":0}}}`),
		baseTime.Add(205*time.Second))

	var (
		wg       sync.WaitGroup
		concErrs [2]error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		concErrs[0] = normalizer.NormalizeRawEvent(ctx, concJob1)
	}()
	go func() {
		defer wg.Done()
		concErrs[1] = normalizer.NormalizeRawEvent(ctx, concJob2)
	}()
	wg.Wait()
	if concErrs[0] != nil || concErrs[1] != nil {
		t.Fatalf("concurrent NormalizeRawEvent errors = (%v, %v)", concErrs[0], concErrs[1])
	}

	// 5. Verify bronze_app RLS fail-closed behavior, cross-tenant FK enforcement, and append-only immutability triggers.
	var unsetEvents, unsetEntries, unsetTxs int
	if qErr := appPool.QueryRow(ctx, "SELECT count(*) FROM public.canonical_events").Scan(&unsetEvents); qErr != nil {
		t.Fatalf("unset RLS SELECT canonical_events error = %v", qErr)
	}
	if qErr := appPool.QueryRow(ctx, "SELECT count(*) FROM public.ledger_entries").Scan(&unsetEntries); qErr != nil {
		t.Fatalf("unset RLS SELECT ledger_entries error = %v", qErr)
	}
	if qErr := appPool.QueryRow(ctx, "SELECT count(*) FROM public.transactions").Scan(&unsetTxs); qErr != nil {
		t.Fatalf("unset RLS SELECT transactions error = %v", qErr)
	}
	if unsetEvents != 0 || unsetEntries != 0 || unsetTxs != 0 {
		t.Fatalf("unset RLS context leaked rows: events=%d entries=%d txs=%d", unsetEvents, unsetEntries, unsetTxs)
	}

	// Append-only UPDATE/DELETE enforcement as bronze_app (SQLSTATE 42501 permission denied).
	assertPGCode := func(err error, wantCode, label string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s succeeded, want Postgres SQLSTATE %s", label, wantCode)
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != wantCode {
			t.Fatalf("%s error = %v, want Postgres SQLSTATE %s", label, err, wantCode)
		}
	}

	// Cross-tenant FK check: inserting a canonical_events row under tenantB referencing tenantA's raw_events
	// MUST fail with SQLSTATE 23503 (foreign_key_violation) under tenantB RLS context!
	tenantBSourceID := mustID(t)
	if bSrcErr := db.WithTenantTx(ctx, appPool, tenantBLive, func(txCtx context.Context, tx pgx.Tx) error {
		_, cErr := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      tenantBSourceID,
			TenantID:                tenantB,
			Environment:             string(db.EnvLive),
			Name:                    "Tenant B Stripe",
			Provider:                "stripe",
			Status:                  "active",
			SigningSecretCiphertext: []byte("synthetic_ciphertext_b"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return cErr
	}); bSrcErr != nil {
		t.Fatalf("provision tenantB source: %v", bSrcErr)
	}
	crossFKErr := db.WithTenantTx(ctx, appPool, tenantBLive, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, `
			INSERT INTO public.canonical_events (
				id, tenant_id, environment, source_id, raw_event_id, raw_event_created_at,
				provider, provider_event_type, external_event_id, event_type, external_object_id,
				occurred_at, data, metadata
			) VALUES ($1, $2, 'live', $3, $4, $5, 'stripe', 'payment_intent.succeeded', 'evt_cross_fk', 'payment.succeeded', 'pi_cross', now(), '{}'::jsonb, '{}'::jsonb)
		`, mustID(t), tenantB, tenantBSourceID, jobs[0].RawEventID, jobs[0].RawEventCreatedAt)
		return execErr
	})
	assertPGCode(crossFKErr, "23503", "cross-tenant canonical_events -> raw_events FK")

	for _, dml := range []struct {
		label string
		sql   string
	}{
		{label: "UPDATE canonical_events as bronze_app", sql: "UPDATE public.canonical_events SET event_type = 'payment.failed'"},
		{label: "DELETE canonical_events as bronze_app", sql: "DELETE FROM public.canonical_events"},
		{label: "UPDATE ledger_entries as bronze_app", sql: "UPDATE public.ledger_entries SET amount_minor = 0"},
		{label: "DELETE ledger_entries as bronze_app", sql: "DELETE FROM public.ledger_entries"},
		{label: "DELETE transactions as bronze_app", sql: "DELETE FROM public.transactions"},
	} {
		dmlErr := db.WithTenantTx(ctx, appPool, tenantALive, func(txCtx context.Context, tx pgx.Tx) error {
			_, execErr := tx.Exec(txCtx, dml.sql)
			return execErr
		})
		assertPGCode(dmlErr, "42501", dml.label)
	}

	// Verify append-only triggers ALSO block bronze_migrator (table owner) with SQLSTATE 55000!
	_, ownerDelLE := migratorPool.Exec(ctx, "DELETE FROM public.ledger_entries WHERE tenant_id = $1", tenantA)
	assertPGCode(ownerDelLE, "55000", "DELETE ledger_entries as bronze_migrator")
	_, ownerUpdCE := migratorPool.Exec(ctx, "UPDATE public.canonical_events SET event_type = 'payment.failed' WHERE tenant_id = $1", tenantA)
	assertPGCode(ownerUpdCE, "55000", "UPDATE canonical_events as bronze_migrator")
	_, ownerDelTx := migratorPool.Exec(ctx, "DELETE FROM public.transactions WHERE tenant_id = $1", tenantA)
	assertPGCode(ownerDelTx, "55000", "DELETE transactions as bronze_migrator")

	// 6. Exercise all 5 Huma REST endpoints end-to-end against live bronze_app Postgres + PostgresKeyAuthenticator!
	// Provision admin, expired, and revoked keys for live auth edge-case coverage.
	keyALiveAdmin := provisionAPIKey(tenantALive, []string{"admin"})
	provisionKeyWithState := func(tCtx db.TenantContext, expiresAt *time.Time, revoke bool) string {
		t.Helper()
		plain, prefix, salt, hash, kErr := crypto.GenerateAPIKey(string(tCtx.Environment))
		if kErr != nil {
			t.Fatalf("GenerateAPIKey() error = %v", kErr)
		}
		keyID := mustID(t)
		if txErr := db.WithTenantTx(ctx, appPool, tCtx, func(txCtx context.Context, tx pgx.Tx) error {
			_, cErr := sqlcgen.New(tx).CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
				ID:          keyID,
				TenantID:    tCtx.TenantID,
				Environment: string(tCtx.Environment),
				Name:        "State Test Key",
				KeyPrefix:   prefix,
				KeySalt:     salt,
				KeyHash:     hash,
				Scopes:      []string{"read"},
				ExpiresAt:   expiresAt,
			})
			return cErr
		}); txErr != nil {
			t.Fatalf("CreateAPIKey() error = %v", txErr)
		}
		if revoke {
			if revErr := db.WithTenantTx(ctx, appPool, tCtx, func(txCtx context.Context, tx pgx.Tx) error {
				tag, execErr := tx.Exec(txCtx, "UPDATE public.api_keys SET revoked_at = now() WHERE id = $1", keyID)
				if execErr != nil {
					return execErr
				}
				if tag.RowsAffected() != 1 {
					return errors.New("expected 1 api_key row to be revoked")
				}
				return nil
			}); revErr != nil {
				t.Fatalf("revoke api key: %v", revErr)
			}
		}
		return plain
	}
	pastTime := time.Now().UTC().Add(-time.Hour)
	keyALiveExpired := provisionKeyWithState(tenantALive, &pastTime, false)
	keyALiveRevoked := provisionKeyWithState(tenantALive, nil, true)
	// Same valid prefix as keyALiveRead, wrong secret suffix:
	keyALiveWrongSecret := keyALiveRead[:len(keyALiveRead)-4] + "ZZZZ"

	auth, err := api.NewPostgresKeyAuthenticator(appPool)
	if err != nil {
		t.Fatalf("NewPostgresKeyAuthenticator() error = %v", err)
	}
	store, err := ledger.NewPostgresQueryStore(appPool)
	if err != nil {
		t.Fatalf("NewPostgresQueryStore() error = %v", err)
	}
	srv := api.New(api.Options{
		Authenticator: auth,
		Ledger:        store,
	})

	callAPI := func(path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		return rec
	}

	// Auth lifecycle checks: ingest-only -> 403, expired/revoked/wrong-secret -> 401, admin -> 200.
	if rec := callAPI("/v1/events", keyALiveIngest); rec.Code != http.StatusForbidden {
		t.Fatalf("ingest-only key GET /v1/events status = %d, want 403", rec.Code)
	}
	for _, badKey := range []string{keyALiveExpired, keyALiveRevoked, keyALiveWrongSecret} {
		if rec := callAPI("/v1/events", badKey); rec.Code != http.StatusUnauthorized {
			t.Fatalf("invalid/expired/revoked key GET /v1/events status = %d, want 401", rec.Code)
		}
	}
	if rec := callAPI("/v1/events?limit=1", keyALiveAdmin); rec.Code != http.StatusOK {
		t.Fatalf("admin key GET /v1/events status = %d, want 200", rec.Code)
	}

	// Cursor pagination across all 14 canonical events (6 initial + 1 non-financial + 5 ooo + 2 concurrent; limit=4 -> 4 pages).
	seenEventIDs := make(map[uuid.UUID]struct{})
	var firstTenantAEventID uuid.UUID
	var cursor string
	pages := 0
	for {
		path := "/v1/events?limit=4"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		rec := callAPI(path, keyALiveRead)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", path, rec.Code, rec.Body.String())
		}
		var page ledger.EventPage
		if uErr := json.Unmarshal(rec.Body.Bytes(), &page); uErr != nil {
			t.Fatalf("unmarshal EventPage: %v", uErr)
		}
		pages++
		for _, ev := range page.Data {
			if firstTenantAEventID == uuid.Nil {
				firstTenantAEventID = ev.ID
			}
			if _, dup := seenEventIDs[ev.ID]; dup {
				t.Fatalf("duplicate event ID %s across cursor pages", ev.ID)
			}
			if ev.ExternalEventID == "evt_int_rollback" {
				t.Fatal("rolled-back event leaked into canonical_events")
			}
			seenEventIDs[ev.ID] = struct{}{}
		}
		if !page.HasMore {
			break
		}
		cursor = page.NextCursor
	}
	if len(seenEventIDs) != 14 || pages != 4 {
		t.Fatalf("cursor pagination collected %d events across %d pages, want 14 events across 4 pages", len(seenEventIDs), pages)
	}

	// Date-range filtering on GET /v1/events (from/to narrowing down to the single custom_hmac wire event at baseTime+60s).
	evRangeRec := callAPI("/v1/events?from=2025-05-01T10:00:55Z&to=2025-05-01T10:01:05Z", keyALiveRead)
	if evRangeRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/events?from&to status = %d, body = %s", evRangeRec.Code, evRangeRec.Body.String())
	}
	var evRangePage ledger.EventPage
	if uErr := json.Unmarshal(evRangeRec.Body.Bytes(), &evRangePage); uErr != nil {
		t.Fatalf("unmarshal date-range EventPage: %v", uErr)
	}
	if len(evRangePage.Data) != 1 || evRangePage.Data[0].ExternalEventID != "evt_int_wire_1" {
		t.Fatalf("date-range /v1/events returned %d events (%+v), want 1 (evt_int_wire_1)", len(evRangePage.Data), evRangePage.Data)
	}

	// Cursor pagination across all 4 projected transactions (pi_syn_int_1, wire_syn_int_99, pi_syn_ooo_comm, pi_syn_concurrent; limit=1 -> 4 pages).
	// Note: non-financial account.updated created 0 transaction rows.
	seenTxByObj := make(map[string]ledger.TransactionRecord)
	txCursor := ""
	txPages := 0
	for {
		path := "/v1/transactions?limit=1"
		if txCursor != "" {
			path += "&cursor=" + txCursor
		}
		rec := callAPI(path, keyALiveRead)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", path, rec.Code, rec.Body.String())
		}
		var page ledger.TransactionPage
		if uErr := json.Unmarshal(rec.Body.Bytes(), &page); uErr != nil {
			t.Fatalf("unmarshal TransactionPage: %v", uErr)
		}
		txPages++
		for _, tx := range page.Data {
			if _, dup := seenTxByObj[tx.ExternalObjectID]; dup {
				t.Fatalf("duplicate transaction %q across cursor pages", tx.ExternalObjectID)
			}
			seenTxByObj[tx.ExternalObjectID] = tx
		}
		if !page.HasMore {
			break
		}
		txCursor = page.NextCursor
	}
	if len(seenTxByObj) != 4 || txPages != 4 {
		t.Fatalf("transaction cursor pagination collected %d txs across %d pages, want 4 across 4", len(seenTxByObj), txPages)
	}

	// Verify commutative out-of-order refund.failed + dispute.won totals on pi_syn_ooo_comm!
	oooTx := seenTxByObj["pi_syn_ooo_comm"]
	if oooTx.AmountMinor != 8000 || oooTx.RefundedAmountMinor != 0 || oooTx.DisputedAmountMinor != 0 || oooTx.Status != "settled" {
		t.Fatalf("out-of-order commutative totals mismatch on pi_syn_ooo_comm: %+v", oooTx)
	}

	// Verify concurrent projection on pi_syn_concurrent!
	concTx := seenTxByObj["pi_syn_concurrent"]
	if concTx.AmountMinor != 4500 || concTx.RefundedAmountMinor != 1200 || concTx.Status != "settled" {
		t.Fatalf("concurrent projection mismatch on pi_syn_concurrent: %+v", concTx)
	}

	// Filter GET /v1/transactions for Stripe USD reversed transaction pi_syn_int_1 + date range.
	txRec := callAPI("/v1/transactions?provider=stripe&status=reversed&currency=usd&external_object_id=pi_syn_int_1&from=2025-05-01T09:59:00Z&to=2025-05-01T10:00:30Z", keyALiveRead)
	if txRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/transactions status = %d, body = %s", txRec.Code, txRec.Body.String())
	}
	var txPage ledger.TransactionPage
	if uErr := json.Unmarshal(txRec.Body.Bytes(), &txPage); uErr != nil {
		t.Fatalf("unmarshal TransactionPage: %v", uErr)
	}
	if len(txPage.Data) != 1 {
		t.Fatalf("len(txPage.Data) = %d, want 1", len(txPage.Data))
	}
	piTx := txPage.Data[0]
	if piTx.AmountMinor != 5000 || piTx.RefundedAmountMinor != 5000 || piTx.DisputedAmountMinor != 0 || piTx.Status != "reversed" || piTx.Currency != "USD" {
		t.Fatalf("unexpected projected pi_syn_int_1 transaction: %+v", piTx)
	}

	// GET /v1/transactions/{id} and cursor-paginated GET /v1/transactions/{id}/entries (limit=2 across 6 entries
	// including equal-timestamp tie on charge.succeeded settlement + fee entries -> 3 pages, zero skips/dups!).
	if rec := callAPI("/v1/transactions/"+piTx.ID.String(), keyALiveRead); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/transactions/{id} status = %d", rec.Code)
	}
	seenEntryIDs := make(map[uuid.UUID]struct{})
	entCursor := ""
	entPages := 0
	for {
		path := "/v1/transactions/" + piTx.ID.String() + "/entries?limit=2"
		if entCursor != "" {
			path += "&cursor=" + entCursor
		}
		entRec := callAPI(path, keyALiveRead)
		if entRec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", path, entRec.Code, entRec.Body.String())
		}
		var entPage ledger.EntryPage
		if uErr := json.Unmarshal(entRec.Body.Bytes(), &entPage); uErr != nil {
			t.Fatalf("unmarshal EntryPage: %v", uErr)
		}
		entPages++
		for _, e := range entPage.Data {
			if _, dup := seenEntryIDs[e.ID]; dup {
				t.Fatalf("duplicate ledger entry %s across cursor pages", e.ID)
			}
			seenEntryIDs[e.ID] = struct{}{}
		}
		if !entPage.HasMore {
			break
		}
		entCursor = entPage.NextCursor
	}
	if len(seenEntryIDs) != 6 || entPages != 3 {
		t.Fatalf("entry cursor pagination collected %d entries across %d pages, want 6 across 3", len(seenEntryIDs), entPages)
	}

	// Cross-tenant and cross-environment isolation through ALL HTTP API endpoints:
	// tenantA/sandbox AND tenantB/live must see 0 events, 0 transactions, and get 404 on tenantA/live IDs!
	for _, isolatedKey := range []string{keyASandboxRead, keyBLiveRead} {
		evIsoRec := callAPI("/v1/events", isolatedKey)
		if evIsoRec.Code != http.StatusOK {
			t.Fatalf("isolated GET /v1/events status = %d", evIsoRec.Code)
		}
		var isoEvPage ledger.EventPage
		if uErr := json.Unmarshal(evIsoRec.Body.Bytes(), &isoEvPage); uErr != nil {
			t.Fatalf("unmarshal isolated EventPage: %v", uErr)
		}
		if len(isoEvPage.Data) != 0 {
			t.Fatalf("cross-tenant/env isolation leaked %d events", len(isoEvPage.Data))
		}
		if getEvRec := callAPI("/v1/events/"+firstTenantAEventID.String(), isolatedKey); getEvRec.Code != http.StatusNotFound {
			t.Fatalf("isolated GET /v1/events/{id} status = %d, want 404", getEvRec.Code)
		}

		listRec := callAPI("/v1/transactions", isolatedKey)
		if listRec.Code != http.StatusOK {
			t.Fatalf("isolated GET /v1/transactions status = %d", listRec.Code)
		}
		var isoPage ledger.TransactionPage
		if uErr := json.Unmarshal(listRec.Body.Bytes(), &isoPage); uErr != nil {
			t.Fatalf("unmarshal isolated TransactionPage: %v", uErr)
		}
		if len(isoPage.Data) != 0 {
			t.Fatalf("cross-tenant/env isolation leaked %d transactions", len(isoPage.Data))
		}
		if getRec := callAPI("/v1/transactions/"+piTx.ID.String(), isolatedKey); getRec.Code != http.StatusNotFound {
			t.Fatalf("isolated GET /v1/transactions/{id} status = %d, want 404", getRec.Code)
		}
		if entIsoRec := callAPI("/v1/transactions/"+piTx.ID.String()+"/entries", isolatedKey); entIsoRec.Code != http.StatusNotFound {
			t.Fatalf("isolated GET /v1/transactions/{id}/entries status = %d, want 404", entIsoRec.Code)
		}
	}

	// 7. PgBouncer transaction-pooler compatibility: verify SimpleProtocol=true works with PostgresQueryStore & PostgresKeyAuthenticator.
	simplePool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL:    config.Secret(os.Getenv("BRONZE_TEST_APP_DATABASE_URL")),
		SimpleProtocol: true,
		MaxConns:       2,
		MinConns:       1,
	})
	if err != nil {
		t.Fatalf("NewPool(SimpleProtocol=true) error = %v", err)
	}
	defer simplePool.Close()

	simpleAuth, err := api.NewPostgresKeyAuthenticator(simplePool)
	if err != nil {
		t.Fatalf("NewPostgresKeyAuthenticator(simplePool) error = %v", err)
	}
	simpleStore, err := ledger.NewPostgresQueryStore(simplePool)
	if err != nil {
		t.Fatalf("NewPostgresQueryStore(simplePool) error = %v", err)
	}
	simpleSrv := api.New(api.Options{
		Authenticator: simpleAuth,
		Ledger:        simpleStore,
	})
	simpleReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/transactions?provider=stripe&currency=USD", nil)
	simpleReq.Header.Set("Authorization", "Bearer "+keyALiveRead)
	simpleRec := httptest.NewRecorder()
	simpleSrv.Router.ServeHTTP(simpleRec, simpleReq)
	if simpleRec.Code != http.StatusOK {
		t.Fatalf("SimpleProtocol GET /v1/transactions status = %d, body = %s", simpleRec.Code, simpleRec.Body.String())
	}
}
