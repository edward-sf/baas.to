package routing_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/routing"
)

func setupRoutingTestPools(t *testing.T) (migratorPool, appPool *pgxpool.Pool) {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres routing integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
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
		t.Fatalf("routing integration tests must run as bronze_app (NOBYPASSRLS, NOSUPERUSER); got role=%q bypassrls=%v superuser=%v", roleName, bypassRLS, superUser)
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

func assertPGCode(t *testing.T, err error, wantCode, label string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s succeeded, want Postgres SQLSTATE %s", label, wantCode)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != wantCode {
		t.Fatalf("%s error = %v, want Postgres SQLSTATE %s", label, err, wantCode)
	}
}

func TestRoutingIntegrationCRUDDeliveriesDLQAndRLS(t *testing.T) {
	migratorPool, appPool := setupRoutingTestPools(t)
	ctx := t.Context()

	tenantA := mustID(t)
	tenantB := mustID(t)
	for _, tc := range []struct {
		id   uuid.UUID
		slug string
	}{
		{id: tenantA, slug: "routing-a-" + tenantA.String()[:8]},
		{id: tenantB, slug: "routing-b-" + tenantB.String()[:8]},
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

	// Provision synthetic AES-256-GCM keyring.
	rawMasterKey := make([]byte, crypto.KeySize)
	for i := range rawMasterKey {
		rawMasterKey[i] = byte(i + 1)
	}
	keyring, err := crypto.NewKeyring(1, map[int32][]byte{1: rawMasterKey})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	provisionAPIKey := func(tCtx db.TenantContext, scopes []string) string {
		t.Helper()
		plain, prefix, salt, hash, kErr := crypto.GenerateAPIKey(string(tCtx.Environment))
		if kErr != nil {
			t.Fatalf("GenerateAPIKey() error = %v", kErr)
		}
		if txErr := db.WithTenantTx(ctx, appPool, tCtx, func(txCtx context.Context, tx pgx.Tx) error {
			_, cErr := sqlcgen.New(tx).CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
				ID:          mustID(t),
				TenantID:    tCtx.TenantID,
				Environment: string(tCtx.Environment),
				Name:        "Routing Test Key",
				KeyPrefix:   prefix,
				KeySalt:     salt,
				KeyHash:     hash,
				Scopes:      scopes,
			})
			return cErr
		}); txErr != nil {
			t.Fatalf("CreateAPIKey() error = %v", txErr)
		}
		return plain
	}

	keyALiveAdmin := provisionAPIKey(tenantALive, []string{"admin"})
	keyALiveRead := provisionAPIKey(tenantALive, []string{"read"})
	keyASandboxAdmin := provisionAPIKey(tenantASandbox, []string{"admin"})
	keyBLiveAdmin := provisionAPIKey(tenantBLive, []string{"admin"})

	auth, err := api.NewPostgresKeyAuthenticator(appPool)
	if err != nil {
		t.Fatalf("NewPostgresKeyAuthenticator() error = %v", err)
	}
	routingStore, err := routing.NewPostgresStore(appPool, keyring)
	if err != nil {
		t.Fatalf("NewPostgresStore() error = %v", err)
	}
	srv := api.New(api.Options{
		Authenticator: auth,
		Routing:       routingStore,
	})

	callAPI := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Live route rejects plain http://; sandbox accepts http://.
	if rec := callAPI(http.MethodPost, "/v1/routes", keyALiveAdmin, `{"name":"Insecure Live","target_url":"http://hooks.example.com/insecure"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("live http:// route status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	sbCreate := callAPI(http.MethodPost, "/v1/routes", keyASandboxAdmin, `{"name":"Sandbox Local","target_url":"http://hooks.example.com/sandbox"}`)
	if sbCreate.Code != http.StatusCreated {
		t.Fatalf("sandbox http:// route status = %d, body = %s", sbCreate.Code, sbCreate.Body.String())
	}

	// 2. Create 2 live routes under tenantA/live and verify encrypted signing secret round-trip in Postgres.
	r1Rec := callAPI(http.MethodPost, "/v1/routes", keyALiveAdmin, `{
		"name": "Ledger Downstream",
		"target_url": "https://hooks.example.com/ledger",
		"payload_format": "canonical",
		"filter": {
			"providers": ["stripe"],
			"event_types": ["payment.*", "charge.refunded"],
			"currencies": ["usd"],
			"min_amount_minor": 100
		},
		"headers": {"X-Service": "ledger-core"},
		"rate_limit_per_sec": 50,
		"circuit_breaker_failure_threshold": 3
	}`)
	if r1Rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/routes (r1) status = %d, body = %s", r1Rec.Code, r1Rec.Body.String())
	}
	var route1 routing.CreatedRouteRecord
	if uErr := json.Unmarshal(r1Rec.Body.Bytes(), &route1); uErr != nil {
		t.Fatalf("unmarshal route1: %v", uErr)
	}
	if !strings.HasPrefix(route1.SigningSecret, "brz_sig_") || route1.RateLimitBurst != 50 || route1.CircuitBreakerFailureThreshold != 3 {
		t.Fatalf("unexpected created route1: %+v", route1)
	}

	// Verify ciphertext stored in public.routes decrypts cleanly with RouteSecretAAD to route1.SigningSecret!
	if decErr := db.WithTenantTx(ctx, appPool, tenantALive, func(txCtx context.Context, tx pgx.Tx) error {
		row, getErr := sqlcgen.New(tx).GetRouteByID(txCtx, route1.ID)
		if getErr != nil {
			return getErr
		}
		aad := crypto.RouteSecretAAD(tenantA, string(db.EnvLive), route1.ID, row.KeyVersion)
		plain, dErr := keyring.Decrypt(row.KeyVersion, row.SigningSecretCiphertext, aad)
		if dErr != nil {
			return dErr
		}
		if string(plain) != route1.SigningSecret {
			t.Fatalf("decrypted signing secret mismatch")
		}
		return nil
	}); decErr != nil {
		t.Fatalf("verify encrypted route secret: %v", decErr)
	}

	r2Rec := callAPI(http.MethodPost, "/v1/routes", keyALiveAdmin, `{
		"name": "Raw Archive Sink",
		"target_url": "https://hooks.example.com/raw-archive",
		"payload_format": "raw"
	}`)
	if r2Rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/routes (r2) status = %d, body = %s", r2Rec.Code, r2Rec.Body.String())
	}
	var route2 routing.CreatedRouteRecord
	if uErr := json.Unmarshal(r2Rec.Body.Bytes(), &route2); uErr != nil {
		t.Fatalf("unmarshal route2: %v", uErr)
	}

	// PATCH route1 atomically under FOR UPDATE + invalid cross-field patch rejection.
	patchRec := callAPI(http.MethodPatch, "/v1/routes/"+route1.ID.String(), keyALiveAdmin, `{
		"status": "paused",
		"payload_format": "both",
		"backoff_initial_ms": 2000,
		"backoff_max_ms": 120000
	}`)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/routes/{id} status = %d, body = %s", patchRec.Code, patchRec.Body.String())
	}
	if badPatch := callAPI(http.MethodPatch, "/v1/routes/"+route1.ID.String(), keyALiveAdmin, `{"backoff_max_ms": 500}`); badPatch.Code != http.StatusBadRequest {
		t.Fatalf("PATCH backoff_max_ms < backoff_initial_ms status = %d, want 400", badPatch.Code)
	}

	// Cursor pagination over tenantA/live routes (limit=1 -> 2 pages).
	seenRouteIDs := make(map[uuid.UUID]struct{})
	rCur := ""
	rPages := 0
	for {
		path := "/v1/routes?limit=1"
		if rCur != "" {
			path += "&cursor=" + rCur
		}
		rec := callAPI(http.MethodGet, path, keyALiveRead, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", path, rec.Code, rec.Body.String())
		}
		var page routing.RoutePage
		if uErr := json.Unmarshal(rec.Body.Bytes(), &page); uErr != nil {
			t.Fatalf("unmarshal RoutePage: %v", uErr)
		}
		rPages++
		for _, r := range page.Data {
			seenRouteIDs[r.ID] = struct{}{}
		}
		if !page.HasMore {
			break
		}
		rCur = page.NextCursor
	}
	if len(seenRouteIDs) != 2 || rPages != 2 {
		t.Fatalf("route pagination got %d routes across %d pages, want 2 across 2", len(seenRouteIDs), rPages)
	}

	// Unused route2 can be hard-deleted cleanly (204).
	if delRec := callAPI(http.MethodDelete, "/v1/routes/"+route2.ID.String(), keyALiveAdmin, ""); delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE unused route2 status = %d, want 204", delRec.Code)
	}

	// 3. Seed a source, raw_event, canonical_event, 3 delivery_attempts (including equal-timestamp tie),
	//    and an atomic dead_letter_events row under tenantA/live as bronze_app.
	sourceID := mustID(t)
	rawID := mustID(t)
	evID := mustID(t)
	attempt1ID := mustID(t)
	attempt2ID := mustID(t)
	attempt3ID := mustID(t)
	dlqID := mustID(t)
	baseTime := time.Date(2025, 6, 10, 14, 0, 0, 0, time.UTC)
	http500 := int32(500)
	http429 := int32(429)

	if seedErr := db.WithTenantTx(ctx, appPool, tenantALive, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, sErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tenantA,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Live",
			Provider:                "stripe",
			Status:                  "active",
			SigningSecretCiphertext: []byte("synthetic_ciphertext_src"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); sErr != nil {
			return sErr
		}
		body := []byte(`{"id":"evt_syn_r_1"}`)
		sum := sha256.Sum256(body)
		if _, rErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                rawID,
			CreatedAt:         baseTime,
			TenantID:          tenantA,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			ExternalEventID:   "evt_syn_r_1",
			Provider:          "stripe",
			ProviderEventType: "payment_intent.succeeded",
			Headers:           []byte(`{}`),
			Payload:           body,
			PayloadSha256:     sum[:],
			ContentType:       "application/json",
			RequestID:         "req_syn_r_1",
		}); rErr != nil {
			return rErr
		}
		if _, cErr := q.InsertCanonicalEvent(txCtx, sqlcgen.InsertCanonicalEventParams{
			ID:                evID,
			TenantID:          tenantA,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			RawEventID:        rawID,
			RawEventCreatedAt: baseTime,
			Provider:          "stripe",
			ProviderEventType: "payment_intent.succeeded",
			ExternalEventID:   "evt_syn_r_1",
			EventType:         "payment.succeeded",
			ExternalObjectID:  "pi_syn_r_1",
			OccurredAt:        baseTime,
			Data:              []byte(`{"amount_minor":5000}`),
			Metadata:          []byte(`{}`),
		}); cErr != nil {
			return cErr
		}

		// Attempts 1 and 2 intentionally share the exact same created_at timestamp to exercise tie-breaking!
		for _, a := range []sqlcgen.InsertDeliveryAttemptParams{
			{
				ID:               attempt1ID,
				CreatedAt:        baseTime.Add(1 * time.Second),
				TenantID:         tenantA,
				Environment:      string(db.EnvLive),
				RouteID:          route1.ID,
				CanonicalEventID: evID,
				DeliveryID:       mustID(t),
				IdempotencyKey:   "brz_idem_" + evID.String(),
				AttemptNumber:    1,
				Status:           "rate_limited",
				HttpStatus:       &http429,
				LatencyMs:        25,
				ErrorCode:        "http_429",
				ErrorMessage:     "rate limited by downstream",
			},
			{
				ID:               attempt2ID,
				CreatedAt:        baseTime.Add(1 * time.Second),
				TenantID:         tenantA,
				Environment:      string(db.EnvLive),
				RouteID:          route1.ID,
				CanonicalEventID: evID,
				DeliveryID:       mustID(t),
				IdempotencyKey:   "brz_idem_" + evID.String(),
				AttemptNumber:    2,
				Status:           "failed",
				HttpStatus:       &http500,
				LatencyMs:        120,
				ErrorCode:        "http_5xx",
				ErrorMessage:     "internal server error",
				ResponseSnippet:  `{"error":"downstream unavailable"}`,
			},
			{
				ID:               attempt3ID,
				CreatedAt:        baseTime.Add(5 * time.Second),
				TenantID:         tenantA,
				Environment:      string(db.EnvLive),
				RouteID:          route1.ID,
				CanonicalEventID: evID,
				DeliveryID:       mustID(t),
				IdempotencyKey:   "brz_idem_" + evID.String(),
				AttemptNumber:    3,
				Status:           "circuit_open",
				LatencyMs:        0,
				ErrorCode:        "circuit_open",
				ErrorMessage:     "route circuit breaker open",
			},
		} {
			if _, aErr := q.InsertDeliveryAttempt(txCtx, a); aErr != nil {
				return aErr
			}
		}

		attempt3Created := baseTime.Add(5 * time.Second)
		if _, dErr := q.UpsertDeadLetterEvent(txCtx, sqlcgen.UpsertDeadLetterEventParams{
			ID:                   dlqID,
			TenantID:             tenantA,
			Environment:          string(db.EnvLive),
			RouteID:              route1.ID,
			CanonicalEventID:     evID,
			LastAttemptID:        &attempt3ID,
			LastAttemptCreatedAt: &attempt3Created,
			Reason:               "circuit_open",
			AttemptCount:         3,
			LastHttpStatus:       &http500,
			LastError:            "route circuit breaker open",
			IsReplay:             false,
		}); dErr != nil {
			return dErr
		}

		// Verify partition-pruned GetDeliveryAttemptByKey lookup works cleanly.
		gotByKey, kErr := q.GetDeliveryAttemptByKey(txCtx, sqlcgen.GetDeliveryAttemptByKeyParams{
			TenantID:    tenantA,
			Environment: string(db.EnvLive),
			CreatedAt:   attempt3Created,
			ID:          attempt3ID,
		})
		if kErr != nil || gotByKey.ID != attempt3ID {
			t.Fatalf("GetDeliveryAttemptByKey() = (%+v, %v)", gotByKey, kErr)
		}

		// Duplicate UpsertDeadLetterEvent with same last_attempt_id is skipped cleanly (pgx.ErrNoRows) without incrementing attempt_count.
		if _, dupErr := q.UpsertDeadLetterEvent(txCtx, sqlcgen.UpsertDeadLetterEventParams{
			ID:                   mustID(t),
			TenantID:             tenantA,
			Environment:          string(db.EnvLive),
			RouteID:              route1.ID,
			CanonicalEventID:     evID,
			LastAttemptID:        &attempt3ID,
			LastAttemptCreatedAt: &attempt3Created,
			Reason:               "circuit_open",
			AttemptCount:         1,
			LastHttpStatus:       &http500,
			LastError:            "duplicate attempt",
			IsReplay:             false,
		}); !errors.Is(dupErr, pgx.ErrNoRows) {
			t.Fatalf("duplicate attempt UpsertDeadLetterEvent err = %v, want pgx.ErrNoRows", dupErr)
		}

		// Mark DLQ ignored; non-replay stale escalation must NOT resurrect ignored row, whereas explicit replay (IsReplay=true) reopens and accumulates attempt_count!
		if _, ignErr := tx.Exec(txCtx, "UPDATE public.dead_letter_events SET status = 'ignored', resolved_at = now() WHERE id = $1", dlqID); ignErr != nil {
			return ignErr
		}
		attempt4ID := mustID(t)
		attempt4Created := baseTime.Add(8 * time.Second)
		if _, a4Err := q.InsertDeliveryAttempt(txCtx, sqlcgen.InsertDeliveryAttemptParams{
			ID:               attempt4ID,
			CreatedAt:        attempt4Created,
			TenantID:         tenantA,
			Environment:      string(db.EnvLive),
			RouteID:          route1.ID,
			CanonicalEventID: evID,
			DeliveryID:       mustID(t),
			IdempotencyKey:   "brz_idem_" + evID.String(),
			AttemptNumber:    4,
			Status:           "failed",
			HttpStatus:       &http500,
			LatencyMs:        55,
			ErrorCode:        "http_5xx",
			ErrorMessage:     "replay attempt failed",
			IsReplay:         true,
		}); a4Err != nil {
			return a4Err
		}
		if _, skipIgnErr := q.UpsertDeadLetterEvent(txCtx, sqlcgen.UpsertDeadLetterEventParams{
			ID:                   mustID(t),
			TenantID:             tenantA,
			Environment:          string(db.EnvLive),
			RouteID:              route1.ID,
			CanonicalEventID:     evID,
			LastAttemptID:        &attempt4ID,
			LastAttemptCreatedAt: &attempt4Created,
			Reason:               "max_attempts_exhausted",
			AttemptCount:         1,
			LastHttpStatus:       &http500,
			LastError:            "non-replay must not resurrect ignored",
			IsReplay:             false,
		}); !errors.Is(skipIgnErr, pgx.ErrNoRows) {
			t.Fatalf("non-replay UpsertDeadLetterEvent on ignored row err = %v, want pgx.ErrNoRows", skipIgnErr)
		}
		reopened, reErr := q.UpsertDeadLetterEvent(txCtx, sqlcgen.UpsertDeadLetterEventParams{
			ID:                   mustID(t),
			TenantID:             tenantA,
			Environment:          string(db.EnvLive),
			RouteID:              route1.ID,
			CanonicalEventID:     evID,
			LastAttemptID:        &attempt4ID,
			LastAttemptCreatedAt: &attempt4Created,
			Reason:               "circuit_open",
			AttemptCount:         1,
			LastHttpStatus:       &http500,
			LastError:            "replay failed and reopened",
			IsReplay:             true,
		})
		if reErr != nil || reopened.Status != "open" || reopened.AttemptCount != 4 || reopened.ResolvedAt != nil {
			t.Fatalf("replay UpsertDeadLetterEvent = (%+v, %v), want status=open attempt_count=4 resolved_at=nil", reopened, reErr)
		}

		// Stale non-replay escalation with an older timestamp must NOT reopen a 'replayed' DLQ row.
		if _, repErr := tx.Exec(txCtx, "UPDATE public.dead_letter_events SET status = 'replayed', resolved_at = now() WHERE id = $1", dlqID); repErr != nil {
			return repErr
		}
		staleTime := baseTime.Add(2 * time.Second)
		if _, staleErr := q.UpsertDeadLetterEvent(txCtx, sqlcgen.UpsertDeadLetterEventParams{
			ID:                   mustID(t),
			TenantID:             tenantA,
			Environment:          string(db.EnvLive),
			RouteID:              route1.ID,
			CanonicalEventID:     evID,
			LastAttemptID:        &attempt2ID,
			LastAttemptCreatedAt: &staleTime,
			Reason:               "max_attempts_exhausted",
			AttemptCount:         1,
			LastHttpStatus:       &http500,
			LastError:            "stale older attempt",
			IsReplay:             false,
		}); !errors.Is(staleErr, pgx.ErrNoRows) {
			t.Fatalf("stale non-replay UpsertDeadLetterEvent on replayed row err = %v, want pgx.ErrNoRows", staleErr)
		}
		// Restore row to 'open' for subsequent API filter assertions.
		if _, resErr := tx.Exec(txCtx, "UPDATE public.dead_letter_events SET status = 'open', resolved_at = NULL WHERE id = $1", dlqID); resErr != nil {
			return resErr
		}

		// Seed a second canonical event + DLQ item so GET /v1/dlq exercises multi-page cursor pagination + canonical_event_id filtering.
		raw2ID := mustID(t)
		ev2ID := mustID(t)
		body2 := []byte(`{"id":"evt_syn_r_2"}`)
		sum2 := sha256.Sum256(body2)
		if _, r2Err := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                raw2ID,
			CreatedAt:         baseTime.Add(20 * time.Second),
			TenantID:          tenantA,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			ExternalEventID:   "evt_syn_r_2",
			Provider:          "stripe",
			ProviderEventType: "payment_intent.succeeded",
			Headers:           []byte(`{}`),
			Payload:           body2,
			PayloadSha256:     sum2[:],
			ContentType:       "application/json",
			RequestID:         "req_syn_r_2",
		}); r2Err != nil {
			return r2Err
		}
		if _, c2Err := q.InsertCanonicalEvent(txCtx, sqlcgen.InsertCanonicalEventParams{
			ID:                ev2ID,
			TenantID:          tenantA,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			RawEventID:        raw2ID,
			RawEventCreatedAt: baseTime.Add(20 * time.Second),
			Provider:          "stripe",
			ProviderEventType: "payment_intent.succeeded",
			ExternalEventID:   "evt_syn_r_2",
			EventType:         "payment.succeeded",
			ExternalObjectID:  "pi_syn_r_2",
			OccurredAt:        baseTime.Add(20 * time.Second),
			Data:              []byte(`{"amount_minor":2500}`),
			Metadata:          []byte(`{}`),
		}); c2Err != nil {
			return c2Err
		}
		if _, d2Err := q.UpsertDeadLetterEvent(txCtx, sqlcgen.UpsertDeadLetterEventParams{
			ID:               mustID(t),
			TenantID:         tenantA,
			Environment:      string(db.EnvLive),
			RouteID:          route1.ID,
			CanonicalEventID: ev2ID,
			Reason:           "non_retryable_4xx",
			AttemptCount:     1,
			LastError:        "downstream 400",
			IsReplay:         false,
		}); d2Err != nil {
			return d2Err
		}
		return nil
	}); seedErr != nil {
		t.Fatalf("seed delivery attempts and DLQ error = %v", seedErr)
	}

	// Route1 now has immutable delivery/DLQ history: DELETE must return 409 Conflict!
	if delInUse := callAPI(http.MethodDelete, "/v1/routes/"+route1.ID.String(), keyALiveAdmin, ""); delInUse.Code != http.StatusConflict {
		t.Fatalf("DELETE route1 with delivery history status = %d, want 409 (body=%s)", delInUse.Code, delInUse.Body.String())
	}

	// PATCH disabling rate limit (rate_limit_per_sec: 0) resets rate_limit_burst to 0 cleanly.
	disableRL := callAPI(http.MethodPatch, "/v1/routes/"+route1.ID.String(), keyALiveAdmin, `{"rate_limit_per_sec": 0}`)
	if disableRL.Code != http.StatusOK {
		t.Fatalf("PATCH disable rate limit status = %d, body = %s", disableRL.Code, disableRL.Body.String())
	}
	var updatedR1 routing.RouteRecord
	if uErr := json.Unmarshal(disableRL.Body.Bytes(), &updatedR1); uErr != nil {
		t.Fatalf("unmarshal updatedR1: %v", uErr)
	}
	if updatedR1.RateLimitPerSec != 0 || updatedR1.RateLimitBurst != 0 {
		t.Fatalf("expected rate_limit=(0,0) after disabling, got (%d,%d)", updatedR1.RateLimitPerSec, updatedR1.RateLimitBurst)
	}

	// 4. Cursor pagination across all 4 delivery_attempts (limit=2 -> 2 pages across equal-timestamp tie).
	seenDelIDs := make(map[uuid.UUID]struct{})
	dCur := ""
	dPages := 0
	for {
		path := "/v1/deliveries?route_id=" + route1.ID.String() + "&limit=2"
		if dCur != "" {
			path += "&cursor=" + dCur
		}
		rec := callAPI(http.MethodGet, path, keyALiveRead, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", path, rec.Code, rec.Body.String())
		}
		var page routing.DeliveryAttemptPage
		if uErr := json.Unmarshal(rec.Body.Bytes(), &page); uErr != nil {
			t.Fatalf("unmarshal DeliveryAttemptPage: %v", uErr)
		}
		dPages++
		for _, item := range page.Data {
			if _, dup := seenDelIDs[item.ID]; dup {
				t.Fatalf("duplicate delivery attempt %s across cursor pages", item.ID)
			}
			seenDelIDs[item.ID] = struct{}{}
		}
		if !page.HasMore {
			break
		}
		dCur = page.NextCursor
	}
	if len(seenDelIDs) != 4 || dPages != 2 {
		t.Fatalf("deliveries cursor pagination got %d items across %d pages, want 4 across 2", len(seenDelIDs), dPages)
	}

	// Filtered GET /v1/deliveries + GET /v1/deliveries/{id} + multi-page GET /v1/dlq + canonical_event_id filter + GET /v1/dlq/{id}.
	if rec := callAPI(http.MethodGet, "/v1/deliveries/"+attempt2ID.String(), keyALiveRead, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/deliveries/{id} status = %d", rec.Code)
	}
	seenDLQIDs := make(map[uuid.UUID]struct{})
	dlqCur := ""
	dlqPages := 0
	for {
		path := "/v1/dlq?route_id=" + route1.ID.String() + "&limit=1"
		if dlqCur != "" {
			path += "&cursor=" + dlqCur
		}
		rec := callAPI(http.MethodGet, path, keyALiveRead, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", path, rec.Code, rec.Body.String())
		}
		var page routing.DeadLetterEventPage
		if uErr := json.Unmarshal(rec.Body.Bytes(), &page); uErr != nil {
			t.Fatalf("unmarshal DeadLetterEventPage: %v", uErr)
		}
		dlqPages++
		for _, item := range page.Data {
			seenDLQIDs[item.ID] = struct{}{}
		}
		if !page.HasMore {
			break
		}
		dlqCur = page.NextCursor
	}
	if len(seenDLQIDs) != 2 || dlqPages != 2 {
		t.Fatalf("DLQ cursor pagination got %d items across %d pages, want 2 across 2", len(seenDLQIDs), dlqPages)
	}

	dlqListRec := callAPI(http.MethodGet, "/v1/dlq?canonical_event_id="+evID.String()+"&status=open&reason=circuit_open", keyALiveRead, "")
	if dlqListRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/dlq status = %d, body = %s", dlqListRec.Code, dlqListRec.Body.String())
	}
	var dlqPage routing.DeadLetterEventPage
	if uErr := json.Unmarshal(dlqListRec.Body.Bytes(), &dlqPage); uErr != nil {
		t.Fatalf("unmarshal DeadLetterEventPage: %v", uErr)
	}
	if len(dlqPage.Data) != 1 || dlqPage.Data[0].ID != dlqID || dlqPage.Data[0].AttemptCount != 4 {
		t.Fatalf("unexpected DLQ list result: %+v", dlqPage.Data)
	}
	if rec := callAPI(http.MethodGet, "/v1/dlq/"+dlqID.String(), keyALiveRead, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/dlq/{id} status = %d", rec.Code)
	}

	// 5. Append-only & no-delete enforcement as bronze_app (42501) and bronze_migrator (55000).
	for _, dml := range []struct {
		label string
		sql   string
	}{
		{label: "UPDATE delivery_attempts as bronze_app", sql: "UPDATE public.delivery_attempts SET status = 'succeeded'"},
		{label: "DELETE delivery_attempts as bronze_app", sql: "DELETE FROM public.delivery_attempts"},
		{label: "DELETE dead_letter_events as bronze_app", sql: "DELETE FROM public.dead_letter_events"},
	} {
		dmlErr := db.WithTenantTx(ctx, appPool, tenantALive, func(txCtx context.Context, tx pgx.Tx) error {
			_, execErr := tx.Exec(txCtx, dml.sql)
			return execErr
		})
		assertPGCode(t, dmlErr, "42501", dml.label)
	}
	_, ownerUpdDA := migratorPool.Exec(ctx, "UPDATE public.delivery_attempts SET status = 'succeeded' WHERE tenant_id = $1", tenantA)
	assertPGCode(t, ownerUpdDA, "55000", "UPDATE delivery_attempts as bronze_migrator")
	_, ownerDelDLQ := migratorPool.Exec(ctx, "DELETE FROM public.dead_letter_events WHERE tenant_id = $1", tenantA)
	assertPGCode(t, ownerDelDLQ, "55000", "DELETE dead_letter_events as bronze_migrator")

	// 6. Fail-closed unset RLS context, WITH CHECK INSERT rejection, and cross-tenant / cross-environment API isolation.
	var unsetRoutes, unsetDeliveries, unsetDLQ int
	if qErr := appPool.QueryRow(ctx, "SELECT count(*) FROM public.routes").Scan(&unsetRoutes); qErr != nil {
		t.Fatalf("unset RLS SELECT routes: %v", qErr)
	}
	if qErr := appPool.QueryRow(ctx, "SELECT count(*) FROM public.delivery_attempts").Scan(&unsetDeliveries); qErr != nil {
		t.Fatalf("unset RLS SELECT delivery_attempts: %v", qErr)
	}
	if qErr := appPool.QueryRow(ctx, "SELECT count(*) FROM public.dead_letter_events").Scan(&unsetDLQ); qErr != nil {
		t.Fatalf("unset RLS SELECT dead_letter_events: %v", qErr)
	}
	if unsetRoutes != 0 || unsetDeliveries != 0 || unsetDLQ != 0 {
		t.Fatalf("unset RLS leaked rows: routes=%d deliveries=%d dlq=%d", unsetRoutes, unsetDeliveries, unsetDLQ)
	}

	// RLS WITH CHECK rejection: tenantA context cannot INSERT a route with tenant_id = tenantB!
	rlsWithCheckErr := db.WithTenantTx(ctx, appPool, tenantALive, func(txCtx context.Context, tx pgx.Tx) error {
		_, insErr := sqlcgen.New(tx).CreateRoute(txCtx, sqlcgen.CreateRouteParams{
			ID:                                mustID(t),
			TenantID:                          tenantB,
			Environment:                       string(db.EnvLive),
			Name:                              "Cross Tenant Attack",
			TargetUrl:                         "https://hooks.example.com/attack",
			Status:                            "active",
			PayloadFormat:                     "canonical",
			Filter:                            json.RawMessage(`{}`),
			Headers:                           json.RawMessage(`{}`),
			SigningSecretCiphertext:           []byte("synthetic_ct"),
			KeyVersion:                        1,
			MaxAttempts:                       8,
			TimeoutMs:                         10000,
			BackoffInitialMs:                  1000,
			BackoffMaxMs:                      60000,
			CircuitBreakerEnabled:             true,
			CircuitBreakerFailureThreshold:    5,
			CircuitBreakerOpenSeconds:         60,
			CircuitBreakerHalfOpenMaxRequests: 1,
		})
		return insErr
	})
	assertPGCode(t, rlsWithCheckErr, "42501", "RLS WITH CHECK cross-tenant route insert")

	for _, isolatedKey := range []string{keyASandboxAdmin, keyBLiveAdmin} {
		if rec := callAPI(http.MethodGet, "/v1/routes/"+route1.ID.String(), isolatedKey, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("isolated GET /v1/routes/{id} status = %d, want 404", rec.Code)
		}
		if rec := callAPI(http.MethodPatch, "/v1/routes/"+route1.ID.String(), isolatedKey, `{"status":"disabled"}`); rec.Code != http.StatusNotFound {
			t.Fatalf("isolated PATCH /v1/routes/{id} status = %d, want 404", rec.Code)
		}
		if rec := callAPI(http.MethodDelete, "/v1/routes/"+route1.ID.String(), isolatedKey, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("isolated DELETE /v1/routes/{id} status = %d, want 404", rec.Code)
		}
		if rec := callAPI(http.MethodGet, "/v1/deliveries/"+attempt1ID.String(), isolatedKey, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("isolated GET /v1/deliveries/{id} status = %d, want 404", rec.Code)
		}
		if rec := callAPI(http.MethodGet, "/v1/dlq/"+dlqID.String(), isolatedKey, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("isolated GET /v1/dlq/{id} status = %d, want 404", rec.Code)
		}
	}

	// Cross-tenant FK check: tenantB cannot insert delivery_attempts referencing tenantA's route1 or canonical_event.
	crossFKErr := db.WithTenantTx(ctx, appPool, tenantBLive, func(txCtx context.Context, tx pgx.Tx) error {
		_, fkErr := sqlcgen.New(tx).InsertDeliveryAttempt(txCtx, sqlcgen.InsertDeliveryAttemptParams{
			ID:               mustID(t),
			CreatedAt:        baseTime,
			TenantID:         tenantB,
			Environment:      string(db.EnvLive),
			RouteID:          route1.ID,
			CanonicalEventID: evID,
			DeliveryID:       mustID(t),
			IdempotencyKey:   "cross_tenant_fk_check",
			AttemptNumber:    1,
			Status:           "failed",
			LatencyMs:        1,
		})
		return fkErr
	})
	assertPGCode(t, crossFKErr, "23503", "cross-tenant delivery_attempts FK")

	// 7. PgBouncer SimpleProtocol=true full read + write (POST/PATCH/DELETE with JSONB + uppercase HTTPS + cursor GET) check!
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
		t.Fatalf("NewPostgresKeyAuthenticator(simple) error = %v", err)
	}
	simpleStore, err := routing.NewPostgresStore(simplePool, keyring)
	if err != nil {
		t.Fatalf("NewPostgresStore(simple) error = %v", err)
	}
	simpleSrv := api.New(api.Options{Authenticator: simpleAuth, Routing: simpleStore})
	callSimple := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		simpleSrv.Router.ServeHTTP(rec, req)
		return rec
	}

	// POST /v1/routes under SimpleProtocol=true (verifies JSONB json.RawMessage encoding + HTTPS:// lowercase normalization).
	spCreate := callSimple(http.MethodPost, "/v1/routes", keyALiveAdmin, `{
		"name": "PgBouncer Route",
		"target_url": "HTTPS://hooks.example.com/pgbouncer",
		"filter": {"providers": ["stripe"], "event_types": ["payment.*"], "min_amount_minor": 500},
		"headers": {"X-Pool": "pgbouncer"}
	}`)
	if spCreate.Code != http.StatusCreated {
		t.Fatalf("SimpleProtocol POST /v1/routes status = %d, body = %s", spCreate.Code, spCreate.Body.String())
	}
	var spRoute routing.CreatedRouteRecord
	if uErr := json.Unmarshal(spCreate.Body.Bytes(), &spRoute); uErr != nil {
		t.Fatalf("unmarshal SimpleProtocol route: %v", uErr)
	}
	if spRoute.TargetURL != "https://hooks.example.com/pgbouncer" {
		t.Fatalf("expected lowercase https:// target_url, got %q", spRoute.TargetURL)
	}
	if spPatch := callSimple(http.MethodPatch, "/v1/routes/"+spRoute.ID.String(), keyALiveAdmin, `{"status":"paused","filter":{"currencies":["EUR"]},"headers":{"X-Pool":"pgbouncer-v2"}}`); spPatch.Code != http.StatusOK {
		t.Fatalf("SimpleProtocol PATCH /v1/routes/{id} status = %d, body = %s", spPatch.Code, spPatch.Body.String())
	}
	if spDel := callSimple(http.MethodDelete, "/v1/routes/"+spRoute.ID.String(), keyALiveAdmin, ""); spDel.Code != http.StatusNoContent {
		t.Fatalf("SimpleProtocol DELETE /v1/routes/{id} status = %d, want 204", spDel.Code)
	}
	for _, path := range []string{
		"/v1/routes?status=paused&limit=1",
		"/v1/deliveries?route_id=" + route1.ID.String() + "&status=failed&limit=1",
		"/v1/dlq?route_id=" + route1.ID.String() + "&status=open&limit=1",
	} {
		if rec := callSimple(http.MethodGet, path, keyALiveRead, ""); rec.Code != http.StatusOK {
			t.Fatalf("SimpleProtocol GET %s status = %d, body = %s", path, rec.Code, rec.Body.String())
		}
	}
}
