package ingest_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/queue"
)

func TestIngestIntegration_EndToEndAtomicTxAndRotation(t *testing.T) {
	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but DB test URLs are unset")
		}
		t.Skip("skipping postgres ingest integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()

	migratorPool, err := db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(migratorURL), MaxConns: 4, MinConns: 1})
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

	appPool, err := db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(appURL), MaxConns: 8, MinConns: 1})
	if err != nil {
		t.Fatalf("connect bronze_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

	riverClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	masterKey := make([]byte, crypto.KeySize)
	for i := range masterKey {
		masterKey[i] = byte(0x20 + i)
	}
	keyring, err := crypto.NewKeyring(1, map[int32][]byte{1: masterKey})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	var (
		clockMu sync.Mutex
		now     = time.Now().UTC().Truncate(time.Second)
	)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceNow := func(d time.Duration) {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(d)
	}

	svc, err := ingest.NewPostgresService(appPool, riverClient, keyring, ingest.SourceCacheOptions{
		TTL:             60 * time.Second,
		RefreshCooldown: 5 * time.Second,
		Now:             getNow,
	})
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}

	apiSrv := api.New(api.Options{
		Ingester:           svc,
		MaxIngestBodyBytes: 512,
	})
	httpSrv := httptest.NewServer(apiSrv.Router)
	t.Cleanup(httpSrv.Close)

	// Provision tenant and encrypted sources (active, paused, disabled).
	tenantID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	slug := "ingest-int-" + tenantID.String()[24:]
	if _, createErr := sqlcgen.New(migratorPool).CreateTenant(ctx, sqlcgen.CreateTenantParams{
		ID:     tenantID,
		Name:   "Ingest Integration Tenant",
		Slug:   slug,
		Status: "active",
	}); createErr != nil {
		t.Fatalf("CreateTenant() error = %v", createErr)
	}

	sourceID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	pausedSourceID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	disabledSourceID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}

	secretV1 := []byte("synthetic_integration_secret_v1")
	secretV2 := []byte("synthetic_integration_secret_v2")
	sealSecret := func(srcID uuid.UUID, plaintext []byte) ([]byte, int32) {
		aad := crypto.SourceSecretAAD(tenantID, string(db.EnvLive), srcID, 1)
		ct, ver, encErr := keyring.Encrypt(plaintext, aad)
		if encErr != nil {
			t.Fatalf("Encrypt() error = %v", encErr)
		}
		return ct, ver
	}

	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		ct1, ver1 := sealSecret(sourceID, secretV1)
		if _, srcErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Live",
			Provider:                ingest.ProviderStripe,
			Status:                  "active",
			SigningSecretCiphertext: ct1,
			KeyVersion:              ver1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); srcErr != nil {
			return srcErr
		}

		ctP, verP := sealSecret(pausedSourceID, secretV1)
		if _, srcErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      pausedSourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Paused",
			Provider:                ingest.ProviderStripe,
			Status:                  "paused",
			SigningSecretCiphertext: ctP,
			KeyVersion:              verP,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); srcErr != nil {
			return srcErr
		}

		ctD, verD := sealSecret(disabledSourceID, secretV1)
		_, srcErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      disabledSourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Disabled",
			Provider:                ingest.ProviderStripe,
			Status:                  "disabled",
			SigningSecretCiphertext: ctD,
			KeyVersion:              verD,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return srcErr
	}); txErr != nil {
		t.Fatalf("seed sources failed: %v", txErr)
	}

	postWebhook := func(targetSourceID uuid.UUID, sigHeader string, body []byte) *http.Response {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, httpSrv.URL+"/v1/ingest/"+targetSourceID.String(), bytes.NewReader(body))
		if reqErr != nil {
			t.Fatalf("NewRequest() error = %v", reqErr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Stripe-Test/1.0")
		req.Header.Set("Authorization", "Bearer synthetic_must_be_scrubbed")
		if sigHeader != "" {
			req.Header.Set("Stripe-Signature", sigHeader)
		}
		resp, doErr := httpSrv.Client().Do(req)
		if doErr != nil {
			t.Fatalf("Do() error = %v", doErr)
		}
		return resp
	}

	countNormalizeJobs := func() int {
		var count int
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT count(*) FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2",
			queue.NormalizeRawEventKind,
			sourceID.String(),
		).Scan(&count); scanErr != nil {
			t.Fatalf("count river jobs: %v", scanErr)
		}
		return count
	}

	// 1. Valid webhook -> 202 Accepted + exact raw_events + raw_event_dedup + River job in 1 tx.
	body1 := []byte(`{ "id": "evt_int_001", "type": "payment_intent.succeeded", "amount_minor": 1999 }`)
	resp1 := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), body1), body1)
	defer func() { _ = resp1.Body.Close() }()
	if resp1.StatusCode != http.StatusAccepted {
		t.Fatalf("valid webhook status = %d, want 202", resp1.StatusCode)
	}
	var res1 ingest.Result
	if decErr := json.NewDecoder(resp1.Body).Decode(&res1); decErr != nil {
		t.Fatalf("decode 202 response: %v", decErr)
	}
	rawID1, parseErr := uuid.Parse(res1.RawEventID)
	if parseErr != nil || rawID1.Version() != 7 {
		t.Fatalf("raw_event_id = %q, want UUIDv7", res1.RawEventID)
	}

	if jobs := countNormalizeJobs(); jobs != 1 {
		t.Fatalf("river normalize job count = %d, want 1", jobs)
	}

	// Verify stored raw_events preserves exact wire bytes, SHA-256, and scrubbed headers.
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		row, getErr := sqlcgen.New(tx).GetRawEventByID(txCtx, rawID1)
		if getErr != nil {
			return getErr
		}
		if !bytes.Equal(row.Payload, body1) {
			t.Fatalf("stored payload mismatch: got %q, want %q", row.Payload, body1)
		}
		wantSum := sha256.Sum256(body1)
		if !bytes.Equal(row.PayloadSha256, wantSum[:]) {
			t.Fatal("stored payload_sha256 mismatch")
		}
		if strings.Contains(string(row.Headers), "synthetic_must_be_scrubbed") || strings.Contains(string(row.Headers), "stripe-signature") {
			t.Fatalf("stored raw_events.headers leaked sensitive header: %s", row.Headers)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify raw_events row failed: %v", txErr)
	}

	// 2. Duplicate delivery -> 200 OK without duplicating raw_events or River jobs.
	respDup := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), body1), body1)
	defer func() { _ = respDup.Body.Close() }()
	if respDup.StatusCode != http.StatusOK {
		t.Fatalf("duplicate webhook status = %d, want 200", respDup.StatusCode)
	}
	if jobs := countNormalizeJobs(); jobs != 1 {
		t.Fatalf("river normalize job count after duplicate = %d, want 1", jobs)
	}

	// 3. Invalid signature -> 401; expired timestamp -> 401; oversized -> 413.
	respBadSig := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader([]byte("wrong_secret"), getNow(), body1), body1)
	defer func() { _ = respBadSig.Body.Close() }()
	if respBadSig.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401", respBadSig.StatusCode)
	}

	respExp := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow().Add(-10*time.Minute), body1), body1)
	defer func() { _ = respExp.Body.Close() }()
	if respExp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired timestamp status = %d, want 401", respExp.StatusCode)
	}

	bigBody := []byte(`{"id":"evt_big","pad":"` + strings.Repeat("x", 600) + `"}`)
	respBig := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), bigBody), bigBody)
	defer func() { _ = respBig.Body.Close() }()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", respBig.StatusCode)
	}

	// 4. Zero-downtime dual-secret rotation while source is cached (advance past cooldown first).
	advanceNow(6 * time.Second)
	ct2, ver2 := sealSecret(sourceID, secretV2)
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, rotErr := sqlcgen.New(tx).RotateSourceSecrets(txCtx, sqlcgen.RotateSourceSecretsParams{
			ID:                      sourceID,
			SigningSecretCiphertext: ct2,
			KeyVersion:              ver2,
		})
		return rotErr
	}); txErr != nil {
		t.Fatalf("RotateSourceSecrets() error = %v", txErr)
	}

	// Event signed with NEW primary secret triggers rate-limited DB refresh -> 202 Accepted.
	bodyNew := []byte(`{"id":"evt_int_rot_new","type":"charge.succeeded"}`)
	respNew := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV2, getNow(), bodyNew), bodyNew)
	defer func() { _ = respNew.Body.Close() }()
	if respNew.StatusCode != http.StatusAccepted {
		t.Fatalf("rotated new-secret webhook status = %d, want 202", respNew.StatusCode)
	}

	// Event signed with OLD (secondary) secret still succeeds during grace window -> 202 Accepted.
	bodyOld := []byte(`{"id":"evt_int_rot_old","type":"charge.succeeded"}`)
	respOld := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), bodyOld), bodyOld)
	defer func() { _ = respOld.Body.Close() }()
	if respOld.StatusCode != http.StatusAccepted {
		t.Fatalf("rotated secondary-secret webhook status = %d, want 202", respOld.StatusCode)
	}

	// Clear secondary secret and advance past cooldown -> old secret now fails with 401.
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, clearErr := sqlcgen.New(tx).ClearSecondarySourceSecret(txCtx, sourceID)
		return clearErr
	}); txErr != nil {
		t.Fatalf("ClearSecondarySourceSecret() error = %v", txErr)
	}
	advanceNow(6 * time.Second)
	// Force TTL expiry so old secret cannot match stale cache either.
	advanceNow(65 * time.Second)
	bodyExpiredOld := []byte(`{"id":"evt_int_after_clear","type":"charge.succeeded"}`)
	respAfterClear := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), bodyExpiredOld), bodyExpiredOld)
	defer func() { _ = respAfterClear.Body.Close() }()
	if respAfterClear.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old secret after ClearSecondarySourceSecret status = %d, want 401", respAfterClear.StatusCode)
	}

	// 5. Paused source -> 503 with Retry-After; disabled source -> 404.
	respPaused := postWebhook(pausedSourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), body1), body1)
	defer func() { _ = respPaused.Body.Close() }()
	if respPaused.StatusCode != http.StatusServiceUnavailable || respPaused.Header.Get("Retry-After") == "" {
		t.Fatalf("paused source status=%d retry-after=%q, want 503 with Retry-After", respPaused.StatusCode, respPaused.Header.Get("Retry-After"))
	}

	respDisabled := postWebhook(disabledSourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), body1), body1)
	defer func() { _ = respDisabled.Body.Close() }()
	if respDisabled.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled source status = %d, want 404", respDisabled.StatusCode)
	}
}
