package queue_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/queue"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type instrumentedNormalizeWorker struct {
	river.WorkerDefaults[queue.NormalizeRawEventArgs]
	base           queue.NormalizeRawEventWorker
	sourceID       uuid.UUID
	delay          time.Duration
	started        *atomic.Int32
	canceled       *atomic.Int32
	completedCount *atomic.Int32
	onStart        func()
	completedM     *sync.Mutex
	completed      map[uuid.UUID]string
}

func (w instrumentedNormalizeWorker) NextRetry(_ *river.Job[queue.NormalizeRawEventArgs]) time.Time {
	return time.Now().Add(50 * time.Millisecond)
}

func (w instrumentedNormalizeWorker) Work(ctx context.Context, job *river.Job[queue.NormalizeRawEventArgs]) error {
	isTarget := w.sourceID == uuid.Nil || job.Args.SourceID == w.sourceID
	if isTarget {
		if w.started != nil {
			w.started.Add(1)
		}
		if w.onStart != nil {
			w.onStart()
		}

		if w.delay > 0 {
			timer := time.NewTimer(w.delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				if w.canceled != nil {
					w.canceled.Add(1)
				}
				return ctx.Err()
			case <-timer.C:
			}
		}
	}

	if err := w.base.Work(ctx, job); err != nil {
		return err
	}

	if isTarget {
		if w.completedCount != nil {
			w.completedCount.Add(1)
		}
		if w.completedM != nil {
			w.completedM.Lock()
			w.completed[job.Args.RawEventID] = job.Args.RequestID
			w.completedM.Unlock()
		}
	}
	return nil
}

func setupZeroDropPools(t *testing.T) (migratorPool, appPool *pgxpool.Pool) {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but DB test URLs are unset")
		}
		t.Skip("skipping zero-drop worker integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()

	var err error
	migratorPool, err = db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(migratorURL), MaxConns: 4, MinConns: 1})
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

	appPool, err = db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(appURL), MaxConns: 12, MinConns: 2})
	if err != nil {
		t.Fatalf("connect bronze_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

	return migratorPool, appPool
}

func TestZeroDropIntegration_KillWorkerMidBurstAndRestart(t *testing.T) {
	migratorPool, appPool := setupZeroDropPools(t)
	ctx := t.Context()

	// Set up ingestion HTTP API with insert-only River client.
	insertClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	masterKey := make([]byte, crypto.KeySize)
	for i := range masterKey {
		masterKey[i] = byte(0x40 + i)
	}
	keyring, err := crypto.NewKeyring(1, map[int32][]byte{1: masterKey})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	ingestSvc, err := ingest.NewPostgresService(appPool, insertClient, keyring, ingest.SourceCacheOptions{
		TTL:             60 * time.Second,
		RefreshCooldown: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}

	var apiLogBuf syncBuffer
	apiLogger, err := logging.New(&apiLogBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New(api) error = %v", err)
	}

	apiSrv := api.New(api.Options{
		Logger:             apiLogger,
		Ingester:           ingestSvc,
		MaxIngestBodyBytes: 1 << 20,
	})
	httpSrv := httptest.NewServer(apiSrv.Router)
	t.Cleanup(httpSrv.Close)

	// Provision tenant and Stripe source.
	tenantID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	sourceID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	if _, createErr := sqlcgen.New(migratorPool).CreateTenant(ctx, sqlcgen.CreateTenantParams{
		ID:     tenantID,
		Name:   "ZeroDrop Tenant",
		Slug:   "zerodrop-" + tenantID.String()[24:],
		Status: "active",
	}); createErr != nil {
		t.Fatalf("CreateTenant() error = %v", createErr)
	}

	webhookSecret := []byte("synthetic_zerodrop_stripe_secret")
	aad := crypto.SourceSecretAAD(tenantID, string(db.EnvLive), sourceID, 1)
	ct, ver, err := keyring.Encrypt(webhookSecret, aad)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, srcErr := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe ZeroDrop",
			Provider:                ingest.ProviderStripe,
			Status:                  "active",
			SigningSecretCiphertext: ct,
			KeyVersion:              ver,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return srcErr
	}); txErr != nil {
		t.Fatalf("CreateSource() error = %v", txErr)
	}

	// Start Worker #1 (PollOnly: true) with a long per-job delay so jobs remain mid-flight
	// when StopAndCancel abruptly kills Worker #1 (which cancels ctx immediately).
	var (
		workerLogBuf syncBuffer
		completedMu  sync.Mutex
		completedMap = make(map[uuid.UUID]string)
		w1Started    atomic.Int32
		w1Canceled   atomic.Int32
		w2Completed  atomic.Int32
		killTrigger  = make(chan struct{})
		killOnce     sync.Once
	)
	workerLogger, err := logging.New(&workerLogBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New(worker) error = %v", err)
	}

	workers1 := river.NewWorkers()
	river.AddWorker(workers1, queue.NoopWorker{})
	river.AddWorker(workers1, instrumentedNormalizeWorker{
		base:     queue.NormalizeRawEventWorker{Logger: workerLogger},
		sourceID: sourceID,
		delay:    2 * time.Second,
		started:  &w1Started,
		canceled: &w1Canceled,
		onStart: func() {
			if w1Started.Load() >= 4 {
				killOnce.Do(func() { close(killTrigger) })
			}
		},
		completedM: &completedMu,
		completed:  completedMap,
	})

	workerClient1, err := queue.NewWorkerClient(appPool, workers1, queue.Config{
		Schema:            db.DefaultRiverSchema,
		Logger:            workerLogger,
		PollOnly:          true,
		FetchPollInterval: 100 * time.Millisecond,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 4},
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerClient(1) error = %v", err)
	}
	if startErr := workerClient1.Start(ctx); startErr != nil {
		t.Fatalf("workerClient1.Start() error = %v", startErr)
	}

	// Trigger abrupt worker kill (StopAndCancel) mid-burst as soon as Worker #1 begins processing.
	killDone := make(chan error, 1)
	go func() {
		select {
		case <-killTrigger:
			killCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			killDone <- workerClient1.StopAndCancel(killCtx)
		case <-ctx.Done():
			killCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			killDone <- workerClient1.StopAndCancel(killCtx)
		}
	}()

	var (
		waitKillOnce sync.Once
		killErr      error
	)
	waitKill := func() error {
		waitKillOnce.Do(func() {
			killErr = <-killDone
		})
		return killErr
	}
	// Register LIFO cleanup immediately after Start so Worker #1 and killDone always finish
	// before setupZeroDropPools's appPool.Close() runs on any early t.Fatalf.
	t.Cleanup(func() {
		killOnce.Do(func() { close(killTrigger) })
		if cleanupErr := waitKill(); cleanupErr != nil {
			t.Logf("cleanup workerClient1 stop: %v", cleanupErr)
		}
	})

	// Send a burst of 40 webhooks concurrently while Worker #1 is killed mid-burst.
	const burstSize = 40
	type acceptedEvent struct {
		rawEventID uuid.UUID
		requestID  string
	}
	accepted := make([]acceptedEvent, burstSize)
	errCh := make(chan error, burstSize)

	var wg sync.WaitGroup
	wg.Add(burstSize)
	for i := range burstSize {
		go func(idx int) {
			defer wg.Done()
			reqID := fmt.Sprintf("req-zerodrop-%02d", idx)
			body := fmt.Appendf(nil, `{"id":"evt_zd_%02d","type":"payment_intent.succeeded","amount_minor":%d}`, idx, 1000+idx)
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, httpSrv.URL+"/v1/ingest/"+sourceID.String(), bytes.NewReader(body))
			if reqErr != nil {
				errCh <- reqErr
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(api.RequestIDHeader, reqID)
			req.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(webhookSecret, time.Now().UTC(), body))

			resp, doErr := httpSrv.Client().Do(req)
			if doErr != nil {
				errCh <- doErr
				return
			}
			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode != http.StatusAccepted {
				errCh <- fmt.Errorf("webhook %d status = %d, want 202", idx, resp.StatusCode)
				return
			}
			if gotEcho := resp.Header.Get(api.RequestIDHeader); gotEcho != reqID {
				errCh <- fmt.Errorf("webhook %d echoed X-Request-Id = %q, want %q", idx, gotEcho, reqID)
				return
			}
			var res ingest.Result
			if decErr := json.NewDecoder(resp.Body).Decode(&res); decErr != nil {
				errCh <- decErr
				return
			}
			rawID, parseErr := uuid.Parse(res.RawEventID)
			if parseErr != nil {
				errCh <- parseErr
				return
			}
			accepted[idx] = acceptedEvent{rawEventID: rawID, requestID: reqID}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for sendErr := range errCh {
		t.Fatalf("burst send failed: %v", sendErr)
	}

	// Ensure Worker #1 has been abruptly killed mid-burst.
	if stopErr := waitKill(); stopErr != nil {
		t.Fatalf("workerClient1.StopAndCancel() error = %v", stopErr)
	}

	// Prove Worker #1 was genuinely interrupted mid-flight and jobs remain durable in Postgres.
	if w1Canceled.Load() == 0 {
		t.Fatal("expected at least 1 in-flight job on Worker #1 to be interrupted by StopAndCancel")
	}

	// Verify all 40 events are durably persisted in raw_events and river.river_job with matching request_id.
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		for _, item := range accepted {
			row, getErr := q.GetRawEventByID(txCtx, item.rawEventID)
			if getErr != nil {
				return fmt.Errorf("raw_events missing %s: %w", item.rawEventID, getErr)
			}
			if row.RequestID != item.requestID {
				return fmt.Errorf("raw_events.request_id = %q, want %q", row.RequestID, item.requestID)
			}
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify raw_events durability failed: %v", txErr)
	}

	var queuedJobs, incompleteBeforeRestart int
	if scanErr := appPool.QueryRow(
		ctx,
		"SELECT count(*), count(*) FILTER (WHERE state != 'completed') FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2",
		queue.NormalizeRawEventKind,
		sourceID.String(),
	).Scan(&queuedJobs, &incompleteBeforeRestart); scanErr != nil {
		t.Fatalf("count queued river jobs: %v", scanErr)
	}
	if queuedJobs != burstSize {
		t.Fatalf("river.river_job count = %d, want %d", queuedJobs, burstSize)
	}
	if incompleteBeforeRestart == 0 {
		t.Fatal("expected incomplete jobs remaining in river.river_job after Worker #1 kill")
	}

	// Restart Worker #2 (PollOnly: true) and verify 100% drain to completion.
	workers2 := river.NewWorkers()
	river.AddWorker(workers2, queue.NoopWorker{})
	river.AddWorker(workers2, instrumentedNormalizeWorker{
		base:           queue.NormalizeRawEventWorker{Logger: workerLogger},
		sourceID:       sourceID,
		delay:          0,
		completedCount: &w2Completed,
		completedM:     &completedMu,
		completed:      completedMap,
	})

	workerClient2, err := queue.NewWorkerClient(appPool, workers2, queue.Config{
		Schema:            db.DefaultRiverSchema,
		Logger:            workerLogger,
		PollOnly:          true,
		FetchPollInterval: 100 * time.Millisecond,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 8},
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerClient(2) error = %v", err)
	}
	if startErr := workerClient2.Start(ctx); startErr != nil {
		t.Fatalf("workerClient2.Start() error = %v", startErr)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if stopErr := workerClient2.Stop(stopCtx); stopErr != nil {
			t.Errorf("workerClient2.Stop() error = %v", stopErr)
		}
	})

	deadline := time.Now().Add(15 * time.Second)
	for {
		var completedCount int
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT count(*) FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2 AND state = 'completed'",
			queue.NormalizeRawEventKind,
			sourceID.String(),
		).Scan(&completedCount); scanErr != nil {
			t.Fatalf("poll completed count: %v", scanErr)
		}
		if completedCount == burstSize {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out draining burst: completed=%d/%d", completedCount, burstSize)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Prove Worker #2 actually picked up and completed the surviving/retried jobs.
	if int(w2Completed.Load()) < incompleteBeforeRestart {
		t.Fatalf("Worker #2 completed %d jobs, want >= %d surviving jobs", w2Completed.Load(), incompleteBeforeRestart)
	}

	// Verify 100% completion across Worker #1 + Worker #2 and full request_id propagation
	// across API HTTP logs, DB tables, and Worker JSON logs (with zero signature/body leakage).
	apiLogs := apiLogBuf.String()
	if bytes.Contains([]byte(apiLogs), []byte("evt_zd_")) ||
		bytes.Contains([]byte(apiLogs), []byte("Stripe-Signature")) ||
		bytes.Contains([]byte(apiLogs), []byte("v1=")) {
		t.Fatalf("API logs leaked webhook payload or signature header: %s", apiLogs)
	}

	workerLogs := workerLogBuf.String()
	completedMu.Lock()
	defer completedMu.Unlock()
	if len(completedMap) != burstSize {
		t.Fatalf("processed unique raw_event_ids = %d, want %d", len(completedMap), burstSize)
	}
	for _, item := range accepted {
		if gotReqID, ok := completedMap[item.rawEventID]; !ok || gotReqID != item.requestID {
			t.Fatalf("raw_event %s completed map = (%q, %v), want %q", item.rawEventID, gotReqID, ok, item.requestID)
		}

		var dbJobReqID string
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT args->>'request_id' FROM river.river_job WHERE kind = $1 AND args->>'raw_event_id' = $2",
			queue.NormalizeRawEventKind,
			item.rawEventID.String(),
		).Scan(&dbJobReqID); scanErr != nil {
			t.Fatalf("query river job request_id for %s: %v", item.rawEventID, scanErr)
		}
		if dbJobReqID != item.requestID {
			t.Fatalf("river_job.args.request_id = %q, want %q", dbJobReqID, item.requestID)
		}

		expectedReqIDField := []byte(`"request_id":"` + item.requestID + `"`)
		if !bytes.Contains([]byte(apiLogs), expectedReqIDField) {
			t.Fatalf("API JSON logs missing request_id %q", item.requestID)
		}
		if !bytes.Contains([]byte(workerLogs), expectedReqIDField) {
			t.Fatalf("worker JSON logs missing request_id %q", item.requestID)
		}
	}
}

func TestZeroDropIntegration_DirectListenNotifyWorkerDrain(t *testing.T) {
	_, appPool := setupZeroDropPools(t)
	ctx := t.Context()

	var logBuf syncBuffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	// Verify direct PostgreSQL LISTEN/NOTIFY mode (PollOnly: false) starts, drains, and stops cleanly.
	workers := queue.NewDefaultWorkersWithLogger(logger)

	client, err := queue.NewWorkerClient(appPool, workers, queue.Config{
		Schema:   db.DefaultRiverSchema,
		Logger:   logger,
		PollOnly: false,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 2},
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerClient(listen) error = %v", err)
	}
	if startErr := client.Start(ctx); startErr != nil {
		t.Fatalf("client.Start(listen) error = %v", startErr)
	}

	var (
		stopOnce sync.Once
		stopErr  error
	)
	stopClient := func() error {
		stopOnce.Do(func() {
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			stopErr = client.Stop(stopCtx)
		})
		return stopErr
	}
	// Register LIFO cleanup right after Start so LISTEN connection is stopped before appPool.Close().
	t.Cleanup(func() {
		if cleanupErr := stopClient(); cleanupErr != nil {
			t.Logf("cleanup client.Stop(listen): %v", cleanupErr)
		}
	})

	rawID, err := db.NewID()
	if err != nil {
		t.Fatalf("db.NewID() error = %v", err)
	}
	tx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatalf("appPool.Begin() error = %v", err)
	}
	defer func() {
		if rbErr := tx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			t.Errorf("tx.Rollback() error = %v", rbErr)
		}
	}()

	if _, insErr := client.InsertTx(ctx, tx, queue.NormalizeRawEventArgs{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       string(db.EnvSandbox),
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        rawID,
		RawEventCreatedAt: time.Now().UTC(),
		Provider:          ingest.ProviderStripe,
		RequestID:         "req-listen-notify-01",
	}, nil); insErr != nil {
		t.Fatalf("client.InsertTx() error = %v", insErr)
	}
	if commitErr := tx.Commit(ctx); commitErr != nil {
		t.Fatalf("tx.Commit() error = %v", commitErr)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		var state string
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT state::text FROM river.river_job WHERE kind = $1 AND args->>'raw_event_id' = $2",
			queue.NormalizeRawEventKind,
			rawID.String(),
		).Scan(&state); scanErr == nil && state == "completed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for LISTEN/NOTIFY worker to complete job")
		}
		time.Sleep(50 * time.Millisecond)
	}

	if err := stopClient(); err != nil {
		t.Fatalf("client.Stop(listen) error = %v", err)
	}

	if !bytes.Contains([]byte(logBuf.String()), []byte(`"request_id":"req-listen-notify-01"`)) {
		t.Fatalf("LISTEN/NOTIFY worker log missing request_id: %s", logBuf.String())
	}
}
