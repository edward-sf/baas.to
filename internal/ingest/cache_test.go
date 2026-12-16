package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
)

func newTestKeyring(t *testing.T) *crypto.Keyring {
	t.Helper()
	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = byte(i + 7)
	}
	kr, err := crypto.NewKeyring(1, map[int32][]byte{1: key})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}
	return kr
}

func makeEncryptedSourceContext(t *testing.T, kr *crypto.Keyring, tenantID, sourceID uuid.UUID, primary, secondary []byte) db.SourceContext {
	t.Helper()
	aad := crypto.SourceSecretAAD(tenantID, string(db.EnvLive), sourceID, 1)
	ctPrimary, ver, err := kr.Encrypt(primary, aad)
	if err != nil {
		t.Fatalf("Encrypt(primary) error = %v", err)
	}

	sc := db.SourceContext{
		SourceID:                sourceID,
		TenantID:                tenantID,
		Environment:             db.EnvLive,
		Provider:                ProviderStripe,
		Status:                  "active",
		SigningSecretCiphertext: ctPrimary,
		KeyVersion:              ver,
		ReplayWindowSeconds:     300,
		Config:                  []byte(`{}`),
		UpdatedAt:               time.Now().UTC(),
	}
	if len(secondary) > 0 {
		ctSec, secVer, secErr := kr.Encrypt(secondary, aad)
		if secErr != nil {
			t.Fatalf("Encrypt(secondary) error = %v", secErr)
		}
		sc.SecondarySecretCiphertext = ctSec
		sc.SecondaryKeyVersion = &secVer
	}
	return sc
}

func TestSourceCacheTTLSingleflightAndConcurrentRefresh(t *testing.T) {
	t.Parallel()

	kr := newTestKeyring(t)
	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())

	var (
		mu       sync.Mutex
		now      = time.Unix(1700001000, 0)
		activeSC = makeEncryptedSourceContext(t, kr, tenantID, sourceID, []byte("synthetic_secret_v1"), nil)
		notFound = false
		dbCalls  atomic.Int32
	)

	resolver := func(_ context.Context, _ uuid.UUID) (db.SourceContext, error) {
		dbCalls.Add(1)
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		if notFound {
			return db.SourceContext{}, pgx.ErrNoRows
		}
		return activeSC, nil
	}

	cache, err := NewSourceCache(resolver, kr, SourceCacheOptions{
		TTL:             60 * time.Second,
		RefreshCooldown: 5 * time.Second,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})
	if err != nil {
		t.Fatalf("NewSourceCache() error = %v", err)
	}

	// 1. Concurrent cold misses coalesce into a single DB call via singleflight.
	const callers = 8
	var wg sync.WaitGroup
	wg.Add(callers)
	for range callers {
		go func() {
			defer wg.Done()
			got, _, getErr := cache.Get(t.Context(), sourceID)
			if getErr != nil {
				t.Errorf("concurrent Get() error = %v", getErr)
				return
			}
			if string(got.PrimarySecret) != "synthetic_secret_v1" {
				t.Errorf("PrimarySecret = %q, want synthetic_secret_v1", got.PrimarySecret)
			}
		}()
	}
	wg.Wait()
	if calls := dbCalls.Load(); calls != 1 {
		t.Fatalf("singleflight DB calls = %d, want 1", calls)
	}

	// 2. Mutating a returned CachedSource secret slice must NOT corrupt the cache.
	got, fromCache, err := cache.Get(t.Context(), sourceID)
	if err != nil || !fromCache {
		t.Fatalf("cached Get() = (fromCache=%v, err=%v)", fromCache, err)
	}
	got.PrimarySecret[0] = 'X'
	gotAgain, _, err := cache.Get(t.Context(), sourceID)
	if err != nil || string(gotAgain.PrimarySecret) != "synthetic_secret_v1" {
		t.Fatalf("cache was mutated through returned slice: got %q", gotAgain.PrimarySecret)
	}

	// 3. Rotate secret in DB; N concurrent RefreshIfAllowed callers must ALL coalesce and succeed (not 401).
	mu.Lock()
	activeSC = makeEncryptedSourceContext(t, kr, tenantID, sourceID, []byte("synthetic_secret_v2"), []byte("synthetic_secret_v1"))
	mu.Unlock()

	var refreshedSample CachedSource
	var refreshSampleMu sync.Mutex
	wg.Add(callers)
	for range callers {
		go func() {
			defer wg.Done()
			refreshed, didRefresh, refErr := cache.RefreshIfAllowed(t.Context(), sourceID)
			if refErr != nil || !didRefresh {
				t.Errorf("concurrent RefreshIfAllowed() = (didRefresh=%v, err=%v), want (true, nil)", didRefresh, refErr)
				return
			}
			if string(refreshed.PrimarySecret) != "synthetic_secret_v2" || string(refreshed.SecondarySecret) != "synthetic_secret_v1" {
				t.Errorf("refreshed secrets mismatch: primary=%q secondary=%q", refreshed.PrimarySecret, refreshed.SecondarySecret)
			}
			refreshSampleMu.Lock()
			refreshedSample = refreshed
			refreshSampleMu.Unlock()
		}()
	}
	wg.Wait()
	if calls := dbCalls.Load(); calls != 2 {
		t.Fatalf("DB calls after concurrent refresh = %d, want 2", calls)
	}

	// 4. Immediate refresh after completion within cooldown is throttled (zero extra DB calls).
	_, didRefresh, err := cache.RefreshIfAllowed(t.Context(), sourceID)
	if err != nil || didRefresh {
		t.Fatalf("throttled RefreshIfAllowed() = (didRefresh=%v, err=%v), want (false, nil)", didRefresh, err)
	}
	if calls := dbCalls.Load(); calls != 2 {
		t.Fatalf("DB calls after throttled refresh = %d, want 2", calls)
	}

	// 5. Advance past TTL and disable source -> Get returns ErrSourceNotFound and evicts entry from memory.
	mu.Lock()
	now = now.Add(65 * time.Second)
	notFound = true
	mu.Unlock()

	if _, _, getErr := cache.Get(t.Context(), sourceID); !errors.Is(getErr, ErrSourceNotFound) {
		t.Fatalf("Get(disabled after TTL) err = %v, want ErrSourceNotFound", getErr)
	}
	cache.mu.RLock()
	_, stillPresent := cache.entries[sourceID]
	cache.mu.RUnlock()
	if stillPresent {
		t.Fatal("disabled source entry was not evicted from cache map")
	}

	// 6. Verify CachedSource never leaks decrypted secrets via slog, fmt, or JSON.
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("cached source", slog.Any("source", refreshedSample))
	jsonBytes, err := json.Marshal(refreshedSample)
	if err != nil {
		t.Fatalf("json.Marshal(CachedSource) error = %v", err)
	}
	for _, out := range []string{logBuf.String(), refreshedSample.String(), fmt.Sprintf("%#v", refreshedSample), string(jsonBytes)} {
		if strings.Contains(out, "synthetic_secret_v2") || strings.Contains(out, "synthetic_secret_v1") {
			t.Fatalf("CachedSource leaked decrypted secret: %s", out)
		}
	}
}

func TestSourceCacheSingleflightCancelIsolation(t *testing.T) {
	t.Parallel()

	kr := newTestKeyring(t)
	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	sc := makeEncryptedSourceContext(t, kr, tenantID, sourceID, []byte("synthetic_cancel_secret"), nil)

	started := make(chan struct{})
	release := make(chan struct{})
	resolver := func(ctx context.Context, _ uuid.UUID) (db.SourceContext, error) {
		close(started)
		select {
		case <-release:
			return sc, nil
		case <-ctx.Done():
			return db.SourceContext{}, ctx.Err()
		}
	}

	cache, err := NewSourceCache(resolver, kr, SourceCacheOptions{
		LoadTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSourceCache() error = %v", err)
	}

	// Caller 1 starts the load, Caller 2 coalesces onto it, then Caller 1 cancels its ctx.
	ctx1, cancel1 := context.WithCancel(t.Context())
	err1Ch := make(chan error, 1)
	go func() {
		_, _, getErr := cache.Get(ctx1, sourceID)
		err1Ch <- getErr
	}()

	<-started

	err2Ch := make(chan error, 1)
	go func() {
		got, _, getErr := cache.Get(t.Context(), sourceID)
		if getErr == nil && string(got.PrimarySecret) != "synthetic_cancel_secret" {
			err2Ch <- errors.New("unexpected secret")
			return
		}
		err2Ch <- getErr
	}()

	// Let Caller 2 join singleflight, then cancel Caller 1 and release DB lookup.
	time.Sleep(15 * time.Millisecond)
	cancel1()
	if err1 := <-err1Ch; !errors.Is(err1, context.Canceled) {
		t.Fatalf("Caller 1 err = %v, want context.Canceled", err1)
	}

	close(release)
	if err2 := <-err2Ch; err2 != nil {
		t.Fatalf("Caller 2 was poisoned by Caller 1 cancellation: err = %v", err2)
	}
}
