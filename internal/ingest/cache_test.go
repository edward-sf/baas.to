package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/crypto"
	"github.com/edward-sf/baas.to/internal/db"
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

func TestSourceCacheTTLSingleflightAndRateLimitedRefresh(t *testing.T) {
	t.Parallel()

	kr := newTestKeyring(t)
	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())

	var (
		mu       sync.Mutex
		now      = time.Unix(1700001000, 0)
		activeSC = makeEncryptedSourceContext(t, kr, tenantID, sourceID, []byte("synthetic_secret_v1"), nil)
		dbCalls  atomic.Int32
	)

	resolver := func(_ context.Context, _ uuid.UUID) (db.SourceContext, error) {
		dbCalls.Add(1)
		time.Sleep(15 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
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

	// 2. Subsequent Get within TTL returns cached entry with zero DB calls.
	got, fromCache, err := cache.Get(t.Context(), sourceID)
	if err != nil || !fromCache || string(got.PrimarySecret) != "synthetic_secret_v1" {
		t.Fatalf("cached Get() = (%s, fromCache=%v, err=%v)", got, fromCache, err)
	}
	if calls := dbCalls.Load(); calls != 1 {
		t.Fatalf("DB calls after cache hit = %d, want 1", calls)
	}

	// 3. Rotate secret in DB; RefreshIfAllowed reloads and updates cache.
	mu.Lock()
	activeSC = makeEncryptedSourceContext(t, kr, tenantID, sourceID, []byte("synthetic_secret_v2"), []byte("synthetic_secret_v1"))
	mu.Unlock()

	refreshed, didRefresh, err := cache.RefreshIfAllowed(t.Context(), sourceID)
	if err != nil || !didRefresh {
		t.Fatalf("RefreshIfAllowed() = (didRefresh=%v, err=%v), want (true, nil)", didRefresh, err)
	}
	if string(refreshed.PrimarySecret) != "synthetic_secret_v2" || string(refreshed.SecondarySecret) != "synthetic_secret_v1" {
		t.Fatal("refreshed secrets did not reflect rotated values")
	}
	if calls := dbCalls.Load(); calls != 2 {
		t.Fatalf("DB calls after refresh = %d, want 2", calls)
	}

	// 4. Immediate second refresh within cooldown is throttled (zero extra DB calls).
	_, didRefresh, err = cache.RefreshIfAllowed(t.Context(), sourceID)
	if err != nil || didRefresh {
		t.Fatalf("throttled RefreshIfAllowed() = (didRefresh=%v, err=%v), want (false, nil)", didRefresh, err)
	}
	if calls := dbCalls.Load(); calls != 2 {
		t.Fatalf("DB calls after throttled refresh = %d, want 2", calls)
	}

	// 5. Advance past cooldown -> refresh is permitted again.
	mu.Lock()
	now = now.Add(6 * time.Second)
	mu.Unlock()
	_, didRefresh, err = cache.RefreshIfAllowed(t.Context(), sourceID)
	if err != nil || !didRefresh {
		t.Fatalf("post-cooldown RefreshIfAllowed() = (didRefresh=%v, err=%v), want (true, nil)", didRefresh, err)
	}
	if calls := dbCalls.Load(); calls != 3 {
		t.Fatalf("DB calls after post-cooldown refresh = %d, want 3", calls)
	}

	// 6. Verify CachedSource never leaks decrypted secrets via slog, fmt, or JSON.
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("cached source", slog.Any("source", refreshed))
	jsonBytes, err := json.Marshal(refreshed)
	if err != nil {
		t.Fatalf("json.Marshal(CachedSource) error = %v", err)
	}
	for _, out := range []string{logBuf.String(), refreshed.String(), fmt.Sprintf("%#v", refreshed), string(jsonBytes)} {
		if strings.Contains(out, "synthetic_secret_v2") || strings.Contains(out, "synthetic_secret_v1") {
			t.Fatalf("CachedSource leaked decrypted secret: %s", out)
		}
	}
}
