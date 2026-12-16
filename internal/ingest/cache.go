package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/singleflight"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
)

const defaultSourceLoadTimeout = 5 * time.Second

// ErrSourceNotFound indicates no active or paused source exists for the given ID.
var ErrSourceNotFound = errors.New("webhook source not found")

// SourceResolver loads source metadata from persistent storage.
type SourceResolver func(ctx context.Context, sourceID uuid.UUID) (db.SourceContext, error)

// CachedSource holds resolved source metadata together with decrypted signing
// secrets kept strictly in memory. Sensitive byte slices are redacted from logs/fmt/JSON.
type CachedSource struct {
	Context         db.SourceContext `json:"context"`
	PrimarySecret   []byte           `json:"-"`
	SecondarySecret []byte           `json:"-"`
}

// String implements fmt.Stringer without leaking decrypted signing secrets.
func (cs CachedSource) String() string {
	return fmt.Sprintf("CachedSource{%s, has_secondary=%t}", cs.Context, len(cs.SecondarySecret) > 0)
}

// GoString implements fmt.GoStringer without leaking decrypted signing secrets.
func (cs CachedSource) GoString() string {
	return cs.String()
}

// LogValue implements slog.LogValuer without leaking decrypted signing secrets.
func (cs CachedSource) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Any("context", cs.Context),
		slog.Bool("has_secondary_secret", len(cs.SecondarySecret) > 0),
	)
}

func cloneCachedSource(cs CachedSource) CachedSource {
	cloned := cs
	cloned.PrimarySecret = bytes.Clone(cs.PrimarySecret)
	cloned.SecondarySecret = bytes.Clone(cs.SecondarySecret)
	cloned.Context.SigningSecretCiphertext = bytes.Clone(cs.Context.SigningSecretCiphertext)
	cloned.Context.SecondarySecretCiphertext = bytes.Clone(cs.Context.SecondarySecretCiphertext)
	cloned.Context.Config = bytes.Clone(cs.Context.Config)
	if cs.Context.SecondaryKeyVersion != nil {
		v := *cs.Context.SecondaryKeyVersion
		cloned.Context.SecondaryKeyVersion = &v
	}
	return cloned
}

type cacheEntry struct {
	source      CachedSource
	expiresAt   time.Time
	lastRefresh time.Time
	gen         uint64
}

// SourceCacheOptions configures the in-memory TTL + singleflight source cache.
type SourceCacheOptions struct {
	TTL             time.Duration
	RefreshCooldown time.Duration
	LoadTimeout     time.Duration
	Now             func() time.Time
}

// SourceCache caches decrypted source metadata in memory with TTL expiration,
// singleflight request coalescing (safe against caller ctx cancellation),
// generation-ordered writes, and per-source rate-limited refresh on HMAC mismatch.
type SourceCache struct {
	resolver        SourceResolver
	keyring         *crypto.Keyring
	ttl             time.Duration
	refreshCooldown time.Duration
	loadTimeout     time.Duration
	now             func() time.Time

	mu         sync.RWMutex
	entries    map[uuid.UUID]*cacheEntry
	refreshing map[uuid.UUID]bool
	nextGen    uint64
	sf         singleflight.Group
}

// NewSourceCache constructs a SourceCache backed by resolver and keyring.
func NewSourceCache(resolver SourceResolver, keyring *crypto.Keyring, opts SourceCacheOptions) (*SourceCache, error) {
	if resolver == nil {
		return nil, errors.New("source resolver must not be nil")
	}
	if keyring == nil {
		return nil, errors.New("encryption keyring must not be nil")
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	cooldown := opts.RefreshCooldown
	if cooldown <= 0 {
		cooldown = 5 * time.Second
	}
	loadTimeout := opts.LoadTimeout
	if loadTimeout <= 0 {
		loadTimeout = defaultSourceLoadTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &SourceCache{
		resolver:        resolver,
		keyring:         keyring,
		ttl:             ttl,
		refreshCooldown: cooldown,
		loadTimeout:     loadTimeout,
		now:             nowFn,
		entries:         make(map[uuid.UUID]*cacheEntry),
		refreshing:      make(map[uuid.UUID]bool),
	}, nil
}

// Get returns source metadata from cache if fresh, otherwise loads and decrypts
// it via singleflight. The bool return indicates whether the result came from cache.
func (c *SourceCache) Get(ctx context.Context, sourceID uuid.UUID) (CachedSource, bool, error) {
	now := c.now()

	c.mu.RLock()
	entry, ok := c.entries[sourceID]
	if ok && now.Before(entry.expiresAt) {
		src := cloneCachedSource(entry.source)
		c.mu.RUnlock()
		return src, true, nil
	}
	c.mu.RUnlock()

	src, err := c.loadSingleflight(ctx, "load:"+sourceID.String(), sourceID, false)
	if err != nil {
		return CachedSource{}, false, err
	}
	return cloneCachedSource(src), false, nil
}

// RefreshIfAllowed performs a rate-limited DB reload for sourceID after an HMAC
// mismatch on a cached entry, enabling zero-downtime multi-node secret rotation
// while preventing invalid-signature floods from hammering Postgres.
// Concurrent requests arriving during an active refresh coalesce onto the in-flight
// singleflight load instead of failing with 401.
// Returns (source, true, nil) when a refresh occurred, or (zero, false, nil) when throttled.
func (c *SourceCache) RefreshIfAllowed(ctx context.Context, sourceID uuid.UUID) (CachedSource, bool, error) {
	now := c.now()

	c.mu.Lock()
	if !c.refreshing[sourceID] {
		if entry, ok := c.entries[sourceID]; ok && !entry.lastRefresh.IsZero() && now.Sub(entry.lastRefresh) < c.refreshCooldown {
			c.mu.Unlock()
			return CachedSource{}, false, nil
		}
		c.refreshing[sourceID] = true
		if entry, ok := c.entries[sourceID]; ok {
			entry.lastRefresh = now
		}
	}
	c.mu.Unlock()

	src, err := c.loadSingleflight(ctx, "refresh:"+sourceID.String(), sourceID, true)
	if err != nil {
		return CachedSource{}, false, err
	}
	return cloneCachedSource(src), true, nil
}

func (c *SourceCache) loadSingleflight(ctx context.Context, sfKey string, sourceID uuid.UUID, isRefresh bool) (CachedSource, error) {
	ch := c.sf.DoChan(sfKey, func() (any, error) {
		if isRefresh {
			defer func() {
				c.mu.Lock()
				c.sf.Forget(sfKey)
				delete(c.refreshing, sourceID)
				c.mu.Unlock()
			}()
		}

		// Detach from the initiating caller's cancelation so one dropped HTTP request
		// never poisons coalesced peers waiting on the same DB lookup.
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.loadTimeout)
		defer cancel()

		return c.loadAndCache(loadCtx, sourceID, isRefresh)
	})

	select {
	case <-ctx.Done():
		return CachedSource{}, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return CachedSource{}, res.Err
		}
		src, ok := res.Val.(CachedSource)
		if !ok {
			return CachedSource{}, errors.New("unexpected singleflight result type")
		}
		return src, nil
	}
}

func (c *SourceCache) loadAndCache(ctx context.Context, sourceID uuid.UUID, markRefresh bool) (CachedSource, error) {
	c.mu.Lock()
	c.nextGen++
	fetchGen := c.nextGen
	c.mu.Unlock()

	sc, err := c.resolver(ctx, sourceID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Evict disabled/deleted/suspended sources from memory immediately.
			c.mu.Lock()
			if existing, ok := c.entries[sourceID]; ok && existing.gen <= fetchGen {
				delete(c.entries, sourceID)
			}
			c.mu.Unlock()
			return CachedSource{}, ErrSourceNotFound
		}
		return CachedSource{}, fmt.Errorf("load source %s: %w", sourceID, err)
	}

	cached, err := decryptSourceSecrets(sc, c.keyring)
	if err != nil {
		return CachedSource{}, err
	}

	now := c.now()
	c.mu.Lock()
	if prev, exists := c.entries[sourceID]; exists && prev.gen > fetchGen {
		// A newer fetch (e.g. a concurrent rotation refresh) already populated the cache; do not clobber it.
		newer := prev.source
		c.mu.Unlock()
		return newer, nil
	}

	lastRefresh := time.Time{}
	if prev, exists := c.entries[sourceID]; exists {
		lastRefresh = prev.lastRefresh
	}
	if markRefresh {
		lastRefresh = now
	}
	c.entries[sourceID] = &cacheEntry{
		source:      cached,
		expiresAt:   now.Add(c.ttl),
		lastRefresh: lastRefresh,
		gen:         fetchGen,
	}
	c.mu.Unlock()

	return cached, nil
}

func decryptSourceSecrets(sc db.SourceContext, keyring *crypto.Keyring) (CachedSource, error) {
	primaryAAD := crypto.SourceSecretAAD(sc.TenantID, string(sc.Environment), sc.SourceID, sc.KeyVersion)
	primary, err := keyring.Decrypt(sc.KeyVersion, sc.SigningSecretCiphertext, primaryAAD)
	if err != nil {
		return CachedSource{}, fmt.Errorf("decrypt primary signing secret: %w", err)
	}

	var secondary []byte
	if len(sc.SecondarySecretCiphertext) > 0 && sc.SecondaryKeyVersion != nil {
		secondaryAAD := crypto.SourceSecretAAD(sc.TenantID, string(sc.Environment), sc.SourceID, *sc.SecondaryKeyVersion)
		secondary, err = keyring.Decrypt(*sc.SecondaryKeyVersion, sc.SecondarySecretCiphertext, secondaryAAD)
		if err != nil {
			return CachedSource{}, fmt.Errorf("decrypt secondary signing secret: %w", err)
		}
	}

	return CachedSource{
		Context:         sc,
		PrimarySecret:   primary,
		SecondarySecret: secondary,
	}, nil
}
