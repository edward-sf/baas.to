package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/singleflight"

	"github.com/edward-sf/baas.to/internal/crypto"
	"github.com/edward-sf/baas.to/internal/db"
)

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

type cacheEntry struct {
	source      CachedSource
	expiresAt   time.Time
	lastRefresh time.Time
}

// SourceCacheOptions configures the in-memory TTL + singleflight source cache.
type SourceCacheOptions struct {
	TTL             time.Duration
	RefreshCooldown time.Duration
	Now             func() time.Time
}

// SourceCache caches decrypted source metadata in memory with TTL expiration,
// singleflight request coalescing, and per-source rate-limited refresh on HMAC mismatch.
type SourceCache struct {
	resolver        SourceResolver
	keyring         *crypto.Keyring
	ttl             time.Duration
	refreshCooldown time.Duration
	now             func() time.Time

	mu      sync.RWMutex
	entries map[uuid.UUID]*cacheEntry
	sf      singleflight.Group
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
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &SourceCache{
		resolver:        resolver,
		keyring:         keyring,
		ttl:             ttl,
		refreshCooldown: cooldown,
		now:             nowFn,
		entries:         make(map[uuid.UUID]*cacheEntry),
	}, nil
}

// Get returns source metadata from cache if fresh, otherwise loads and decrypts
// it via singleflight. The bool return indicates whether the result came from cache.
func (c *SourceCache) Get(ctx context.Context, sourceID uuid.UUID) (CachedSource, bool, error) {
	now := c.now()

	c.mu.RLock()
	entry, ok := c.entries[sourceID]
	if ok && now.Before(entry.expiresAt) {
		src := entry.source
		c.mu.RUnlock()
		return src, true, nil
	}
	c.mu.RUnlock()

	src, err := c.loadSingleflight(ctx, "load:"+sourceID.String(), sourceID, false)
	if err != nil {
		return CachedSource{}, false, err
	}
	return src, false, nil
}

// RefreshIfAllowed performs a rate-limited DB reload for sourceID after an HMAC
// mismatch on a cached entry, enabling zero-downtime multi-node secret rotation
// while preventing invalid-signature floods from hammering Postgres.
// Returns (source, true, nil) when a refresh occurred, or (zero, false, nil) when throttled.
func (c *SourceCache) RefreshIfAllowed(ctx context.Context, sourceID uuid.UUID) (CachedSource, bool, error) {
	now := c.now()

	c.mu.Lock()
	entry, ok := c.entries[sourceID]
	if ok && !entry.lastRefresh.IsZero() && now.Sub(entry.lastRefresh) < c.refreshCooldown {
		c.mu.Unlock()
		return CachedSource{}, false, nil
	}
	if ok {
		entry.lastRefresh = now
	}
	c.mu.Unlock()

	src, err := c.loadSingleflight(ctx, "refresh:"+sourceID.String(), sourceID, true)
	if err != nil {
		if errors.Is(err, ErrSourceNotFound) {
			c.mu.Lock()
			delete(c.entries, sourceID)
			c.mu.Unlock()
		}
		return CachedSource{}, false, err
	}
	return src, true, nil
}

func (c *SourceCache) loadSingleflight(ctx context.Context, sfKey string, sourceID uuid.UUID, markRefresh bool) (CachedSource, error) {
	val, err, _ := c.sf.Do(sfKey, func() (any, error) {
		return c.loadAndCache(ctx, sourceID, markRefresh)
	})
	if err != nil {
		return CachedSource{}, err
	}
	src, ok := val.(CachedSource)
	if !ok {
		return CachedSource{}, errors.New("unexpected singleflight result type")
	}
	return src, nil
}

func (c *SourceCache) loadAndCache(ctx context.Context, sourceID uuid.UUID, markRefresh bool) (CachedSource, error) {
	sc, err := c.resolver(ctx, sourceID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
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
	prev, exists := c.entries[sourceID]
	lastRefresh := time.Time{}
	if exists {
		lastRefresh = prev.lastRefresh
	}
	if markRefresh {
		lastRefresh = now
	}
	c.entries[sourceID] = &cacheEntry{
		source:      cached,
		expiresAt:   now.Add(c.ttl),
		lastRefresh: lastRefresh,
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
