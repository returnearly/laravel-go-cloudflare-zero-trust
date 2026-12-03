package cloudflarezerotrust

import (
	"context"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/event"
	"go.laravel.com/httpclient"
)

// JwksProvider resolves RSA public signing keys for a Cloudflare Access account.
type JwksProvider interface {
	GetKeys(ctx context.Context, account *AccountConfig) (map[string]*rsa.PublicKey, error)
	RefreshKeys(ctx context.Context, account *AccountConfig, kid string) (map[string]*rsa.PublicKey, error)
}

// CachedJwksProvider fetches, validates, and caches Cloudflare Access JWKS keys
// using Laravel's cache store, atomic locks, unknown-kid refresh rate limiting,
// and stale-key fallback on upstream failures.
type CachedJwksProvider struct {
	registry *ConfigurationRegistry
}

// NewCachedJwksProvider creates a [CachedJwksProvider] backed by registry.
func NewCachedJwksProvider(registry *ConfigurationRegistry) *CachedJwksProvider {
	return &CachedJwksProvider{registry: registry}
}

type cachedJWKS struct {
	Keys []map[string]any `json:"keys"`
}

// GetKeys returns cached signing keys for account, fetching from Cloudflare on a cold cache.
func (p *CachedJwksProvider) GetKeys(ctx context.Context, account *AccountConfig) (map[string]*rsa.PublicKey, error) {
	if keys, err := p.cachedRawKeys(ctx, account); err != nil {
		return nil, err
	} else if len(keys) > 0 {
		return p.parseKeySet(keys, account)
	}

	return p.RefreshKeys(ctx, account, "")
}

// RefreshKeys refreshes signing keys for account under a distributed lock,
// rate-limiting unknown-kid refreshes and falling back to stale cached keys on error.
func (p *CachedJwksProvider) RefreshKeys(ctx context.Context, account *AccountConfig, kid string) (map[string]*rsa.PublicKey, error) {
	store, err := resolveCacheStore(ctx, p.registry.config.CacheStore)
	if err != nil {
		return nil, jwksUnavailableError(
			"Configured JWKS cache store is unavailable.",
			map[string]any{"store": p.registry.config.CacheStore},
			err,
		)
	}

	cfg := p.registry.config
	cacheKey := jwksCacheKey(account)
	lockKey := cacheKey + ":lock"
	rateKey := cacheKey + ":refresh-rate"

	if kid != "" {
		allowed, err := p.allowRefresh(ctx, store, rateKey, cfg.JwksRefreshRateLimit, cfg.JwksRefreshRateWindow)
		if err != nil {
			return nil, err
		}
		if !allowed {
			if cached, cacheErr := p.cachedRawKeys(ctx, account); cacheErr == nil && len(cached) > 0 {
				return p.parseKeySet(cached, account)
			}

			return nil, jwksUnavailableError(
				"JWKS refresh rate limit exceeded and no cached keys are available.",
				map[string]any{
					"account": account.Name,
					"issuer":  account.IssuerValue(),
					"kid":     kid,
				},
				nil,
			)
		}
	}

	var refreshed map[string]*rsa.PublicKey
	lock := store.lock(ctx, lockKey, 10*time.Second)

	lockErr := lock.BlockRun(ctx, 5*time.Second, func(ctx context.Context) error {
		// Re-check cache after acquiring the lock in case another worker already refreshed.
		if kid != "" {
			if cached, cacheErr := p.cachedRawKeys(ctx, account); cacheErr == nil && len(cached) > 0 && jwksContainsKid(cached, kid) {
				parsed, parseErr := p.parseKeySet(cached, account)
				if parseErr != nil {
					return parseErr
				}
				refreshed = parsed
				return nil
			}
		}

		payload, fetchErr := p.fetchJWKS(ctx, account)
		if fetchErr != nil {
			return fetchErr
		}

		rawKeys := extractRawKeys(payload)
		if len(rawKeys) == 0 {
			return jwksUnavailableError(
				"Cloudflare JWKS response did not contain signing keys.",
				map[string]any{
					"account": account.Name,
					"issuer":  account.IssuerValue(),
				},
				nil,
			)
		}

		parsed, parseErr := p.parseKeySet(rawKeys, account)
		if parseErr != nil {
			return parseErr
		}

		if putErr := store.put(ctx, cacheKey, cachedJWKS{Keys: rawKeys}, cfg.JwksCacheTTL); putErr != nil {
			return jwksUnavailableError(
				"Failed to cache Cloudflare JWKS.",
				map[string]any{
					"account": account.Name,
					"issuer":  account.IssuerValue(),
				},
				putErr,
			)
		}

		_ = event.Dispatch(ctx, JwksRefreshed{
			Account:  account.Name,
			Issuer:   account.IssuerValue(),
			Kid:      kid,
			KeyCount: len(rawKeys),
		})

		refreshed = parsed
		return nil
	})

	if lockErr == nil {
		return refreshed, nil
	}

	// Preserve availability by reusing the last known valid JWKS when refresh fails.
	if cached, cacheErr := p.cachedRawKeys(ctx, account); cacheErr == nil && len(cached) > 0 {
		return p.parseKeySet(cached, account)
	}

	var timeoutErr *cache.LockTimeoutError
	if errors.As(lockErr, &timeoutErr) {
		_ = event.Dispatch(ctx, JwksRefreshFailed{
			Account: account.Name,
			Issuer:  account.IssuerValue(),
			Kid:     kid,
			Reason:  "lock_timeout",
		})

		return nil, jwksUnavailableError(
			"Unable to refresh Cloudflare JWKS due to a lock timeout.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
			},
			lockErr,
		)
	}

	var ztErr *Error
	if errors.As(lockErr, &ztErr) {
		_ = event.Dispatch(ctx, JwksRefreshFailed{
			Account: account.Name,
			Issuer:  account.IssuerValue(),
			Kid:     kid,
			Reason:  string(ztErr.ReasonCode()),
		})

		return nil, ztErr
	}

	_ = event.Dispatch(ctx, JwksRefreshFailed{
		Account: account.Name,
		Issuer:  account.IssuerValue(),
		Kid:     kid,
		Reason:  string(ReasonJwksUnavailable),
	})

	return nil, jwksUnavailableError(
		"Unable to acquire Cloudflare JWKS cache lock.",
		map[string]any{
			"account": account.Name,
			"issuer":  account.IssuerValue(),
		},
		lockErr,
	)
}

func (p *CachedJwksProvider) cachedRawKeys(ctx context.Context, account *AccountConfig) ([]map[string]any, error) {
	store, err := resolveCacheStore(ctx, p.registry.config.CacheStore)
	if err != nil {
		return nil, jwksUnavailableError(
			"Configured JWKS cache store is unavailable.",
			map[string]any{"store": p.registry.config.CacheStore},
			err,
		)
	}

	cached, ok, err := storeGet[cachedJWKS](ctx, store, jwksCacheKey(account))
	if err != nil {
		return nil, jwksUnavailableError(
			"Failed to read cached Cloudflare JWKS.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
			},
			err,
		)
	}
	if !ok || len(cached.Keys) == 0 {
		return nil, nil
	}

	return cached.Keys, nil
}

func (p *CachedJwksProvider) fetchJWKS(ctx context.Context, account *AccountConfig) (map[string]any, error) {
	cfg := p.registry.config
	res, err := httpclient.
		ConnectTimeout(cfg.JwksConnectTimeout).
		Timeout(cfg.JwksTimeout).
		AcceptJSON().
		Get(ctx, account.JWKSURL)
	if err != nil {
		return nil, jwksUnavailableError(
			"Failed to fetch Cloudflare JWKS.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
			},
			err,
		)
	}

	if !res.Successful() {
		return nil, jwksUnavailableError(
			"Cloudflare JWKS endpoint returned an error response.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
				"status":  res.Status,
			},
			nil,
		)
	}

	payload, err := res.JSON[map[string]any]()
	if err != nil || payload == nil {
		return nil, jwksUnavailableError(
			"Cloudflare JWKS endpoint returned a malformed response.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
			},
			err,
		)
	}

	return payload, nil
}

func (p *CachedJwksProvider) parseKeySet(rawKeys []map[string]any, account *AccountConfig) (map[string]*rsa.PublicKey, error) {
	parsed := make(map[string]*rsa.PublicKey, len(rawKeys))
	for _, rawKey := range rawKeys {
		kid, pubKey, err := validateAndParseJWK(rawKey, account)
		if err != nil {
			return nil, err
		}
		parsed[kid] = pubKey
	}

	if len(parsed) == 0 {
		return nil, jwksUnavailableError(
			"Parsed Cloudflare JWKS key set was empty.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
			},
			nil,
		)
	}

	return parsed, nil
}

func (p *CachedJwksProvider) allowRefresh(ctx context.Context, store cacheStore, rateKey string, limit int64, window time.Duration) (bool, error) {
	count, ok, err := storeGet[int64](ctx, store, rateKey)
	if err != nil {
		return false, jwksUnavailableError("Failed to read JWKS refresh rate limit.", nil, err)
	}
	if ok && count >= limit {
		return false, nil
	}

	if !ok || count == 0 {
		if err := store.put(ctx, rateKey, int64(1), window); err != nil {
			return false, jwksUnavailableError("Failed to write JWKS refresh rate limit.", nil, err)
		}
		return true, nil
	}

	_, incremented, err := store.increment(ctx, rateKey, 1)
	if err != nil {
		return false, jwksUnavailableError("Failed to increment JWKS refresh rate limit.", nil, err)
	}
	if !incremented {
		if err := store.put(ctx, rateKey, int64(1), window); err != nil {
			return false, jwksUnavailableError("Failed to write JWKS refresh rate limit.", nil, err)
		}
	}

	return true, nil
}

func jwksCacheKey(account *AccountConfig) string {
	return "cloudflare-zero-trust:jwks:" + sha1Hex(account.IssuerValue())
}

func sha1Hex(input string) string {
	sum := sha1.Sum([]byte(input))
	return hex.EncodeToString(sum[:])
}

func extractRawKeys(payload map[string]any) []map[string]any {
	items, ok := payload["keys"].([]any)
	if !ok || len(items) == 0 {
		return nil
	}
	keys := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if obj, ok := item.(map[string]any); ok {
			keys = append(keys, obj)
		} else {
			// Preserve nil sentinel so parseKeySet rejects malformed key entries explicitly.
			keys = append(keys, nil)
		}
	}

	return keys
}

func jwksContainsKid(keys []map[string]any, kid string) bool {
	for _, key := range keys {
		if value, ok := key["kid"].(string); ok && value == kid {
			return true
		}
	}

	return false
}

// cacheStore abstracts Laravel's default cache vs a named cache store.
type cacheStore struct {
	named *cache.Cache
}

func resolveCacheStore(ctx context.Context, name string) (store cacheStore, err error) {
	if name == "" {
		return cacheStore{}, nil
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%v", recovered)
		}
	}()

	return cacheStore{named: cache.Named(ctx, name)}, nil
}

func storeGet[T any](ctx context.Context, store cacheStore, key string) (T, bool, error) {
	if store.named != nil {
		return store.named.Get[T](ctx, key)
	}

	return cache.Get[T](ctx, key)
}

func (s cacheStore) put(ctx context.Context, key string, value any, ttl time.Duration) error {
	if s.named != nil {
		return s.named.Put(ctx, key, value, ttl)
	}

	return cache.Put(ctx, key, value, ttl)
}

func (s cacheStore) increment(ctx context.Context, key string, by int64) (int64, bool, error) {
	if s.named != nil {
		return s.named.Increment(ctx, key, by)
	}

	return cache.Increment(ctx, key, by)
}

func (s cacheStore) lock(ctx context.Context, name string, ttl time.Duration) *cache.AtomicLock {
	if s.named != nil {
		return s.named.Lock(name, ttl)
	}

	return cache.Lock(ctx, name, ttl)
}
