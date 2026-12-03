package cloudflarezerotrust_test

import (
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/eventtest"
	"go.laravel.com/httpclienttest"

	cfzt "github.com/returnearly/laravel-go-cloudflare-zero-trust"
)

func TestCachesJwksPerIssuerAndReusesTheCache(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	httpFake := fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, err := pkg.Registry().Account("acme")
	if err != nil {
		t.Fatalf("Account(acme): %v", err)
	}

	first, err := pkg.Jwks().GetKeys(ctx, account)
	if err != nil {
		t.Fatalf("first GetKeys: %v", err)
	}
	second, err := pkg.Jwks().GetKeys(ctx, account)
	if err != nil {
		t.Fatalf("second GetKeys: %v", err)
	}

	if _, ok := first["test-key-1"]; !ok {
		t.Fatal("expected test-key-1 in first GetKeys")
	}
	if _, ok := second["test-key-1"]; !ok {
		t.Fatal("expected test-key-1 in second GetKeys")
	}
	httpFake.AssertSentCount(1)
}

func TestRefreshesOnceForAnUnknownKidWithoutDeletingGoodCacheOnFailure(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	events := eventtest.New(client, eventtest.Only(cfzt.JwksRefreshed{}))
	httpFake := httpclienttest.New(client).Respond(
		"https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
		httpclienttest.NewSequence(
			httpclienttest.JSON(jwksPayload(false)),
			httpclienttest.JSON(jwksPayload(true)),
		),
	)

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, err := pkg.Registry().Account("acme")
	if err != nil {
		t.Fatalf("Account(acme): %v", err)
	}

	if _, err := pkg.Jwks().GetKeys(ctx, account); err != nil {
		t.Fatalf("GetKeys: %v", err)
	}
	refreshed, err := pkg.Jwks().RefreshKeys(ctx, account, "test-key-2")
	if err != nil {
		t.Fatalf("RefreshKeys: %v", err)
	}
	if _, ok := refreshed["test-key-2"]; !ok {
		t.Fatal("expected test-key-2 after refresh")
	}

	events.AssertDispatched(func(e cfzt.JwksRefreshed) bool {
		return e.Account == "acme" && e.Kid == "test-key-2" && e.KeyCount == 2
	})
	httpFake.AssertSentCount(2)
}

func TestPreservesStaleKeysWhenARefreshReturnsAnEmptySet(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	httpclienttest.New(client).Respond(
		"https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
		httpclienttest.NewSequence(
			httpclienttest.JSON(jwksPayload(true)),
			httpclienttest.JSON(map[string]any{"keys": []any{}}),
		),
	)

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, err := pkg.Registry().Account("acme")
	if err != nil {
		t.Fatalf("Account(acme): %v", err)
	}

	if _, err := pkg.Jwks().GetKeys(ctx, account); err != nil {
		t.Fatalf("GetKeys: %v", err)
	}
	keys, err := pkg.Jwks().RefreshKeys(ctx, account, "missing-kid")
	if err != nil {
		t.Fatalf("RefreshKeys should fall back to stale keys, got err: %v", err)
	}
	if _, ok := keys["test-key-1"]; !ok {
		t.Fatal("expected stale test-key-1 to be preserved")
	}
}

func TestRateLimitsHostileUnknownKidRefreshes(t *testing.T) {
	t.Parallel()

	client := newApp(t, func(cfg *cfzt.Config) {
		cfg.JwksRefreshRateLimit = 1
		cfg.JwksRefreshRateWindow = 60 * time.Second
	})
	httpFake := fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, err := pkg.Registry().Account("acme")
	if err != nil {
		t.Fatalf("Account(acme): %v", err)
	}

	if _, err := pkg.Jwks().GetKeys(ctx, account); err != nil {
		t.Fatalf("GetKeys: %v", err)
	}
	if _, err := pkg.Jwks().RefreshKeys(ctx, account, "missing-a"); err != nil {
		t.Fatalf("first RefreshKeys: %v", err)
	}

	before := len(httpFake.Recorded())
	if _, err := pkg.Jwks().RefreshKeys(ctx, account, "missing-b"); err != nil {
		t.Fatalf("rate-limited RefreshKeys should return stale keys: %v", err)
	}

	if len(httpFake.Recorded()) != before {
		t.Fatalf("expected no additional HTTP requests after rate limit, got %d vs %d", len(httpFake.Recorded()), before)
	}
}

func TestFailsClosedWhenNoCachedKeysExistAndTheEndpointErrors(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	events := eventtest.New(client, eventtest.Only(cfzt.JwksRefreshFailed{}))
	httpclienttest.New(client).Respond(
		"https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
		httpclienttest.Text("nope").WithStatus(http.StatusInternalServerError),
	)

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, err := pkg.Registry().Account("acme")
	if err != nil {
		t.Fatalf("Account(acme): %v", err)
	}

	_, err = pkg.Jwks().GetKeys(ctx, account)
	ztErr := assertErrorReason(t, err, cfzt.ReasonJwksUnavailable)
	if ztErr.StatusCode() != http.StatusServiceUnavailable {
		t.Fatalf("got status %d, want 503", ztErr.StatusCode())
	}

	events.AssertDispatched(func(e cfzt.JwksRefreshFailed) bool {
		return e.Account == "acme" && e.Reason == string(cfzt.ReasonJwksUnavailable)
	})
}

func TestIsolatesJwksCachesBetweenAccounts(t *testing.T) {
	t.Parallel()

	pkg := cfzt.New(func(cfg *cfzt.Config) {
		cfg.Account("acme").
			TeamDomain("https://acme.cloudflareaccess.com").
			Application("internal-api", func(app *cfzt.ApplicationConfig) {
				app.Audience("internal-aud").
					Principals(cfzt.PrincipalKindUser, cfzt.PrincipalKindService)
			})
		cfg.Account("other").
			TeamDomain("https://other.cloudflareaccess.com").
			Application("other-api", func(app *cfzt.ApplicationConfig) {
				app.Audience("other-aud").
					Principals(cfzt.PrincipalKindUser)
			})
	})

	client := newAppWithPackage(t, pkg)
	httpFake := httpclienttest.New(client).
		Respond("https://acme.cloudflareaccess.com/cdn-cgi/access/certs", httpclienttest.JSON(jwksPayload(false))).
		Respond("https://other.cloudflareaccess.com/cdn-cgi/access/certs", httpclienttest.JSON(map[string]any{
			"keys": []any{secondaryKey().jwk},
		}))

	ctx := client.Context()
	registry := cfzt.From(ctx).Registry()
	provider := cfzt.From(ctx).Jwks()

	acmeAccount, _ := registry.Account("acme")
	otherAccount, _ := registry.Account("other")

	acmeKeys, err := provider.GetKeys(ctx, acmeAccount)
	if err != nil {
		t.Fatalf("acme GetKeys: %v", err)
	}
	otherKeys, err := provider.GetKeys(ctx, otherAccount)
	if err != nil {
		t.Fatalf("other GetKeys: %v", err)
	}

	if _, ok := acmeKeys["test-key-1"]; !ok {
		t.Fatal("expected test-key-1 in acme")
	}
	if _, ok := acmeKeys["test-key-2"]; ok {
		t.Fatal("did not expect test-key-2 in acme")
	}
	if _, ok := otherKeys["test-key-2"]; !ok {
		t.Fatal("expected test-key-2 in other")
	}
	if _, ok := otherKeys["test-key-1"]; ok {
		t.Fatal("did not expect test-key-1 in other")
	}
	httpFake.AssertSentCount(2)
}

func TestRejectsMalformedAndNonRS256JWKs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		jwk  map[string]any
	}{
		{
			name: "non-RSA kty",
			jwk:  map[string]any{"kty": "oct", "kid": "k1", "alg": "HS256", "k": "secret"},
		},
		{
			name: "non-RS256 alg",
			jwk:  map[string]any{"kty": "RSA", "kid": "k1", "alg": "RS384", "use": "sig", "n": "AQAB", "e": "AQAB"},
		},
		{
			name: "non-sig use",
			jwk:  map[string]any{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "enc", "n": "AQAB", "e": "AQAB"},
		},
		{
			name: "missing kid",
			jwk:  map[string]any{"kty": "RSA", "alg": "RS256", "use": "sig", "n": "AQAB", "e": "AQAB"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := newApp(t, nil)
			httpclienttest.New(client).Respond(
				"https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
				httpclienttest.JSON(map[string]any{"keys": []any{tc.jwk}}),
			)

			ctx := client.Context()
			pkg := cfzt.From(ctx)
			account, _ := pkg.Registry().Account("acme")

			_, err := pkg.Jwks().GetKeys(ctx, account)
			assertErrorReason(t, err, cfzt.ReasonJwksUnavailable)
		})
	}
}

func TestHandlesLockTimeoutWithStaleFallbackAndFailure(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	events := eventtest.New(client, eventtest.Only(cfzt.JwksRefreshFailed{}))
	fakeCerts(client)

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().Account("acme")

	sum := sha1.Sum([]byte(account.IssuerValue()))
	lockKey := "cloudflare-zero-trust:jwks:" + hex.EncodeToString(sum[:]) + ":lock"

	// Hold the lock from another owner so BlockRun times out after 5s.
	holder := cache.Lock(ctx, lockKey, 30*time.Second)
	acquired, err := holder.Acquire(ctx)
	if err != nil || !acquired {
		t.Fatalf("failed to acquire test lock: acquired=%v err=%v", acquired, err)
	}
	defer holder.Release(ctx)

	_, err = pkg.Jwks().GetKeys(ctx, account)
	assertErrorReason(t, err, cfzt.ReasonJwksUnavailable)

	events.AssertDispatched(func(e cfzt.JwksRefreshFailed) bool {
		return e.Account == "acme" && e.Reason == "lock_timeout"
	})
}
