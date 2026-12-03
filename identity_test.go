package cloudflarezerotrust_test

import (
	"net/http"
	"strings"
	"testing"

	"go.laravel.com/eventtest"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"

	cfzt "github.com/returnearly/laravel-go-cloudflare-zero-trust"
)

func identityPayload() map[string]any {
	return map[string]any{
		"email":     "user@example.com",
		"user_uuid": "7335d417-61da-459d-899c-0a01c76a2f94",
		"geo":       "US",
		"ip":        "1.2.3.4",
		"idp": map[string]any{
			"groups": []string{"Finance-Team", "Engineering"},
		},
		"devicePosture": map[string]any{
			"disk_encryption": true,
		},
		"service_token_status": false,
	}
}

func fakeCertsAndIdentity(client *laraveltest.Client) *httpclienttest.Fake {
	return httpclienttest.New(client).
		Respond("https://acme.cloudflareaccess.com/cdn-cgi/access/certs", httpclienttest.JSON(jwksPayload(true))).
		Respond("https://acme.cloudflareaccess.com/cdn-cgi/access/get-identity", httpclienttest.JSON(identityPayload()))
}

func TestLazilyEnrichesAndCachesIdentityUntilTokenExpiry(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	httpFake := fakeCertsAndIdentity(client)
	events := eventtest.New(client, eventtest.Only(cfzt.IdentityEnriched{}))

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	rawToken := userToken(t, ctx, nil)
	verified, err := pkg.Verifier().Verify(ctx, rawToken, account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	reqCtx := cfzt.WithVerifiedToken(ctx, verified)
	if !cfzt.IsUser(reqCtx) {
		t.Fatal("expected verified user in context")
	}

	identity, err := cfzt.Identity(reqCtx)
	if err != nil || identity == nil {
		t.Fatalf("Identity: identity=%v err=%v", identity, err)
	}
	if identity.Email != "user@example.com" {
		t.Fatalf("got email %q", identity.Email)
	}
	if !identity.HasGroup("Finance-Team") {
		t.Fatal("expected Finance-Team group")
	}
	if !cfzt.HasGroup(reqCtx, "Engineering") {
		t.Fatal("expected Engineering group via HasGroup")
	}

	// Second call should hit cache rather than Cloudflare.
	if _, err := cfzt.Identity(reqCtx); err != nil {
		t.Fatalf("cached Identity: %v", err)
	}

	httpFake.AssertSent(func(req *httpclienttest.Request) bool {
		return strings.Contains(req.URL, "/cdn-cgi/access/certs")
	})
	httpFake.AssertSent(func(req *httpclienttest.Request) bool {
		return strings.Contains(req.URL, "/cdn-cgi/access/get-identity") &&
			req.HasHeader("Accept", "application/json") &&
			req.HasHeader("Cookie", "CF_Authorization="+rawToken)
	})
	httpFake.AssertSentCount(2) // certs + one identity call
	events.AssertDispatched(func(e cfzt.IdentityEnriched) bool {
		return e.Account == "acme" &&
			e.Application == "internal-api" &&
			e.Subject == "7335d417-61da-459d-899c-0a01c76a2f94"
	})
}

func TestDoesNotCallTheIdentityEndpointDuringOrdinaryVerification(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	httpFake := fakeCertsAndIdentity(client)

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	if _, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, nil), account, appCfg); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	httpFake.AssertSent(func(req *httpclienttest.Request) bool {
		return strings.Contains(req.URL, "/cdn-cgi/access/certs")
	})
	httpFake.AssertNotSent(func(req *httpclienttest.Request) bool {
		return strings.Contains(req.URL, "/cdn-cgi/access/get-identity")
	})
}

func TestFailsClosedWhenIdentityEnrichmentIsUnavailable(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	httpclienttest.New(client).
		Respond("https://acme.cloudflareaccess.com/cdn-cgi/access/certs", httpclienttest.JSON(jwksPayload(true))).
		Respond("https://acme.cloudflareaccess.com/cdn-cgi/access/get-identity", httpclienttest.Text("nope").WithStatus(http.StatusInternalServerError))

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"identity_nonce": "nonce-failure-case",
	}), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	_, err = pkg.Enricher().Enrich(ctx, verified.Principal.AsUser(), verified)
	ztErr := assertErrorReason(t, err, cfzt.ReasonIdentityUnavailable)
	if ztErr.StatusCode() != http.StatusServiceUnavailable {
		t.Fatalf("got status %d, want 503", ztErr.StatusCode())
	}
}

func TestSoftIdentityHelpersDoNotErrorWhenEnrichmentFails(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	httpclienttest.New(client).
		Respond("https://acme.cloudflareaccess.com/cdn-cgi/access/certs", httpclienttest.JSON(jwksPayload(true))).
		Respond("https://acme.cloudflareaccess.com/cdn-cgi/access/get-identity", httpclienttest.Text("nope").WithStatus(http.StatusInternalServerError))

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"identity_nonce": "nonce-soft",
	}), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	reqCtx := cfzt.WithVerifiedToken(ctx, verified)
	if cfzt.TryIdentity(reqCtx) != nil {
		t.Fatal("expected TryIdentity to return nil on failure")
	}
	if cfzt.HasGroup(reqCtx, "Finance-Team") {
		t.Fatal("expected HasGroup to return false on failure")
	}
	_, err = cfzt.Identity(reqCtx)
	assertErrorReason(t, err, cfzt.ReasonIdentityUnavailable)
}

func TestRespectsDisabledIdentityEnrichmentFlags(t *testing.T) {
	t.Parallel()

	client := newApp(t, func(cfg *cfzt.Config) {
		cfg.IdentityEnabled = false
	})
	fakeCertsAndIdentity(client)

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"identity_nonce": "nonce-disabled",
	}), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	reqCtx := cfzt.WithVerifiedToken(ctx, verified)
	if cfzt.TryIdentity(reqCtx) != nil {
		t.Fatal("expected TryIdentity nil when globally disabled")
	}
	_, err = cfzt.Identity(reqCtx)
	assertErrorReason(t, err, cfzt.ReasonIdentityUnavailable)
}

func TestRespectsPerApplicationIdentityDisabledFlag(t *testing.T) {
	t.Parallel()

	client := newApp(t, func(cfg *cfzt.Config) {
		cfg.Account("acme").Application("internal-api", func(app *cfzt.ApplicationConfig) {
			app.SetIdentityEnabled(false)
		})
	})
	fakeCertsAndIdentity(client)

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"identity_nonce": "nonce-app-disabled",
	}), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	reqCtx := cfzt.WithVerifiedToken(ctx, verified)
	if cfzt.TryIdentity(reqCtx) != nil {
		t.Fatal("expected TryIdentity nil when disabled on application")
	}
	_, err = cfzt.Identity(reqCtx)
	assertErrorReason(t, err, cfzt.ReasonIdentityUnavailable)
}

func TestReturnsNilIdentityForServicePrincipalsWithoutHTTPRequest(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	httpFake := fakeCertsAndIdentity(client)

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, serviceToken(t, ctx, nil), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	reqCtx := cfzt.WithVerifiedToken(ctx, verified)
	identity, err := cfzt.Identity(reqCtx)
	if err != nil || identity != nil {
		t.Fatalf("expected (nil, nil) for service principal, got (%v, %v)", identity, err)
	}
	httpFake.AssertNotSent(func(req *httpclienttest.Request) bool {
		return strings.Contains(req.URL, "/cdn-cgi/access/get-identity")
	})
}

func TestFallsBackToTokenHashWhenIdentityNonceIsAbsent(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	httpFake := fakeCertsAndIdentity(client)

	ctx := client.Context()
	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"identity_nonce": nil,
	}), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	reqCtx := cfzt.WithVerifiedToken(ctx, verified)
	if _, err := cfzt.Identity(reqCtx); err != nil {
		t.Fatalf("first Identity: %v", err)
	}
	if _, err := cfzt.Identity(reqCtx); err != nil {
		t.Fatalf("cached Identity: %v", err)
	}

	httpFake.AssertSentCount(2) // certs + one identity call cached by sha1(token)
}
