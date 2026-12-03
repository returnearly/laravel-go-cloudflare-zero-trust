package cloudflarezerotrust_test

import (
	"context"
	"crypto/rsa"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	cfzt "github.com/returnearly/laravel-go-cloudflare-zero-trust"
)

type failingJwks struct{}

func (failingJwks) GetKeys(_ context.Context, account *cfzt.AccountConfig) (map[string]*rsa.PublicKey, error) {
	return nil, &cfzt.Error{
		Reason:  cfzt.ReasonJwksUnavailable,
		Message: "JWKS down.",
		Status:  http.StatusServiceUnavailable,
		Context: map[string]any{"account": account.Name},
	}
}

func (f failingJwks) RefreshKeys(ctx context.Context, account *cfzt.AccountConfig, _ string) (map[string]*rsa.PublicKey, error) {
	return f.GetKeys(ctx, account)
}

func withAccessRoutes() laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			route.Get("/internal", func(r *web.Request) *web.Response {
				principal := cfzt.PrincipalOf(r)
				var kind, email, commonName any
				if principal != nil {
					kind = principal.Kind.String()
				}
				if user := cfzt.User(r); user != nil {
					email = user.Email
				}
				if service := cfzt.Service(r); service != nil {
					commonName = service.CommonName
				}

				return web.JSON(map[string]any{
					"kind":        kind,
					"email":       email,
					"common_name": commonName,
					"is_user":     cfzt.IsUser(r),
					"is_service":  cfzt.IsService(r),
					"app_match":   cfzt.ApplicationIs(r, "internal-api"),
				})
			}).Middleware(cfzt.Middleware("internal-api"))

			route.Get("/horizon", func(*web.Request) *web.Response {
				return web.JSON(map[string]any{"ok": true})
			}).Middleware(cfzt.Middleware("horizon"))

			route.Get("/guarded", func(r *web.Request) *web.Response {
				user := r.User[cfzt.Principal]()
				return web.JSON(map[string]any{
					"auth":    user.IsUser(),
					"same":    user.AuthID(),
					"checked": auth.Check(r),
					"auth_id": auth.ID(r),
				})
			}).Middleware(cfzt.Middleware("internal-api"), cfzt.Guard("internal-api"))

			route.Get("/standalone-guard", func(r *web.Request) *web.Response {
				user := auth.User[cfzt.Principal](r)
				return web.JSON(map[string]any{
					"email":     cfzt.User(r).Email,
					"auth_id":   user.AuthID(),
					"has_token": cfzt.Token(r) != nil,
				})
			}).Middleware(cfzt.Guard("internal-api"))

			route.Get("/service-guard", func(r *web.Request) *web.Response {
				user := r.User[cfzt.Principal]()
				return web.JSON(map[string]any{
					"service":     user.IsService(),
					"id":          user.AuthID(),
					"common_name": cfzt.CommonName(r),
				})
			}).Middleware(cfzt.Middleware("internal-api"), cfzt.Guard("internal-api"))
		}
	})
}

func TestAllowsAValidUserJWTThroughMiddleware(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", userToken(t, client.Context(), nil)).
		Get("/internal").
		AssertOK().
		AssertJSON(map[string]any{
			"kind":      "user",
			"email":     "user@example.com",
			"is_user":   true,
			"app_match": true,
		})
}

func TestAllowsAValidServiceJWTThroughMiddleware(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", serviceToken(t, client.Context(), nil)).
		Get("/internal").
		AssertOK().
		AssertJSON(map[string]any{
			"kind":        "service",
			"common_name": "service-client-id.access",
			"is_service":  true,
		})
}

func TestReturns401WhenTheAssertionHeaderIsMissing(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	client.GetJSON("/internal").
		AssertUnauthorized().
		AssertExactJSON(map[string]any{"message": "Unauthenticated."})

	res := client.Get("/internal").AssertUnauthorized()
	if res.Body != "Unauthenticated." {
		t.Fatalf("got plain text body %q, want %q", res.Body, "Unauthenticated.")
	}
}

func TestNeverReadsIncomingCFAuthorizationCookie(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	token := userToken(t, client.Context(), nil)
	client.WithCookie("CF_Authorization", token).
		GetJSON("/internal").
		AssertUnauthorized().
		AssertExactJSON(map[string]any{"message": "Unauthenticated."})
}

func TestReturns401ForAnInvalidTokenWithoutLeakingDetails(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", "not-a-jwt").
		GetJSON("/internal").
		AssertUnauthorized().
		AssertExactJSON(map[string]any{"message": "Unauthenticated."})
}

func TestRejectsInternalAPITokensOnTheHorizonApplication(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", userToken(t, client.Context(), nil)).
		Get("/horizon").
		AssertUnauthorized()
}

func TestAllowsHorizonTokensOnlyOnHorizon(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	token := userToken(t, client.Context(), map[string]any{"aud": []string{"horizon-aud"}})

	client.WithHeader("Cf-Access-Jwt-Assertion", token).Get("/horizon").AssertOK()
	client.WithHeader("Cf-Access-Jwt-Assertion", token).Get("/internal").AssertUnauthorized()
}

func TestReturns403ForACryptographicallyValidButDisallowedPrincipal(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	token := serviceToken(t, client.Context(), map[string]any{"aud": []string{"horizon-aud"}})
	client.WithHeader("Cf-Access-Jwt-Assertion", token).
		GetJSON("/horizon").
		AssertForbidden().
		AssertExactJSON(map[string]any{"message": "Forbidden."})
}

func TestBypassesValidationWhenExplicitlyDisabled(t *testing.T) {
	t.Parallel()

	client := newApp(t, func(cfg *cfzt.Config) {
		cfg.Enabled = false
	}, withAccessRoutes())
	fakeCerts(client)

	client.Get("/internal").AssertOK()
}

func TestBypassesValidationWhenTheApplicationIsDisabled(t *testing.T) {
	t.Parallel()

	client := newApp(t, func(cfg *cfzt.Config) {
		cfg.Account("acme").Application("internal-api", func(app *cfzt.ApplicationConfig) {
			app.SetEnabled(false)
		})
	}, withAccessRoutes())
	fakeCerts(client)

	client.Get("/internal").AssertOK()
	client.Get("/horizon").AssertUnauthorized()
}

func TestDoesNotBypassValidationMerelyBecauseTheEnvironmentIsLocal(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes(), laraveltest.Env(map[string]string{
		"APP_ENV": "local",
	}))
	fakeCerts(client)

	client.Get("/internal").AssertUnauthorized()
}

func TestReusesTheMiddlewareVerifiedTokenInTheGuard(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", userToken(t, client.Context(), nil)).
		Get("/guarded").
		AssertOK().
		AssertJSON(map[string]any{
			"auth":    true,
			"same":    "7335d417-61da-459d-899c-0a01c76a2f94",
			"checked": true,
			"auth_id": "7335d417-61da-459d-899c-0a01c76a2f94",
		})
}

func TestStandaloneGuardAuthenticatesWithoutMiddleware(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", userToken(t, client.Context(), nil)).
		Get("/standalone-guard").
		AssertOK().
		AssertJSON(map[string]any{
			"email":     "user@example.com",
			"auth_id":   "7335d417-61da-459d-899c-0a01c76a2f94",
			"has_token": true,
		})

	client.GetJSON("/standalone-guard").AssertUnauthorized()
}

func TestExposesServicePrincipalsThroughTheGuard(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", serviceToken(t, client.Context(), nil)).
		Get("/service-guard").
		AssertOK().
		AssertJSON(map[string]any{
			"service":     true,
			"id":          "service-client-id.access",
			"common_name": "service-client-id.access",
		})
}

func TestScopesVerifiedTokensToTheCurrentRequestOnly(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)
	ctx := client.Context()

	// First request authenticates.
	client.WithHeader("Cf-Access-Jwt-Assertion", userToken(t, ctx, nil)).
		Get("/internal").
		AssertOK()

	// Application context outside a request has no token.
	if cfzt.Token(ctx) != nil {
		t.Fatal("expected no token outside request scope")
	}

	// Subsequent unauthenticated request is still rejected.
	client.Get("/internal").AssertUnauthorized()
}

func TestReturns503WhenJwksIsUnavailableAndNoCacheExists(t *testing.T) {
	t.Parallel()

	pkg := cfzt.New(configureDefaultAccounts).WithJwksProvider(failingJwks{})
	client := newAppWithPackage(t, pkg, withAccessRoutes())

	client.WithHeader("Cf-Access-Jwt-Assertion", userToken(t, client.Context(), nil)).
		GetJSON("/internal").
		AssertServiceUnavailable().
		AssertExactJSON(map[string]any{"message": "Service Unavailable."})
}

func TestLeavesTheGuardUnauthenticatedWhenValidationIsDisabled(t *testing.T) {
	t.Parallel()

	client := newApp(t, func(cfg *cfzt.Config) {
		cfg.Enabled = false
	}, withAccessRoutes())
	fakeCerts(client)

	token := userToken(t, client.Context(), nil)
	client.WithHeader("Cf-Access-Jwt-Assertion", token).
		Get("/internal").
		AssertOK().
		AssertJSON(map[string]any{
			"kind":    nil,
			"is_user": false,
		})

	// Guard must not authenticate when validation is disabled.
	client.WithHeader("Cf-Access-Jwt-Assertion", token).
		GetJSON("/guarded").
		AssertUnauthorized()
}

func TestDispatchesAuthenticationFailedEventsWithoutTheRawJWT(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)
	events := eventtest.New(client, eventtest.Only(cfzt.AccessAuthenticationFailed{}))

	client.WithHeader("Cf-Access-Jwt-Assertion", "not-a-jwt").
		GetJSON("/internal").
		AssertUnauthorized()

	events.AssertDispatched(func(e cfzt.AccessAuthenticationFailed) bool {
		ctxJSON, _ := json.Marshal(e.Context)
		return e.ReasonCode != "" &&
			!strings.Contains(fmt.Sprintf("%+v", e), "not-a-jwt") &&
			!strings.Contains(string(ctxJSON), "not-a-jwt")
	})
}

func TestDispatchesAccessAuthenticatedEventWithoutTheRawJWT(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, withAccessRoutes())
	fakeCerts(client)
	events := eventtest.New(client, eventtest.Only(cfzt.AccessAuthenticated{}))

	rawJWT := userToken(t, client.Context(), nil)
	client.WithHeader("Cf-Access-Jwt-Assertion", rawJWT).
		Get("/internal").
		AssertOK()

	events.AssertDispatched(func(e cfzt.AccessAuthenticated) bool {
		ctxJSON, _ := json.Marshal(e.Context)
		return e.Account == "acme" &&
			e.Application == "internal-api" &&
			e.PrincipalKind == cfzt.PrincipalKindUser &&
			!strings.Contains(fmt.Sprintf("%+v", e), rawJWT) &&
			!strings.Contains(string(ctxJSON), rawJWT)
	})
}
