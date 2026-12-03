package cloudflarezerotrust_test

import (
	"context"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	cfzt "github.com/returnearly/laravel-go-cloudflare-zero-trust"
)

type appUser struct {
	ID int64
}

func TestResolvesAnApplicationUserThroughTheGuardResolver(t *testing.T) {
	t.Parallel()

	resolver := func(_ context.Context, principal *cfzt.UserPrincipal) (*appUser, error) {
		if principal.Email == "user@example.com" {
			return &appUser{ID: 42}, nil
		}

		return nil, nil
	}

	client := newApp(t, nil, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			route.Get("/resolved", func(r *web.Request) *web.Response {
				resolved := r.User[cfzt.ResolvedPrincipal[appUser]]()
				var id any
				isPrincipal := false
				switch {
				case resolved.IsApplication():
					id = resolved.Application.ID
				case resolved.Access != nil && resolved.Access.IsUser():
					id = resolved.Access.User.Subject
					isPrincipal = true
				case resolved.Access != nil && resolved.Access.IsService():
					id = resolved.Access.Service.CommonName
				}

				return web.JSON(map[string]any{
					"id":           id,
					"is_principal": isPrincipal,
					"auth_id":      auth.ID(r),
				})
			}).Middleware(cfzt.Middleware("internal-api"), cfzt.GuardWithResolver("internal-api", resolver))
		}
	}))
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", userToken(t, client.Context(), nil)).
		Get("/resolved").
		AssertOK().
		AssertJSON(map[string]any{
			"id":           42,
			"is_principal": false,
			"auth_id":      "42",
		})
}

func TestFallsBackToUserPrincipalWhenResolverReturnsNil(t *testing.T) {
	t.Parallel()

	noneResolver := func(context.Context, *cfzt.UserPrincipal) (*appUser, error) {
		return nil, nil
	}

	client := newApp(t, nil, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			route.Get("/fallback", func(r *web.Request) *web.Response {
				resolved := r.User[cfzt.ResolvedPrincipal[appUser]]()
				return web.JSON(map[string]any{
					"is_principal": resolved.IsAccess() && resolved.Access.IsUser(),
					"id":           resolved.AuthID(),
				})
			}).Middleware(cfzt.Middleware("internal-api"), cfzt.GuardWithResolver("internal-api", noneResolver))
		}
	}))
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", userToken(t, client.Context(), nil)).
		Get("/fallback").
		AssertOK().
		AssertJSON(map[string]any{
			"is_principal": true,
			"id":           "7335d417-61da-459d-899c-0a01c76a2f94",
		})
}

func TestPassesServicePrincipalsThroughUntouched(t *testing.T) {
	t.Parallel()

	called := false
	alwaysUserResolver := func(context.Context, *cfzt.UserPrincipal) (*appUser, error) {
		called = true
		return &appUser{ID: 1}, nil
	}

	client := newApp(t, nil, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			route.Get("/service", func(r *web.Request) *web.Response {
				resolved := r.User[cfzt.ResolvedPrincipal[appUser]]()
				return web.JSON(map[string]any{
					"service": resolved.IsAccess() && resolved.Access.IsService(),
					"id":      resolved.AuthID(),
				})
			}).Middleware(cfzt.Middleware("internal-api"), cfzt.GuardWithResolver("internal-api", alwaysUserResolver))
		}
	}))
	fakeCerts(client)

	client.WithHeader("Cf-Access-Jwt-Assertion", serviceToken(t, client.Context(), nil)).
		Get("/service").
		AssertOK().
		AssertJSON(map[string]any{
			"service": true,
			"id":      "service-client-id.access",
		})

	if called {
		t.Fatal("resolver must not be called for service principals")
	}
}
