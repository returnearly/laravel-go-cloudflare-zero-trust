# Cloudflare Zero Trust for Laravel (Go)

Security-first [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/policies/access/) (Zero Trust) authentication for [Laravel for Go](https://go.laravel.com).

When you put an application behind Cloudflare Access, Cloudflare authenticates every request at the edge — via your identity provider for humans, or via service tokens for machines — and forwards a signed JWT to your origin in the `Cf-Access-Jwt-Assertion` header. This package verifies that JWT cryptographically using Go's standard library (zero third-party crypto dependencies) and turns it into first-class Laravel for Go authentication primitives:

- **Route middleware** (`Middleware`) that fails closed: RS256 signature, issuer, audience, expiry/nbf, token type, and strict post-signature claim-shape checks before anything is trusted
- **Typed principals** — SSO users (`UserPrincipal`) and service tokens (`ServicePrincipal`) are distinct, verified identities, with service tokens opt-in per application
- **Multiple accounts and applications** — protect APIs and admin surfaces with different Access policies and isolated JWKS caches
- **Stateless request guards** (`Guard` and `GuardWithResolver`) built on `go.laravel.com/auth`'s `auth.Via` so `r.User`, `auth.User`, `auth.Check`, and `auth.ID` work out of the box
- **Optional application user resolution** — map Access SSO users onto your own user model while passing service tokens through untouched
- **On-demand identity enrichment** — groups, IdP attributes, and device posture fetched lazily from `/cdn-cgi/access/get-identity` and cached until token expiry
- **Cached, rate-limited JWKS handling** using Laravel's cache store and atomic locks, with single-retry key-rotation recovery and stale-key fallback
- **Events for observability** on authentication success/failure and JWKS/identity lifecycle (never containing raw JWTs)
- **Request-scoped state** — stored on `context.Context`, safe under concurrent requests and long-lived servers

This is the Go port of [`returnearly/laravel-cloudflare-zero-trust`](https://github.com/returnearly/laravel-cloudflare-zero-trust), maintaining 1:1 behavioral, security, and test parity with the PHP and [Rust](https://github.com/returnearly/laravel-rust-cloudflare-zero-trust) packages.

## How it works

```
Browser / API client
        │
        ▼
Cloudflare Access (edge)  ── authenticates via IdP SSO or service token
        │
        ▼  adds Cf-Access-Jwt-Assertion: <signed JWT>
Your Laravel for Go origin
        │
        ▼
cloudflarezerotrust.Middleware("app-name")
   1. Reads the JWT from the assertion header (never incoming cookies)
   2. Verifies RS256 signature against your team's JWKS (cached)
   3. Validates issuer, audience, exp/nbf/iat with leeway, and type="app"
   4. Classifies the request as a user or service principal
   5. Rejects with sanitized 401/403/500/503 — or lets the request through
```

The package never trusts unverified input: principal classification happens only *after* cryptographic verification, incoming `CF_Authorization` cookies are never read as authentication credentials, and `CF-Access-Client-Id` / `CF-Access-Client-Secret` headers are never treated as origin credentials.

## Requirements

- Go 1.27+
- Laravel for Go (`go.laravel.com`)
- An application protected by Cloudflare Access (typically via [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/))

## Installation

```shell
go get github.com/returnearly/laravel-go-cloudflare-zero-trust
```

Install the package in `bootstrap/app.go`:

```go
package bootstrap

import (
	"os"

	cfzt "github.com/returnearly/laravel-go-cloudflare-zero-trust"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			cfzt.New(func(cfg *cfzt.Config) {
				cfg.Account("acme").
					TeamDomain("https://acme.cloudflareaccess.com").
					Application("internal-api", func(app *cfzt.ApplicationConfig) {
						app.Audience(os.Getenv("CLOUDFLARE_INTERNAL_API_AUD")).
							Principals(cfzt.PrincipalKindUser, cfzt.PrincipalKindService)
					}).
					Application("admin", func(app *cfzt.ApplicationConfig) {
						app.Audience(os.Getenv("CLOUDFLARE_ADMIN_AUD"))
					})
			}),
		},
	}
}
```

Configuration is eagerly validated when the application boots (`Register`): invalid HTTPS team domains, empty audiences, duplicate application names across accounts, or invalid positive TTL/timeout/rate-limit settings stop the application from starting.

## Configuration & environment variables

Package defaults are loaded from `CLOUDFLARE_ZERO_TRUST_*` environment variables before your `New(...)` callbacks run:

| Variable | Default | Description |
| --- | --- | --- |
| `CLOUDFLARE_ZERO_TRUST_ENABLED` | `true` | Master kill switch. Never auto-bypasses on `APP_ENV=local`. |
| `CLOUDFLARE_ZERO_TRUST_HEADER` | `Cf-Access-Jwt-Assertion` | Assertion header name. |
| `CLOUDFLARE_ZERO_TRUST_GUARD` | `cloudflare` | Logical guard name. |
| `CLOUDFLARE_ZERO_TRUST_CLOCK_LEEWAY` | `30` | Clock skew tolerance in seconds for `exp`/`nbf`. |
| `CLOUDFLARE_ZERO_TRUST_CACHE_STORE` | `""` (default store) | Named Laravel cache store for JWKS, locks, rate limits, and identity. |
| `CLOUDFLARE_ZERO_TRUST_JWKS_CACHE_TTL` | `3600` | JWKS cache lifetime in seconds. |
| `CLOUDFLARE_ZERO_TRUST_JWKS_CONNECT_TIMEOUT` | `2.0` | JWKS TCP connect timeout in seconds. |
| `CLOUDFLARE_ZERO_TRUST_JWKS_TIMEOUT` | `5.0` | JWKS total request timeout in seconds. |
| `CLOUDFLARE_ZERO_TRUST_JWKS_REFRESH_RATE_LIMIT` | `10` | Max unknown-`kid` JWKS refreshes per window. |
| `CLOUDFLARE_ZERO_TRUST_JWKS_REFRESH_RATE_WINDOW` | `60` | Unknown-`kid` refresh rate-limit window in seconds. |
| `CLOUDFLARE_ZERO_TRUST_IDENTITY_ENABLED` | `true` | Global toggle for on-demand identity enrichment. |
| `CLOUDFLARE_ZERO_TRUST_IDENTITY_CONNECT_TIMEOUT` | `2.0` | Identity endpoint TCP connect timeout in seconds. |
| `CLOUDFLARE_ZERO_TRUST_IDENTITY_TIMEOUT` | `5.0` | Identity endpoint total request timeout in seconds. |

## Protecting routes

Attach `Middleware` to routes or groups:

```go
import (
	cfzt "github.com/returnearly/laravel-go-cloudflare-zero-trust"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

route.Get("/reports", func(r *web.Request) *web.Response {
	if user := cfzt.User(r); user != nil {
		return web.JSON(map[string]any{"email": user.Email})
	}
	return web.JSON(map[string]any{"service": cfzt.CommonName(r)})
}).Middleware(cfzt.Middleware("internal-api"))
```

Invalid, expired, or missing tokens are rejected with sanitized responses (`401 Unauthenticated.`, `403 Forbidden.`, `500 Cloudflare Access is misconfigured.`, `503 Service Unavailable.`) before your handler runs.

## Request guards

Use `Guard` to integrate with Laravel's `auth` package (`r.User[cfzt.Principal]()`, `auth.User[cfzt.Principal](r)`, `auth.Check(r)`, `auth.ID(r)`):

```go
route.Get("/me", func(r *web.Request) *web.Response {
	principal := r.User[cfzt.Principal]()
	return web.JSON(map[string]any{"id": principal.AuthID()})
}).Middleware(
	cfzt.Middleware("internal-api"),
	cfzt.Guard("internal-api"),
)
```

When stacked after `Middleware` for the same application, `Guard` reuses the already-verified request-scoped token without re-verifying it. `Guard` also works standalone without `Middleware`.

To map SSO user principals onto your own application user type, use `GuardWithResolver`:

```go
resolveUser := func(ctx context.Context, principal *cfzt.UserPrincipal) (*models.User, error) {
	// Return (nil, nil) to fall back to the Access Principal.
	return users.FindByEmail(ctx, principal.Email)
}

route.Get("/account", func(r *web.Request) *web.Response {
	resolved := r.User[cfzt.ResolvedPrincipal[models.User]]()
	if resolved.IsApplication() {
		return web.JSON(resolved.Application)
	}
	return web.JSON(resolved.Access)
}).Middleware(
	cfzt.Middleware("internal-api"),
	cfzt.GuardWithResolver("internal-api", resolveUser),
)
```

Service principals pass through untouched without calling the resolver.

## Context helpers

All helpers accept `context.Context` (including `*web.Request` directly):

- `cfzt.Token(ctx)` — `*VerifiedAccessToken`
- `cfzt.PrincipalOf(ctx)` — `*Principal`
- `cfzt.User(ctx)` — `*UserPrincipal`
- `cfzt.Service(ctx)` — `*ServicePrincipal`
- `cfzt.IsUser(ctx)` / `cfzt.IsService(ctx)`
- `cfzt.CommonName(ctx)` — service token `common_name`
- `cfzt.ApplicationIs(ctx, name)`
- `cfzt.Identity(ctx)` / `cfzt.TryIdentity(ctx)` / `cfzt.HasGroup(ctx, group)`

## Identity enrichment

Call `cfzt.Identity(r)` (or soft helpers `cfzt.TryIdentity(r)` / `cfzt.HasGroup(r, "Engineering")`) only when you need IdP groups, device posture, or other attributes from `{team_domain}/cdn-cgi/access/get-identity`. Enrichment applies to SSO users only, caches the payload until the JWT expires, fails closed with `503` (`identity_unavailable`) when disabled or unavailable, and dispatches `IdentityEnriched`.

## Events

Listen for package events via `laravel.Listen` in `bootstrap/app.go`:

- `AccessAuthenticated`
- `AccessAuthenticationFailed`
- `IdentityEnriched`
- `JwksRefreshed`
- `JwksRefreshFailed`

Events never contain raw JWT strings.

## Security

See [SECURITY.md](SECURITY.md). In short: keep your origin unreachable outside Cloudflare, treat Access JWTs as bearer credentials, and never log raw tokens.

## Testing

```shell
test -z "$(gofmt -l .)"
go vet ./...
go test -race ./...
```

## License

MIT. See [LICENSE](LICENSE).
