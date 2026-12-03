package cloudflarezerotrust

import (
	"context"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// UserResolver maps a verified Cloudflare Access [UserPrincipal] onto an
// application-specific user type U. Return (nil, nil) to fall back to the
// Access [Principal].
type UserResolver[U any] func(ctx context.Context, principal *UserPrincipal) (*U, error)

// Guard returns a stateless Laravel request-guard middleware (backed by [auth.Via])
// that authenticates requests as [*Principal] for the named Cloudflare Access
// application.
//
// When stacked after [Middleware] for the same application, Guard reuses the
// already verified request-scoped token without re-verifying it. When used
// standalone, Guard verifies the assertion header directly and stores the
// verified token on the request context for [Token] and related helpers.
func Guard(application string) web.Middleware {
	return guardMiddleware{
		via: auth.Via(func(r *web.Request) (*Principal, error) {
			verified := authenticateForGuard(r, application)
			if verified == nil {
				return nil, nil
			}
			p := verified.Principal

			return &p, nil
		}),
	}
}

// GuardWithResolver returns a stateless Laravel request-guard middleware (backed
// by [auth.Via]) that authenticates requests as [*ResolvedPrincipal[U]].
//
// For SSO user principals, resolver is invoked to map onto an application user
// type U; if resolver returns (nil, nil), the guard falls back to the Access
// [Principal]. Service principals pass through untouched without calling resolver.
func GuardWithResolver[U any](application string, resolver UserResolver[U]) web.Middleware {
	return guardMiddleware{
		via: auth.Via(func(r *web.Request) (*ResolvedPrincipal[U], error) {
			verified := authenticateForGuard(r, application)
			if verified == nil {
				return nil, nil
			}
			p := verified.Principal

			if p.IsUser() && resolver != nil {
				appUser, err := resolver(r, p.User)
				if err != nil {
					return nil, err
				}
				if appUser != nil {
					id := extractUserID(appUser)
					if id == "" {
						id = p.ID
					}

					return &ResolvedPrincipal[U]{
						ID:          id,
						Application: appUser,
					}, nil
				}
			}

			return &ResolvedPrincipal[U]{
				ID:     p.ID,
				Access: &p,
			}, nil
		}),
	}
}

type guardMiddleware struct {
	via web.Middleware
}

func (g guardMiddleware) Handle(r *web.Request, next web.Next) *web.Response {
	r = ensureTokenSlot(r)

	return g.via.Handle(r, next)
}

func authenticateForGuard(r *web.Request, application string) *VerifiedAccessToken {
	pkg := From(r)
	registry := pkg.Registry()

	if !registry.Enabled() || strings.TrimSpace(application) == "" {
		return nil
	}

	appCfg, err := registry.Application(application)
	if err != nil || !appCfg.Enabled {
		return nil
	}

	if existing := Token(r); existing != nil && existing.Principal.ApplicationName() == application {
		return existing
	}

	rawToken, tokenErr := tokenFromRequest(r, registry.Header())
	if tokenErr != nil {
		return nil
	}

	accountCfg, err := registry.AccountForApplication(application)
	if err != nil {
		return nil
	}

	verified, verifyErr := pkg.Verifier().Verify(r, rawToken, accountCfg, appCfg)
	if verifyErr != nil {
		return nil
	}

	storeTokenInSlot(r.Context(), verified)

	return verified
}
