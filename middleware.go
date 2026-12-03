package cloudflarezerotrust

import (
	"errors"
	"net/http"
	"strings"

	"go.laravel.com/event"
	"go.laravel.com/web"
)

// Authenticate is a Laravel route middleware that cryptographically verifies
// Cloudflare Access JWTs for a configured application name.
type Authenticate struct {
	Application string
}

// Middleware returns an [Authenticate] middleware for the named Cloudflare Access application.
func Middleware(application string) Authenticate {
	return Authenticate{Application: application}
}

// Handle verifies the Cloudflare Access JWT assertion header and attaches the
// verified token to the request context, or rejects the request with a sanitized
// 401/403/500/503 response.
func (m Authenticate) Handle(r *web.Request, next web.Next) *web.Response {
	pkg := From(r)
	registry := pkg.Registry()

	if !registry.Enabled() {
		return next(r)
	}

	if strings.TrimSpace(m.Application) == "" {
		err := invalidConfigurationError(
			"The cloudflare-access middleware requires an application name.",
			nil,
		)
		return deny(r, err)
	}

	appCfg, err := registry.Application(m.Application)
	if err != nil {
		return deny(r, err)
	}
	if !appCfg.Enabled {
		return next(r)
	}

	accountCfg, err := registry.AccountForApplication(m.Application)
	if err != nil {
		return deny(r, err)
	}

	rawToken, tokenErr := tokenFromRequest(r, registry.Header())
	if tokenErr != nil {
		dispatchAuthFailed(r, m.Application, tokenErr)
		return deny(r, tokenErr)
	}

	verified, verifyErr := pkg.Verifier().Verify(r, rawToken, accountCfg, appCfg)
	if verifyErr != nil {
		dispatchAuthFailed(r, m.Application, verifyErr)
		return deny(r, verifyErr)
	}

	r = r.WithContext(WithVerifiedToken(r.Context(), verified))

	_ = event.Dispatch(r, AccessAuthenticated{
		Account:       accountCfg.Name,
		Application:   m.Application,
		PrincipalKind: verified.Principal.Kind,
		Context:       map[string]any{"kid": verified.Kid()},
	})

	return next(r)
}

// tokenFromRequest extracts the Access JWT strictly from the configured assertion
// header. Incoming CF_Authorization cookies are intentionally never read.
func tokenFromRequest(r *web.Request, header string) (string, *Error) {
	value := strings.TrimSpace(r.Header.Get(header))
	if value == "" {
		return "", missingTokenError(map[string]any{"header": header})
	}

	return value, nil
}

func dispatchAuthFailed(r *web.Request, application string, err error) {
	var ztErr *Error
	if errors.As(err, &ztErr) {
		_ = event.Dispatch(r, AccessAuthenticationFailed{
			ReasonCode:  ztErr.ReasonCode(),
			Account:     ztErr.Account(),
			Application: application,
			Context:     ztErr.SafeContext(),
		})
		return
	}

	_ = event.Dispatch(r, AccessAuthenticationFailed{
		ReasonCode:  ReasonInvalidSignatureOrClaims,
		Application: application,
		Context:     map[string]any{},
	})
}

func deny(r *web.Request, err error) *web.Response {
	status := http.StatusUnauthorized
	message := "Unauthenticated."

	var ztErr *Error
	if errors.As(err, &ztErr) {
		status = ztErr.StatusCode()
		message = ztErr.ClientMessage()
	}

	if r.ExpectsJSON() {
		return web.JSON(map[string]string{"message": message}).WithStatus(status)
	}

	return web.Text(message).WithStatus(status)
}
