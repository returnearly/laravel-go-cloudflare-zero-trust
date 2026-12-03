package cloudflarezerotrust

import (
	"context"

	"go.laravel.com/web"
)

type verifiedTokenKey struct{}

type tokenSlot struct {
	token *VerifiedAccessToken
}

// WithVerifiedToken returns a child context carrying token as the request-scoped
// verified Cloudflare Access token.
func WithVerifiedToken(ctx context.Context, token *VerifiedAccessToken) context.Context {
	return context.WithValue(ctx, verifiedTokenKey{}, &tokenSlot{token: token})
}

func ensureTokenSlot(r *web.Request) *web.Request {
	if slot, ok := r.Context().Value(verifiedTokenKey{}).(*tokenSlot); ok && slot != nil {
		return r
	}

	return r.WithContext(context.WithValue(r.Context(), verifiedTokenKey{}, &tokenSlot{}))
}

func storeTokenInSlot(ctx context.Context, token *VerifiedAccessToken) {
	if slot, ok := ctx.Value(verifiedTokenKey{}).(*tokenSlot); ok && slot != nil {
		slot.token = token
	}
}

// Token returns the request-scoped [VerifiedAccessToken] from ctx, or nil.
func Token(ctx context.Context) *VerifiedAccessToken {
	if ctx == nil {
		return nil
	}
	if slot, ok := ctx.Value(verifiedTokenKey{}).(*tokenSlot); ok && slot != nil {
		return slot.token
	}

	return nil
}

// PrincipalOf returns the verified [Principal] from ctx, or nil.
func PrincipalOf(ctx context.Context) *Principal {
	token := Token(ctx)
	if token == nil {
		return nil
	}
	p := token.Principal

	return &p
}

// User returns the verified [UserPrincipal] from ctx, or nil if unauthenticated
// or authenticated as a service token.
func User(ctx context.Context) *UserPrincipal {
	token := Token(ctx)
	if token == nil {
		return nil
	}

	return token.Principal.AsUser()
}

// Service returns the verified [ServicePrincipal] from ctx, or nil if
// unauthenticated or authenticated as an SSO user.
func Service(ctx context.Context) *ServicePrincipal {
	token := Token(ctx)
	if token == nil {
		return nil
	}

	return token.Principal.AsService()
}

// IsUser reports whether ctx carries a verified SSO user principal.
func IsUser(ctx context.Context) bool {
	return User(ctx) != nil
}

// IsService reports whether ctx carries a verified service-token principal.
func IsService(ctx context.Context) bool {
	return Service(ctx) != nil
}

// CommonName returns the verified service token's common_name claim, or "".
func CommonName(ctx context.Context) string {
	if service := Service(ctx); service != nil {
		return service.CommonName
	}

	return ""
}

// ApplicationIs reports whether ctx carries a verified principal for the named application.
func ApplicationIs(ctx context.Context, application string) bool {
	if p := PrincipalOf(ctx); p != nil {
		return p.ApplicationName() == application
	}

	return false
}

// Identity lazily fetches (and caches until token expiry) the Cloudflare Access
// identity payload for the current verified user principal. Returns (nil, nil)
// when unauthenticated or when the principal is a service token.
func Identity(ctx context.Context) (*AccessIdentity, error) {
	token := Token(ctx)
	if token == nil {
		return nil, nil
	}
	user := token.Principal.AsUser()
	if user == nil {
		return nil, nil
	}
	if user.Identity != nil {
		return user.Identity, nil
	}

	return From(ctx).Enricher().Enrich(ctx, user, token)
}

// TryIdentity returns the enriched [AccessIdentity], or nil if unauthenticated,
// not a user, disabled, or unavailable.
func TryIdentity(ctx context.Context) *AccessIdentity {
	identity, err := Identity(ctx)
	if err != nil {
		return nil
	}

	return identity
}

// HasGroup reports whether the current verified user belongs to the named IdP group.
// Returns false on any enrichment error or when unauthenticated.
func HasGroup(ctx context.Context, group string) bool {
	identity := TryIdentity(ctx)

	return identity != nil && identity.HasGroup(group)
}
