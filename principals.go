package cloudflarezerotrust

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
)

// Principal represents a verified Cloudflare Access principal (either an SSO user
// or a service token).
type Principal struct {
	// ID is the verified principal identifier (Subject for SSO users, CommonName
	// for service tokens). Exposed as ID so go.laravel.com/auth helpers such as
	// auth.Check and auth.ID work directly.
	ID      string            `json:"id"`
	Kind    PrincipalKind     `json:"kind"`
	User    *UserPrincipal    `json:"user,omitempty"`
	Service *ServicePrincipal `json:"service,omitempty"`
}

// NewUserPrincipalValue constructs a [Principal] wrapping a verified [UserPrincipal].
func NewUserPrincipalValue(user *UserPrincipal) Principal {
	return Principal{
		ID:   user.Subject,
		Kind: PrincipalKindUser,
		User: user,
	}
}

// NewServicePrincipalValue constructs a [Principal] wrapping a verified [ServicePrincipal].
func NewServicePrincipalValue(service *ServicePrincipal) Principal {
	return Principal{
		ID:      service.CommonName,
		Kind:    PrincipalKindService,
		Service: service,
	}
}

// AuthID returns the authenticated identifier for this principal.
func (p Principal) AuthID() string {
	return p.ID
}

// AccountName returns the configured Cloudflare Zero Trust account name.
func (p Principal) AccountName() string {
	if p.User != nil {
		return p.User.AccountName
	}
	if p.Service != nil {
		return p.Service.AccountName
	}

	return ""
}

// ApplicationName returns the configured Cloudflare Access application name.
func (p Principal) ApplicationName() string {
	if p.User != nil {
		return p.User.ApplicationName
	}
	if p.Service != nil {
		return p.Service.ApplicationName
	}

	return ""
}

// Issuer returns the verified token issuer URL.
func (p Principal) Issuer() string {
	if p.User != nil {
		return p.User.Issuer
	}
	if p.Service != nil {
		return p.Service.Issuer
	}

	return ""
}

// Audiences returns the matched audiences for this principal.
func (p Principal) Audiences() []string {
	if p.User != nil {
		return slices.Clone(p.User.Audiences)
	}
	if p.Service != nil {
		return slices.Clone(p.Service.Audiences)
	}

	return nil
}

// Claims returns the verified JWT claims map.
func (p Principal) Claims() map[string]any {
	if p.User != nil {
		return maps.Clone(p.User.Claims)
	}
	if p.Service != nil {
		return maps.Clone(p.Service.Claims)
	}

	return nil
}

// IsUser reports whether this principal is an SSO user.
func (p Principal) IsUser() bool {
	return p.Kind == PrincipalKindUser && p.User != nil
}

// IsService reports whether this principal is a service token.
func (p Principal) IsService() bool {
	return p.Kind == PrincipalKindService && p.Service != nil
}

// AsUser returns the underlying [UserPrincipal], or nil if this is not a user principal.
func (p Principal) AsUser() *UserPrincipal {
	if p.IsUser() {
		return p.User
	}

	return nil
}

// AsService returns the underlying [ServicePrincipal], or nil if this is not a service principal.
func (p Principal) AsService() *ServicePrincipal {
	if p.IsService() {
		return p.Service
	}

	return nil
}

// UserPrincipal represents a verified SSO user from a Cloudflare Access JWT.
type UserPrincipal struct {
	AccountName     string          `json:"account_name"`
	ApplicationName string          `json:"application_name"`
	Issuer          string          `json:"issuer"`
	Audiences       []string        `json:"audiences"`
	Subject         string          `json:"subject"`
	Email           string          `json:"email"`
	Country         string          `json:"country,omitempty"`
	IdentityNonce   string          `json:"identity_nonce,omitempty"`
	Claims          map[string]any  `json:"claims"`
	Identity        *AccessIdentity `json:"identity,omitempty"`
}

// Kind returns [PrincipalKindUser].
func (*UserPrincipal) Kind() PrincipalKind {
	return PrincipalKindUser
}

// WithIdentity returns a copy of the user principal with identity attached.
func (u *UserPrincipal) WithIdentity(identity *AccessIdentity) *UserPrincipal {
	if u == nil {
		return nil
	}
	copied := *u
	copied.Identity = identity

	return &copied
}

// ServicePrincipal represents a verified machine principal from a Cloudflare Access service token JWT.
type ServicePrincipal struct {
	AccountName     string         `json:"account_name"`
	ApplicationName string         `json:"application_name"`
	Issuer          string         `json:"issuer"`
	Audiences       []string       `json:"audiences"`
	CommonName      string         `json:"common_name"`
	Claims          map[string]any `json:"claims"`
}

// Kind returns [PrincipalKindService].
func (*ServicePrincipal) Kind() PrincipalKind {
	return PrincipalKindService
}

// ResolvedPrincipal holds either an application user mapped from a Cloudflare
// Access user principal, or the underlying Access [Principal] (for service tokens
// or when the resolver returned nil, nil).
type ResolvedPrincipal[U any] struct {
	// ID is the resolved application user's ID (when resolved) or the Access
	// principal's ID. Exposed as ID so go.laravel.com/auth helpers work directly.
	ID          string     `json:"id"`
	Application *U         `json:"application,omitempty"`
	Access      *Principal `json:"access,omitempty"`
}

// IsApplication reports whether the principal was resolved to an application user.
func (r ResolvedPrincipal[U]) IsApplication() bool {
	return r.Application != nil
}

// IsAccess reports whether the principal fell back to or passed through as an Access principal.
func (r ResolvedPrincipal[U]) IsAccess() bool {
	return r.Application == nil && r.Access != nil
}

// AuthID returns the authenticated identifier.
func (r ResolvedPrincipal[U]) AuthID() string {
	return r.ID
}

func extractUserID[U any](user *U) string {
	if user == nil {
		return ""
	}
	if withID, ok := any(user).(interface{ AuthID() string }); ok {
		return withID.AuthID()
	}
	v := reflect.ValueOf(user).Elem()
	if v.Kind() == reflect.Struct {
		if field := v.FieldByName("ID"); field.IsValid() && field.CanInterface() {
			return fmt.Sprint(field.Interface())
		}
	}

	return ""
}
