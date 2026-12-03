package cloudflarezerotrust

// AccessAuthenticated is dispatched when middleware cryptographically verifies an Access JWT.
// It never contains the raw JWT.
type AccessAuthenticated struct {
	Account       string
	Application   string
	PrincipalKind PrincipalKind
	Context       map[string]any
}

// AccessAuthenticationFailed is dispatched when middleware rejects a request.
// It never contains the raw JWT.
type AccessAuthenticationFailed struct {
	ReasonCode  ReasonCode
	Account     string
	Application string
	Context     map[string]any
}

// IdentityEnriched is dispatched when on-demand identity enrichment succeeds.
type IdentityEnriched struct {
	Account     string
	Application string
	Subject     string
}

// JwksRefreshed is dispatched when JWKS signing keys are fetched and cached.
type JwksRefreshed struct {
	Account  string
	Issuer   string
	Kid      string
	KeyCount int
}

// JwksRefreshFailed is dispatched when a JWKS refresh fails and no usable cached keys remain.
type JwksRefreshFailed struct {
	Account string
	Issuer  string
	Kid     string
	Reason  string
}
