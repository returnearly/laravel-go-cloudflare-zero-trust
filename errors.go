package cloudflarezerotrust

import (
	"maps"
	"net/http"
)

// ReasonCode is a stable machine-readable reason for a Cloudflare Zero Trust failure.
type ReasonCode string

const (
	ReasonMissingToken             ReasonCode = "missing_token"
	ReasonMalformedToken           ReasonCode = "malformed_token"
	ReasonMalformedHeader          ReasonCode = "malformed_header"
	ReasonMissingKid               ReasonCode = "missing_kid"
	ReasonInvalidAlgorithm         ReasonCode = "invalid_algorithm"
	ReasonUnknownKid               ReasonCode = "unknown_kid"
	ReasonInvalidSignatureOrClaims ReasonCode = "invalid_signature_or_claims"
	ReasonInvalidIssuer            ReasonCode = "invalid_issuer"
	ReasonInvalidAudience          ReasonCode = "invalid_audience"
	ReasonInvalidType              ReasonCode = "invalid_type"
	ReasonMissingExp               ReasonCode = "missing_exp"
	ReasonMissingIat               ReasonCode = "missing_iat"
	ReasonMissingSub               ReasonCode = "missing_sub"
	ReasonInvalidEmail             ReasonCode = "invalid_email"
	ReasonDisallowedPrincipal      ReasonCode = "disallowed_principal"
	ReasonInvalidConfiguration     ReasonCode = "invalid_configuration"
	ReasonJwksUnavailable          ReasonCode = "jwks_unavailable"
	ReasonIdentityUnavailable      ReasonCode = "identity_unavailable"
)

// Error is a typed Cloudflare Zero Trust failure with a reason code, HTTP status,
// and safe structured context that never includes raw JWTs or secrets.
type Error struct {
	Reason  ReasonCode
	Message string
	Status  int
	Context map[string]any
	Cause   error
}

// Error returns the internal diagnostic message for logs and callers.
// HTTP responses must use [Error.ClientMessage] so internal details are never leaked.
func (e *Error) Error() string {
	return e.Message
}

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error {
	return e.Cause
}

// StatusCode returns the HTTP status code associated with this failure.
func (e *Error) StatusCode() int {
	return e.Status
}

// ReasonCode returns the stable machine-readable failure reason.
func (e *Error) ReasonCode() ReasonCode {
	return e.Reason
}

// Account returns the account name from the error context, or "" if absent.
func (e *Error) Account() string {
	if v, ok := e.Context["account"].(string); ok {
		return v
	}

	return ""
}

// Application returns the application name from the error context, or "" if absent.
func (e *Error) Application() string {
	if v, ok := e.Context["application"].(string); ok {
		return v
	}

	return ""
}

// ClientMessage returns the sanitized, visitor-facing HTTP error message.
func (e *Error) ClientMessage() string {
	switch e.Status {
	case http.StatusForbidden:
		return "Forbidden."
	case http.StatusInternalServerError:
		return "Cloudflare Access is misconfigured."
	case http.StatusServiceUnavailable:
		return "Service Unavailable."
	default:
		return "Unauthenticated."
	}
}

// SafeContext returns a shallow clone of the safe diagnostic context map.
func (e *Error) SafeContext() map[string]any {
	if len(e.Context) == 0 {
		return map[string]any{}
	}

	return maps.Clone(e.Context)
}

func missingTokenError(ctx map[string]any) *Error {
	return &Error{
		Reason:  ReasonMissingToken,
		Message: "Missing Cloudflare Access JWT assertion header.",
		Status:  http.StatusUnauthorized,
		Context: nonNilContext(ctx),
	}
}

func invalidAccessTokenError(reason ReasonCode, message string, ctx map[string]any) *Error {
	return &Error{
		Reason:  reason,
		Message: message,
		Status:  http.StatusUnauthorized,
		Context: nonNilContext(ctx),
	}
}

func disallowedPrincipalError(message string, ctx map[string]any) *Error {
	return &Error{
		Reason:  ReasonDisallowedPrincipal,
		Message: message,
		Status:  http.StatusForbidden,
		Context: nonNilContext(ctx),
	}
}

func invalidConfigurationError(message string, ctx map[string]any) *Error {
	return &Error{
		Reason:  ReasonInvalidConfiguration,
		Message: message,
		Status:  http.StatusInternalServerError,
		Context: nonNilContext(ctx),
	}
}

func jwksUnavailableError(message string, ctx map[string]any, cause error) *Error {
	return &Error{
		Reason:  ReasonJwksUnavailable,
		Message: message,
		Status:  http.StatusServiceUnavailable,
		Context: nonNilContext(ctx),
		Cause:   cause,
	}
}

func identityUnavailableError(message string, ctx map[string]any, cause error) *Error {
	return &Error{
		Reason:  ReasonIdentityUnavailable,
		Message: message,
		Status:  http.StatusServiceUnavailable,
		Context: nonNilContext(ctx),
		Cause:   cause,
	}
}

func nonNilContext(ctx map[string]any) map[string]any {
	if ctx == nil {
		return map[string]any{}
	}

	return maps.Clone(ctx)
}
