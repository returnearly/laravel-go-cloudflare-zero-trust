package cloudflarezerotrust

import (
	"context"
	"math"
	"net/mail"
	"slices"
	"strings"

	"go.laravel.com/date"
)

// Verifier cryptographically validates Cloudflare Access JWTs and classifies
// verified claims into typed [Principal] values.
type Verifier struct {
	jwks     JwksProvider
	registry *ConfigurationRegistry
}

// NewVerifier creates a [Verifier] using jwks and registry.
func NewVerifier(jwks JwksProvider, registry *ConfigurationRegistry) *Verifier {
	return &Verifier{
		jwks:     jwks,
		registry: registry,
	}
}

// Verify checks JWS syntax, RS256 signature, key rotation (single refresh retry),
// temporal bounds, issuer, audience, token type, and strict post-signature principal
// classification.
func (v *Verifier) Verify(
	ctx context.Context,
	token string,
	account *AccountConfig,
	application *ApplicationConfig,
) (*VerifiedAccessToken, error) {
	jws, parseErr := parseCompactJWS(token)
	if parseErr != nil {
		return nil, parseErr
	}

	kid, _ := jws.header["kid"].(string)
	if kid == "" {
		return nil, invalidAccessTokenError(
			ReasonMissingKid,
			"Access token header is missing a kid.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
		)
	}

	alg, _ := jws.header["alg"].(string)
	if alg != "RS256" {
		return nil, invalidAccessTokenError(
			ReasonInvalidAlgorithm,
			"Access token must use RS256.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"alg":         alg,
			},
		)
	}

	keys, err := v.jwks.GetKeys(ctx, account)
	if err != nil {
		return nil, err
	}

	if _, ok := keys[kid]; !ok {
		keys, err = v.jwks.RefreshKeys(ctx, account, kid)
		if err != nil {
			return nil, err
		}
	}

	pubKey, ok := keys[kid]
	if !ok {
		return nil, invalidAccessTokenError(
			ReasonUnknownKid,
			"Access token kid is not present in the Cloudflare JWKS.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"kid":         kid,
			},
		)
	}

	if err := verifyRS256Signature(jws, pubKey); err != nil {
		return nil, invalidAccessTokenError(
			ReasonInvalidSignatureOrClaims,
			"Access token failed cryptographic or temporal validation.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"kid":         kid,
			},
		)
	}

	payloadBytes, err := decodeBase64URL(jws.payloadB64)
	if err != nil {
		return nil, invalidAccessTokenError(
			ReasonInvalidSignatureOrClaims,
			"Access token failed cryptographic or temporal validation.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"kid":         kid,
			},
		)
	}

	claims, ok := decodeJSONObject(payloadBytes)
	if !ok {
		return nil, invalidAccessTokenError(
			ReasonInvalidSignatureOrClaims,
			"Access token failed cryptographic or temporal validation.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"kid":         kid,
			},
		)
	}

	exp, temporalErr := v.assertTemporalClaims(ctx, claims, account, application, kid)
	if temporalErr != nil {
		return nil, temporalErr
	}

	if commonErr := v.assertCommonClaims(claims, account, application); commonErr != nil {
		return nil, commonErr
	}

	principal, principalErr := v.principalFromClaims(claims, account, application)
	if principalErr != nil {
		return nil, principalErr
	}

	return &VerifiedAccessToken{
		Token:     token,
		Header:    jws.header,
		Claims:    claims,
		Principal: principal,
		ExpiresAt: exp,
	}, nil
}

func (v *Verifier) assertTemporalClaims(
	ctx context.Context,
	claims map[string]any,
	account *AccountConfig,
	application *ApplicationConfig,
	kid string,
) (int64, *Error) {
	exp, hasExp := numericClaim(claims, "exp")
	if !hasExp {
		return 0, invalidAccessTokenError(
			ReasonMissingExp,
			"Access token is missing an expiration claim.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
		)
	}

	if _, hasIat := numericClaim(claims, "iat"); !hasIat {
		return 0, invalidAccessTokenError(
			ReasonMissingIat,
			"Access token is missing an issued-at claim.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
		)
	}

	now := date.Now(ctx).Unix()
	leeway := int64(v.registry.config.ClockLeeway / 1e9)

	if now > exp+leeway {
		return 0, invalidAccessTokenError(
			ReasonInvalidSignatureOrClaims,
			"Access token failed cryptographic or temporal validation.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"kid":         kid,
			},
		)
	}

	if rawNbf, exists := claims["nbf"]; exists && rawNbf != nil {
		nbf, ok := numericValue(rawNbf)
		if !ok || now+leeway < nbf {
			return 0, invalidAccessTokenError(
				ReasonInvalidSignatureOrClaims,
				"Access token failed cryptographic or temporal validation.",
				map[string]any{
					"account":     account.Name,
					"application": application.Name,
					"kid":         kid,
				},
			)
		}
	}

	return exp, nil
}

func (v *Verifier) assertCommonClaims(
	claims map[string]any,
	account *AccountConfig,
	application *ApplicationConfig,
) *Error {
	issuer, _ := claims["iss"].(string)
	expectedIssuer := strings.TrimRight(account.IssuerValue(), "/")
	actualIssuer := strings.TrimRight(issuer, "/")
	if issuer == "" || actualIssuer != expectedIssuer {
		return invalidAccessTokenError(
			ReasonInvalidIssuer,
			"Access token issuer does not match the configured account.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"issuer":      issuer,
			},
		)
	}

	matched := matchedAudiences(claims["aud"], application.Audiences)
	if len(matched) == 0 {
		return invalidAccessTokenError(
			ReasonInvalidAudience,
			"Access token audience is not allowed for this application.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
		)
	}

	tokenType, _ := claims["type"].(string)
	if tokenType != "app" {
		return invalidAccessTokenError(
			ReasonInvalidType,
			"Access token type must be app.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"type":        tokenType,
			},
		)
	}

	return nil
}

func (v *Verifier) principalFromClaims(
	claims map[string]any,
	account *AccountConfig,
	application *ApplicationConfig,
) (Principal, *Error) {
	audiences := matchedAudiences(claims["aud"], application.Audiences)

	sub, _ := claims["sub"].(string)
	commonName, _ := claims["common_name"].(string)
	email, _ := claims["email"].(string)

	// Reject ambiguous tokens that carry both a user subject and a service common_name.
	if commonName != "" && sub != "" {
		return Principal{}, invalidAccessTokenError(
			ReasonInvalidSignatureOrClaims,
			"Access token contains ambiguous principal claims.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
		)
	}

	isService := commonName != "" && sub == ""
	if isService {
		if !application.AllowsPrincipal(PrincipalKindService) {
			return Principal{}, disallowedPrincipalError(
				"Service principals are not allowed for this application.",
				map[string]any{
					"account":     account.Name,
					"application": application.Name,
					"principal":   PrincipalKindService.String(),
				},
			)
		}

		return NewServicePrincipalValue(&ServicePrincipal{
			AccountName:     account.Name,
			ApplicationName: application.Name,
			Issuer:          account.IssuerValue(),
			Audiences:       audiences,
			CommonName:      commonName,
			Claims:          claims,
		}), nil
	}

	if !application.AllowsPrincipal(PrincipalKindUser) {
		return Principal{}, disallowedPrincipalError(
			"User principals are not allowed for this application.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"principal":   PrincipalKindUser.String(),
			},
		)
	}

	if sub == "" {
		return Principal{}, invalidAccessTokenError(
			ReasonMissingSub,
			"User access token is missing a subject claim.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
		)
	}

	if !isValidEmail(email) {
		return Principal{}, invalidAccessTokenError(
			ReasonInvalidEmail,
			"User access token must include a valid email claim.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
		)
	}

	country, _ := claims["country"].(string)
	identityNonce, _ := claims["identity_nonce"].(string)

	return NewUserPrincipalValue(&UserPrincipal{
		AccountName:     account.Name,
		ApplicationName: application.Name,
		Issuer:          account.IssuerValue(),
		Audiences:       audiences,
		Subject:         sub,
		Email:           email,
		Country:         country,
		IdentityNonce:   identityNonce,
		Claims:          claims,
	}), nil
}

func matchedAudiences(rawAud any, allowed []string) []string {
	audiences := normalizeAudience(rawAud)
	matched := make([]string, 0, len(audiences))
	for _, aud := range audiences {
		if slices.Contains(allowed, aud) {
			matched = append(matched, aud)
		}
	}

	return matched
}

func normalizeAudience(raw any) []string {
	switch value := raw.(type) {
	case string:
		if value != "" {
			return []string{value}
		}
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(value))
		for _, s := range value {
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	}

	return nil
}

func numericClaim(claims map[string]any, key string) (int64, bool) {
	raw, exists := claims[key]
	if !exists || raw == nil {
		return 0, false
	}

	return numericValue(raw)
}

func numericValue(raw any) (int64, bool) {
	switch v := raw.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	case uint64:
		if v > math.MaxInt64 {
			return 0, false
		}
		return int64(v), true
	default:
		return 0, false
	}
}

func isValidEmail(email string) bool {
	if email == "" || strings.TrimSpace(email) != email || !strings.Contains(email, "@") {
		return false
	}
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return false
	}

	return addr.Address == email
}
