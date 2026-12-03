package cloudflarezerotrust

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"math"
	"math/big"
	"strings"
)

// VerifiedAccessToken holds a cryptographically verified Cloudflare Access JWT
// along with its decoded header, claims, and classified principal.
type VerifiedAccessToken struct {
	// Token is the raw compact JWS string. Excluded from JSON serialization to
	// prevent accidental disclosure in logs or responses.
	Token     string         `json:"-"`
	Header    map[string]any `json:"header"`
	Claims    map[string]any `json:"claims"`
	Principal Principal      `json:"principal"`
	ExpiresAt int64          `json:"expires_at"`
}

// Kid returns the JWT header key identifier, or "" if absent.
func (t *VerifiedAccessToken) Kid() string {
	if t == nil {
		return ""
	}
	kid, _ := t.Header["kid"].(string)

	return kid
}

// IdentityNonce returns the identity_nonce claim, or "" if absent.
func (t *VerifiedAccessToken) IdentityNonce() string {
	if t == nil {
		return ""
	}
	nonce, _ := t.Claims["identity_nonce"].(string)

	return nonce
}

type compactJWS struct {
	headerB64    string
	payloadB64   string
	signatureB64 string
	header       map[string]any
}

func parseCompactJWS(token string) (*compactJWS, *Error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, invalidAccessTokenError(
			ReasonMalformedToken,
			"Access token must be a compact JWS.",
			nil,
		)
	}

	headerBytes, err := decodeBase64URL(parts[0])
	if err != nil {
		return nil, invalidAccessTokenError(
			ReasonMalformedHeader,
			"Access token header could not be decoded.",
			nil,
		)
	}

	header, ok := decodeJSONObject(headerBytes)
	if !ok {
		return nil, invalidAccessTokenError(
			ReasonMalformedHeader,
			"Access token header must be a JSON object.",
			nil,
		)
	}

	return &compactJWS{
		headerB64:    parts[0],
		payloadB64:   parts[1],
		signatureB64: parts[2],
		header:       header,
	}, nil
}

func verifyRS256Signature(jws *compactJWS, key *rsa.PublicKey) error {
	sigBytes, err := decodeBase64URL(jws.signatureB64)
	if err != nil {
		return err
	}

	signingInput := jws.headerB64 + "." + jws.payloadB64
	digest := sha256.Sum256([]byte(signingInput))

	return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sigBytes)
}

func decodeBase64URL(segment string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(segment)
	if err == nil {
		return decoded, nil
	}

	return base64.URLEncoding.DecodeString(segment)
}

func decodeJSONObject(raw []byte) (map[string]any, bool) {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, false
	}
	obj, ok := parsed.(map[string]any)
	if !ok || obj == nil {
		return nil, false
	}

	return obj, true
}

func validateAndParseJWK(raw map[string]any, account *AccountConfig) (string, *rsa.PublicKey, *Error) {
	if raw == nil {
		return "", nil, jwksUnavailableError(
			"Cloudflare JWKS contained a malformed key.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
			},
			nil,
		)
	}

	kid, _ := raw["kid"].(string)
	kty, _ := raw["kty"].(string)

	if kty != "RSA" {
		return "", nil, jwksUnavailableError(
			"Cloudflare JWKS contained a non-RSA key.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
				"kid":     kid,
			},
			nil,
		)
	}

	if rawAlg, exists := raw["alg"]; exists && rawAlg != nil {
		alg, ok := rawAlg.(string)
		if !ok || alg != "RS256" {
			return "", nil, jwksUnavailableError(
				"Cloudflare JWKS contained a non-RS256 key.",
				map[string]any{
					"account": account.Name,
					"issuer":  account.IssuerValue(),
					"kid":     kid,
				},
				nil,
			)
		}
	}

	if rawUse, exists := raw["use"]; exists && rawUse != nil {
		use, ok := rawUse.(string)
		if !ok || use != "sig" {
			return "", nil, jwksUnavailableError(
				"Cloudflare JWKS contained a non-signing key.",
				map[string]any{
					"account": account.Name,
					"issuer":  account.IssuerValue(),
					"kid":     kid,
				},
				nil,
			)
		}
	}

	if kid == "" {
		return "", nil, jwksUnavailableError(
			"Cloudflare JWKS contained a key without a kid.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
			},
			nil,
		)
	}

	nStr, _ := raw["n"].(string)
	eStr, _ := raw["e"].(string)
	if nStr == "" || eStr == "" {
		return "", nil, jwksUnavailableError(
			"Unable to parse Cloudflare JWKS keys.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
				"kid":     kid,
			},
			nil,
		)
	}

	nBytes, err := decodeBase64URL(nStr)
	if err != nil || len(nBytes) == 0 {
		return "", nil, jwksUnavailableError(
			"Unable to parse Cloudflare JWKS keys.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
				"kid":     kid,
			},
			err,
		)
	}

	eBytes, err := decodeBase64URL(eStr)
	if err != nil || len(eBytes) == 0 {
		return "", nil, jwksUnavailableError(
			"Unable to parse Cloudflare JWKS keys.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
				"kid":     kid,
			},
			err,
		)
	}

	n := new(big.Int).SetBytes(nBytes)
	e := new(big.Int).SetBytes(eBytes)
	if n.Sign() <= 0 || !e.IsInt64() || e.Int64() < 2 || e.Int64() > math.MaxInt {
		return "", nil, jwksUnavailableError(
			"Unable to parse Cloudflare JWKS keys.",
			map[string]any{
				"account": account.Name,
				"issuer":  account.IssuerValue(),
				"kid":     kid,
			},
			nil,
		)
	}

	return kid, &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}
