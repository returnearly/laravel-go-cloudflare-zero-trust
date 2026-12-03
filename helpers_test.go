package cloudflarezerotrust_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"maps"
	"math/big"
	"sync"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/date"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"

	cfzt "github.com/returnearly/laravel-go-cloudflare-zero-trust"
)

type testKey struct {
	kid     string
	private *rsa.PrivateKey
	jwk     map[string]any
}

func generateTestKey(kid string) *testKey {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic("failed to generate RSA test key: " + err.Error())
	}

	n := base64.RawURLEncoding.EncodeToString(privateKey.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.PublicKey.E)).Bytes())

	return &testKey{
		kid:     kid,
		private: privateKey,
		jwk: map[string]any{
			"kty": "RSA",
			"kid": kid,
			"use": "sig",
			"alg": "RS256",
			"n":   n,
			"e":   e,
		},
	}
}

var (
	primaryKeyOnce   = sync.OnceValue(func() *testKey { return generateTestKey("test-key-1") })
	secondaryKeyOnce = sync.OnceValue(func() *testKey { return generateTestKey("test-key-2") })
)

func primaryKey() *testKey   { return primaryKeyOnce() }
func secondaryKey() *testKey { return secondaryKeyOnce() }

func jwksPayload(includeSecondary bool) map[string]any {
	keys := []any{maps.Clone(primaryKey().jwk)}
	if includeSecondary {
		keys = append(keys, maps.Clone(secondaryKey().jwk))
	}

	return map[string]any{"keys": keys}
}

func signClaims(t testing.TB, claims map[string]any, key *testKey) string {
	t.Helper()
	if key == nil {
		key = primaryKey()
	}

	return signClaimsWithHeader(t, map[string]any{
		"alg": "RS256",
		"typ": "JWT",
		"kid": key.kid,
	}, claims, key)
}

func signClaimsWithHeader(t testing.TB, header, claims map[string]any, key *testKey) string {
	t.Helper()
	if key == nil {
		key = primaryKey()
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := headerB64 + "." + payloadB64

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key.private, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func userToken(t testing.TB, ctx context.Context, overrides map[string]any) string {
	t.Helper()
	now := date.Now(ctx).Unix()
	claims := map[string]any{
		"aud":            []string{"internal-aud"},
		"email":          "user@example.com",
		"exp":            now + 3600,
		"iat":            now,
		"nbf":            now,
		"iss":            "https://acme.cloudflareaccess.com",
		"type":           "app",
		"identity_nonce": "nonce-123",
		"sub":            "7335d417-61da-459d-899c-0a01c76a2f94",
		"country":        "US",
	}
	for k, v := range overrides {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}

	return signClaims(t, claims, nil)
}

func serviceToken(t testing.TB, ctx context.Context, overrides map[string]any) string {
	t.Helper()
	now := date.Now(ctx).Unix()
	claims := map[string]any{
		"type":        "app",
		"aud":         []string{"internal-aud"},
		"exp":         now + 3600,
		"iss":         "https://acme.cloudflareaccess.com",
		"common_name": "service-client-id.access",
		"iat":         now,
		"sub":         "",
	}
	for k, v := range overrides {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}

	return signClaims(t, claims, nil)
}

func configureDefaultAccounts(cfg *cfzt.Config) {
	cfg.Account("acme").
		TeamDomain("https://acme.cloudflareaccess.com").
		Application("internal-api", func(app *cfzt.ApplicationConfig) {
			app.Audience("internal-aud").
				Principals(cfzt.PrincipalKindUser, cfzt.PrincipalKindService)
		}).
		Application("horizon", func(app *cfzt.ApplicationConfig) {
			app.Audience("horizon-aud").
				Principals(cfzt.PrincipalKindUser)
		})
}

func newApp(t testing.TB, configure func(*cfzt.Config), with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	pkg := cfzt.New(configureDefaultAccounts, configure)

	return newAppWithPackage(t, pkg, with...)
}

func newAppWithPackage(t testing.TB, pkg *cfzt.Package, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{pkg},
	}, with...)
}

func fakeCerts(client *laraveltest.Client) *httpclienttest.Fake {
	return httpclienttest.New(client).
		Respond("https://acme.cloudflareaccess.com/cdn-cgi/access/certs", httpclienttest.JSON(jwksPayload(true)))
}

func assertErrorReason(t testing.TB, err error, want cfzt.ReasonCode) *cfzt.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with reason %q, got nil", want)
	}
	var ztErr *cfzt.Error
	if !errors.As(err, &ztErr) {
		t.Fatalf("expected *cloudflarezerotrust.Error, got %T (%v)", err, err)
	}
	if ztErr.ReasonCode() != want {
		t.Fatalf("got reason code %q (msg: %q), want %q", ztErr.ReasonCode(), ztErr.Error(), want)
	}

	return ztErr
}
