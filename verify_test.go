package cloudflarezerotrust_test

import (
	"context"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/httpclienttest"

	cfzt "github.com/returnearly/laravel-go-cloudflare-zero-trust"
)

type staticJwks struct {
	keys map[string]*rsa.PublicKey
}

func (s *staticJwks) GetKeys(context.Context, *cfzt.AccountConfig) (map[string]*rsa.PublicKey, error) {
	return s.keys, nil
}

func (s *staticJwks) RefreshKeys(context.Context, *cfzt.AccountConfig, string) (map[string]*rsa.PublicKey, error) {
	return s.keys, nil
}

func TestVerifiesAUserAccessToken(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, nil), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	user := verified.Principal.AsUser()
	if user == nil {
		t.Fatalf("expected user principal, got %+v", verified.Principal)
	}
	if user.Email != "user@example.com" || user.ApplicationName != "internal-api" {
		t.Fatalf("unexpected user principal: %+v", user)
	}
}

func TestVerifiesAServiceAccessToken(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, serviceToken(t, ctx, nil), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	service := verified.Principal.AsService()
	if service == nil {
		t.Fatalf("expected service principal, got %+v", verified.Principal)
	}
	if service.CommonName != "service-client-id.access" {
		t.Fatalf("unexpected common_name: %q", service.CommonName)
	}
}

func TestRejectsTokensWithTheWrongAudienceForHorizon(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("horizon")
	appCfg, _ := pkg.Registry().Application("horizon")

	_, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, nil), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidAudience)
}

func TestRejectsAlgorithmConfusionAttempts(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	original := userToken(t, ctx, nil)
	parts := strings.Split(original, ".")

	// alg: none attempt
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"test-key-1","typ":"JWT"}`))
	noneToken := noneHeader + "." + parts[1] + "." + parts[2]
	_, err := pkg.Verifier().Verify(ctx, noneToken, account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidAlgorithm)

	// alg: HS256 HMAC attempt
	hsHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"test-key-1","typ":"JWT"}`))
	mac := hmac.New(sha256.New, []byte("public-key-as-hmac-secret"))
	mac.Write([]byte(hsHeader + "." + parts[1]))
	hsToken := hsHeader + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	_, err = pkg.Verifier().Verify(ctx, hsToken, account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidAlgorithm)
}

func TestRejectsExpiredTokens(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")
	now := date.Now(ctx).Unix()

	_, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"exp": now - 120,
		"iat": now - 200,
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidSignatureOrClaims)
}

func TestRejectsInvalidSignatures(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	ctx := client.Context()

	registry := cfzt.From(ctx).Registry()
	verifier := cfzt.NewVerifier(&staticJwks{
		keys: map[string]*rsa.PublicKey{
			primaryKey().kid: &primaryKey().private.PublicKey,
		},
	}, registry)

	now := date.Now(ctx).Unix()
	// Sign with secondary key while advertising primary key's kid.
	token := signClaimsWithHeader(t, map[string]any{
		"alg": "RS256",
		"typ": "JWT",
		"kid": primaryKey().kid,
	}, map[string]any{
		"aud":   []string{"internal-aud"},
		"email": "user@example.com",
		"exp":   now + 3600,
		"iat":   now,
		"iss":   "https://acme.cloudflareaccess.com",
		"type":  "app",
		"sub":   "7335d417-61da-459d-899c-0a01c76a2f94",
	}, secondaryKey())

	account, _ := registry.AccountForApplication("internal-api")
	appCfg, _ := registry.Application("internal-api")

	_, err := verifier.Verify(ctx, token, account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidSignatureOrClaims)
}

func TestRejectsServiceTokensOnUserOnlyApplications(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("horizon")
	appCfg, _ := pkg.Registry().Application("horizon")

	_, err := pkg.Verifier().Verify(ctx, serviceToken(t, ctx, map[string]any{
		"aud": []string{"horizon-aud"},
	}), account, appCfg)
	ztErr := assertErrorReason(t, err, cfzt.ReasonDisallowedPrincipal)
	if ztErr.StatusCode() != 403 {
		t.Fatalf("got status %d, want 403", ztErr.StatusCode())
	}
}

func TestDoesNotClassifyTokensByUnverifiedEmailPresence(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, serviceToken(t, ctx, map[string]any{
		"email": "spoof@example.com",
	}), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !verified.Principal.IsService() {
		t.Fatalf("expected service principal, got %+v", verified.Principal)
	}
}

func TestRejectsWrongIssuerEvenWithAValidSignature(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	_, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"iss": "https://attacker.cloudflareaccess.com",
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidIssuer)
}

func TestAcceptsAudienceClaimAsAString(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	verified, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"aud": "internal-aud",
	}), account, appCfg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !slices.Equal(verified.Principal.Audiences(), []string{"internal-aud"}) {
		t.Fatalf("got audiences %v", verified.Principal.Audiences())
	}
}

func TestAcceptsTokensWithinTheConfiguredClockLeeway(t *testing.T) {
	t.Parallel()

	client := newApp(t, func(cfg *cfzt.Config) {
		cfg.ClockLeeway = 60 * time.Second
	})
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")
	now := date.Now(ctx).Unix()

	verified, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"exp": now - 30,
		"iat": now - 120,
		"nbf": now - 120,
	}), account, appCfg)
	if err != nil {
		t.Fatalf("Verify within leeway: %v", err)
	}
	if !verified.Principal.IsUser() {
		t.Fatal("expected user principal")
	}
}

func TestRejectsTokensBeyondTheConfiguredClockLeeway(t *testing.T) {
	t.Parallel()

	client := newApp(t, func(cfg *cfzt.Config) {
		cfg.ClockLeeway = 10 * time.Second
	})
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")
	now := date.Now(ctx).Unix()

	_, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"exp": now - 30,
		"iat": now - 120,
		"nbf": now - 120,
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidSignatureOrClaims)
}

func TestRejectsTokensWithAFutureNbfBeyondLeeway(t *testing.T) {
	t.Parallel()

	client := newApp(t, func(cfg *cfzt.Config) {
		cfg.ClockLeeway = 5 * time.Second
	})
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")
	now := date.Now(ctx).Unix()

	_, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"nbf": now + 60,
		"iat": now,
		"exp": now + 3600,
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidSignatureOrClaims)
}

func TestRejectsTokensMissingTypeApp(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	_, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"type": "invalid",
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidType)
}

func TestRecoversFromKeyRotationWithSingleJwksRefresh(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	httpFake := httpclienttest.New(client).Respond(
		"https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
		httpclienttest.NewSequence(
			httpclienttest.JSON(jwksPayload(false)),
			httpclienttest.JSON(jwksPayload(true)),
		),
	)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")
	now := date.Now(ctx).Unix()

	// Warm cache with primary key only.
	if _, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, nil), account, appCfg); err != nil {
		t.Fatalf("initial Verify: %v", err)
	}

	// Present a token signed by the rotated secondary key.
	rotatedToken := signClaims(t, map[string]any{
		"aud":   []string{"internal-aud"},
		"email": "rotated@example.com",
		"exp":   now + 3600,
		"iat":   now,
		"iss":   "https://acme.cloudflareaccess.com",
		"type":  "app",
		"sub":   "user-rotated",
	}, secondaryKey())

	verified, err := pkg.Verifier().Verify(ctx, rotatedToken, account, appCfg)
	if err != nil {
		t.Fatalf("rotated Verify: %v", err)
	}
	if verified.Principal.AsUser().Email != "rotated@example.com" {
		t.Fatalf("unexpected email: %q", verified.Principal.AsUser().Email)
	}
	httpFake.AssertSentCount(2)
}

func TestRejectsAmbiguousPrincipalAndMissingUserClaims(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	fakeCerts(client)
	ctx := client.Context()

	pkg := cfzt.From(ctx)
	account, _ := pkg.Registry().AccountForApplication("internal-api")
	appCfg, _ := pkg.Registry().Application("internal-api")

	// Ambiguous: both sub and common_name set.
	_, err := pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"common_name": "service-client-id.access",
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidSignatureOrClaims)

	// Missing sub on user token (without common_name).
	_, err = pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"sub": "",
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonMissingSub)

	// Invalid email on user token.
	_, err = pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"email": "not-an-email",
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidEmail)

	// Missing exp.
	_, err = pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"exp": nil,
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonMissingExp)

	// Missing iat.
	_, err = pkg.Verifier().Verify(ctx, userToken(t, ctx, map[string]any{
		"iat": nil,
	}), account, appCfg)
	assertErrorReason(t, err, cfzt.ReasonMissingIat)
}
