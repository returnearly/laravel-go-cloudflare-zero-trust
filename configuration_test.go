package cloudflarezerotrust_test

import (
	"slices"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"

	cfzt "github.com/returnearly/laravel-go-cloudflare-zero-trust"
)

func TestParsesMultipleAccountsAndApplications(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil)
	registry := cfzt.From(client.Context()).Registry()

	internalApp, err := registry.Application("internal-api")
	if err != nil {
		t.Fatalf("Application(internal-api): %v", err)
	}
	if !slices.Equal(internalApp.Audiences, []string{"internal-aud"}) {
		t.Fatalf("got audiences %v, want [internal-aud]", internalApp.Audiences)
	}

	horizonApp, err := registry.Application("horizon")
	if err != nil {
		t.Fatalf("Application(horizon): %v", err)
	}
	if !slices.Equal(horizonApp.Audiences, []string{"horizon-aud"}) {
		t.Fatalf("got audiences %v, want [horizon-aud]", horizonApp.Audiences)
	}

	horizonAccount, err := registry.AccountForApplication("horizon")
	if err != nil {
		t.Fatalf("AccountForApplication(horizon): %v", err)
	}
	if horizonAccount.Name != "acme" {
		t.Fatalf("got account %q, want acme", horizonAccount.Name)
	}

	internalAccount, err := registry.AccountForApplication("internal-api")
	if err != nil {
		t.Fatalf("AccountForApplication(internal-api): %v", err)
	}
	if internalAccount.IssuerValue() != "https://acme.cloudflareaccess.com" {
		t.Fatalf("got issuer %q", internalAccount.IssuerValue())
	}
	if internalAccount.JWKSURL != "https://acme.cloudflareaccess.com/cdn-cgi/access/certs" {
		t.Fatalf("got jwks url %q", internalAccount.JWKSURL)
	}
}

func TestRejectsDuplicateApplicationNamesAcrossAccounts(t *testing.T) {
	t.Parallel()

	cfg := cfzt.DefaultConfig()
	cfg.Account("one").
		TeamDomain("https://one.cloudflareaccess.com").
		Application("shared", func(app *cfzt.ApplicationConfig) {
			app.Audience("a")
		})
	cfg.Account("two").
		TeamDomain("https://two.cloudflareaccess.com").
		Application("shared", func(app *cfzt.ApplicationConfig) {
			app.Audience("b")
		})

	_, err := cfzt.NewConfigurationRegistry(cfg)
	assertErrorReason(t, err, cfzt.ReasonInvalidConfiguration)
}

func TestRejectsHTTPTeamDomainsAndEmptyAudiences(t *testing.T) {
	t.Parallel()

	badDomain := cfzt.DefaultConfig()
	badDomain.Account("bad").
		TeamDomain("http://bad.cloudflareaccess.com").
		Application("app", func(app *cfzt.ApplicationConfig) {
			app.Audience("aud-1")
		})
	_, err := cfzt.NewConfigurationRegistry(badDomain)
	assertErrorReason(t, err, cfzt.ReasonInvalidConfiguration)

	emptyAud := cfzt.DefaultConfig()
	emptyAud.Account("ok").
		TeamDomain("https://ok.cloudflareaccess.com").
		Application("app", func(app *cfzt.ApplicationConfig) {
			app.Audience()
		})
	_, err = cfzt.NewConfigurationRegistry(emptyAud)
	assertErrorReason(t, err, cfzt.ReasonInvalidConfiguration)
}

func TestNormalizesBareTeamNamesIntoHTTPSIssuers(t *testing.T) {
	t.Parallel()

	cfg := cfzt.DefaultConfig()
	cfg.Account("team").
		TeamDomain("team.cloudflareaccess.com").
		Application("app", func(app *cfzt.ApplicationConfig) {
			app.Audience("aud-1")
		})

	registry, err := cfzt.NewConfigurationRegistry(cfg)
	if err != nil {
		t.Fatalf("NewConfigurationRegistry: %v", err)
	}
	account, err := registry.Account("team")
	if err != nil {
		t.Fatalf("Account(team): %v", err)
	}
	if account.IssuerValue() != "https://team.cloudflareaccess.com" {
		t.Fatalf("got issuer %q, want https://team.cloudflareaccess.com", account.IssuerValue())
	}
}

func TestDefaultsPrincipalsToUserOnly(t *testing.T) {
	t.Parallel()

	cfg := cfzt.DefaultConfig()
	cfg.Account("team").
		TeamDomain("https://team.cloudflareaccess.com").
		Application("app", func(app *cfzt.ApplicationConfig) {
			app.Audience("aud-1")
		})

	registry, err := cfzt.NewConfigurationRegistry(cfg)
	if err != nil {
		t.Fatalf("NewConfigurationRegistry: %v", err)
	}
	app, err := registry.Application("app")
	if err != nil {
		t.Fatalf("Application(app): %v", err)
	}

	if !slices.Equal(app.AllowedPrincipals, []cfzt.PrincipalKind{cfzt.PrincipalKindUser}) {
		t.Fatalf("got principals %v, want [user]", app.AllowedPrincipals)
	}
	if app.AllowsPrincipal(cfzt.PrincipalKindService) {
		t.Fatal("expected service principal to be disallowed by default")
	}
	if !app.Enabled {
		t.Fatal("expected application to be enabled by default")
	}
}

func TestAcceptsPrincipalKindEnumsInApplicationConfig(t *testing.T) {
	t.Parallel()

	cfg := cfzt.DefaultConfig()
	cfg.Account("team").
		TeamDomain("https://team.cloudflareaccess.com").
		Application("app", func(app *cfzt.ApplicationConfig) {
			app.Audience("aud-1").
				Principals(cfzt.PrincipalKindUser, cfzt.PrincipalKindService)
		})

	registry, err := cfzt.NewConfigurationRegistry(cfg)
	if err != nil {
		t.Fatalf("NewConfigurationRegistry: %v", err)
	}
	app, err := registry.Application("app")
	if err != nil {
		t.Fatalf("Application(app): %v", err)
	}

	want := []cfzt.PrincipalKind{cfzt.PrincipalKindUser, cfzt.PrincipalKindService}
	if !slices.Equal(app.AllowedPrincipals, want) {
		t.Fatalf("got principals %v, want %v", app.AllowedPrincipals, want)
	}
	if !app.AllowsPrincipal(cfzt.PrincipalKindService) {
		t.Fatal("expected service principal to be allowed")
	}
}

func TestStillAcceptsStringPrincipalNamesForCompatibility(t *testing.T) {
	t.Parallel()

	cfg := cfzt.DefaultConfig()
	cfg.Account("team").
		TeamDomain("https://team.cloudflareaccess.com").
		Application("app", func(app *cfzt.ApplicationConfig) {
			app.Audience("aud-1").
				PrincipalsFromStrings("user", "service")
		})

	registry, err := cfzt.NewConfigurationRegistry(cfg)
	if err != nil {
		t.Fatalf("NewConfigurationRegistry: %v", err)
	}
	app, err := registry.Application("app")
	if err != nil {
		t.Fatalf("Application(app): %v", err)
	}

	want := []cfzt.PrincipalKind{cfzt.PrincipalKindUser, cfzt.PrincipalKindService}
	if !slices.Equal(app.AllowedPrincipals, want) {
		t.Fatalf("got principals %v, want %v", app.AllowedPrincipals, want)
	}

	bad := cfzt.DefaultConfig()
	bad.Account("team").
		TeamDomain("https://team.cloudflareaccess.com").
		Application("app", func(app *cfzt.ApplicationConfig) {
			app.Audience("aud-1").
				PrincipalsFromStrings("robot")
		})
	_, err = cfzt.NewConfigurationRegistry(bad)
	assertErrorReason(t, err, cfzt.ReasonInvalidConfiguration)
}

func TestParsesApplicationEnabledFalse(t *testing.T) {
	t.Parallel()

	cfg := cfzt.DefaultConfig()
	cfg.Account("team").
		TeamDomain("https://team.cloudflareaccess.com").
		Application("app", func(app *cfzt.ApplicationConfig) {
			app.Audience("aud-1").SetEnabled(false)
		})

	registry, err := cfzt.NewConfigurationRegistry(cfg)
	if err != nil {
		t.Fatalf("NewConfigurationRegistry: %v", err)
	}
	app, err := registry.Application("app")
	if err != nil {
		t.Fatalf("Application(app): %v", err)
	}
	if app.Enabled {
		t.Fatal("expected application to be disabled")
	}
}

func TestEagerStartupValidationFailsBootOnInvalidConfig(t *testing.T) {
	t.Parallel()

	_, err := laravel.New(laravel.Options{
		Config: laraveltest.Config(),
		Env:    config.NewEnv(nil),
		Packages: []laravel.Package{
			cfzt.New(func(cfg *cfzt.Config) {
				cfg.Account("broken").
					TeamDomain("http://insecure.cloudflareaccess.com").
					Application("api", func(app *cfzt.ApplicationConfig) {
						app.Audience("aud-1")
					})
			}),
		},
	})
	if err == nil {
		t.Fatal("expected laravel.New to fail on invalid configuration")
	}
	assertErrorReason(t, err, cfzt.ReasonInvalidConfiguration)

	_, err = laravel.New(laravel.Options{
		Config: laraveltest.Config(),
		Env:    config.NewEnv(map[string]string{"CLOUDFLARE_ZERO_TRUST_JWKS_CACHE_TTL": "0"}),
		Packages: []laravel.Package{
			cfzt.New(configureDefaultAccounts),
		},
	})
	if err == nil {
		t.Fatal("expected laravel.New to fail on zero JWKS cache TTL")
	}
	assertErrorReason(t, err, cfzt.ReasonInvalidConfiguration)
}

func TestLoadsDefaultsFromEnvironmentVariables(t *testing.T) {
	t.Parallel()

	client := newApp(t, nil, laraveltest.Env(map[string]string{
		"CLOUDFLARE_ZERO_TRUST_ENABLED":                  "true",
		"CLOUDFLARE_ZERO_TRUST_HEADER":                   "X-Custom-Access-Jwt",
		"CLOUDFLARE_ZERO_TRUST_GUARD":                    "custom-cf",
		"CLOUDFLARE_ZERO_TRUST_CLOCK_LEEWAY":             "45",
		"CLOUDFLARE_ZERO_TRUST_JWKS_CACHE_TTL":           "1800",
		"CLOUDFLARE_ZERO_TRUST_JWKS_CONNECT_TIMEOUT":     "1.5",
		"CLOUDFLARE_ZERO_TRUST_JWKS_TIMEOUT":             "4.5",
		"CLOUDFLARE_ZERO_TRUST_JWKS_REFRESH_RATE_LIMIT":  "5",
		"CLOUDFLARE_ZERO_TRUST_JWKS_REFRESH_RATE_WINDOW": "120",
		"CLOUDFLARE_ZERO_TRUST_IDENTITY_ENABLED":         "false",
		"CLOUDFLARE_ZERO_TRUST_IDENTITY_CONNECT_TIMEOUT": "1.0",
		"CLOUDFLARE_ZERO_TRUST_IDENTITY_TIMEOUT":         "3.0",
	}))

	cfg := cfzt.From(client.Context()).Registry().Config()
	if !cfg.Enabled || cfg.Header != "X-Custom-Access-Jwt" || cfg.Guard != "custom-cf" {
		t.Fatalf("unexpected basic env config: %+v", cfg)
	}
	if cfg.ClockLeeway != 45*time.Second || cfg.JwksCacheTTL != 1800*time.Second {
		t.Fatalf("unexpected leeway/ttl: %+v", cfg)
	}
	if cfg.JwksConnectTimeout != 1500*time.Millisecond || cfg.JwksTimeout != 4500*time.Millisecond {
		t.Fatalf("unexpected jwks timeouts: %+v", cfg)
	}
	if cfg.JwksRefreshRateLimit != 5 || cfg.JwksRefreshRateWindow != 120*time.Second {
		t.Fatalf("unexpected rate limit config: %+v", cfg)
	}
	if cfg.IdentityEnabled || cfg.IdentityConnectTimeout != time.Second || cfg.IdentityTimeout != 3*time.Second {
		t.Fatalf("unexpected identity config: %+v", cfg)
	}
}

func TestPackageRegisterIsIdempotent(t *testing.T) {
	t.Parallel()

	pkg := cfzt.New(configureDefaultAccounts)

	app1, err := laravel.New(laravel.Options{
		Config:   laraveltest.Config(),
		Env:      config.NewEnv(nil),
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("first laravel.New: %v", err)
	}
	defer app1.Close()

	app2, err := laravel.New(laravel.Options{
		Config:   laraveltest.Config(),
		Env:      config.NewEnv(nil),
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("second laravel.New: %v", err)
	}
	defer app2.Close()

	if len(pkg.Registry().Applications()) != 2 {
		t.Fatalf("expected 2 applications after repeated Register, got %d", len(pkg.Registry().Applications()))
	}
}
