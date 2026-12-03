// Package cloudflarezerotrust provides security-first Cloudflare Access (Zero Trust)
// authentication for Laravel for Go applications.
package cloudflarezerotrust

import (
	"context"
	"sync"

	laravel "go.laravel.com"
)

// Package installs Cloudflare Zero Trust authentication services into a Laravel
// application via [laravel.Options.Packages].
type Package struct {
	configure    []func(*Config)
	jwksOverride JwksProvider

	mu       sync.RWMutex
	registry *ConfigurationRegistry
	jwks     JwksProvider
	verifier *Verifier
	enricher *Enricher
}

// New creates a Cloudflare Zero Trust package. Each configure callback modifies
// the settings loaded from CLOUDFLARE_ZERO_TRUST_* environment variables before
// startup validation runs.
func New(configure ...func(*Config)) *Package {
	return &Package{
		configure: configure,
	}
}

// WithJwksProvider overrides the default [CachedJwksProvider] with a custom
// [JwksProvider], typically for tests.
func (p *Package) WithJwksProvider(provider JwksProvider) *Package {
	p.jwksOverride = provider

	return p
}

// Register loads environment defaults, applies configure callbacks, eagerly
// validates all accounts and applications, and registers package services on app.
// Register is idempotent and may be called more than once by Laravel.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := ConfigFromEnv(app.Env())
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	registry, err := NewConfigurationRegistry(cfg)
	if err != nil {
		return err
	}

	jwks := p.jwksOverride
	if jwks == nil {
		jwks = NewCachedJwksProvider(registry)
	}

	verifier := NewVerifier(jwks, registry)
	enricher := NewEnricher(registry)

	p.mu.Lock()
	p.registry = registry
	p.jwks = jwks
	p.verifier = verifier
	p.enricher = enricher
	p.mu.Unlock()

	app.Services(p)

	return nil
}

// From returns the [*Package] installed on ctx's Laravel application.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// Registry returns the validated [ConfigurationRegistry].
func (p *Package) Registry() *ConfigurationRegistry {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.registry
}

// Jwks returns the active [JwksProvider].
func (p *Package) Jwks() JwksProvider {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.jwks
}

// Verifier returns the active [Verifier].
func (p *Package) Verifier() *Verifier {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.verifier
}

// Enricher returns the active [Enricher].
func (p *Package) Enricher() *Enricher {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.enricher
}
