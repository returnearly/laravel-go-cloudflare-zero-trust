package cloudflarezerotrust

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/config"
)

// Config holds package-wide settings and configured Cloudflare Zero Trust accounts.
type Config struct {
	// Enabled controls whether Cloudflare Access verification runs. Defaults to true.
	// Never bypasses automatically based on APP_ENV.
	Enabled bool
	// Header is the HTTP request header carrying the Access JWT.
	// Defaults to "Cf-Access-Jwt-Assertion". Incoming cookies are never read.
	Header string
	// Guard is the logical guard name. Defaults to "cloudflare".
	Guard string
	// ClockLeeway is the tolerated clock skew for exp/nbf checks. Defaults to 30s.
	ClockLeeway time.Duration
	// CacheStore names the Laravel cache store to use, or "" for the default store.
	CacheStore string
	// JwksCacheTTL is how long fetched JWKS keys stay cached. Defaults to 1h.
	JwksCacheTTL time.Duration
	// JwksConnectTimeout is the TCP connect timeout for JWKS fetches. Defaults to 2s.
	JwksConnectTimeout time.Duration
	// JwksTimeout is the total request timeout for JWKS fetches. Defaults to 5s.
	JwksTimeout time.Duration
	// JwksRefreshRateLimit is the maximum unknown-kid JWKS refreshes per window. Defaults to 10.
	JwksRefreshRateLimit int64
	// JwksRefreshRateWindow is the rate-limit window for unknown-kid refreshes. Defaults to 60s.
	JwksRefreshRateWindow time.Duration
	// IdentityEnabled controls whether on-demand identity enrichment is allowed globally. Defaults to true.
	IdentityEnabled bool
	// IdentityConnectTimeout is the TCP connect timeout for identity fetches. Defaults to 2s.
	IdentityConnectTimeout time.Duration
	// IdentityTimeout is the total request timeout for identity fetches. Defaults to 5s.
	IdentityTimeout time.Duration
	// Accounts maps logical account names to their Cloudflare Zero Trust team configuration.
	Accounts map[string]*AccountConfig
}

// DefaultConfig returns a [Config] populated with secure defaults.
func DefaultConfig() Config {
	return Config{
		Enabled:                true,
		Header:                 "Cf-Access-Jwt-Assertion",
		Guard:                  "cloudflare",
		ClockLeeway:            30 * time.Second,
		CacheStore:             "",
		JwksCacheTTL:           3600 * time.Second,
		JwksConnectTimeout:     2 * time.Second,
		JwksTimeout:            5 * time.Second,
		JwksRefreshRateLimit:   10,
		JwksRefreshRateWindow:  60 * time.Second,
		IdentityEnabled:        true,
		IdentityConnectTimeout: 2 * time.Second,
		IdentityTimeout:        5 * time.Second,
		Accounts:               map[string]*AccountConfig{},
	}
}

// ConfigFromEnv loads package defaults from CLOUDFLARE_ZERO_TRUST_* environment variables.
func ConfigFromEnv(env *config.Env) Config {
	cfg := DefaultConfig()
	if env == nil {
		return cfg
	}

	cfg.Enabled = env.Bool("CLOUDFLARE_ZERO_TRUST_ENABLED", cfg.Enabled)
	if header := strings.TrimSpace(env.String("CLOUDFLARE_ZERO_TRUST_HEADER", "")); header != "" {
		cfg.Header = header
	}
	if guard := strings.TrimSpace(env.String("CLOUDFLARE_ZERO_TRUST_GUARD", "")); guard != "" {
		cfg.Guard = guard
	}
	cfg.ClockLeeway = time.Duration(env.Int("CLOUDFLARE_ZERO_TRUST_CLOCK_LEEWAY", int(cfg.ClockLeeway/time.Second))) * time.Second
	cfg.CacheStore = strings.TrimSpace(env.String("CLOUDFLARE_ZERO_TRUST_CACHE_STORE", ""))
	cfg.JwksCacheTTL = time.Duration(env.Int("CLOUDFLARE_ZERO_TRUST_JWKS_CACHE_TTL", int(cfg.JwksCacheTTL/time.Second))) * time.Second
	cfg.JwksConnectTimeout = envDurationSeconds(env, "CLOUDFLARE_ZERO_TRUST_JWKS_CONNECT_TIMEOUT", cfg.JwksConnectTimeout)
	cfg.JwksTimeout = envDurationSeconds(env, "CLOUDFLARE_ZERO_TRUST_JWKS_TIMEOUT", cfg.JwksTimeout)
	cfg.JwksRefreshRateLimit = int64(env.Int("CLOUDFLARE_ZERO_TRUST_JWKS_REFRESH_RATE_LIMIT", int(cfg.JwksRefreshRateLimit)))
	cfg.JwksRefreshRateWindow = time.Duration(env.Int("CLOUDFLARE_ZERO_TRUST_JWKS_REFRESH_RATE_WINDOW", int(cfg.JwksRefreshRateWindow/time.Second))) * time.Second
	cfg.IdentityEnabled = env.Bool("CLOUDFLARE_ZERO_TRUST_IDENTITY_ENABLED", cfg.IdentityEnabled)
	cfg.IdentityConnectTimeout = envDurationSeconds(env, "CLOUDFLARE_ZERO_TRUST_IDENTITY_CONNECT_TIMEOUT", cfg.IdentityConnectTimeout)
	cfg.IdentityTimeout = envDurationSeconds(env, "CLOUDFLARE_ZERO_TRUST_IDENTITY_TIMEOUT", cfg.IdentityTimeout)

	return cfg
}

func envDurationSeconds(env *config.Env, name string, fallback time.Duration) time.Duration {
	seconds := env.Value(name, fallback.Seconds(), func(raw string) (float64, error) {
		val, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
			return 0, errors.New("isn't a valid number of seconds")
		}

		return val, nil
	})

	return time.Duration(seconds * float64(time.Second))
}

// Account returns the named [AccountConfig], creating it if it does not yet exist.
func (c *Config) Account(name string) *AccountConfig {
	if c.Accounts == nil {
		c.Accounts = map[string]*AccountConfig{}
	}
	if existing, ok := c.Accounts[name]; ok && existing != nil {
		return existing
	}
	account := NewAccountConfig(name)
	c.Accounts[name] = account

	return account
}

// Validate checks package-level settings and cross-account invariants.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Header) == "" {
		return invalidConfigurationError("header must be a non-empty string.", nil)
	}
	if c.ClockLeeway < 0 {
		return invalidConfigurationError("clock_leeway must not be negative.", nil)
	}
	if c.JwksCacheTTL < time.Second {
		return invalidConfigurationError("jwks.cache_ttl must be at least 1 second.", nil)
	}
	if c.JwksConnectTimeout <= 0 || c.JwksTimeout <= 0 {
		return invalidConfigurationError("JWKS timeouts must be greater than zero.", nil)
	}
	if c.JwksRefreshRateLimit < 1 || c.JwksRefreshRateWindow < time.Second {
		return invalidConfigurationError("JWKS refresh rate limit settings must be at least 1.", nil)
	}
	if c.IdentityConnectTimeout <= 0 || c.IdentityTimeout <= 0 {
		return invalidConfigurationError("Identity timeouts must be greater than zero.", nil)
	}

	return c.assertUniqueApplicationNames()
}

func (c *Config) assertUniqueApplicationNames() error {
	seen := map[string]string{}
	for _, accountName := range slices.Sorted(maps.Keys(c.Accounts)) {
		account := c.Accounts[accountName]
		if account == nil {
			continue
		}
		for _, appName := range slices.Sorted(maps.Keys(account.Applications)) {
			if existing, exists := seen[appName]; exists {
				return invalidConfigurationError(
					fmt.Sprintf("Application name [%s] is defined more than once. Application names must be unique across accounts.", appName),
					map[string]any{
						"application": appName,
						"accounts":    []string{existing, accountName},
					},
				)
			}
			seen[appName] = accountName
		}
	}

	return nil
}

// AccountConfig represents one Cloudflare Zero Trust team / issuer.
type AccountConfig struct {
	Name         string
	IssuerURL    string
	JWKSURL      string
	Applications map[string]*ApplicationConfig
}

// NewAccountConfig returns an empty [AccountConfig] for the given logical account name.
func NewAccountConfig(name string) *AccountConfig {
	return &AccountConfig{
		Name:         name,
		Applications: map[string]*ApplicationConfig{},
	}
}

// TeamDomain sets the Cloudflare Zero Trust team domain (HTTPS URL or bare hostname)
// and returns the account for chaining.
func (a *AccountConfig) TeamDomain(value string) *AccountConfig {
	a.IssuerURL = value

	return a
}

// Issuer is an alias for [AccountConfig.TeamDomain].
func (a *AccountConfig) Issuer(value string) *AccountConfig {
	return a.TeamDomain(value)
}

// WithJWKSURL overrides the default `{team_domain}/cdn-cgi/access/certs` JWKS URL.
func (a *AccountConfig) WithJWKSURL(value string) *AccountConfig {
	a.JWKSURL = value

	return a
}

// IssuerValue returns the normalized HTTPS issuer URL for this account.
func (a *AccountConfig) IssuerValue() string {
	return a.IssuerURL
}

// Application creates or retrieves the named [ApplicationConfig], applies any
// configure callbacks, and returns the account for chaining.
func (a *AccountConfig) Application(name string, configure ...func(*ApplicationConfig)) *AccountConfig {
	if a.Applications == nil {
		a.Applications = map[string]*ApplicationConfig{}
	}
	app, ok := a.Applications[name]
	if !ok || app == nil {
		app = NewApplicationConfig(a.Name, name)
		a.Applications[name] = app
	}
	for _, fn := range configure {
		if fn != nil {
			fn(app)
		}
	}

	return a
}

// Validate checks account configuration invariants.
func (a *AccountConfig) Validate() error {
	if strings.TrimSpace(a.Name) == "" {
		return invalidConfigurationError("Account name must not be empty.", nil)
	}
	if _, ok := normalizeTeamDomain(a.IssuerURL); !ok {
		return invalidConfigurationError(
			fmt.Sprintf("Account [%s] requires a valid HTTPS team_domain.", a.Name),
			map[string]any{"account": a.Name},
		)
	}
	if a.JWKSURL != "" && !isValidHTTPSURL(a.JWKSURL) {
		return invalidConfigurationError(
			fmt.Sprintf("Account [%s] has an invalid JWKS URL.", a.Name),
			map[string]any{"account": a.Name, "jwks_url": a.JWKSURL},
		)
	}
	if len(a.Applications) == 0 {
		return invalidConfigurationError(
			fmt.Sprintf("Account [%s] must define at least one application.", a.Name),
			map[string]any{"account": a.Name},
		)
	}
	for _, appName := range slices.Sorted(maps.Keys(a.Applications)) {
		app := a.Applications[appName]
		if app == nil {
			return invalidConfigurationError(
				fmt.Sprintf("Application [%s] configuration must not be nil.", appName),
				map[string]any{"account": a.Name, "application": appName},
			)
		}
		if err := app.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// ApplicationConfig represents one Cloudflare Access application and its allowed audiences/principals.
type ApplicationConfig struct {
	AccountName       string
	Name              string
	Audiences         []string
	AllowedPrincipals []PrincipalKind
	Enabled           bool
	IdentityEnabled   bool

	invalidPrincipals []string
}

// NewApplicationConfig returns an [ApplicationConfig] with secure defaults
// (Enabled=true, IdentityEnabled=true, AllowedPrincipals=[PrincipalKindUser]).
func NewApplicationConfig(accountName, name string) *ApplicationConfig {
	return &ApplicationConfig{
		AccountName:       accountName,
		Name:              name,
		AllowedPrincipals: []PrincipalKind{PrincipalKindUser},
		Enabled:           true,
		IdentityEnabled:   true,
	}
}

// Audience sets the accepted Cloudflare Access AUD tags for this application.
func (app *ApplicationConfig) Audience(audiences ...string) *ApplicationConfig {
	cleaned := make([]string, 0, len(audiences))
	for _, aud := range audiences {
		if trimmed := strings.TrimSpace(aud); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	app.Audiences = cleaned

	return app
}

// Principals sets the allowed principal kinds for this application (deduplicated).
// Service tokens are opt-in: include [PrincipalKindService] explicitly when needed.
func (app *ApplicationConfig) Principals(kinds ...PrincipalKind) *ApplicationConfig {
	deduped := make([]PrincipalKind, 0, len(kinds))
	for _, kind := range kinds {
		if !slices.Contains(deduped, kind) {
			deduped = append(deduped, kind)
		}
	}
	app.AllowedPrincipals = deduped
	app.invalidPrincipals = nil

	return app
}

// PrincipalsFromStrings sets the allowed principal kinds from string names ("user", "service").
// Unknown principal names are captured and rejected during validation.
func (app *ApplicationConfig) PrincipalsFromStrings(names ...string) *ApplicationConfig {
	deduped := make([]PrincipalKind, 0, len(names))
	var invalid []string
	for _, raw := range names {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		kind, err := ParsePrincipalKind(trimmed)
		if err != nil {
			invalid = append(invalid, trimmed)
			continue
		}
		if !slices.Contains(deduped, kind) {
			deduped = append(deduped, kind)
		}
	}
	app.AllowedPrincipals = deduped
	app.invalidPrincipals = invalid

	return app
}

// SetEnabled enables or disables Cloudflare Access verification for this application.
func (app *ApplicationConfig) SetEnabled(enabled bool) *ApplicationConfig {
	app.Enabled = enabled

	return app
}

// SetIdentityEnabled enables or disables on-demand identity enrichment for this application.
func (app *ApplicationConfig) SetIdentityEnabled(enabled bool) *ApplicationConfig {
	app.IdentityEnabled = enabled

	return app
}

// AllowsPrincipal reports whether the given principal kind is accepted by this application.
func (app *ApplicationConfig) AllowsPrincipal(kind PrincipalKind) bool {
	return slices.Contains(app.AllowedPrincipals, kind)
}

// Validate checks application configuration invariants.
func (app *ApplicationConfig) Validate() error {
	if strings.TrimSpace(app.Name) == "" {
		return invalidConfigurationError(
			"Application name must not be empty.",
			map[string]any{"account": app.AccountName},
		)
	}
	if len(app.invalidPrincipals) > 0 {
		return invalidConfigurationError(
			fmt.Sprintf("Application [%s] has an unknown principal type [%s].", app.Name, app.invalidPrincipals[0]),
			map[string]any{
				"account":     app.AccountName,
				"application": app.Name,
				"principal":   app.invalidPrincipals[0],
			},
		)
	}
	for _, kind := range app.AllowedPrincipals {
		if _, err := ParsePrincipalKind(string(kind)); err != nil {
			return invalidConfigurationError(
				fmt.Sprintf("Application [%s] has an unknown principal type [%s].", app.Name, kind),
				map[string]any{
					"account":     app.AccountName,
					"application": app.Name,
					"principal":   string(kind),
				},
			)
		}
	}
	if len(app.Audiences) == 0 {
		return invalidConfigurationError(
			fmt.Sprintf("Application [%s] must define at least one audience tag.", app.Name),
			map[string]any{
				"account":     app.AccountName,
				"application": app.Name,
			},
		)
	}
	if len(app.AllowedPrincipals) == 0 {
		return invalidConfigurationError(
			fmt.Sprintf("Application [%s] must accept at least one principal type.", app.Name),
			map[string]any{
				"account":     app.AccountName,
				"application": app.Name,
			},
		)
	}

	return nil
}

// ConfigurationRegistry is an eagerly validated, immutable runtime view of package configuration.
type ConfigurationRegistry struct {
	config                Config
	applicationsByName    map[string]*ApplicationConfig
	accountsByApplication map[string]*AccountConfig
}

// NewConfigurationRegistry normalizes and validates cfg, returning a ready-to-use registry.
func NewConfigurationRegistry(cfg Config) (*ConfigurationRegistry, error) {
	cloned := cloneConfig(cfg)

	for _, accountName := range slices.Sorted(maps.Keys(cloned.Accounts)) {
		account := cloned.Accounts[accountName]
		if account == nil {
			return nil, invalidConfigurationError(
				fmt.Sprintf("Account [%s] configuration must not be nil.", accountName),
				map[string]any{"account": accountName},
			)
		}
		if account.Name == "" {
			account.Name = accountName
		}

		normalized, ok := normalizeTeamDomain(account.IssuerURL)
		if !ok {
			return nil, invalidConfigurationError(
				fmt.Sprintf("Account [%s] requires a valid HTTPS team_domain.", account.Name),
				map[string]any{"account": account.Name},
			)
		}
		account.IssuerURL = normalized

		if strings.TrimSpace(account.JWKSURL) == "" {
			account.JWKSURL = normalized + "/cdn-cgi/access/certs"
		} else {
			account.JWKSURL = strings.TrimRight(strings.TrimSpace(account.JWKSURL), "/")
		}

		for appName, app := range account.Applications {
			if app != nil {
				if app.Name == "" {
					app.Name = appName
				}
				app.AccountName = account.Name
			}
		}

		if err := account.Validate(); err != nil {
			return nil, err
		}
	}

	if err := cloned.Validate(); err != nil {
		return nil, err
	}

	appsByName := make(map[string]*ApplicationConfig)
	accountsByApp := make(map[string]*AccountConfig)

	for _, account := range cloned.Accounts {
		for appName, app := range account.Applications {
			appsByName[appName] = app
			accountsByApp[appName] = account
		}
	}

	return &ConfigurationRegistry{
		config:                cloned,
		applicationsByName:    appsByName,
		accountsByApplication: accountsByApp,
	}, nil
}

// Config returns a copy of the validated configuration.
func (r *ConfigurationRegistry) Config() Config {
	return cloneConfig(r.config)
}

// Enabled reports whether the package is enabled globally.
func (r *ConfigurationRegistry) Enabled() bool {
	return r.config.Enabled
}

// Header returns the configured assertion header name.
func (r *ConfigurationRegistry) Header() string {
	return r.config.Header
}

// Application looks up a configured application by name.
func (r *ConfigurationRegistry) Application(name string) (*ApplicationConfig, error) {
	app, ok := r.applicationsByName[name]
	if !ok {
		return nil, invalidConfigurationError(
			fmt.Sprintf("Unknown Cloudflare Access application [%s].", name),
			map[string]any{"application": name},
		)
	}

	return app, nil
}

// AccountForApplication looks up the account owning the named application.
func (r *ConfigurationRegistry) AccountForApplication(applicationName string) (*AccountConfig, error) {
	account, ok := r.accountsByApplication[applicationName]
	if !ok {
		return nil, invalidConfigurationError(
			fmt.Sprintf("Unknown Cloudflare Access application [%s].", applicationName),
			map[string]any{"application": applicationName},
		)
	}

	return account, nil
}

// Account looks up a configured account by name.
func (r *ConfigurationRegistry) Account(name string) (*AccountConfig, error) {
	account, ok := r.config.Accounts[name]
	if !ok {
		return nil, invalidConfigurationError(
			fmt.Sprintf("Unknown Cloudflare Access account [%s].", name),
			map[string]any{"account": name},
		)
	}

	return account, nil
}

// Applications returns a map of all configured applications keyed by name.
func (r *ConfigurationRegistry) Applications() map[string]*ApplicationConfig {
	return maps.Clone(r.applicationsByName)
}

func cloneConfig(cfg Config) Config {
	copied := cfg
	copied.Accounts = make(map[string]*AccountConfig, len(cfg.Accounts))
	for accountName, account := range cfg.Accounts {
		if account == nil {
			copied.Accounts[accountName] = nil
			continue
		}
		accCopy := *account
		accCopy.Applications = make(map[string]*ApplicationConfig, len(account.Applications))
		for appName, app := range account.Applications {
			if app == nil {
				accCopy.Applications[appName] = nil
				continue
			}
			appCopy := *app
			appCopy.Audiences = slices.Clone(app.Audiences)
			appCopy.AllowedPrincipals = slices.Clone(app.AllowedPrincipals)
			appCopy.invalidPrincipals = slices.Clone(app.invalidPrincipals)
			accCopy.Applications[appName] = &appCopy
		}
		copied.Accounts[accountName] = &accCopy
	}

	return copied
}

func normalizeTeamDomain(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", false
	}

	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "http://") {
		return "", false
	}
	if strings.Contains(trimmed, "://") && !strings.HasPrefix(lower, "https://") {
		return "", false
	}

	domain := trimmed
	if !strings.HasPrefix(lower, "https://") {
		domain = "https://" + strings.TrimRight(trimmed, "/")
	} else {
		domain = strings.TrimRight(trimmed, "/")
	}

	parsed, err := url.Parse(domain)
	if err != nil {
		return "", false
	}
	if parsed.Scheme != "https" || parsed.Host == "" || parsed.Hostname() == "" {
		return "", false
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", false
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return "", false
	}
	if strings.ContainsAny(parsed.Host, " \t\r\n") {
		return "", false
	}

	return "https://" + strings.ToLower(parsed.Hostname()), true
}

func isValidHTTPSURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(trimmed), "https://") {
		return false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return false
	}

	return parsed.Scheme == "https" && parsed.Host != "" && parsed.Hostname() != ""
}
