package cloudflarezerotrust

import (
	"context"
	"slices"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/httpclient"
)

// AccessIdentity represents the full Cloudflare Access identity payload returned
// by `{team_domain}/cdn-cgi/access/get-identity`.
type AccessIdentity struct {
	Email              string         `json:"email"`
	UserUUID           string         `json:"user_uuid,omitempty"`
	Geo                string         `json:"geo,omitempty"`
	IP                 string         `json:"ip,omitempty"`
	IdP                map[string]any `json:"idp"`
	DevicePosture      map[string]any `json:"device_posture"`
	Groups             []string       `json:"groups"`
	ServiceTokenStatus bool           `json:"service_token_status"`
	ServiceTokenID     string         `json:"service_token_id,omitempty"`
	Raw                map[string]any `json:"raw"`
}

// AccessIdentityFromPayload builds an [AccessIdentity] from a decoded JSON payload.
func AccessIdentityFromPayload(payload map[string]any) *AccessIdentity {
	if payload == nil {
		payload = map[string]any{}
	}

	idp, _ := payload["idp"].(map[string]any)
	if idp == nil {
		idp = map[string]any{}
	}

	var groups []string
	if rawGroups, ok := idp["groups"].([]any); ok {
		for _, item := range rawGroups {
			if group, ok := item.(string); ok && group != "" {
				groups = append(groups, group)
			}
		}
	}

	devicePosture, _ := payload["devicePosture"].(map[string]any)
	if devicePosture == nil {
		devicePosture = map[string]any{}
	}

	email, _ := payload["email"].(string)
	userUUID, _ := payload["user_uuid"].(string)
	geo, _ := payload["geo"].(string)
	ip, _ := payload["ip"].(string)
	serviceTokenStatus, _ := payload["service_token_status"].(bool)
	serviceTokenID, _ := payload["service_token_id"].(string)

	return &AccessIdentity{
		Email:              email,
		UserUUID:           userUUID,
		Geo:                geo,
		IP:                 ip,
		IdP:                idp,
		DevicePosture:      devicePosture,
		Groups:             groups,
		ServiceTokenStatus: serviceTokenStatus,
		ServiceTokenID:     serviceTokenID,
		Raw:                payload,
	}
}

// HasGroup reports whether the identity belongs to the named IdP group.
func (i *AccessIdentity) HasGroup(group string) bool {
	if i == nil {
		return false
	}

	return slices.Contains(i.Groups, group)
}

// Enricher fetches and caches full Cloudflare Access user identities on demand.
type Enricher struct {
	registry *ConfigurationRegistry
}

// NewEnricher creates an [Enricher] using registry.
func NewEnricher(registry *ConfigurationRegistry) *Enricher {
	return &Enricher{registry: registry}
}

// Enrich fetches the Cloudflare Access identity for a verified user principal,
// caching the payload until the JWT expires.
func (e *Enricher) Enrich(
	ctx context.Context,
	principal *UserPrincipal,
	token *VerifiedAccessToken,
) (*AccessIdentity, error) {
	if principal == nil || token == nil {
		return nil, identityUnavailableError(
			"Identity enrichment requires a verified user principal and token.",
			nil,
			nil,
		)
	}

	application, err := e.registry.Application(principal.ApplicationName)
	if err != nil {
		return nil, err
	}
	account, err := e.registry.AccountForApplication(principal.ApplicationName)
	if err != nil {
		return nil, err
	}

	cfg := e.registry.config
	if !cfg.IdentityEnabled || !application.IdentityEnabled {
		return nil, identityUnavailableError(
			"Identity enrichment is disabled for this application.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
			nil,
		)
	}

	nonce := token.IdentityNonce()
	if nonce == "" {
		nonce = principal.IdentityNonce
	}
	if nonce == "" {
		nonce = sha1Hex(token.Token)
	}

	cacheKey := "cloudflare-zero-trust:identity:" + sha1Hex(account.IssuerValue()+"|"+nonce)
	ttlSeconds := max(token.ExpiresAt-date.Now(ctx).Unix(), 1)
	ttl := time.Duration(ttlSeconds) * time.Second

	store, err := resolveCacheStore(ctx, cfg.CacheStore)
	if err != nil {
		return nil, identityUnavailableError(
			"Configured identity cache store is unavailable.",
			map[string]any{"store": cfg.CacheStore},
			err,
		)
	}

	if cached, ok, cacheErr := storeGet[map[string]any](ctx, store, cacheKey); cacheErr != nil {
		return nil, identityUnavailableError(
			"Failed to read cached Cloudflare Access identity.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
			cacheErr,
		)
	} else if ok && cached != nil {
		return AccessIdentityFromPayload(cached), nil
	}

	res, err := httpclient.
		ConnectTimeout(cfg.IdentityConnectTimeout).
		Timeout(cfg.IdentityTimeout).
		AcceptJSON().
		Header("Cookie", "CF_Authorization="+token.Token).
		Get(ctx, account.IssuerValue()+"/cdn-cgi/access/get-identity")
	if err != nil {
		return nil, identityUnavailableError(
			"Failed to fetch Cloudflare Access identity.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
			err,
		)
	}

	if !res.Successful() {
		return nil, identityUnavailableError(
			"Cloudflare Access identity endpoint returned an error.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
				"status":      res.Status,
			},
			nil,
		)
	}

	payload, err := res.JSON[map[string]any]()
	if err != nil || payload == nil {
		return nil, identityUnavailableError(
			"Cloudflare Access identity endpoint returned a malformed response.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
			err,
		)
	}

	if err := store.put(ctx, cacheKey, payload, ttl); err != nil {
		return nil, identityUnavailableError(
			"Failed to cache Cloudflare Access identity.",
			map[string]any{
				"account":     account.Name,
				"application": application.Name,
			},
			err,
		)
	}

	_ = event.Dispatch(ctx, IdentityEnriched{
		Account:     account.Name,
		Application: application.Name,
		Subject:     principal.Subject,
	})

	return AccessIdentityFromPayload(payload), nil
}
