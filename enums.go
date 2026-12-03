package cloudflarezerotrust

import (
	"fmt"
	"strings"
)

// PrincipalKind identifies whether a verified Cloudflare Access JWT represents
// an SSO user or a service token.
type PrincipalKind string

const (
	// PrincipalKindUser represents a human SSO user authenticated through an identity provider.
	PrincipalKindUser PrincipalKind = "user"
	// PrincipalKindService represents a machine principal authenticated via a Cloudflare Access service token.
	PrincipalKindService PrincipalKind = "service"
)

// String returns the canonical string representation of the principal kind.
func (k PrincipalKind) String() string {
	return string(k)
}

// ParsePrincipalKind parses a string principal kind ("user" or "service").
func ParsePrincipalKind(value string) (PrincipalKind, error) {
	switch strings.TrimSpace(value) {
	case string(PrincipalKindUser):
		return PrincipalKindUser, nil
	case string(PrincipalKindService):
		return PrincipalKindService, nil
	default:
		return "", fmt.Errorf("unknown principal type [%s]", strings.TrimSpace(value))
	}
}
