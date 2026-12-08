package oauth2

import (
	"strconv"
	"strings"
	"time"
)

// Common authentication context class reference values advertised by this AS (OIDC / RFC 9470).
const (
	ACRBronze = "urn:mace:incommon:iap:bronze"
	ACRSilver = "urn:mace:incommon:iap:silver"
	ACRGold   = "urn:mace:incommon:iap:gold"
)

// ErrUnmetAuthenticationRequirements is returned when acr_values / max_age cannot be satisfied
// (OpenID Connect Core / RFC 9470 §5).
const ErrUnmetAuthenticationRequirements ErrorCode = "unmet_authentication_requirements"

// AuthEvent captures the authentication context associated with an access token (RFC 9470 §6).
type AuthEvent struct {
	AuthTime time.Time
	ACR      string
}

// SupportedACRValues lists ACR values this authorization server documents and can honor.
func SupportedACRValues() []string {
	return []string{ACRBronze, ACRSilver, ACRGold}
}

// ParseACRValues splits a space-delimited acr_values parameter into preference order.
func ParseACRValues(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Fields(raw)
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// ACRSatisfies reports whether actual is one of the requested ACR values (OIDC preference list).
// Empty requested always succeeds. Empty actual fails when requested is non-empty.
func ACRSatisfies(actual string, requested []string) bool {
	if len(requested) == 0 {
		return true
	}
	actual = strings.TrimSpace(actual)
	if actual == "" {
		return false
	}
	for _, want := range requested {
		if actual == want {
			return true
		}
	}
	return false
}

// SelectACR picks the authentication context class for a successful authentication.
// When requested values are present, actual must already satisfy them (caller enforces).
// When actual is empty and nothing was requested, returns empty.
func SelectACR(actual string, requested []string) string {
	actual = strings.TrimSpace(actual)
	if actual != "" {
		return actual
	}
	if len(requested) > 0 {
		return requested[0]
	}
	return ""
}

// ParseMaxAge parses the OIDC / RFC 9470 max_age parameter (non-negative integer seconds).
// Returns (0, false, nil) when raw is empty.
func ParseMaxAge(raw string) (maxAge int, set bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false, NewError(ErrInvalidRequest, "max_age must be a non-negative integer")
	}
	return n, true, nil
}

// AuthAgeOK reports whether authTime is recent enough for maxAge seconds.
// When maxAgeSet is false, always succeeds. Zero authTime fails when max age is required.
func AuthAgeOK(authTime, now time.Time, maxAge int, maxAgeSet bool) bool {
	if !maxAgeSet {
		return true
	}
	if authTime.IsZero() {
		return false
	}
	age := now.Sub(authTime)
	return age >= 0 && age <= time.Duration(maxAge)*time.Second
}
