package oauth2

import (
	"fmt"
	"strings"
	"time"
)

// Assertion URN types (RFC 7521 / IANA).
const (
	// ClientAssertionTypeJWTBearer is the client authentication assertion type (RFC 7523).
	ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// GrantTypeJWTBearer is the JWT bearer authorization grant (RFC 7523).
	GrantTypeJWTBearer GrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	// ClientAssertionTypeSAML2Bearer is the SAML 2.0 client authentication assertion type (RFC 7522).
	ClientAssertionTypeSAML2Bearer = "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"
	// GrantTypeSAML2Bearer is the SAML 2.0 bearer authorization grant (RFC 7522).
	GrantTypeSAML2Bearer GrantType = "urn:ietf:params:oauth:grant-type:saml2-bearer"

	ClientAuthPrivateKeyJWT   = "private_key_jwt"
	ClientAuthClientSecretJWT = "client_secret_jwt"
)

// AssertionPurpose distinguishes client authentication vs authorization grant use (RFC 7521).
type AssertionPurpose int

const (
	// AssertionForClientAuth validates an assertion used as client authentication.
	AssertionForClientAuth AssertionPurpose = iota
	// AssertionForGrant validates an assertion used as an authorization grant.
	AssertionForGrant
)

// AssertionClaims are the common assertion claims processed by this AS (RFC 7521 §3).
type AssertionClaims struct {
	Issuer    string
	Subject   string
	Audience  []string
	ExpiresAt time.Time
	NotBefore time.Time
	IssuedAt  time.Time
	ID        string
	// Extra holds profile-specific claims.
	Extra map[string]any
}

// AssertionValidateOptions configures RFC 7521 common claim checks.
type AssertionValidateOptions struct {
	// ExpectedAudiences lists acceptable audience values (issuer, token endpoint, etc.).
	// Used for authorization grants (RFC 7523 as updated by RFC 10070).
	ExpectedAudiences []string
	// RequireSoleAudience when non-empty requires aud to be exactly that single value
	// (RFC 10070 client authentication: AS issuer identifier only).
	RequireSoleAudience string
	// ExpectedIssuer when non-empty must match AssertionClaims.Issuer.
	ExpectedIssuer string
	// ExpectedSubject when non-empty must match AssertionClaims.Subject.
	ExpectedSubject string
	// RequireSubject requires a non-empty subject (typical for grants and client auth).
	RequireSubject bool
	// Now defaults to time.Now.
	Now time.Time
	// ClockSkew allows small clock differences (default 30s).
	ClockSkew time.Duration
	// InvalidCode is the OAuth error used on validation failure (default invalid_grant).
	InvalidCode ErrorCode
}

// ValidateAssertionClaims applies RFC 7521 section 3 common processing rules.
func ValidateAssertionClaims(c AssertionClaims, opts AssertionValidateOptions) error {
	code := opts.InvalidCode
	if code == "" {
		code = ErrInvalidGrant
	}
	fail := func(desc string) error { return NewError(code, desc) }

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	skew := opts.ClockSkew
	if skew == 0 {
		skew = 30 * time.Second
	}
	if c.Issuer == "" {
		return fail("assertion missing issuer")
	}
	if opts.ExpectedIssuer != "" && c.Issuer != opts.ExpectedIssuer {
		return fail("assertion issuer mismatch")
	}
	if opts.RequireSubject && c.Subject == "" {
		return fail("assertion missing subject")
	}
	if opts.ExpectedSubject != "" && c.Subject != opts.ExpectedSubject {
		return fail("assertion subject mismatch")
	}
	if c.ExpiresAt.IsZero() {
		return fail("assertion missing expiry")
	}
	if !now.Before(c.ExpiresAt.Add(skew)) {
		return fail("assertion expired")
	}
	if !c.NotBefore.IsZero() && now.Add(skew).Before(c.NotBefore) {
		return fail("assertion not yet valid")
	}
	if opts.RequireSoleAudience != "" {
		want := strings.TrimRight(opts.RequireSoleAudience, "/")
		if len(c.Audience) != 1 || strings.TrimRight(c.Audience[0], "/") != want {
			return fail("assertion audience must be the authorization server issuer identifier")
		}
	} else if len(opts.ExpectedAudiences) > 0 && !audienceMatches(c.Audience, opts.ExpectedAudiences) {
		return fail("assertion audience mismatch")
	}
	return nil
}

func audienceMatches(got, want []string) bool {
	if len(got) == 0 {
		return false
	}
	norm := func(s string) string { return strings.TrimRight(s, "/") }
	wantSet := make(map[string]struct{}, len(want))
	for _, w := range want {
		wantSet[norm(w)] = struct{}{}
	}
	for _, g := range got {
		if _, ok := wantSet[norm(g)]; ok {
			return true
		}
	}
	return false
}

// AssertionProfile verifies a profile-specific assertion (JWT bearer, SAML, etc.).
type AssertionProfile interface {
	// Type is the client_assertion_type or grant-type URN this profile handles.
	Type() string
	// Verify parses and cryptographically verifies the assertion, returning common claims.
	Verify(assertion string, purpose AssertionPurpose) (AssertionClaims, error)
}

// AssertionRegistry maps assertion type URNs to profiles (RFC 7521 extension point).
type AssertionRegistry struct {
	profiles map[string]AssertionProfile
}

// NewAssertionRegistry returns an empty registry.
func NewAssertionRegistry() *AssertionRegistry {
	return &AssertionRegistry{profiles: make(map[string]AssertionProfile)}
}

// Register adds or replaces a profile.
func (r *AssertionRegistry) Register(p AssertionProfile) error {
	if r == nil {
		return fmt.Errorf("oauth2: nil assertion registry")
	}
	if p == nil || p.Type() == "" {
		return fmt.Errorf("oauth2: assertion profile type is required")
	}
	r.profiles[p.Type()] = p
	return nil
}

// Lookup returns the profile for typeURN.
func (r *AssertionRegistry) Lookup(typeURN string) (AssertionProfile, bool) {
	if r == nil {
		return nil, false
	}
	p, ok := r.profiles[typeURN]
	return p, ok
}

// Types returns registered assertion type URNs.
func (r *AssertionRegistry) Types() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.profiles))
	for t := range r.profiles {
		out = append(out, t)
	}
	return out
}

// Verify looks up the profile and verifies the assertion, then applies common claim checks.
func (r *AssertionRegistry) Verify(typeURN, assertion string, purpose AssertionPurpose, opts AssertionValidateOptions) (AssertionClaims, error) {
	if assertion == "" {
		code := opts.InvalidCode
		if code == "" {
			code = ErrInvalidGrant
		}
		return AssertionClaims{}, NewError(code, "assertion is required")
	}
	if typeURN == "" {
		return AssertionClaims{}, NewError(ErrInvalidRequest, "assertion type is required")
	}
	p, ok := r.Lookup(typeURN)
	if !ok {
		return AssertionClaims{}, NewError(ErrInvalidRequest, "unsupported assertion type")
	}
	claims, err := p.Verify(assertion, purpose)
	if err != nil {
		return AssertionClaims{}, err
	}
	if err := ValidateAssertionClaims(claims, opts); err != nil {
		return AssertionClaims{}, err
	}
	return claims, nil
}

// AssertionAudiencesForAS builds the acceptable audience list for authorization grants
// (RFC 7523 as updated by RFC 10070: issuer identifier or token endpoint URL).
func AssertionAudiencesForAS(issuer, tokenEndpoint string) []string {
	var out []string
	if issuer != "" {
		out = append(out, strings.TrimRight(issuer, "/"))
	}
	if tokenEndpoint != "" {
		out = append(out, strings.TrimRight(tokenEndpoint, "/"))
	}
	return out
}

// ClientAuthenticationJWTType is the explicit typ for client authentication JWTs (RFC 10070).
const ClientAuthenticationJWTType = "client-authentication+jwt"

// IssuerAudience returns the sole client-authentication audience (RFC 10070): the AS issuer.
func IssuerAudience(issuer string) string {
	return strings.TrimRight(issuer, "/")
}

// UsesAssertionClientAuth reports whether the client authenticates with assertions.
func (c *Client) UsesAssertionClientAuth() bool {
	if c == nil {
		return false
	}
	switch c.TokenEndpointAuthMethod {
	case ClientAuthPrivateKeyJWT, ClientAuthClientSecretJWT:
		return true
	default:
		return false
	}
}
