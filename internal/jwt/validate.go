package jwt

import (
	"fmt"
	"time"
)

// ValidateOptions configures registered-claim checks (RFC 7519 section 4.1).
type ValidateOptions struct {
	// ExpectedIssuer, when non-empty, must equal the "iss" claim.
	ExpectedIssuer string
	// ExpectedSubject, when non-empty, must equal the "sub" claim.
	ExpectedSubject string
	// ExpectedAudience, when non-empty, must be present in the "aud" claim.
	ExpectedAudience string
	// RequireExpiration requires the "exp" claim to be present.
	RequireExpiration bool
	// RejectUnsecured rejects tokens with alg=none when validating a Token.
	RejectUnsecured bool
	// Leeway is clock skew allowed when evaluating exp, nbf, and iat.
	Leeway time.Duration
	// Now overrides the wall clock; nil uses time.Now.
	Now func() time.Time
}

// Validate checks registered claim rules on the claims set.
func (c Claims) Validate(opts ValidateOptions) error {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	t := now().UTC()
	leeway := opts.Leeway

	if opts.ExpectedIssuer != "" {
		if c.Issuer == "" || c.Issuer != opts.ExpectedIssuer {
			return fmt.Errorf("%w: got %q want %q", ErrInvalidIssuer, c.Issuer, opts.ExpectedIssuer)
		}
	}
	if opts.ExpectedSubject != "" {
		if c.Subject == "" || c.Subject != opts.ExpectedSubject {
			return fmt.Errorf("%w: got %q want %q", ErrInvalidSubject, c.Subject, opts.ExpectedSubject)
		}
	}
	if opts.ExpectedAudience != "" {
		if !c.Audience.Contains(opts.ExpectedAudience) {
			return fmt.Errorf("%w: missing %q", ErrInvalidAudience, opts.ExpectedAudience)
		}
	}
	if opts.RequireExpiration && (c.ExpiresAt == nil || c.ExpiresAt.IsZero()) {
		return ErrMissingExpiration
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.IsZero() {
		// RFC 7519 §4.1.4: current time MUST be before exp.
		if !t.Before(c.ExpiresAt.Time.Add(leeway)) {
			return fmt.Errorf("%w", ErrTokenExpired)
		}
	}
	if c.NotBefore != nil && !c.NotBefore.IsZero() {
		// RFC 7519 §4.1.5: current time MUST be on or after nbf.
		if t.Add(leeway).Before(c.NotBefore.Time) {
			return fmt.Errorf("%w", ErrTokenNotYetValid)
		}
	}
	if c.IssuedAt != nil && !c.IssuedAt.IsZero() {
		// Reject clearly future iat values beyond clock skew.
		if t.Add(leeway).Before(c.IssuedAt.Time) {
			return fmt.Errorf("%w: iat in the future", ErrTokenNotYetValid)
		}
	}
	return nil
}

// Validate runs claim validation and optional unsecured-token rejection on a parsed Token.
func (t *Token) Validate(opts ValidateOptions) error {
	if t == nil {
		return ErrInvalidToken
	}
	if opts.RejectUnsecured && t.Header.Algorithm == AlgorithmNone {
		return ErrUnsecuredRejected
	}
	return t.Claims.Validate(opts)
}
