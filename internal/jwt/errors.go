package jwt

import "errors"

// Sentinel errors for JWT parse and claim validation failures.
var (
	ErrInvalidToken      = errors.New("jwt: invalid token")
	ErrMalformedToken    = errors.New("jwt: malformed token")
	ErrTokenExpired      = errors.New("jwt: token has expired")
	ErrTokenNotYetValid  = errors.New("jwt: token is not yet valid")
	ErrInvalidIssuer     = errors.New("jwt: invalid issuer")
	ErrInvalidSubject    = errors.New("jwt: invalid subject")
	ErrInvalidAudience   = errors.New("jwt: invalid audience")
	ErrMissingExpiration = errors.New("jwt: missing exp claim")
	ErrUnsecuredRejected = errors.New("jwt: unsecured token rejected")
)
