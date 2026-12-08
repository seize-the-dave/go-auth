package oauth2

import "go-auth/internal/jwt"

// JWTVerifier verifies compact JWT access tokens (RFC 7515) for introspection
// and resource-server style checks. Implementations typically wrap jwt.ParseAndVerify.
type JWTVerifier interface {
	Verify(token string) (*jwt.Token, error)
}
