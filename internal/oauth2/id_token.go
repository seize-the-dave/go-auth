package oauth2

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/jwt"
)

// ScopeOpenID is the OpenID Connect scope that requests an ID Token.
const ScopeOpenID = "openid"

// IDTokenSigner signs OpenID Connect ID Tokens.
type IDTokenSigner interface {
	SignIDToken(claims jwt.Claims) (compact string, err error)
}

// KeySetIDTokenSigner signs ID Tokens with typ=JWT.
type KeySetIDTokenSigner struct {
	Keys *jwa.KeySet
}

// SignIDToken implements IDTokenSigner.
func (s KeySetIDTokenSigner) SignIDToken(claims jwt.Claims) (string, error) {
	if s.Keys == nil {
		return "", fmt.Errorf("oauth2: id token key set is nil")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oauth2: encode id token claims: %w", err)
	}
	return s.Keys.SignCompact(jws.Header{Type: jwt.HeaderTypeJWT}, payload)
}

// BuildIDTokenClaims constructs OpenID Connect Core ID Token claims.
// amr values are normalized before inclusion (RFC 8176 / OIDC Core).
// acr is included when non-empty (OIDC / RFC 9470).
func BuildIDTokenClaims(issuer, clientID, subject, nonce string, authTime, now, expires time.Time, amr []string, acr string) jwt.Claims {
	claims := jwt.Claims{
		Issuer:    issuer,
		Subject:   subject,
		Audience:  jwt.Audience{clientID},
		ExpiresAt: jwt.NewNumericDate(expires),
		IssuedAt:  jwt.NewNumericDate(now),
		Private:   map[string]any{},
	}
	if !authTime.IsZero() {
		claims.Private["auth_time"] = authTime.UTC().Unix()
	}
	if nonce != "" {
		claims.Private["nonce"] = nonce
	}
	if normalized := NormalizeAMR(amr); len(normalized) > 0 {
		claims.Private["amr"] = normalized
	}
	if acr = strings.TrimSpace(acr); acr != "" {
		claims.Private["acr"] = acr
	}
	return claims
}
