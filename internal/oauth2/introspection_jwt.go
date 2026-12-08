package oauth2

import (
	"encoding/json"
	"fmt"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/jwt"
)

// MediaTypeTokenIntrospectionJWT is the RFC 9701 introspection JWT media type.
const MediaTypeTokenIntrospectionJWT = "application/token-introspection+jwt"

// IntrospectionJWTClaims are top-level claims for an RFC 9701 response JWT.
type IntrospectionJWTClaims struct {
	Issuer             string           `json:"iss"`
	Audience           string           `json:"aud"`
	IssuedAt           *jwt.NumericDate `json:"iat"`
	TokenIntrospection map[string]any   `json:"token_introspection"`
}

// MarshalJSON encodes introspection JWT claims.
func (c IntrospectionJWTClaims) MarshalJSON() ([]byte, error) {
	m := map[string]any{
		"iss":                 c.Issuer,
		"aud":                 c.Audience,
		"token_introspection": c.TokenIntrospection,
	}
	if c.IssuedAt != nil {
		m["iat"] = c.IssuedAt
	}
	return json.Marshal(m)
}

// BuildTokenIntrospectionObject maps an IntrospectionResult to the nested claim object.
// When inactive, only "active": false is included (RFC 9701).
func BuildTokenIntrospectionObject(r IntrospectionResult) map[string]any {
	if !r.Active {
		return map[string]any{"active": false}
	}
	out := map[string]any{"active": true}
	if r.Scope != "" {
		out["scope"] = r.Scope
	}
	if r.ClientID != "" {
		out["client_id"] = r.ClientID
	}
	if r.Username != "" {
		out["username"] = r.Username
	}
	if r.Sub != "" {
		out["sub"] = r.Sub
	}
	if len(r.Aud) == 1 {
		out["aud"] = r.Aud[0]
	} else if len(r.Aud) > 1 {
		out["aud"] = r.Aud
	}
	if r.TokenType != "" {
		out["token_type"] = r.TokenType
	}
	if r.Exp != 0 {
		out["exp"] = r.Exp
	}
	if r.Iat != 0 {
		out["iat"] = r.Iat
	}
	if r.AuthTime != 0 {
		out["auth_time"] = r.AuthTime
	}
	if r.ACR != "" {
		out["acr"] = r.ACR
	}
	if r.Confirmation != nil && !r.Confirmation.Empty() {
		out["cnf"] = r.Confirmation
	}
	if len(r.AuthorizationDetails) > 0 {
		out["authorization_details"] = r.AuthorizationDetails
	}
	if len(r.Act) > 0 {
		out["act"] = r.Act
	}
	return out
}

// SignTokenIntrospectionJWT signs an RFC 9701 introspection response.
func SignTokenIntrospectionJWT(keys *jwa.KeySet, issuer, audience string, now time.Time, result IntrospectionResult) (string, error) {
	if keys == nil {
		return "", fmt.Errorf("oauth2: signing keys required for JWT introspection response")
	}
	if issuer == "" || audience == "" {
		return "", fmt.Errorf("oauth2: issuer and audience are required for JWT introspection response")
	}
	claims := IntrospectionJWTClaims{
		Issuer:             issuer,
		Audience:           audience,
		IssuedAt:           jwt.NewNumericDate(now),
		TokenIntrospection: BuildTokenIntrospectionObject(result),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oauth2: encode introspection jwt: %w", err)
	}
	return keys.SignCompact(jws.Header{Type: jwt.HeaderTypeTokenIntrospection}, payload)
}
