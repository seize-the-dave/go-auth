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

// AccessTokenJWTSigner signs RFC 9068 JWT access tokens.
type AccessTokenJWTSigner interface {
	SignAccessToken(claims jwt.Claims) (compact string, err error)
}

// KeySetAccessTokenSigner signs access tokens with a jwa.KeySet (typ=at+jwt).
type KeySetAccessTokenSigner struct {
	Keys *jwa.KeySet
}

// SignAccessToken implements AccessTokenJWTSigner.
func (s KeySetAccessTokenSigner) SignAccessToken(claims jwt.Claims) (string, error) {
	if s.Keys == nil {
		return "", fmt.Errorf("oauth2: access token key set is nil")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oauth2: encode access token claims: %w", err)
	}
	return s.Keys.SignCompact(jws.Header{Type: jwt.HeaderTypeAccessToken}, payload)
}

// KeySetJWTVerifier verifies JWT access tokens using a jwa.KeySet.
type KeySetJWTVerifier struct {
	Keys     *jwa.KeySet
	Validate jwt.ValidateOptions
}

// Verify implements JWTVerifier.
func (v *KeySetJWTVerifier) Verify(token string) (*jwt.Token, error) {
	if v == nil || v.Keys == nil {
		return nil, jwt.ErrInvalidToken
	}
	tok, err := jwt.ParseAndVerify(token, v.Keys.VerifyOptions())
	if err != nil {
		return nil, err
	}
	opts := v.Validate
	opts.RejectUnsecured = true
	if err := tok.Validate(opts); err != nil {
		return nil, err
	}
	// RFC 9068 / RFC 8725: prefer at+jwt and never treat introspection JWTs as access tokens.
	if typ := tok.Header.Type; typ != "" && typ != jwt.HeaderTypeAccessToken && typ != jwt.HeaderTypeJWT {
		return nil, fmt.Errorf("%w: unexpected typ %q", jwt.ErrInvalidToken, typ)
	}
	return tok, nil
}

// BuildAccessTokenClaims constructs RFC 9068 JWT access token claims.
// resources (RFC 8707) become the audience when non-empty; otherwise client audiences or issuer.
// auth carries optional RFC 9470 authentication event claims (auth_time / acr).
func BuildAccessTokenClaims(issuer string, client *Client, scope Scope, subject string, resources []string, now time.Time, expires time.Time, jti string, auth AuthEvent) jwt.Claims {
	aud := append([]string(nil), resources...)
	if len(aud) == 0 {
		aud = append([]string(nil), client.AccessTokenAudiences...)
	}
	if len(aud) == 0 && issuer != "" {
		aud = []string{issuer}
	}
	sub := subject
	if sub == "" {
		sub = client.ID
	}
	private := map[string]any{
		"client_id": client.ID,
		"scope":     scope.String(),
	}
	if !auth.AuthTime.IsZero() {
		private["auth_time"] = auth.AuthTime.UTC().Unix()
	}
	if acr := strings.TrimSpace(auth.ACR); acr != "" {
		private["acr"] = acr
	}
	return jwt.Claims{
		Issuer:    issuer,
		Subject:   sub,
		Audience:  jwt.Audience(aud),
		ExpiresAt: jwt.NewNumericDate(expires),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        jti,
		Private:   private,
	}
}
