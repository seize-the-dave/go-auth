package oauth2

// GrantTypeTokenExchange is the RFC 8693 token exchange grant.
const GrantTypeTokenExchange GrantType = "urn:ietf:params:oauth:grant-type:token-exchange"

// Token type identifiers (RFC 8693 §3).
const (
	TokenTypeAccessToken  = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeJWT          = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeIDToken      = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeSAML2        = "urn:ietf:params:oauth:token-type:saml2"
)

// SupportedTokenExchangeSubjectTypes lists subject/actor token types this AS validates.
func SupportedTokenExchangeSubjectTypes() []string {
	return []string{TokenTypeAccessToken, TokenTypeRefreshToken, TokenTypeJWT}
}

// SupportedTokenExchangeRequestedTypes lists issued token types this AS can produce.
func SupportedTokenExchangeRequestedTypes() []string {
	return []string{TokenTypeAccessToken, TokenTypeJWT}
}

// NormalizeRequestedTokenType returns the effective requested type (default access_token).
func NormalizeRequestedTokenType(requested string) string {
	if requested == "" {
		return TokenTypeAccessToken
	}
	return requested
}
