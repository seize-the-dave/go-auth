package oauth2

import "strings"

// AuthorizationServerMetadata is RFC 8414 authorization server metadata.
type AuthorizationServerMetadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	JWKSURI                                    string   `json:"jwks_uri,omitempty"`
	RevocationEndpoint                         string   `json:"revocation_endpoint,omitempty"`
	IntrospectionEndpoint                      string   `json:"introspection_endpoint,omitempty"`
	DeviceAuthorizationEndpoint                string   `json:"device_authorization_endpoint,omitempty"`
	PushedAuthorizationRequestEndpoint         string   `json:"pushed_authorization_request_endpoint,omitempty"`
	RequestObjectSigningAlgValuesSupported     []string `json:"request_object_signing_alg_values_supported,omitempty"`
	AuthorizationDetailsTypesSupported         []string `json:"authorization_details_types_supported,omitempty"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported,omitempty"`
	ScopesSupported                            []string `json:"scopes_supported,omitempty"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
	IntrospectionSigningAlgValuesSupported     []string `json:"introspection_signing_alg_values_supported,omitempty"`
	DPoPSigningAlgValuesSupported              []string `json:"dpop_signing_alg_values_supported,omitempty"`
	TLSClientCertificateBoundAccessTokens      bool     `json:"tls_client_certificate_bound_access_tokens,omitempty"`
}

// BuildAuthorizationServerMetadata constructs metadata for the given issuer URL (no trailing slash).
func BuildAuthorizationServerMetadata(issuer string) AuthorizationServerMetadata {
	base := strings.TrimRight(issuer, "/")
	return AuthorizationServerMetadata{
		Issuer:                             base,
		AuthorizationEndpoint:              base + "/authorize",
		TokenEndpoint:                      base + "/token",
		JWKSURI:                            base + "/.well-known/jwks.json",
		RevocationEndpoint:                 base + "/revoke",
		IntrospectionEndpoint:              base + "/introspect",
		DeviceAuthorizationEndpoint:        base + "/device_authorization",
		PushedAuthorizationRequestEndpoint: base + "/par",
		ResponseTypesSupported: []string{
			string(ResponseTypeCode),
		},
		GrantTypesSupported: []string{
			string(GrantAuthorizationCode),
			string(GrantClientCredentials),
			string(GrantRefreshToken),
			string(GrantDeviceCode),
			string(GrantTypeJWTBearer),
			string(GrantTypeSAML2Bearer),
			string(GrantTypeTokenExchange),
		},
		TokenEndpointAuthMethodsSupported: []string{
			"client_secret_basic",
			"client_secret_post",
			"none",
			ClientAuthTLSClientAuth,
			ClientAuthSelfSignedTLSClientAuth,
			ClientAuthPrivateKeyJWT,
			ClientAuthClientSecretJWT,
		},
		CodeChallengeMethodsSupported: []string{
			CodeChallengeS256,
			CodeChallengePlain,
		},
		AuthorizationResponseIssParameterSupported: true,
		DPoPSigningAlgValuesSupported: []string{
			"RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512",
		},
		TLSClientCertificateBoundAccessTokens: true,
		RequestObjectSigningAlgValuesSupported: []string{
			"RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512",
		},
		// AS accepts any type unless restricted per-client; advertise common example types.
		AuthorizationDetailsTypesSupported: []string{
			"payment_initiation",
			"account_information",
			"openid_credential",
		},
	}
}
