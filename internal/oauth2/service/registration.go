package service

import (
	"context"
	"net/url"
	"strings"

	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// RegistrationService handles RFC 7591 dynamic client registration.
type RegistrationService struct {
	Clients    oauth2.ClientStore
	Clock      oauth2.Clock
	Issuer     string
	Policy     oauth2.RegistrationPolicy
	Instrument *telemetry.Instrumentation
}

// Register validates client metadata, issues credentials, and persists the client.
func (s *RegistrationService) Register(ctx context.Context, req oauth2.RegistrationRequest, bearerToken string) (*oauth2.RegistrationResponse, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "RegistrationService.Register")
	defer span.End()

	if !s.Policy.AllowsBearer(bearerToken) {
		err := oauth2.NewError(oauth2.ErrInvalidToken, "initial access token required")
		recordSpanError(span, err)
		return nil, err
	}

	if strings.TrimSpace(req.SoftwareStatement) != "" {
		err := oauth2.NewError(oauth2.ErrInvalidSoftwareStatement, "software_statement is not supported")
		recordSpanError(span, err)
		return nil, err
	}

	client, plainSecret, err := buildRegisteredClient(req)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	regToken, err := oauth2.SecureRandomString(128)
	if err != nil {
		err = oauth2.NewError(oauth2.ErrServerError, "failed to issue registration access token")
		recordSpanError(span, err)
		return nil, err
	}
	client.RegistrationAccessTokenHash = oauth2.HashToken(regToken)

	if err := s.Clients.SaveClient(ctx, client); err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	issuedAt := s.Clock.Now().Unix()
	resp := &oauth2.RegistrationResponse{
		ClientID:                client.ID,
		ClientSecret:            plainSecret,
		ClientIDIssuedAt:        issuedAt,
		ClientSecretExpiresAt:   0, // does not expire
		RegistrationAccessToken: regToken,
		RegistrationClientURI:   registrationClientURI(s.Issuer, client.ID),
		RedirectURIs:            append([]string(nil), client.RedirectURIs...),
		TokenEndpointAuthMethod: effectiveAuthMethod(client),
		GrantTypes:              grantTypesToStrings(client.GrantTypes),
		ResponseTypes:           []string{string(oauth2.ResponseTypeCode)},
		ClientName:              strings.TrimSpace(req.ClientName),
		ClientURI:               strings.TrimSpace(req.ClientURI),
		LogoURI:                 strings.TrimSpace(req.LogoURI),
		Scope:                   client.Scopes.String(),
		Contacts:                append([]string(nil), req.Contacts...),
		TosURI:                  strings.TrimSpace(req.TosURI),
		PolicyURI:               strings.TrimSpace(req.PolicyURI),
		JWKSURI:                 strings.TrimSpace(req.JWKSURI),
		SoftwareID:              strings.TrimSpace(req.SoftwareID),
		SoftwareVersion:         strings.TrimSpace(req.SoftwareVersion),
	}
	if client.ApplicationType != "" {
		resp.ApplicationType = string(client.ApplicationType)
	}

	span.SetAttributes(attribute.String("oauth.client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

func buildRegisteredClient(req oauth2.RegistrationRequest) (*oauth2.Client, string, error) {
	appType, err := parseRegistrationApplicationType(req.ApplicationType)
	if err != nil {
		return nil, "", err
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "client_secret_basic"
	}

	ctype, err := clientTypeForAuthMethod(authMethod)
	if err != nil {
		return nil, "", err
	}
	if appType == oauth2.ApplicationTypeNative && ctype != oauth2.ClientPublic {
		return nil, "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "application_type native requires token_endpoint_auth_method none")
	}

	grants, err := parseRegistrationGrantTypes(req.GrantTypes)
	if err != nil {
		return nil, "", err
	}
	if err := validateRegistrationResponseTypes(req.ResponseTypes, grants); err != nil {
		return nil, "", err
	}

	redirects := append([]string(nil), req.RedirectURIs...)
	if grantsHas(grants, oauth2.GrantAuthorizationCode) && len(redirects) == 0 {
		return nil, "", oauth2.NewError(oauth2.ErrInvalidRedirectURI, "redirect_uris required for authorization_code grant")
	}
	for _, uri := range redirects {
		if err := oauth2.ValidateRegisteredRedirectURI(uri, appType); err != nil {
			return nil, "", oauth2.NewError(oauth2.ErrInvalidRedirectURI, err.Error())
		}
	}

	scope := oauth2.ParseScope(req.Scope)
	if len(scope) == 0 {
		return nil, "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "scope is required")
	}

	clientID, err := oauth2.SecureRandomString(128)
	if err != nil {
		return nil, "", oauth2.NewError(oauth2.ErrServerError, "failed to issue client_id")
	}

	var secret string
	var secretHash []byte
	if ctype == oauth2.ClientConfidential {
		secret, err = oauth2.SecureRandomString(128)
		if err != nil {
			return nil, "", oauth2.NewError(oauth2.ErrServerError, "failed to issue client_secret")
		}
		secretHash = oauth2.HashToken(secret)
	}

	return &oauth2.Client{
		ID:                      clientID,
		SecretHash:              secretHash,
		Type:                    ctype,
		ApplicationType:         appType,
		RedirectURIs:            redirects,
		GrantTypes:              grants,
		Scopes:                  scope,
		TokenEndpointAuthMethod: authMethod,
	}, secret, nil
}

func parseRegistrationApplicationType(s string) (oauth2.ApplicationType, error) {
	switch oauth2.ApplicationType(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case oauth2.ApplicationTypeNative:
		return oauth2.ApplicationTypeNative, nil
	case oauth2.ApplicationTypeWeb:
		return oauth2.ApplicationTypeWeb, nil
	default:
		return "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "invalid application_type")
	}
}

func clientTypeForAuthMethod(method string) (oauth2.ClientType, error) {
	switch method {
	case "none":
		return oauth2.ClientPublic, nil
	case "client_secret_basic", "client_secret_post":
		return oauth2.ClientConfidential, nil
	case oauth2.ClientAuthPrivateKeyJWT, oauth2.ClientAuthClientSecretJWT,
		oauth2.ClientAuthTLSClientAuth, oauth2.ClientAuthSelfSignedTLSClientAuth:
		return "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "token_endpoint_auth_method requires static client configuration")
	default:
		return "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "unsupported token_endpoint_auth_method")
	}
}

func parseRegistrationGrantTypes(in []string) ([]oauth2.GrantType, error) {
	if len(in) == 0 {
		return []oauth2.GrantType{oauth2.GrantAuthorizationCode}, nil
	}
	out := make([]oauth2.GrantType, 0, len(in))
	seen := make(map[oauth2.GrantType]struct{}, len(in))
	for _, raw := range in {
		gt := oauth2.GrantType(strings.TrimSpace(raw))
		switch gt {
		case oauth2.GrantAuthorizationCode, oauth2.GrantClientCredentials, oauth2.GrantRefreshToken,
			oauth2.GrantDeviceCode, oauth2.GrantTypeJWTBearer, oauth2.GrantTypeSAML2Bearer, oauth2.GrantTypeTokenExchange:
			if _, ok := seen[gt]; ok {
				continue
			}
			seen[gt] = struct{}{}
			out = append(out, gt)
		default:
			return nil, oauth2.NewError(oauth2.ErrInvalidClientMetadata, "unsupported grant_type")
		}
	}
	return out, nil
}

func validateRegistrationResponseTypes(in []string, grants []oauth2.GrantType) error {
	if len(in) == 0 {
		if grantsHas(grants, oauth2.GrantAuthorizationCode) {
			return nil
		}
		return nil
	}
	for _, raw := range in {
		rt := oauth2.ResponseType(strings.TrimSpace(raw))
		if rt != oauth2.ResponseTypeCode {
			return oauth2.NewError(oauth2.ErrInvalidClientMetadata, "unsupported response_type")
		}
	}
	if !grantsHas(grants, oauth2.GrantAuthorizationCode) {
		return oauth2.NewError(oauth2.ErrInvalidClientMetadata, "response_types require authorization_code grant")
	}
	return nil
}

func grantsHas(grants []oauth2.GrantType, want oauth2.GrantType) bool {
	for _, g := range grants {
		if g == want {
			return true
		}
	}
	return false
}

func grantTypesToStrings(grants []oauth2.GrantType) []string {
	out := make([]string, 0, len(grants))
	for _, g := range grants {
		out = append(out, string(g))
	}
	return out
}

func effectiveAuthMethod(c *oauth2.Client) string {
	if c.TokenEndpointAuthMethod != "" {
		return c.TokenEndpointAuthMethod
	}
	if c.Type == oauth2.ClientPublic {
		return "none"
	}
	return "client_secret_basic"
}

func registrationClientURI(issuer, clientID string) string {
	base := strings.TrimRight(strings.TrimSpace(issuer), "/")
	if base == "" || clientID == "" {
		return ""
	}
	return base + "/register/" + url.PathEscape(clientID)
}

func (s *RegistrationService) tracer() telemetry.Tracer {
	if s.Instrument != nil {
		return s.Instrument.Tracer
	}
	return telemetry.NopTracer{}
}
