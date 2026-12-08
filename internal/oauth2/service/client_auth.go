package service

import (
	"context"

	"go-auth/internal/oauth2"
)

func authenticateClientStatic(ctx context.Context, clients oauth2.ClientStore, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.Client, error) {
	return authenticateClientWithAssertions(ctx, clients, nil, "", req, basicID, basicSecret)
}

func authenticateClientWithAssertions(ctx context.Context, clients oauth2.ClientStore, assertions *oauth2.AssertionRegistry, issuer string, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.Client, error) {
	hasBasic := basicID != "" || basicSecret != ""
	hasBodySecret := req.ClientID != "" && req.ClientSecret != ""
	hasAssertion := req.ClientAssertion != "" || req.ClientAssertionType != ""
	authMethods := 0
	if hasBasic {
		authMethods++
	}
	if hasBodySecret {
		authMethods++
	}
	if hasAssertion {
		authMethods++
	}
	if req.ClientCertificate != nil {
		// Certificate may accompany assertion-less mTLS clients only.
	}
	if authMethods > 1 {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "multiple authentication methods")
	}

	if hasAssertion {
		return authenticateClientAssertion(ctx, clients, assertions, issuer, req)
	}

	clientID := req.ClientID
	clientSecret := req.ClientSecret
	if hasBasic {
		clientID = basicID
		clientSecret = basicSecret
	}
	if clientID == "" {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
	}

	client, err := clients.GetClient(ctx, clientID)
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
	}

	if client.UsesMTLSClientAuth() {
		if hasBasic || req.ClientSecret != "" {
			return nil, oauth2.NewError(oauth2.ErrInvalidClient, "multiple authentication methods")
		}
		if err := oauth2.ValidateClientCertificateAuth(client, req.ClientCertificate); err != nil {
			return nil, err
		}
		return client, nil
	}

	if client.UsesAssertionClientAuth() {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client assertion required")
	}

	if client.Type == oauth2.ClientConfidential {
		if !oauth2.SecretEqual(clientSecret, client.SecretHash) {
			return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
		}
	}
	return client, nil
}

func authenticateClientAssertion(ctx context.Context, clients oauth2.ClientStore, assertions *oauth2.AssertionRegistry, issuer string, req oauth2.TokenRequest) (*oauth2.Client, error) {
	if req.ClientAssertion == "" || req.ClientAssertionType == "" {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client_assertion and client_assertion_type are required")
	}
	if assertions == nil {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "assertion client authentication is not configured")
	}
	// RFC 10070: client authentication JWT aud MUST be the AS issuer as its sole value.
	if issuer == "" {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "issuer is required for assertion client authentication")
	}
	claims, err := assertions.Verify(req.ClientAssertionType, req.ClientAssertion, oauth2.AssertionForClientAuth, oauth2.AssertionValidateOptions{
		RequireSoleAudience: oauth2.IssuerAudience(issuer),
		RequireSubject:      true,
		InvalidCode:         oauth2.ErrInvalidClient,
	})
	if err != nil {
		// Normalize profile errors to invalid_client for client authentication.
		oe := oauth2.AsOAuthError(err)
		if oe.Code == oauth2.ErrInvalidGrant || oe.Code == oauth2.ErrInvalidRequest {
			return nil, oauth2.NewError(oauth2.ErrInvalidClient, oe.Description)
		}
		return nil, err
	}

	clientID := req.ClientID
	if clientID == "" {
		clientID = claims.Subject
	}
	if clientID == "" {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
	}
	if claims.Subject != "" && claims.Subject != clientID {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "assertion subject mismatch")
	}
	if claims.Issuer != "" && claims.Issuer != clientID {
		// For self-issued client assertions, iss is typically the client_id (RFC 7523).
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "assertion issuer mismatch")
	}

	client, err := clients.GetClient(ctx, clientID)
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
	}
	return client, nil
}
