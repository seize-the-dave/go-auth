package service

import (
	"context"

	"go-auth/internal/oauth2"
)

func authenticateClientStatic(ctx context.Context, clients oauth2.ClientStore, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.Client, error) {
	hasBasic := basicID != "" || basicSecret != ""
	hasBody := req.ClientID != "" || req.ClientSecret != ""
	if hasBasic && hasBody {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "multiple authentication methods")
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

	if client.Type == oauth2.ClientConfidential {
		if !oauth2.SecretEqual(clientSecret, client.SecretHash) {
			return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
		}
	}
	return client, nil
}
