package service_test

import (
	"context"
	"testing"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestClientCredentialsWithAuthorizationDetails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	secret := "secret"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:                       "c1",
		SecretHash:               oauth2.HashToken(secret),
		Type:                     oauth2.ClientConfidential,
		GrantTypes:               []oauth2.GrantType{oauth2.GrantClientCredentials},
		Scopes:                   oauth2.ParseScope("api"),
		AuthorizationDetailTypes: []string{"payment_initiation"},
	})
	tokens := memory.NewTokenStore()
	svc := &service.TokenService{
		Clients:   clients,
		Tokens:    tokens,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
	}
	resp, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantClientCredentials,
		Scope:        oauth2.ParseScope("api"),
		ClientID:     "c1",
		ClientSecret: secret,
		AuthorizationDetails: []oauth2.AuthorizationDetail{{
			Type:       "payment_initiation",
			Actions:    []string{"initiate"},
			Identifier: "acct-1",
		}},
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := tokens.IntrospectToken(ctx, resp.AccessToken, oauth2.TokenTypeHintAccessToken, time.Now())
	if err != nil || !res.Active {
		t.Fatalf("%#v %v", res, err)
	}
	if len(res.AuthorizationDetails) != 1 || res.AuthorizationDetails[0].Type != "payment_initiation" {
		t.Fatalf("%#v", res.AuthorizationDetails)
	}
}
