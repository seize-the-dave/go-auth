package service_test

import (
	"context"
	"testing"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

type grantProfile struct {
	claims oauth2.AssertionClaims
}

func (grantProfile) Type() string { return string(oauth2.GrantTypeJWTBearer) }
func (p grantProfile) Verify(string, oauth2.AssertionPurpose) (oauth2.AssertionClaims, error) {
	return p.claims, nil
}

func TestJWTBearerAssertionGrant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now()
	secret := "secret"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:         "c1",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
		GrantTypes: []oauth2.GrantType{oauth2.GrantTypeJWTBearer},
		Scopes:     oauth2.ParseScope("api"),
	})
	reg := oauth2.NewAssertionRegistry()
	_ = reg.Register(grantProfile{claims: oauth2.AssertionClaims{
		Issuer:    "https://idp.example",
		Subject:   "user@example.com",
		Audience:  []string{"https://as.example"},
		ExpiresAt: now.Add(time.Minute),
	}})
	svc := &service.TokenService{
		Clients:    clients,
		Tokens:     memory.NewTokenStore(),
		Generator:  oauth2.DefaultTokenGenerator{},
		Clock:      oauth2.RealClock{},
		Config:     oauth2.DefaultConfig(),
		Issuer:     "https://as.example",
		Assertions: reg,
	}
	resp, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantTypeJWTBearer,
		Assertion:    "signed-assertion",
		Scope:        oauth2.ParseScope("api"),
		ClientID:     "c1",
		ClientSecret: secret,
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.AccessToken == "" {
		t.Fatal("expected access token")
	}
}
