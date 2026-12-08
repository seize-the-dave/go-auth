package service_test

import (
	"context"
	"testing"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestRevokeAccessToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientStore := memory.NewClientStore()
	tokenStore := memory.NewTokenStore()
	secret := "sec"
	clientStore.Register(&oauth2.Client{
		ID:         "c1",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
		GrantTypes: []oauth2.GrantType{oauth2.GrantAuthorizationCode},
	})
	tokSvc := &service.TokenService{
		Clients:   clientStore,
		Tokens:    tokenStore,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
	}

	accessPlain, _ := oauth2.DefaultTokenGenerator{}.AccessToken()
	refreshPlain, _ := oauth2.DefaultTokenGenerator{}.RefreshToken()
	rh := oauth2.HashToken(refreshPlain)
	_ = tokenStore.SaveAccessToken(ctx, accessPlain, &oauth2.AccessToken{
		TokenHash:        oauth2.HashToken(accessPlain),
		ClientID:         "c1",
		RefreshTokenHash: rh,
	})
	_ = tokenStore.SaveRefreshToken(ctx, refreshPlain, &oauth2.RefreshToken{
		TokenHash: rh,
		ClientID:  "c1",
	})

	err := tokSvc.Revoke(ctx, oauth2.RevokeRequest{
		Token:         accessPlain,
		TokenTypeHint: oauth2.TokenTypeHintAccessToken,
	}, "c1", secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tokenStore.GetRefreshToken(ctx, refreshPlain); err == nil {
		t.Fatal("refresh token should be revoked with access token")
	}
}

func TestRevokeUnknownTokenReturnsSuccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientStore := memory.NewClientStore()
	tokenStore := memory.NewTokenStore()
	secret := "sec"
	clientStore.Register(&oauth2.Client{
		ID:         "c1",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
	})
	tokSvc := &service.TokenService{Clients: clientStore, Tokens: tokenStore}
	if err := tokSvc.Revoke(ctx, oauth2.RevokeRequest{Token: "unknown-token-value"}, "c1", secret); err != nil {
		t.Fatal(err)
	}
}
