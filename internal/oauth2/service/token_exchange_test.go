package service_test

import (
	"context"
	"testing"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestTokenExchangeAccessToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	secret := "secret"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:         "rs",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
		GrantTypes: []oauth2.GrantType{oauth2.GrantClientCredentials, oauth2.GrantTypeTokenExchange},
		Scopes:     oauth2.ParseScope("api.read api.write"),
		Resources:  []string{"https://backend.example/api"},
	})
	tokens := memory.NewTokenStore()
	svc := &service.TokenService{
		Clients:   clients,
		Tokens:    tokens,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
		Issuer:    "https://as.example",
	}

	subjectResp, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantClientCredentials,
		ClientID:     "rs",
		ClientSecret: secret,
		Scope:        oauth2.ParseScope("api.read api.write"),
		Resources:    []string{"https://backend.example/api"},
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}

	// Subject from client_credentials has empty resource owner; exchange uses client_id as subject.
	ex, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:        oauth2.GrantTypeTokenExchange,
		ClientID:         "rs",
		ClientSecret:     secret,
		SubjectToken:     subjectResp.AccessToken,
		SubjectTokenType: oauth2.TokenTypeAccessToken,
		Resources:        []string{"https://backend.example/api"},
		Scope:            oauth2.ParseScope("api.read"),
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if ex.AccessToken == "" || ex.IssuedTokenType != oauth2.TokenTypeAccessToken {
		t.Fatalf("response=%+v", ex)
	}
	if ex.AccessToken == subjectResp.AccessToken {
		t.Fatal("expected a new token")
	}
}

func TestTokenExchangeWithActor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	secret := "secret"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:         "rs",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
		GrantTypes: []oauth2.GrantType{oauth2.GrantTypeTokenExchange},
		Scopes:     oauth2.ParseScope("api"),
	})
	tokens := memory.NewTokenStore()
	now := time.Now()
	subjectPlain := "subject-token-plain"
	actorPlain := "actor-token-plain"
	_ = tokens.SaveAccessToken(ctx, subjectPlain, &oauth2.AccessToken{
		TokenHash:     oauth2.HashToken(subjectPlain),
		ClientID:      "user-client",
		Scope:         oauth2.ParseScope("api"),
		ResourceOwner: "alice",
		IssuedAt:      now,
		ExpiresAt:     now.Add(time.Hour),
	})
	_ = tokens.SaveAccessToken(ctx, actorPlain, &oauth2.AccessToken{
		TokenHash:     oauth2.HashToken(actorPlain),
		ClientID:      "rs",
		Scope:         oauth2.ParseScope("api"),
		ResourceOwner: "service-a",
		IssuedAt:      now,
		ExpiresAt:     now.Add(time.Hour),
	})

	svc := &service.TokenService{
		Clients:   clients,
		Tokens:    tokens,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
		Issuer:    "https://as.example",
	}
	ex, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:        oauth2.GrantTypeTokenExchange,
		ClientID:         "rs",
		ClientSecret:     secret,
		SubjectToken:     subjectPlain,
		SubjectTokenType: oauth2.TokenTypeAccessToken,
		ActorToken:       actorPlain,
		ActorTokenType:   oauth2.TokenTypeAccessToken,
		Scope:            oauth2.ParseScope("api"),
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	intro, err := tokens.IntrospectToken(ctx, ex.AccessToken, oauth2.TokenTypeHintAccessToken, time.Now())
	if err != nil || !intro.Active {
		t.Fatalf("intro=%+v err=%v", intro, err)
	}
	if intro.Sub != "alice" {
		t.Fatalf("sub=%q", intro.Sub)
	}
	if intro.Act == nil || intro.Act["sub"] != "service-a" {
		t.Fatalf("act=%v", intro.Act)
	}
}

func TestTokenExchangeRejectsInactiveSubject(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	secret := "secret"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:         "rs",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
		GrantTypes: []oauth2.GrantType{oauth2.GrantTypeTokenExchange},
		Scopes:     oauth2.ParseScope("api"),
	})
	svc := &service.TokenService{
		Clients:   clients,
		Tokens:    memory.NewTokenStore(),
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
	}
	_, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:        oauth2.GrantTypeTokenExchange,
		ClientID:         "rs",
		ClientSecret:     secret,
		SubjectToken:     "missing",
		SubjectTokenType: oauth2.TokenTypeAccessToken,
	}, "", "")
	if err == nil {
		t.Fatal("expected error")
	}
	if oauth2.AsOAuthError(err).Code != oauth2.ErrInvalidRequest {
		t.Fatalf("got %v", err)
	}
}
