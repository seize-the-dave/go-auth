package service_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestCIBAServiceRequiresLoginHint(t *testing.T) {
	t.Parallel()
	svc, _ := newCIBAService(t)
	_, err := svc.RequestBackchannelAuth(context.Background(), service.CIBARequest{
		ClientID: "ciba-client",
		Scope:    oauth2.ParseScope("openid"),
	}, "ciba-client", "ciba-secret")
	if err == nil {
		t.Fatal("expected error")
	}
	if oauth2.AsOAuthError(err).Code != oauth2.ErrInvalidRequest {
		t.Fatalf("code %s", oauth2.AsOAuthError(err).Code)
	}
}

func TestCIBAServicePollAndIssueIDToken(t *testing.T) {
	t.Parallel()
	svc, tokSvc := newCIBAService(t)
	ctx := context.Background()
	resp, err := svc.RequestBackchannelAuth(ctx, service.CIBARequest{
		ClientID:  "ciba-client",
		Scope:     oauth2.ParseScope("openid"),
		LoginHint: "alice@example.com",
		Nonce:     "n-1",
	}, "ciba-client", "ciba-secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tokSvc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantCIBA,
		AuthReqID:    resp.AuthReqID,
		ClientID:     "ciba-client",
		ClientSecret: "ciba-secret",
	}, "", ""); oauth2.AsOAuthError(err).Code != oauth2.ErrAuthorizationPending {
		t.Fatalf("expected pending, got %v", err)
	}
	if err := svc.VerifyAuthReq(ctx, resp.AuthReqID); err != nil {
		t.Fatal(err)
	}
	tokens, err := tokSvc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantCIBA,
		AuthReqID:    resp.AuthReqID,
		ClientID:     "ciba-client",
		ClientSecret: "ciba-secret",
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken == "" || tokens.IDToken == "" {
		t.Fatalf("tokens %+v", tokens)
	}
}

func newCIBAService(t *testing.T) (*service.CIBAService, *service.TokenService) {
	t.Helper()
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:                           "ciba-client",
		Type:                         oauth2.ClientConfidential,
		SecretHash:                   oauth2.HashToken("ciba-secret"),
		GrantTypes:                   []oauth2.GrantType{oauth2.GrantCIBA},
		Scopes:                       oauth2.ParseScope("openid profile"),
		BackchannelTokenDeliveryMode: oauth2.CIBADeliveryPoll,
	})
	cibaStore := memory.NewCIBAStore()
	cfg := oauth2.DefaultConfig()
	cfg.CIBAPollInterval = time.Nanosecond
	gen := oauth2.DefaultTokenGenerator{}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := jwa.NewKeySet()
	if err := ks.Add(jwa.Key{ID: "sig-1", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}
	svc := &service.CIBAService{
		Clients:   clients,
		CIBA:      cibaStore,
		Generator: gen,
		Auth:      memory.FixedAuthenticator{Owner: "alice"},
		Clock:     oauth2.RealClock{},
		Config:    cfg,
		Issuer:    "https://as.example.com",
	}
	tokSvc := &service.TokenService{
		Clients:   clients,
		CIBA:      cibaStore,
		Tokens:    memory.NewTokenStore(),
		Generator: gen,
		Clock:     oauth2.RealClock{},
		Config:    cfg,
		Issuer:    "https://as.example.com",
		IDTokens:  oauth2.KeySetIDTokenSigner{Keys: ks},
	}
	return svc, tokSvc
}
