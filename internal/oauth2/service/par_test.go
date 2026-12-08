package service_test

import (
	"context"
	"testing"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestPARThenAuthorize(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clients := memory.NewClientStore()
	secret := "secret"
	clients.Register(&oauth2.Client{
		ID:           "c1",
		SecretHash:   oauth2.HashToken(secret),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"https://client.example/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode, oauth2.GrantRefreshToken},
		Scopes:       oauth2.ParseScope("openid"),
	})
	parStore := memory.NewPARStore()
	codes := memory.NewCodeStore()
	cfg := oauth2.DefaultConfig()
	parSvc := &service.PARService{
		Clients: clients,
		PAR:     parStore,
		Clock:   oauth2.RealClock{},
		Config:  cfg,
	}
	authSvc := &service.AuthorizeService{
		Clients: clients,
		Codes:   codes,
		PAR:     parStore,
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth:    memory.FixedAuthenticator{Owner: "user"},
		Clock:   oauth2.RealClock{},
		Config:  cfg,
	}

	parResp, err := parSvc.Push(ctx, service.PARRequest{
		AuthorizeRequest: oauth2.AuthorizeRequest{
			ResponseType:        oauth2.ResponseTypeCode,
			ClientID:            "c1",
			RedirectURI:         "https://client.example/cb",
			Scope:               oauth2.ParseScope("openid"),
			State:               "s1",
			CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
			CodeChallengeMethod: "S256",
		},
		ClientSecret: secret,
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if parResp.RequestURI == "" || parResp.ExpiresIn <= 0 {
		t.Fatalf("%#v", parResp)
	}

	result, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ClientID:   "c1",
		RequestURI: parResp.RequestURI,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Code == "" || result.State != "s1" {
		t.Fatalf("%#v", result)
	}

	// single-use
	if _, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ClientID:   "c1",
		RequestURI: parResp.RequestURI,
	}); err == nil {
		t.Fatal("expected reuse failure")
	}
}
