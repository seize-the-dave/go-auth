package service_test

import (
	"context"
	"encoding/base64"
	"testing"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestAuthorizationCodeReplay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientStore := memory.NewClientStore()
	codeStore := memory.NewCodeStore()
	tokenStore := memory.NewTokenStore()
	secret := "sec"
	clientStore.Register(&oauth2.Client{
		ID:           "c1",
		SecretHash:   oauth2.HashToken(secret),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"https://app/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode, oauth2.GrantRefreshToken},
		Scopes:       oauth2.ParseScope("s1"),
	})
	authSvc := &service.AuthorizeService{
		Clients: clientStore,
		Codes:   codeStore,
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth:    memory.FixedAuthenticator{Owner: "u1"},
		Clock:   oauth2.RealClock{},
		Config:  oauth2.DefaultConfig(),
	}
	tokSvc := &service.TokenService{
		Clients:   clientStore,
		Codes:     codeStore,
		Tokens:    tokenStore,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
	}

	res, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType: oauth2.ResponseTypeCode,
		ClientID:     "c1",
		RedirectURI:  "https://app/cb",
		Scope:        oauth2.ParseScope("s1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := oauth2.TokenRequest{
		GrantType:   oauth2.GrantAuthorizationCode,
		Code:        res.Code,
		RedirectURI: "https://app/cb",
	}
	if _, err = tokSvc.Token(ctx, req, "c1", secret); err != nil {
		t.Fatal(err)
	}
	if _, err = tokSvc.Token(ctx, req, "c1", secret); err == nil {
		t.Fatal("expected replay error")
	}
	oe := oauth2.AsOAuthError(err)
	if oe.Code != oauth2.ErrInvalidGrant {
		t.Fatalf("code %s", oe.Code)
	}
}

func TestParseBasicAuth(t *testing.T) {
	t.Parallel()
	raw := base64.StdEncoding.EncodeToString([]byte("client:secret"))
	id, sec, ok := service.ParseBasicAuth("Basic " + raw)
	if !ok || id != "client" || sec != "secret" {
		t.Fatalf("got %q %q %v", id, sec, ok)
	}
}

func TestAuthorizationCodeOmitsRefreshWithoutGrant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientStore := memory.NewClientStore()
	codeStore := memory.NewCodeStore()
	tokenStore := memory.NewTokenStore()
	clientStore.Register(&oauth2.Client{
		ID:              "spa",
		Type:            oauth2.ClientPublic,
		ApplicationType: oauth2.ApplicationTypeWeb,
		RedirectURIs:    []string{"https://spa.example/cb"},
		GrantTypes:      []oauth2.GrantType{oauth2.GrantAuthorizationCode},
		Scopes:          oauth2.ParseScope("profile"),
	})
	authSvc := &service.AuthorizeService{
		Clients: clientStore,
		Codes:   codeStore,
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth:    memory.FixedAuthenticator{Owner: "u1"},
		Clock:   oauth2.RealClock{},
		Config:  oauth2.DefaultConfig(),
	}
	tokSvc := &service.TokenService{
		Clients:   clientStore,
		Codes:     codeStore,
		Tokens:    tokenStore,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
	}
	challenge := oauth2.ChallengeS256(testPKCEVerifier)
	res, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType:        oauth2.ResponseTypeCode,
		ClientID:            "spa",
		RedirectURI:         "https://spa.example/cb",
		Scope:               oauth2.ParseScope("profile"),
		CodeChallenge:       challenge,
		CodeChallengeMethod: oauth2.CodeChallengeS256,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tokSvc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantAuthorizationCode,
		Code:         res.Code,
		RedirectURI:  "https://spa.example/cb",
		ClientID:     "spa",
		CodeVerifier: testPKCEVerifier,
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.RefreshToken != "" {
		t.Fatal("refresh token must not issue without refresh_token grant")
	}
	if resp.AccessToken == "" {
		t.Fatal("expected access token")
	}
}

const testPKCEVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func TestRejectsImplicitAndPasswordGrants(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientStore := memory.NewClientStore()
	codeStore := memory.NewCodeStore()
	tokenStore := memory.NewTokenStore()
	secret := "sec"
	clientStore.Register(&oauth2.Client{
		ID:           "c1",
		SecretHash:   oauth2.HashToken(secret),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"https://app/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode, oauth2.GrantRefreshToken},
		Scopes:       oauth2.ParseScope("s1"),
	})
	authSvc := &service.AuthorizeService{
		Clients: clientStore,
		Codes:   codeStore,
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth:    memory.FixedAuthenticator{Owner: "u1"},
		Clock:   oauth2.RealClock{},
		Config:  oauth2.DefaultConfig(),
	}
	tokSvc := &service.TokenService{
		Clients:   clientStore,
		Codes:     codeStore,
		Tokens:    tokenStore,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
	}

	_, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType: oauth2.ResponseType("token"),
		ClientID:     "c1",
		RedirectURI:  "https://app/cb",
		Scope:        oauth2.ParseScope("s1"),
	})
	if err == nil {
		t.Fatal("expected implicit response_type=token to be rejected")
	}
	if oe := oauth2.AsOAuthError(err); oe.Code != oauth2.ErrUnsupportedResponseType {
		t.Fatalf("authorize code %s", oe.Code)
	}

	_, err = tokSvc.Token(ctx, oauth2.TokenRequest{
		GrantType: oauth2.GrantType("password"),
	}, "c1", secret)
	if err == nil {
		t.Fatal("expected password grant to be rejected")
	}
	if oe := oauth2.AsOAuthError(err); oe.Code != oauth2.ErrUnsupportedGrantType {
		t.Fatalf("token code %s", oe.Code)
	}
}
