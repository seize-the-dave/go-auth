package service_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestRequiredAMRPolicy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:           "amr-client",
		SecretHash:   oauth2.HashToken("sec"),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"https://app/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode},
		Scopes:       oauth2.ParseScope("openid"),
		RequiredAMR:  []string{oauth2.AMROTP},
	})
	authSvc := &service.AuthorizeService{
		Clients: clients,
		Codes:   memory.NewCodeStore(),
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth:    memory.FixedAuthenticator{Owner: "alice"}, // default amr=pwd
		Clock:   oauth2.RealClock{},
		Config:  oauth2.DefaultConfig(),
		Issuer:  "https://as.example",
	}
	_, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType: oauth2.ResponseTypeCode,
		ClientID:     "amr-client",
		RedirectURI:  "https://app/cb",
		Scope:        oauth2.ParseScope("openid"),
	})
	var oe *oauth2.Error
	if !errors.As(err, &oe) || oe.Code != oauth2.ErrAccessDenied {
		t.Fatalf("err=%v", err)
	}
}

func TestIDTokenAMRFromAuthenticator(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := jwa.NewKeySet()
	if err := ks.Add(jwa.Key{ID: "sig-1", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}

	secret := "sec"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:           "amr-ok",
		SecretHash:   oauth2.HashToken(secret),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"https://app/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode, oauth2.GrantRefreshToken},
		Scopes:       oauth2.ParseScope("openid"),
		RequiredAMR:  []string{oauth2.AMRPassword, oauth2.AMROTP},
	})
	codes := memory.NewCodeStore()
	tokens := memory.NewTokenStore()
	authSvc := &service.AuthorizeService{
		Clients: clients,
		Codes:   codes,
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth: memory.FixedAuthenticator{
			Owner: "alice",
			AMR:   []string{oauth2.AMRPassword, oauth2.AMROTP, oauth2.AMRMFA},
		},
		Clock:  oauth2.RealClock{},
		Config: oauth2.DefaultConfig(),
		Issuer: "https://as.example",
	}
	tokSvc := &service.TokenService{
		Clients:   clients,
		Codes:     codes,
		Tokens:    tokens,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
		Issuer:    "https://as.example",
		IDTokens:  oauth2.KeySetIDTokenSigner{Keys: ks},
	}

	ar, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType: oauth2.ResponseTypeCode,
		ClientID:     "amr-ok",
		RedirectURI:  "https://app/cb",
		Scope:        oauth2.ParseScope("openid"),
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tokSvc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantAuthorizationCode,
		Code:         ar.Code,
		RedirectURI:  "https://app/cb",
		ClientID:     "amr-ok",
		ClientSecret: secret,
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	compact, err := jws.ParseCompact(resp.IDToken)
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(compact.Payload, &claims); err != nil {
		t.Fatal(err)
	}
	amr, ok := claims["amr"].([]any)
	if !ok || len(amr) != 3 || amr[0] != oauth2.AMRPassword || amr[1] != oauth2.AMROTP || amr[2] != oauth2.AMRMFA {
		t.Fatalf("amr=%v", claims["amr"])
	}
}
