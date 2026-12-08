package service_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestStepUpACRValuesOnAuthorizeAndTokens(t *testing.T) {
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
		ID:                "step-up",
		SecretHash:        oauth2.HashToken(secret),
		Type:              oauth2.ClientConfidential,
		RedirectURIs:      []string{"https://app/cb"},
		GrantTypes:        []oauth2.GrantType{oauth2.GrantAuthorizationCode, oauth2.GrantRefreshToken},
		Scopes:            oauth2.ParseScope("openid"),
		AccessTokenFormat: oauth2.AccessTokenFormatJWT,
	})
	codes := memory.NewCodeStore()
	tokens := memory.NewTokenStore()
	authSvc := &service.AuthorizeService{
		Clients: clients,
		Codes:   codes,
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth: memory.FixedAuthenticator{
			Owner: "alice",
			ACR:   oauth2.ACRSilver,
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
		AccessJWT: oauth2.KeySetAccessTokenSigner{Keys: ks},
	}

	ar, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType: oauth2.ResponseTypeCode,
		ClientID:     "step-up",
		RedirectURI:  "https://app/cb",
		Scope:        oauth2.ParseScope("openid"),
		ACRValues:    []string{oauth2.ACRGold, oauth2.ACRSilver},
		MaxAge:       300,
		MaxAgeSet:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tokSvc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantAuthorizationCode,
		Code:         ar.Code,
		RedirectURI:  "https://app/cb",
		ClientID:     "step-up",
		ClientSecret: secret,
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}

	idCompact, err := jws.ParseCompact(resp.IDToken)
	if err != nil {
		t.Fatal(err)
	}
	var idClaims map[string]any
	if err := json.Unmarshal(idCompact.Payload, &idClaims); err != nil {
		t.Fatal(err)
	}
	if idClaims["acr"] != oauth2.ACRSilver {
		t.Fatalf("id acr=%v", idClaims["acr"])
	}
	if _, ok := idClaims["auth_time"]; !ok {
		t.Fatal("expected auth_time on ID Token")
	}

	atCompact, err := jws.ParseCompact(resp.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	var atClaims map[string]any
	if err := json.Unmarshal(atCompact.Payload, &atClaims); err != nil {
		t.Fatal(err)
	}
	if atClaims["acr"] != oauth2.ACRSilver {
		t.Fatalf("access acr=%v", atClaims["acr"])
	}

	intro, err := tokSvc.Introspect(ctx, oauth2.IntrospectRequest{
		Token:        resp.AccessToken,
		ClientID:     "step-up",
		ClientSecret: secret,
	}, "", "")
	if err != nil || !intro.Active || intro.ACR != oauth2.ACRSilver || intro.AuthTime == 0 {
		t.Fatalf("intro=%+v err=%v", intro, err)
	}
}

func TestStepUpUnmetACR(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:           "step-up",
		SecretHash:   oauth2.HashToken("sec"),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"https://app/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode},
		Scopes:       oauth2.ParseScope("openid"),
	})
	authSvc := &service.AuthorizeService{
		Clients: clients,
		Codes:   memory.NewCodeStore(),
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth: memory.FixedAuthenticator{
			Owner: "alice",
			ACR:   oauth2.ACRBronze,
		},
		Clock:  oauth2.RealClock{},
		Config: oauth2.DefaultConfig(),
	}
	_, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType: oauth2.ResponseTypeCode,
		ClientID:     "step-up",
		RedirectURI:  "https://app/cb",
		Scope:        oauth2.ParseScope("openid"),
		ACRValues:    []string{oauth2.ACRGold},
	})
	var oe *oauth2.Error
	if !errors.As(err, &oe) || oe.Code != oauth2.ErrUnmetAuthenticationRequirements {
		t.Fatalf("err=%v", err)
	}
}

func TestStepUpMaxAgeTooOld(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:           "step-up",
		SecretHash:   oauth2.HashToken("sec"),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"https://app/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode},
		Scopes:       oauth2.ParseScope("openid"),
	})
	authSvc := &service.AuthorizeService{
		Clients: clients,
		Codes:   memory.NewCodeStore(),
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth: memory.FixedAuthenticator{
			Owner:    "alice",
			ACR:      oauth2.ACRBronze,
			AuthTime: now.Add(-2 * time.Minute),
		},
		Clock:  clockAt(now),
		Config: oauth2.DefaultConfig(),
	}
	_, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType: oauth2.ResponseTypeCode,
		ClientID:     "step-up",
		RedirectURI:  "https://app/cb",
		Scope:        oauth2.ParseScope("openid"),
		MaxAge:       30,
		MaxAgeSet:    true,
	})
	var oe *oauth2.Error
	if !errors.As(err, &oe) || oe.Code != oauth2.ErrUnmetAuthenticationRequirements {
		t.Fatalf("err=%v", err)
	}
}

type clockAt time.Time

func (c clockAt) Now() time.Time { return time.Time(c) }
