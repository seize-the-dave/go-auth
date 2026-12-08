package service_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestClientCredentialsIssuesJWTAccessToken(t *testing.T) {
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

	clientStore := memory.NewClientStore()
	secret := "sec"
	clientStore.Register(&oauth2.Client{
		ID:                   "jwt-client",
		SecretHash:           oauth2.HashToken(secret),
		Type:                 oauth2.ClientConfidential,
		GrantTypes:           []oauth2.GrantType{oauth2.GrantClientCredentials},
		Scopes:               oauth2.ParseScope("api.read"),
		AccessTokenFormat:    oauth2.AccessTokenFormatJWT,
		AccessTokenAudiences: []string{"https://rs.example"},
	})

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	issuer := "https://as.example.com"
	tokSvc := &service.TokenService{
		Clients:   clientStore,
		Tokens:    memory.NewTokenStore(),
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     clockFunc(func() time.Time { return now }),
		Config:    oauth2.DefaultConfig(),
		Issuer:    issuer,
		AccessJWT: oauth2.KeySetAccessTokenSigner{Keys: ks},
		JWTAccess: &oauth2.KeySetJWTVerifier{
			Keys: ks,
			Validate: jwt.ValidateOptions{
				ExpectedIssuer:    issuer,
				RequireExpiration: true,
				Now:               func() time.Time { return now },
			},
		},
	}

	resp, err := tokSvc.Token(ctx, oauth2.TokenRequest{
		GrantType: oauth2.GrantClientCredentials,
		Scope:     oauth2.ParseScope("api.read"),
		Resources: []string{"https://rs.example"},
	}, "jwt-client", secret)
	if err != nil {
		t.Fatal(err)
	}
	if parts := strings.Split(resp.AccessToken, "."); len(parts) != 3 {
		t.Fatalf("expected compact JWT, got %q", resp.AccessToken)
	}

	tok, err := jwt.ParseAndVerify(resp.AccessToken, ks.VerifyOptions())
	if err != nil {
		t.Fatal(err)
	}
	if tok.Header.Type != jwt.HeaderTypeAccessToken {
		t.Fatalf("typ %q", tok.Header.Type)
	}
	if tok.Claims.Issuer != issuer || tok.Claims.Subject != "jwt-client" {
		t.Fatalf("claims %+v", tok.Claims)
	}
	if !tok.Claims.Audience.Contains("https://rs.example") {
		t.Fatalf("aud %+v", tok.Claims.Audience)
	}
	if tok.Claims.ID == "" {
		t.Fatal("missing jti")
	}
	if scope, _ := tok.Claims.Private["scope"].(string); scope != "api.read" {
		t.Fatalf("scope %v", tok.Claims.Private["scope"])
	}
	if cid, _ := tok.Claims.Private["client_id"].(string); cid != "jwt-client" {
		t.Fatalf("client_id %v", tok.Claims.Private["client_id"])
	}

	if tok.Header.Algorithm != "RS256" {
		t.Fatalf("alg %q", tok.Header.Algorithm)
	}
	if kid, _ := tok.Header.Extra["kid"].(string); kid != "sig-1" {
		t.Fatalf("kid %v", tok.Header.Extra["kid"])
	}

	intro, err := tokSvc.Introspect(ctx, oauth2.IntrospectRequest{Token: resp.AccessToken}, "jwt-client", secret)
	if err != nil {
		t.Fatal(err)
	}
	if !intro.Active || intro.ClientID != "jwt-client" || intro.Scope != "api.read" {
		t.Fatalf("introspect %+v", intro)
	}
}
