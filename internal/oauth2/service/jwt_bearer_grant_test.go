package service_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
	"go-auth/internal/jws"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestTokenEndpointJWTBearerGrant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.FromECDSAPublic(&priv.PublicKey, "idp", "ES256", "sig")
	if err != nil {
		t.Fatal(err)
	}
	idp := "https://idp.example"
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
	_ = reg.Register(&oauth2.JWTBearerGrantProfile{
		TrustedIssuers: map[string]*jwk.Set{idp: {Keys: []jwk.Key{pub}}},
	})
	svc := &service.TokenService{
		Clients:    clients,
		Tokens:     memory.NewTokenStore(),
		Generator:  oauth2.DefaultTokenGenerator{},
		Clock:      oauth2.RealClock{},
		Config:     oauth2.DefaultConfig(),
		Issuer:     "https://as.example",
		Assertions: reg,
	}
	now := time.Now()
	payload, _ := json.Marshal(map[string]any{
		"iss": idp,
		"sub": "alice",
		"aud": "https://as.example",
		"exp": now.Add(time.Minute).Unix(),
	})
	assertion, err := jws.Sign(jws.Header{Algorithm: "ES256", KeyID: "idp"}, payload, jwa.ES256, priv)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantTypeJWTBearer,
		Assertion:    assertion,
		ClientID:     "c1",
		ClientSecret: secret,
		Scope:        oauth2.ParseScope("api"),
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.AccessToken == "" {
		t.Fatal("expected token")
	}
}
