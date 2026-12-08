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

func TestClientCredentialsIssuesDPoPBoundToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clients := memory.NewClientStore()
	secret := "secret"
	clients.Register(&oauth2.Client{
		ID:         "c1",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
		GrantTypes: []oauth2.GrantType{oauth2.GrantClientCredentials},
		Scopes:     oauth2.ParseScope("api"),
	})
	tokens := memory.NewTokenStore()
	svc := &service.TokenService{
		Clients:   clients,
		Tokens:    tokens,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.FromECDSAPublic(&priv.PublicKey, "", "ES256", "")
	if err != nil {
		t.Fatal(err)
	}
	jkt, _ := pub.ThumbprintSHA256()
	proofJWT := mustSignDPoP(t, priv, pub, "POST", "https://as.example/token")
	proof, err := oauth2.ValidateDPoPProof(proofJWT, oauth2.DPoPValidateOptions{
		Method: "POST",
		HTU:    "https://as.example/token",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantClientCredentials,
		Scope:        oauth2.ParseScope("api"),
		ClientID:     "c1",
		ClientSecret: secret,
		DPoP:         proof,
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.TokenType != oauth2.TokenTypeDPoP {
		t.Fatalf("token_type %q", resp.TokenType)
	}
	res, err := tokens.IntrospectToken(ctx, resp.AccessToken, oauth2.TokenTypeHintAccessToken, time.Now())
	if err != nil || !res.Active {
		t.Fatalf("introspect %#v %v", res, err)
	}
	if res.Confirmation == nil || res.Confirmation.JKT != jkt {
		t.Fatalf("cnf %#v", res.Confirmation)
	}
}

func mustSignDPoP(t *testing.T, priv *ecdsa.PrivateKey, pub jwk.Key, method, htu string) string {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"jti": "t1",
		"htm": method,
		"htu": htu,
		"iat": time.Now().Unix(),
	})
	tok, err := jws.Sign(jws.Header{
		Algorithm: "ES256",
		Type:      oauth2.DPoPProofJWTType,
		Extra:     map[string]any{"jwk": pub},
	}, payload, jwa.ES256, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
