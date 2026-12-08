package oauth2_test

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
	"go-auth/internal/store/memory"
)

func TestJWTBearerGrantProfile(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.FromECDSAPublic(&priv.PublicKey, "idp-1", "ES256", "sig")
	if err != nil {
		t.Fatal(err)
	}
	idp := "https://idp.example"
	profile := &oauth2.JWTBearerGrantProfile{
		TrustedIssuers: map[string]*jwk.Set{
			idp: {Keys: []jwk.Key{pub}},
		},
	}
	now := time.Now()
	payload, _ := json.Marshal(map[string]any{
		"iss": idp,
		"sub": "user@example.com",
		"aud": "https://as.example",
		"exp": now.Add(time.Minute).Unix(),
	})
	tok, err := jws.Sign(jws.Header{Algorithm: "ES256", KeyID: "idp-1"}, payload, jwa.ES256, priv)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := profile.Verify(tok, oauth2.AssertionForGrant)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user@example.com" {
		t.Fatalf("%#v", claims)
	}
	if err := oauth2.ValidateAssertionClaims(claims, oauth2.AssertionValidateOptions{
		ExpectedAudiences: []string{"https://as.example"},
		RequireSubject:    true,
		Now:               now,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestClientAssertionJWTProfile(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.FromECDSAPublic(&priv.PublicKey, "c1", "ES256", "sig")
	if err != nil {
		t.Fatal(err)
	}
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:   "client-1",
		Type: oauth2.ClientConfidential,
		JWKS: &jwk.Set{Keys: []jwk.Key{pub}},
	})
	profile := &oauth2.ClientAssertionJWTProfile{Clients: clients}
	now := time.Now()
	payload, _ := json.Marshal(map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": "https://as.example",
		"exp": now.Add(time.Minute).Unix(),
	})
	tok, err := jws.Sign(jws.Header{
		Algorithm: "ES256",
		KeyID:     "c1",
		Type:      oauth2.ClientAuthenticationJWTType,
	}, payload, jwa.ES256, priv)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := profile.Verify(tok, oauth2.AssertionForClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != "client-1" {
		t.Fatalf("%#v", claims)
	}
	_ = context.Background()
}
