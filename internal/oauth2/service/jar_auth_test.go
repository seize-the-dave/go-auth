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

func TestAuthorizeWithJARRequest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.FromECDSAPublic(&priv.PublicKey, "k1", "ES256", "sig")
	if err != nil {
		t.Fatal(err)
	}
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:           "c1",
		Type:         oauth2.ClientPublic,
		RedirectURIs: []string{"https://client.example/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode},
		Scopes:       oauth2.ParseScope("openid"),
		JWKS:         &jwk.Set{Keys: []jwk.Key{pub}},
	})
	svc := &service.AuthorizeService{
		Clients: clients,
		Codes:   memory.NewCodeStore(),
		Tokens:  oauth2.DefaultTokenGenerator{},
		Auth:    memory.FixedAuthenticator{Owner: "user"},
		Clock:   oauth2.RealClock{},
		Config:  oauth2.DefaultConfig(),
		Issuer:  "https://as.example",
	}
	now := time.Now()
	payload, _ := json.Marshal(map[string]any{
		"iss":                   "c1",
		"aud":                   "https://as.example",
		"exp":                   now.Add(time.Minute).Unix(),
		"response_type":         "code",
		"client_id":             "c1",
		"redirect_uri":          "https://client.example/cb",
		"scope":                 "openid",
		"code_challenge":        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		"code_challenge_method": "S256",
	})
	reqJWT, err := jws.Sign(jws.Header{Algorithm: "ES256", KeyID: "k1"}, payload, jwa.ES256, priv)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Authorize(ctx, oauth2.AuthorizeRequest{
		ClientID: "c1",
		Request:  reqJWT,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Code == "" {
		t.Fatal("expected code")
	}
}
