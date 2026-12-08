package oauth2_test

import (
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
)

func TestExpandRequestObject(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.FromECDSAPublic(&priv.PublicKey, "jar-1", "ES256", "sig")
	if err != nil {
		t.Fatal(err)
	}
	client := &oauth2.Client{
		ID:   "client-1",
		JWKS: &jwk.Set{Keys: []jwk.Key{pub}},
	}
	now := time.Now()
	payload, _ := json.Marshal(map[string]any{
		"iss":                   "client-1",
		"aud":                   "https://as.example",
		"exp":                   now.Add(time.Minute).Unix(),
		"response_type":         "code",
		"client_id":             "client-1",
		"redirect_uri":          "https://client.example/cb",
		"scope":                 "openid",
		"state":                 "xyz",
		"code_challenge":        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		"code_challenge_method": "S256",
	})
	tok, err := jws.Sign(jws.Header{Algorithm: "ES256", KeyID: "jar-1", Type: "JWT"}, payload, jwa.ES256, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := oauth2.ExpandRequestObject(tok, client, "https://as.example", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.RedirectURI != "https://client.example/cb" || got.State != "xyz" {
		t.Fatalf("%#v", got)
	}
}

func TestMergeJARRejectsMixedParams(t *testing.T) {
	t.Parallel()
	_, err := oauth2.MergeJARRequest(oauth2.AuthorizeRequest{
		ClientID:    "c1",
		RedirectURI: "https://evil.example",
	}, oauth2.AuthorizeRequest{ClientID: "c1", RedirectURI: "https://client.example/cb"})
	if err == nil {
		t.Fatal("expected error")
	}
}
