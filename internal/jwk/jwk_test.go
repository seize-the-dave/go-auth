package jwk_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"

	"go-auth/internal/jwk"
)

func TestFromRSAPublicRoundTripJSON(t *testing.T) {
	t.Parallel()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k, err := jwk.FromRSAPublic(&priv.PublicKey, "rsa-1", "RS256", "sig")
	if err != nil {
		t.Fatal(err)
	}
	if k.KeyType != "RSA" || k.KeyID != "rsa-1" || k.Algorithm != "RS256" || k.N == "" || k.E == "" {
		t.Fatalf("key=%+v", k)
	}
	b, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"d", "p", "q", "dp", "dq", "qi"} {
		if _, ok := raw[forbidden]; ok {
			t.Fatalf("public JWK must not include %s", forbidden)
		}
	}
}

func TestFromECDSAPublic(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := jwk.FromECDSAPublic(&priv.PublicKey, "ec-1", "ES256", "sig")
	if err != nil {
		t.Fatal(err)
	}
	if k.KeyType != "EC" || k.Curve != "P-256" || k.X == "" || k.Y == "" {
		t.Fatalf("key=%+v", k)
	}
}
