package config_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"go-auth/internal/config"
)

func TestLoadKeySetFromPEMFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(dir, "rsa.pem")
	if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	keysPath := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(keysPath, []byte(`{
  "keys": [
    {"kid":"sig-1","alg":"RS256","use":"sig","private_key_file":"rsa.pem","active":true}
  ]
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := config.LoadKeySet(keysPath)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := ks.SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if sk.ID != "sig-1" || sk.Algorithm != "RS256" {
		t.Fatalf("signing key %+v", sk)
	}
	jwks, err := ks.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].KeyID != "sig-1" || jwks.Keys[0].N == "" {
		t.Fatalf("jwks %+v", jwks)
	}
}

func TestLoadKeySetExampleFile(t *testing.T) {
	t.Parallel()
	ks, err := config.LoadKeySet("../../configs/keys.example.json")
	if err != nil {
		t.Fatal(err)
	}
	sk, err := ks.SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if sk.ID != "sig-rsa-1" {
		t.Fatalf("kid=%q", sk.ID)
	}
}
