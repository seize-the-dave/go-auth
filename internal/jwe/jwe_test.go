package jwe_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"strings"
	"testing"

	"go-auth/internal/jwe"
)

func TestEncryptDecryptDirA256GCM(t *testing.T) {
	t.Parallel()
	cek := make([]byte, 32)
	if _, err := rand.Read(cek); err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"sub":"alice"}`)
	token, err := jwe.Encrypt(jwe.Header{Algorithm: jwe.AlgDir, Encryption: jwe.EncA256GCM, Type: "JWT"}, plain, cek)
	if err != nil {
		t.Fatal(err)
	}
	if !jwe.LooksLikeCompact(token) {
		t.Fatalf("not compact: %s", token)
	}
	if strings.Count(token, ".") != 4 {
		t.Fatalf("segments: %s", token)
	}
	out, hdr, err := jwe.Decrypt(token, cek)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != string(plain) {
		t.Fatalf("plain %q", out)
	}
	if hdr.Encryption != jwe.EncA256GCM || hdr.Algorithm != jwe.AlgDir {
		t.Fatalf("header %+v", hdr)
	}
}

func TestEncryptDecryptRSAOAEP(t *testing.T) {
	t.Parallel()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("nested-jwt-payload")
	for _, tc := range []struct {
		alg string
		enc string
	}{
		{jwe.AlgRSAOAEP, jwe.EncA128GCM},
		{jwe.AlgRSAOAEP256, jwe.EncA256GCM},
	} {
		tc := tc
		t.Run(tc.alg+"+"+tc.enc, func(t *testing.T) {
			t.Parallel()
			token, err := jwe.Encrypt(jwe.Header{Algorithm: tc.alg, Encryption: tc.enc, KeyID: "enc-1"}, plain, &priv.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			out, hdr, err := jwe.Decrypt(token, priv)
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != string(plain) {
				t.Fatalf("got %q", out)
			}
			if hdr.KeyID != "enc-1" {
				t.Fatalf("kid %q", hdr.KeyID)
			}
		})
	}
}

func TestDecryptRejectsWrongKey(t *testing.T) {
	t.Parallel()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwe.Encrypt(jwe.Header{Algorithm: jwe.AlgRSAOAEP256, Encryption: jwe.EncA256GCM}, []byte("x"), &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := jwe.Decrypt(token, other); err == nil {
		t.Fatal("expected decrypt failure")
	}
}

func TestParseCompactHeader(t *testing.T) {
	t.Parallel()
	cek := make([]byte, 16)
	if _, err := rand.Read(cek); err != nil {
		t.Fatal(err)
	}
	token, err := jwe.Encrypt(jwe.Header{
		Algorithm:   jwe.AlgDir,
		Encryption:  jwe.EncA128GCM,
		ContentType: "JWT",
		Extra:       map[string]any{"zip": "DEF"},
	}, []byte("p"), cek)
	if err != nil {
		t.Fatal(err)
	}
	c, err := jwe.ParseCompact(token)
	if err != nil {
		t.Fatal(err)
	}
	if c.Header.ContentType != "JWT" {
		t.Fatalf("cty %q", c.Header.ContentType)
	}
	if c.Header.Extra["zip"] != "DEF" {
		t.Fatalf("extra %#v", c.Header.Extra)
	}
	raw, err := json.Marshal(c.Header)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["zip"] != "DEF" || m["cty"] != "JWT" {
		t.Fatalf("%v", m)
	}
}

func TestUnsupportedAlgorithms(t *testing.T) {
	t.Parallel()
	_, err := jwe.Encrypt(jwe.Header{Algorithm: "RSA1_5", Encryption: jwe.EncA256GCM}, []byte("x"), make([]byte, 32))
	if err == nil {
		t.Fatal("expected error")
	}
	_, err = jwe.Encrypt(jwe.Header{Algorithm: jwe.AlgDir, Encryption: "A128CBC-HS256"}, []byte("x"), make([]byte, 32))
	if err == nil {
		t.Fatal("expected error")
	}
}
