package jwa_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/jwt"
)

func TestRS256SignVerify(t *testing.T) {
	t.Parallel()
	priv, err := jwa.GenerateRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"sub":"alice"}`)
	tok, err := jws.Sign(jws.Header{Type: "JWT"}, payload, jwa.RS256, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := jws.Verify(tok, jws.VerifyOptions{
		KeyFunc:    jws.StaticKey(&priv.PublicKey),
		Algorithms: jwa.AsymmetricRegistry(),
		Allowed:    []string{"RS256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Payload) != string(payload) {
		t.Fatalf("payload=%s", got.Payload)
	}
}

func TestES256SignVerify(t *testing.T) {
	t.Parallel()
	priv, err := jwa.GenerateECDSAKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"sub":"bob"}`)
	tok, err := jws.Sign(jws.Header{Type: "JWT"}, payload, jwa.ES256, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := jws.Verify(tok, jws.VerifyOptions{
		KeyFunc:    jws.StaticKey(&priv.PublicKey),
		Algorithms: jwa.AsymmetricRegistry(),
		Allowed:    []string{"ES256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Payload) != string(payload) {
		t.Fatalf("payload=%s", got.Payload)
	}
}

func TestES256RejectsWrongCurveKey(t *testing.T) {
	t.Parallel()
	priv, err := jwa.GenerateECDSAKey("ES384")
	if err != nil {
		t.Fatal(err)
	}
	_, err = jws.Sign(jws.Header{}, []byte(`{}`), jwa.ES256, priv)
	if !errors.Is(err, jws.ErrInvalidKey) {
		t.Fatalf("err=%v", err)
	}
}

func TestGenerateRSAKeyRejectsSmall(t *testing.T) {
	t.Parallel()
	_, err := jwa.GenerateRSAKey(1024)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestKeySetRotateAndVerifyByKid(t *testing.T) {
	t.Parallel()
	ks := jwa.NewKeySet()
	oldPriv, err := jwa.GenerateRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Add(jwa.Key{ID: "rsa-1", Algorithm: "RS256", Private: oldPriv}); err != nil {
		t.Fatal(err)
	}
	oldTok, err := ks.SignCompact(jws.Header{Type: "JWT"}, []byte(`{"v":1}`))
	if err != nil {
		t.Fatal(err)
	}

	newPriv, err := jwa.GenerateECDSAKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Rotate(jwa.Key{ID: "ec-1", Algorithm: "ES256", Private: newPriv}); err != nil {
		t.Fatal(err)
	}
	newTok, err := ks.SignCompact(jws.Header{Type: "JWT"}, []byte(`{"v":2}`))
	if err != nil {
		t.Fatal(err)
	}

	opts := ks.VerifyOptions()
	if _, err := jws.Verify(oldTok, opts); err != nil {
		t.Fatalf("old token should verify during rotation: %v", err)
	}
	got, err := jws.Verify(newTok, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got.Header.KeyID != "ec-1" || got.Header.Algorithm != "ES256" {
		t.Fatalf("header=%+v", got.Header)
	}

	if err := ks.Remove("rsa-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := jws.Verify(oldTok, ks.VerifyOptions()); err == nil {
		t.Fatal("expected old token to fail after key removal")
	}
}

func TestKeyFuncRejectsAlgMismatch(t *testing.T) {
	t.Parallel()
	ks := jwa.NewKeySet()
	priv, err := jwa.GenerateRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Add(jwa.Key{ID: "k1", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}
	// Forge a compact token: sign with RS256 material but claim ES256 in a rebuilt header is hard;
	// instead call KeyFunc directly with mismatched alg.
	_, err = ks.KeyFunc()(jws.Header{Algorithm: "ES256", KeyID: "k1"})
	if err == nil {
		t.Fatal("expected alg mismatch error")
	}
}

func TestJWTSignRS256WithKeySet(t *testing.T) {
	t.Parallel()
	ks := jwa.NewKeySet()
	priv, err := jwa.GenerateRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Add(jwa.Key{ID: "rsa-1", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	claims := jwt.Claims{
		Issuer:    "https://auth.example",
		Subject:   "alice",
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(now),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ks.SignCompact(jws.Header{Type: jwt.HeaderTypeJWT}, payload)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.ParseAndVerify(tok, ks.VerifyOptions("RS256"))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Claims.Subject != "alice" {
		t.Fatalf("sub=%q", parsed.Claims.Subject)
	}
	if parsed.Header.Algorithm != "RS256" {
		t.Fatalf("alg=%q", parsed.Header.Algorithm)
	}
	if parsed.Header.Extra["kid"] != "rsa-1" {
		t.Fatalf("kid=%v", parsed.Header.Extra["kid"])
	}
	if err := parsed.Validate(jwt.ValidateOptions{Now: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultRegistryIncludesHMACAndAsymmetric(t *testing.T) {
	t.Parallel()
	reg := jwa.DefaultRegistry()
	for _, name := range []string{"HS256", "RS256", "ES256"} {
		if _, ok := reg.Lookup(name); !ok {
			t.Fatalf("missing %s", name)
		}
	}
	asym := jwa.AsymmetricRegistry()
	if _, ok := asym.Lookup("HS256"); ok {
		t.Fatal("AsymmetricRegistry should omit HS256")
	}
}
