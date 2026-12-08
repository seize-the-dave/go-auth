package jwt_test

import (
	"errors"
	"testing"
	"time"

	"go-auth/internal/jws"
	"go-auth/internal/jwt"
)

func TestSignAndParseAndVerify(t *testing.T) {
	t.Parallel()
	key := []byte("jwt-hmac-key-for-tests-32bytes!!")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	claims := jwt.Claims{
		Issuer:    "https://auth.example",
		Subject:   "alice",
		Audience:  jwt.Audience{"api"},
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(now),
		Private:   map[string]any{"client_id": "demo", "scope": "openid"},
	}
	tok, err := jwt.Sign(claims, jws.HS256, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.ParseAndVerify(tok, jws.VerifyOptions{
		KeyFunc: jws.StaticKey(key),
		Allowed: []string{"HS256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Claims.Subject != "alice" || parsed.Header.Algorithm != "HS256" {
		t.Fatalf("parsed=%+v", parsed)
	}
	if err := parsed.Validate(jwt.ValidateOptions{
		ExpectedIssuer: "https://auth.example",
		Now:            func() time.Time { return now },
	}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifierRejectsNoneAndBadSig(t *testing.T) {
	t.Parallel()
	key := []byte("jwt-hmac-key-for-tests-32bytes!!")
	v := &jwt.Verifier{Key: key, AllowedAlgorithms: []string{"HS256"}}

	unsecured, err := jwt.EncodeUnsecured(jwt.Claims{Subject: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(unsecured); !errors.Is(err, jws.ErrUnsecured) {
		t.Fatalf("err=%v", err)
	}

	good, err := jwt.Sign(jwt.Claims{Subject: "x"}, jws.HS256, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&jwt.Verifier{Key: []byte("other-key-other-key-other-key!!!!"), AllowedAlgorithms: []string{"HS256"}}).Verify(good); !errors.Is(err, jws.ErrInvalidSignature) {
		t.Fatalf("err=%v", err)
	}
}
