package jws_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"go-auth/internal/jws"
)

func TestSignVerifyHS256RoundTrip(t *testing.T) {
	t.Parallel()
	key := []byte("test-hmac-key-32-bytes-minimum!!")
	payload := []byte(`{"sub":"alice"}`)
	tok, err := jws.Sign(jws.Header{Type: "JWT"}, payload, jws.HS256, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := jws.Verify(tok, jws.VerifyOptions{
		KeyFunc: jws.StaticKey(key),
		Allowed: []string{"HS256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Payload) != string(payload) {
		t.Fatalf("payload=%s", got.Payload)
	}
	if got.Header.Algorithm != "HS256" {
		t.Fatalf("alg=%q", got.Header.Algorithm)
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	t.Parallel()
	tok, err := jws.Sign(jws.Header{}, []byte(`{}`), jws.HS256, []byte("correct-key-correct-key-correct"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = jws.Verify(tok, jws.VerifyOptions{KeyFunc: jws.StaticKey([]byte("wrong-key-wrong-key-wrong-key!!"))})
	if !errors.Is(err, jws.ErrInvalidSignature) {
		t.Fatalf("err=%v", err)
	}
}

func TestVerifyRejectsNoneByDefault(t *testing.T) {
	t.Parallel()
	tok, err := jws.SignUnsecured(jws.Header{Type: "JWT"}, []byte(`{"sub":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = jws.Verify(tok, jws.VerifyOptions{})
	if !errors.Is(err, jws.ErrUnsecured) {
		t.Fatalf("err=%v", err)
	}
	got, err := jws.Verify(tok, jws.VerifyOptions{AllowNone: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.Header.Algorithm != jws.AlgorithmNone {
		t.Fatalf("alg=%q", got.Header.Algorithm)
	}
}

func TestVerifyRejectsDisallowedAlg(t *testing.T) {
	t.Parallel()
	key := []byte("test-hmac-key-32-bytes-minimum!!")
	tok, err := jws.Sign(jws.Header{}, []byte(`{}`), jws.HS256, key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = jws.Verify(tok, jws.VerifyOptions{
		KeyFunc: jws.StaticKey(key),
		Allowed: []string{"HS512"},
	})
	if !errors.Is(err, jws.ErrAlgorithm) {
		t.Fatalf("err=%v", err)
	}
}

func TestLooksLikeCompact(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want bool
	}{
		{"a.b.c", true},
		{"opaque-token", false},
		{"a.b", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := jws.LooksLikeCompact(tc.in); got != tc.want {
			t.Fatalf("%q: got %v want %v", tc.in, got, tc.want)
		}
	}
}

func TestRFC7515AppendixA1(t *testing.T) {
	t.Parallel()
	// Compact JWS and octet key from RFC 7515 Appendix A.1.
	const compact = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	k, err := base64.RawURLEncoding.DecodeString("AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow")
	if err != nil {
		t.Fatal(err)
	}
	got, err := jws.Verify(compact, jws.VerifyOptions{KeyFunc: jws.StaticKey(k), Allowed: []string{"HS256"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Header.Algorithm != "HS256" || got.Header.Type != "JWT" {
		t.Fatalf("header=%+v", got.Header)
	}
	var claims map[string]any
	if err := json.Unmarshal(got.Payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["iss"] != "joe" {
		t.Fatalf("iss=%v", claims["iss"])
	}
	if err := jws.HS256.Verify(k, got.SigningInput(), got.Signature); err != nil {
		t.Fatal(err)
	}
}

func TestParseCompactMalformed(t *testing.T) {
	t.Parallel()
	_, err := jws.ParseCompact("only-one")
	if !errors.Is(err, jws.ErrMalformed) {
		t.Fatalf("err=%v", err)
	}
}
