package jwt_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"go-auth/internal/jwt"
)

func TestEncodeUnsecuredAndParse(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	claims := jwt.Claims{
		Issuer:    "https://auth.example",
		Subject:   "alice",
		Audience:  jwt.Audience{"resource"},
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        "1",
		Private:   map[string]any{"cid": "demo-client"},
	}
	tok, err := jwt.EncodeUnsecured(claims)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("parts=%d", len(parts))
	}
	if parts[2] != "" {
		t.Fatalf("unsecured signature must be empty, got %q", parts[2])
	}

	parsed, err := jwt.Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Header.Algorithm != jwt.AlgorithmNone {
		t.Fatalf("alg=%q", parsed.Header.Algorithm)
	}
	if parsed.Header.Type != jwt.HeaderTypeJWT {
		t.Fatalf("typ=%q", parsed.Header.Type)
	}
	if parsed.Claims.Subject != "alice" {
		t.Fatalf("sub=%q", parsed.Claims.Subject)
	}
	if parsed.Claims.Private["cid"] != "demo-client" {
		t.Fatalf("private cid=%v", parsed.Claims.Private["cid"])
	}
	if parsed.SigningInput() != parts[0]+"."+parts[1] {
		t.Fatal("signing input mismatch")
	}
}

func TestParseRFC7519AppendixA5(t *testing.T) {
	t.Parallel()
	// RFC 7519 Appendix A.5 example (unsecured JWT).
	const example = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
	tok, err := jwt.Parse(example)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Header.Algorithm != jwt.AlgorithmNone {
		t.Fatalf("alg=%q", tok.Header.Algorithm)
	}
	if tok.Claims.Issuer != "joe" {
		t.Fatalf("iss=%q", tok.Claims.Issuer)
	}
	if tok.Claims.ExpiresAt == nil || tok.Claims.ExpiresAt.Unix() != 1300819380 {
		t.Fatalf("exp=%v", tok.Claims.ExpiresAt)
	}
	if tok.Claims.Private["http://example.com/is_root"] != true {
		t.Fatalf("private claim: %v", tok.Claims.Private)
	}
}

func TestParseMalformed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		token string
	}{
		{name: "empty", token: ""},
		{name: "one_part", token: "abc"},
		{name: "two_parts", token: "a.b"},
		{name: "four_parts", token: "a.b.c.d"},
		{name: "bad_header", token: "@@@.e30."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := jwt.Parse(tc.token)
			if err == nil {
				t.Fatal("expected error")
			}
			if !errors.Is(err, jwt.ErrMalformedToken) && !errors.Is(err, jwt.ErrInvalidToken) {
				t.Fatalf("unexpected err: %v", err)
			}
		})
	}
}

func TestParseRejectsNoneWithSignature(t *testing.T) {
	t.Parallel()
	header, _ := json.Marshal(jwt.Header{Algorithm: jwt.AlgorithmNone})
	payload, _ := json.Marshal(jwt.Claims{Subject: "x"})
	tok := jwt.EncodeBase64URL(header) + "." + jwt.EncodeBase64URL(payload) + "." + jwt.EncodeBase64URL([]byte("sig"))
	_, err := jwt.Parse(tok)
	if !errors.Is(err, jwt.ErrInvalidToken) {
		t.Fatalf("err=%v", err)
	}
}

func TestEncodeSignedShapePreservesSignature(t *testing.T) {
	t.Parallel()
	sig := []byte{1, 2, 3, 4}
	tok, err := jwt.Encode(jwt.Header{Algorithm: "HS256", Type: jwt.HeaderTypeJWT}, jwt.Claims{Subject: "bob"}, sig)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Header.Algorithm != "HS256" {
		t.Fatalf("alg=%q", parsed.Header.Algorithm)
	}
	if string(parsed.Signature) != string(sig) {
		t.Fatalf("sig=%v want %v", parsed.Signature, sig)
	}
}
