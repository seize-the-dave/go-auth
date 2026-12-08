package jwt_test

import (
	"testing"

	"go-auth/internal/jwt"
)

func TestBase64URLRoundTrip(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   []byte
	}{
		{name: "empty", in: []byte{}},
		{name: "ascii", in: []byte("hello")},
		{name: "binary", in: []byte{0, 1, 2, 255}},
		{name: "json", in: []byte(`{"alg":"none"}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			enc := jwt.EncodeBase64URL(tc.in)
			for _, r := range enc {
				if r == '=' {
					t.Fatalf("encoded output must be unpadded, got %q", enc)
				}
				if r == '+' || r == '/' {
					t.Fatalf("encoded output must be url-safe, got %q", enc)
				}
			}
			got, err := jwt.DecodeBase64URL(enc)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(tc.in) {
				t.Fatalf("round-trip mismatch: got %q want %q", got, tc.in)
			}
		})
	}
}

func TestDecodeBase64URLAcceptsPadding(t *testing.T) {
	t.Parallel()
	raw := []byte("hi")
	padded := "aGk="
	got, err := jwt.DecodeBase64URL(padded)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(raw) {
		t.Fatalf("got %q want %q", got, raw)
	}
}
