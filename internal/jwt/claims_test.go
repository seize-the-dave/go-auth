package jwt_test

import (
	"encoding/json"
	"testing"
	"time"

	"go-auth/internal/jwt"
)

func TestClaimsJSONRoundTrip(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	in := jwt.Claims{
		Issuer:    "https://issuer.example",
		Subject:   "user-1",
		Audience:  jwt.Audience{"api", "mobile"},
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		NotBefore: jwt.NewNumericDate(now),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        "jti-1",
		Private: map[string]any{
			"scope": "openid profile",
			"roles": []any{"admin"},
		},
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out jwt.Claims
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Issuer != in.Issuer || out.Subject != in.Subject || out.ID != in.ID {
		t.Fatalf("registered claims mismatch: %+v", out)
	}
	if len(out.Audience) != 2 || !out.Audience.Contains("api") || !out.Audience.Contains("mobile") {
		t.Fatalf("audience mismatch: %v", out.Audience)
	}
	if out.ExpiresAt.Unix() != in.ExpiresAt.Unix() {
		t.Fatalf("exp mismatch: %d vs %d", out.ExpiresAt.Unix(), in.ExpiresAt.Unix())
	}
	if out.Private["scope"] != "openid profile" {
		t.Fatalf("private scope: %v", out.Private["scope"])
	}
}

func TestAudienceMarshalSingleAsString(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(jwt.Claims{Audience: jwt.Audience{"only"}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["aud"].(string); !ok {
		t.Fatalf("single aud should be string, got %T (%v)", m["aud"], m["aud"])
	}
}

func TestAudienceUnmarshalStringOrArray(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{name: "string", raw: `{"aud":"a"}`, want: []string{"a"}},
		{name: "array", raw: `{"aud":["a","b"]}`, want: []string{"a", "b"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var c jwt.Claims
			if err := json.Unmarshal([]byte(tc.raw), &c); err != nil {
				t.Fatal(err)
			}
			if len(c.Audience) != len(tc.want) {
				t.Fatalf("len=%d want %d", len(c.Audience), len(tc.want))
			}
			for i, v := range tc.want {
				if c.Audience[i] != v {
					t.Fatalf("aud[%d]=%q want %q", i, c.Audience[i], v)
				}
			}
		})
	}
}

func TestPrivateClaimsDoNotOverrideRegistered(t *testing.T) {
	t.Parallel()
	c := jwt.Claims{
		Issuer:  "real",
		Private: map[string]any{"iss": "spoof"},
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["iss"] != "real" {
		t.Fatalf("iss=%v, want real", m["iss"])
	}
}
