package oauth2_test

import (
	"testing"
	"time"

	"go-auth/internal/oauth2"
)

func TestRFC10070ClientAuthRequiresSoleIssuerAudience(t *testing.T) {
	t.Parallel()
	now := time.Now()
	claims := oauth2.AssertionClaims{
		Issuer:    "client-1",
		Subject:   "client-1",
		Audience:  []string{"https://as.example"},
		ExpiresAt: now.Add(time.Minute),
	}
	if err := oauth2.ValidateAssertionClaims(claims, oauth2.AssertionValidateOptions{
		RequireSoleAudience: "https://as.example",
		RequireSubject:      true,
		InvalidCode:         oauth2.ErrInvalidClient,
		Now:                 now,
	}); err != nil {
		t.Fatal(err)
	}
	// Token endpoint as sole aud must be rejected for client authentication.
	claims.Audience = []string{"https://as.example/token"}
	if err := oauth2.ValidateAssertionClaims(claims, oauth2.AssertionValidateOptions{
		RequireSoleAudience: "https://as.example",
		InvalidCode:         oauth2.ErrInvalidClient,
		Now:                 now,
	}); err == nil {
		t.Fatal("expected rejection of token endpoint audience")
	}
	// Multiple audiences rejected.
	claims.Audience = []string{"https://as.example", "https://as.example/token"}
	if err := oauth2.ValidateAssertionClaims(claims, oauth2.AssertionValidateOptions{
		RequireSoleAudience: "https://as.example",
		InvalidCode:         oauth2.ErrInvalidClient,
		Now:                 now,
	}); err == nil {
		t.Fatal("expected rejection of multi-audience")
	}
}

func TestRFC10070GrantAllowsIssuerOrTokenEndpoint(t *testing.T) {
	t.Parallel()
	now := time.Now()
	base := oauth2.AssertionClaims{
		Issuer:    "https://idp.example",
		Subject:   "user",
		ExpiresAt: now.Add(time.Minute),
	}
	for _, aud := range []string{"https://as.example", "https://as.example/token"} {
		c := base
		c.Audience = []string{aud}
		if err := oauth2.ValidateAssertionClaims(c, oauth2.AssertionValidateOptions{
			ExpectedAudiences: oauth2.AssertionAudiencesForAS("https://as.example", "https://as.example/token"),
			RequireSubject:    true,
			Now:               now,
		}); err != nil {
			t.Fatalf("aud %s: %v", aud, err)
		}
	}
}
