package oauth2_test

import (
	"testing"
	"time"

	"go-auth/internal/oauth2"
)

func TestValidateAssertionClaims(t *testing.T) {
	t.Parallel()
	now := time.Now()
	claims := oauth2.AssertionClaims{
		Issuer:    "https://idp.example",
		Subject:   "user-1",
		Audience:  []string{"https://as.example"},
		ExpiresAt: now.Add(time.Minute),
	}
	if err := oauth2.ValidateAssertionClaims(claims, oauth2.AssertionValidateOptions{
		ExpectedAudiences: []string{"https://as.example", "https://as.example/token"},
		RequireSubject:    true,
		Now:               now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := oauth2.ValidateAssertionClaims(claims, oauth2.AssertionValidateOptions{
		ExpectedAudiences: []string{"https://other.example"},
		Now:               now,
	}); err == nil {
		t.Fatal("expected audience error")
	}
}

type staticProfile struct {
	typ    string
	claims oauth2.AssertionClaims
	err    error
}

func (p staticProfile) Type() string { return p.typ }
func (p staticProfile) Verify(string, oauth2.AssertionPurpose) (oauth2.AssertionClaims, error) {
	return p.claims, p.err
}

func TestAssertionRegistryVerify(t *testing.T) {
	t.Parallel()
	now := time.Now()
	reg := oauth2.NewAssertionRegistry()
	_ = reg.Register(staticProfile{
		typ: oauth2.ClientAssertionTypeJWTBearer,
		claims: oauth2.AssertionClaims{
			Issuer:    "client-1",
			Subject:   "client-1",
			Audience:  []string{"https://as.example"},
			ExpiresAt: now.Add(time.Minute),
		},
	})
	got, err := reg.Verify(oauth2.ClientAssertionTypeJWTBearer, "raw", oauth2.AssertionForClientAuth, oauth2.AssertionValidateOptions{
		ExpectedAudiences: []string{"https://as.example"},
		RequireSubject:    true,
		InvalidCode:       oauth2.ErrInvalidClient,
		Now:               now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != "client-1" {
		t.Fatalf("%#v", got)
	}
}
