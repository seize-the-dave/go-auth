package oauth2_test

import (
	"testing"

	"go-auth/internal/oauth2"
)

func TestBuildAuthorizationServerMetadata(t *testing.T) {
	t.Parallel()
	m := oauth2.BuildAuthorizationServerMetadata("https://as.example.com")
	if m.Issuer != "https://as.example.com" {
		t.Fatalf("issuer %q", m.Issuer)
	}
	if m.AuthorizationEndpoint != "https://as.example.com/authorize" {
		t.Fatalf("authorize %q", m.AuthorizationEndpoint)
	}
	if m.RevocationEndpoint != "https://as.example.com/revoke" {
		t.Fatalf("revoke %q", m.RevocationEndpoint)
	}
	if m.IntrospectionEndpoint != "https://as.example.com/introspect" {
		t.Fatalf("introspect %q", m.IntrospectionEndpoint)
	}
	if m.JWKSURI != "https://as.example.com/.well-known/jwks.json" {
		t.Fatalf("jwks_uri %q", m.JWKSURI)
	}
	if !m.AuthorizationResponseIssParameterSupported {
		t.Fatal("expected authorization_response_iss_parameter_supported")
	}
}
