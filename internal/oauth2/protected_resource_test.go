package oauth2_test

import (
	"testing"

	"go-auth/internal/oauth2"
)

func TestNormalizeResourceIdentifier(t *testing.T) {
	t.Parallel()
	got, err := oauth2.NormalizeResourceIdentifier("https://api.example.com/")
	if err != nil || got != "https://api.example.com" {
		t.Fatalf("got %q err=%v", got, err)
	}
	if _, err := oauth2.NormalizeResourceIdentifier("https://api.example.com#frag"); err == nil {
		t.Fatal("expected fragment rejection")
	}
	if _, err := oauth2.NormalizeResourceIdentifier("not-a-url"); err == nil {
		t.Fatal("expected absolute URL")
	}
}

func TestProtectedResourceMetadataURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		resource string
		want     string
	}{
		{"https://resource.example.com", "https://resource.example.com/.well-known/oauth-protected-resource"},
		{"https://resource.example.com/", "https://resource.example.com/.well-known/oauth-protected-resource"},
		{"https://resource.example.com/resource1", "https://resource.example.com/.well-known/oauth-protected-resource/resource1"},
		{"https://resource.example.com/a/b", "https://resource.example.com/.well-known/oauth-protected-resource/a/b"},
	}
	for _, tc := range cases {
		got, err := oauth2.ProtectedResourceMetadataURL(tc.resource, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.resource, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.resource, got, tc.want)
		}
	}
}

func TestResourceIdentifierFromMetadataRequest(t *testing.T) {
	t.Parallel()
	cases := []struct {
		metaURL string
		want    string
	}{
		{"https://resource.example.com/.well-known/oauth-protected-resource", "https://resource.example.com"},
		{"https://resource.example.com/.well-known/oauth-protected-resource/resource1", "https://resource.example.com/resource1"},
		{"https://resource.example.com/.well-known/oauth-protected-resource/a/b", "https://resource.example.com/a/b"},
	}
	for _, tc := range cases {
		got, err := oauth2.ResourceIdentifierFromMetadataRequest(tc.metaURL, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.metaURL, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.metaURL, got, tc.want)
		}
	}
	if _, err := oauth2.ResourceIdentifierFromMetadataRequest("https://rs.example/api", ""); err == nil {
		t.Fatal("expected well-known path rejection")
	}
}

func TestBuildAndValidateProtectedResourceMetadata(t *testing.T) {
	t.Parallel()
	meta, err := oauth2.BuildProtectedResourceMetadata(oauth2.ProtectedResourceMetadataOptions{
		Resource:             "https://api.example.com/",
		AuthorizationServers: []string{"https://as.example.com"},
		ScopesSupported:      []string{"profile", "email"},
		WithDefaults:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if meta.Resource != "https://api.example.com" {
		t.Fatalf("resource %q", meta.Resource)
	}
	if len(meta.BearerMethodsSupported) != 1 || meta.BearerMethodsSupported[0] != "header" {
		t.Fatalf("bearer_methods %v", meta.BearerMethodsSupported)
	}
	if !meta.TLSClientCertificateBoundAccessTokens {
		t.Fatal("expected tls_client_certificate_bound_access_tokens")
	}
	if err := oauth2.ValidateProtectedResourceMetadata(meta, "https://api.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := oauth2.ValidateProtectedResourceMetadata(meta, "https://other.example.com"); err == nil {
		t.Fatal("expected mismatch")
	}
}
