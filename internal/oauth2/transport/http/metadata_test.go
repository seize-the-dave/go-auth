package http_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/store/memory"
)

func TestWellKnownOAuthAuthorizationServer(t *testing.T) {
	t.Parallel()
	httpSrv := &oauthhttp.Server{
		Issuer: "https://as.example.com",
		Authorize: &service.AuthorizeService{
			Clients: memory.NewClientStore(),
			Codes:   memory.NewCodeStore(),
			Tokens:  oauth2.DefaultTokenGenerator{},
			Auth:    memory.FixedAuthenticator{},
			Clock:   oauth2.RealClock{},
			Config:  oauth2.DefaultConfig(),
		},
		Token: &service.TokenService{
			Clients:   memory.NewClientStore(),
			Codes:     memory.NewCodeStore(),
			Tokens:    memory.NewTokenStore(),
			Generator: oauth2.DefaultTokenGenerator{},
			Clock:     oauth2.RealClock{},
			Config:    oauth2.DefaultConfig(),
		},
	}
	srv := httptest.NewServer(httpSrv.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type %q", ct)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != "https://as.example.com" {
		t.Fatalf("issuer %v", doc["issuer"])
	}
	if doc["token_endpoint"] != "https://as.example.com/token" {
		t.Fatalf("token_endpoint %v", doc["token_endpoint"])
	}
	if doc["revocation_endpoint"] != "https://as.example.com/revoke" {
		t.Fatalf("revocation_endpoint %v", doc["revocation_endpoint"])
	}
	if doc["introspection_endpoint"] != "https://as.example.com/introspect" {
		t.Fatalf("introspection_endpoint %v", doc["introspection_endpoint"])
	}
	if doc["jwks_uri"] != "https://as.example.com/.well-known/jwks.json" {
		t.Fatalf("jwks_uri %v", doc["jwks_uri"])
	}
	if doc["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("authorization_response_iss_parameter_supported %v", doc["authorization_response_iss_parameter_supported"])
	}
}
