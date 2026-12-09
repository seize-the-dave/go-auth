package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/store/memory"
)

func newRegistrationTestServer(t *testing.T, policy oauth2.RegistrationPolicy) (*httptest.Server, *memory.ClientStore) {
	t.Helper()
	clients := memory.NewClientStore()
	httpSrv := &oauthhttp.Server{
		Issuer: "https://as.example.com",
		Registration: &service.RegistrationService{
			Clients: clients,
			Clock:   oauth2.RealClock{},
			Issuer:  "https://as.example.com",
			Policy:  policy,
		},
	}
	return httptest.NewServer(httpSrv.Handler()), clients
}

func TestRegisterEndpointCreatesClient(t *testing.T) {
	t.Parallel()
	srv, clients := newRegistrationTestServer(t, oauth2.RegistrationPolicy{})
	defer srv.Close()

	body := []byte(`{
		"redirect_uris": ["https://client.example/cb"],
		"grant_types": ["authorization_code"],
		"token_endpoint_auth_method": "client_secret_basic",
		"scope": "openid",
		"client_name": "Example"
	}`)
	resp, err := http.Post(srv.URL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	clientID, _ := doc["client_id"].(string)
	secret, _ := doc["client_secret"].(string)
	if clientID == "" || secret == "" {
		t.Fatalf("response %+v", doc)
	}
	stored, err := clients.GetClient(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	if !oauth2.SecretEqual(secret, stored.SecretHash) {
		t.Fatal("stored secret mismatch")
	}
}

func TestRegisterEndpointRequiresInitialAccessToken(t *testing.T) {
	t.Parallel()
	plain := "demo-iat"
	srv, _ := newRegistrationTestServer(t, oauth2.RegistrationPolicy{
		RequireInitialAccessToken: true,
		InitialAccessTokenHashes:  [][]byte{oauth2.HashToken(plain)},
	})
	defer srv.Close()

	body := []byte(`{"redirect_uris":["https://client.example/cb"],"scope":"openid"}`)
	resp, err := http.Post(srv.URL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/register", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+plain)
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", resp2.StatusCode)
	}
}

func TestRegisterEndpointIgnoresUnknownMetadata(t *testing.T) {
	t.Parallel()
	srv, _ := newRegistrationTestServer(t, oauth2.RegistrationPolicy{})
	defer srv.Close()

	body := []byte(`{
		"redirect_uris": ["https://client.example/cb"],
		"scope": "openid",
		"custom_extension": true
	}`)
	resp, err := http.Post(srv.URL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestWellKnownAdvertisesRegistrationEndpoint(t *testing.T) {
	t.Parallel()
	httpSrv := &oauthhttp.Server{
		Issuer: "https://as.example.com",
		Registration: &service.RegistrationService{
			Clients: memory.NewClientStore(),
			Clock:   oauth2.RealClock{},
			Issuer:  "https://as.example.com",
		},
	}
	srv := httptest.NewServer(httpSrv.Handler())
	defer srv.Close()

	for _, path := range []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/openid-configuration",
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			resp.Body.Close()
			t.Fatal(err)
		}
		resp.Body.Close()
		if doc["registration_endpoint"] != "https://as.example.com/register" {
			t.Fatalf("%s registration_endpoint %v", path, doc["registration_endpoint"])
		}
	}
}
