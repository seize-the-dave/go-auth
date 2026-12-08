package config_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"go-auth/internal/config"
	"go-auth/internal/oauth2"
)

func TestLoadClientStore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	err := os.WriteFile(path, []byte(`{
  "clients": [{
    "client_id": "app",
    "client_secret": "sec",
    "type": "confidential",
    "redirect_uris": ["https://app/cb"],
    "grant_types": ["authorization_code", "refresh_token"],
    "scopes": ["openid"]
  }]
}`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	store, err := config.LoadClientStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := store.GetClient(context.Background(), "app")
	if err != nil {
		t.Fatal(err)
	}
	if c.Type != oauth2.ClientConfidential || !c.AllowsGrant(oauth2.GrantAuthorizationCode) {
		t.Fatalf("client %+v", c)
	}
}

func TestLoadClientStoreValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(path, []byte(`{"clients":[{"client_id":"x","type":"confidential","grant_types":["authorization_code"],"scopes":["a"]}]}`), 0o600)
	if _, err := config.LoadClientStore(path); err == nil {
		t.Fatal("expected validation error")
	}
}