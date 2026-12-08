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
	if c.AccessTokenFormat != oauth2.AccessTokenFormatOpaque {
		t.Fatalf("default format %q", c.AccessTokenFormat)
	}
}

func TestLoadClientStoreJWTAccessTokenFormat(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	err := os.WriteFile(path, []byte(`{
  "clients": [{
    "client_id": "app",
    "client_secret": "sec",
    "type": "confidential",
    "redirect_uris": ["https://app/cb"],
    "grant_types": ["client_credentials"],
    "scopes": ["api"],
    "access_token_format": "jwt",
    "access_token_audiences": ["https://rs.example"]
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
	if !c.UsesJWTAccessTokens() {
		t.Fatal("expected jwt format")
	}
	if len(c.AccessTokenAudiences) != 1 || c.AccessTokenAudiences[0] != "https://rs.example" {
		t.Fatalf("audiences %+v", c.AccessTokenAudiences)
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

func TestLoadClientStoreRequiredAMR(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	err := os.WriteFile(path, []byte(`{
  "clients": [{
    "client_id": "app",
    "client_secret": "sec",
    "type": "confidential",
    "redirect_uris": ["https://app/cb"],
    "grant_types": ["authorization_code"],
    "scopes": ["openid"],
    "required_amr": ["pwd", " otp ", "pwd"]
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
	if len(c.RequiredAMR) != 2 || c.RequiredAMR[0] != oauth2.AMRPassword || c.RequiredAMR[1] != oauth2.AMROTP {
		t.Fatalf("required_amr %+v", c.RequiredAMR)
	}
}
