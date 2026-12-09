package service_test

import (
	"context"
	"testing"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func TestRegistrationServiceRegisterConfidential(t *testing.T) {
	t.Parallel()
	clients := memory.NewClientStore()
	now := time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)
	svc := &service.RegistrationService{
		Clients: clients,
		Clock:   fixedClock{t: now},
		Issuer:  "https://as.example.com",
		Policy:  oauth2.RegistrationPolicy{},
	}

	resp, err := svc.Register(context.Background(), oauth2.RegistrationRequest{
		RedirectURIs:            []string{"https://app.example/cb"},
		TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		Scope:                   "openid profile",
		ClientName:              "Demo App",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.ClientID == "" || resp.ClientSecret == "" {
		t.Fatalf("expected credentials, got %+v", resp)
	}
	if resp.ClientIDIssuedAt != now.Unix() {
		t.Fatalf("issued_at %d", resp.ClientIDIssuedAt)
	}
	if resp.ClientSecretExpiresAt != 0 {
		t.Fatalf("secret expires %d", resp.ClientSecretExpiresAt)
	}
	if resp.RegistrationAccessToken == "" {
		t.Fatal("expected registration_access_token")
	}
	if resp.RegistrationClientURI != "https://as.example.com/register/"+resp.ClientID {
		t.Fatalf("registration_client_uri %q", resp.RegistrationClientURI)
	}
	if resp.Scope != "openid profile" {
		t.Fatalf("scope %q", resp.Scope)
	}

	stored, err := clients.GetClient(context.Background(), resp.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Type != oauth2.ClientConfidential {
		t.Fatalf("type %s", stored.Type)
	}
	if !oauth2.SecretEqual(resp.ClientSecret, stored.SecretHash) {
		t.Fatal("secret hash mismatch")
	}
	if !oauth2.SecretEqual(resp.RegistrationAccessToken, stored.RegistrationAccessTokenHash) {
		t.Fatal("registration access token hash mismatch")
	}
	if !stored.AllowsRedirectURI("https://app.example/cb") {
		t.Fatal("redirect not stored")
	}
}

func TestRegistrationServiceRegisterPublicNative(t *testing.T) {
	t.Parallel()
	clients := memory.NewClientStore()
	svc := &service.RegistrationService{
		Clients: clients,
		Clock:   oauth2.RealClock{},
		Issuer:  "https://as.example.com",
	}
	resp, err := svc.Register(context.Background(), oauth2.RegistrationRequest{
		RedirectURIs:            []string{"http://127.0.0.1:54321/cb"},
		TokenEndpointAuthMethod: "none",
		ApplicationType:         "native",
		GrantTypes:              []string{"authorization_code"},
		Scope:                   "openid",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.ClientSecret != "" {
		t.Fatalf("public client must not receive secret: %q", resp.ClientSecret)
	}
	if resp.TokenEndpointAuthMethod != "none" {
		t.Fatalf("auth method %q", resp.TokenEndpointAuthMethod)
	}
	stored, err := clients.GetClient(context.Background(), resp.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Type != oauth2.ClientPublic || stored.ApplicationType != oauth2.ApplicationTypeNative {
		t.Fatalf("stored client %+v", stored)
	}
}

func TestRegistrationServiceRejectsInvalidRedirect(t *testing.T) {
	t.Parallel()
	svc := &service.RegistrationService{
		Clients: memory.NewClientStore(),
		Clock:   oauth2.RealClock{},
		Issuer:  "https://as.example.com",
	}
	_, err := svc.Register(context.Background(), oauth2.RegistrationRequest{
		RedirectURIs: []string{"https://app.example/cb#frag"},
		Scope:        "openid",
	}, "")
	if err == nil {
		t.Fatal("expected error")
	}
	oe := oauth2.AsOAuthError(err)
	if oe.Code != oauth2.ErrInvalidRedirectURI {
		t.Fatalf("code %s", oe.Code)
	}
}

func TestRegistrationServiceRequiresInitialAccessToken(t *testing.T) {
	t.Parallel()
	plain := "reg-iat-secret"
	svc := &service.RegistrationService{
		Clients: memory.NewClientStore(),
		Clock:   oauth2.RealClock{},
		Issuer:  "https://as.example.com",
		Policy: oauth2.RegistrationPolicy{
			RequireInitialAccessToken: true,
			InitialAccessTokenHashes:  [][]byte{oauth2.HashToken(plain)},
		},
	}
	req := oauth2.RegistrationRequest{
		RedirectURIs: []string{"https://app.example/cb"},
		Scope:        "openid",
	}
	if _, err := svc.Register(context.Background(), req, ""); err == nil {
		t.Fatal("expected missing token error")
	}
	if _, err := svc.Register(context.Background(), req, "wrong"); err == nil {
		t.Fatal("expected invalid token error")
	}
	if _, err := svc.Register(context.Background(), req, plain); err != nil {
		t.Fatal(err)
	}
}

func TestRegistrationServiceRejectsSoftwareStatement(t *testing.T) {
	t.Parallel()
	svc := &service.RegistrationService{
		Clients: memory.NewClientStore(),
		Clock:   oauth2.RealClock{},
		Issuer:  "https://as.example.com",
	}
	_, err := svc.Register(context.Background(), oauth2.RegistrationRequest{
		RedirectURIs:      []string{"https://app.example/cb"},
		Scope:             "openid",
		SoftwareStatement: "eyJhbGciOiJub25lIn0.e30.",
	}, "")
	if err == nil {
		t.Fatal("expected error")
	}
	if oauth2.AsOAuthError(err).Code != oauth2.ErrInvalidSoftwareStatement {
		t.Fatalf("code %s", oauth2.AsOAuthError(err).Code)
	}
}

func TestRegistrationServiceClientCredentialsNoRedirect(t *testing.T) {
	t.Parallel()
	svc := &service.RegistrationService{
		Clients: memory.NewClientStore(),
		Clock:   oauth2.RealClock{},
		Issuer:  "https://as.example.com",
	}
	resp, err := svc.Register(context.Background(), oauth2.RegistrationRequest{
		GrantTypes:              []string{"client_credentials"},
		TokenEndpointAuthMethod: "client_secret_post",
		Scope:                   "api.read",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.ClientSecret == "" {
		t.Fatal("expected secret")
	}
	if len(resp.RedirectURIs) != 0 {
		t.Fatalf("redirects %v", resp.RedirectURIs)
	}
}

func TestRegistrationServiceReadRotatesAccessToken(t *testing.T) {
	t.Parallel()
	clients := memory.NewClientStore()
	svc := &service.RegistrationService{
		Clients: clients,
		Clock:   oauth2.RealClock{},
		Issuer:  "https://as.example.com",
	}
	created, err := svc.Register(context.Background(), oauth2.RegistrationRequest{
		RedirectURIs: []string{"https://app.example/cb"},
		Scope:        "openid",
		ClientName:   "Readable",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Read(context.Background(), created.ClientID, created.RegistrationAccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientName != "Readable" {
		t.Fatalf("name %q", got.ClientName)
	}
	if got.RegistrationAccessToken == "" || got.RegistrationAccessToken == created.RegistrationAccessToken {
		t.Fatal("expected rotated registration_access_token")
	}
	if got.ClientSecret != "" {
		t.Fatal("read must not re-issue client_secret")
	}
	if _, err := svc.Read(context.Background(), created.ClientID, created.RegistrationAccessToken); err == nil {
		t.Fatal("old registration access token must be invalid after rotation")
	}
}

func TestRegistrationServiceUpdateRotatesSecret(t *testing.T) {
	t.Parallel()
	clients := memory.NewClientStore()
	svc := &service.RegistrationService{
		Clients: clients,
		Clock:   oauth2.RealClock{},
		Issuer:  "https://as.example.com",
	}
	created, err := svc.Register(context.Background(), oauth2.RegistrationRequest{
		RedirectURIs:            []string{"https://app.example/cb"},
		TokenEndpointAuthMethod: "client_secret_basic",
		Scope:                   "openid",
		ClientName:              "Old",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	updated, err := svc.Update(context.Background(), created.ClientID, oauth2.RegistrationUpdateRequest{
		ClientID:     created.ClientID,
		ClientSecret: created.ClientSecret,
		RegistrationRequest: oauth2.RegistrationRequest{
			RedirectURIs:            []string{"https://app.example/cb2"},
			TokenEndpointAuthMethod: "client_secret_basic",
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			Scope:                   "openid profile",
			ClientName:              "New",
		},
	}, created.RegistrationAccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ClientID != created.ClientID {
		t.Fatalf("client_id changed to %q", updated.ClientID)
	}
	if updated.ClientSecret == "" || updated.ClientSecret == created.ClientSecret {
		t.Fatal("expected rotated client_secret")
	}
	if updated.ClientName != "New" || updated.Scope != "openid profile" {
		t.Fatalf("metadata %+v", updated)
	}
	stored, err := clients.GetClient(context.Background(), created.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.AllowsRedirectURI("https://app.example/cb2") || stored.AllowsRedirectURI("https://app.example/cb") {
		t.Fatalf("redirects replaced incorrectly: %v", stored.RedirectURIs)
	}
}

func TestRegistrationServiceDeleteRevokesTokens(t *testing.T) {
	t.Parallel()
	clients := memory.NewClientStore()
	tokens := memory.NewTokenStore()
	svc := &service.RegistrationService{
		Clients: clients,
		Tokens:  tokens,
		Clock:   oauth2.RealClock{},
		Issuer:  "https://as.example.com",
	}
	created, err := svc.Register(context.Background(), oauth2.RegistrationRequest{
		RedirectURIs: []string{"https://app.example/cb"},
		Scope:        "openid",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	access := "access-token-plain"
	_ = tokens.SaveAccessToken(context.Background(), access, &oauth2.AccessToken{
		ClientID:  created.ClientID,
		ExpiresAt: time.Now().Add(time.Hour),
		IssuedAt:  time.Now(),
	})
	if err := svc.Delete(context.Background(), created.ClientID, created.RegistrationAccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := clients.GetClient(context.Background(), created.ClientID); err == nil {
		t.Fatal("client should be gone")
	}
	res, err := tokens.IntrospectToken(context.Background(), access, oauth2.TokenTypeHintAccessToken, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.Active {
		t.Fatal("access token should be revoked")
	}
}

func TestRegistrationServiceRejectsStaticClientManagement(t *testing.T) {
	t.Parallel()
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:           "static",
		Type:         oauth2.ClientConfidential,
		SecretHash:   oauth2.HashToken("sec"),
		RedirectURIs: []string{"https://app.example/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode},
		Scopes:       oauth2.ParseScope("openid"),
	})
	svc := &service.RegistrationService{
		Clients: clients,
		Clock:   oauth2.RealClock{},
		Issuer:  "https://as.example.com",
	}
	if _, err := svc.Read(context.Background(), "static", "anything"); err == nil {
		t.Fatal("static clients lack registration access tokens")
	}
}
