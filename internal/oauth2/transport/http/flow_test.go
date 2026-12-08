package http_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go-auth/internal/jwa"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/store/memory"
)

func TestAuthorizationCodeFlow(t *testing.T) {
	t.Parallel()
	srv, secret := newTestServer(t)
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	redirectURI := "https://client.example/cb"

	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {"test-client"},
		"redirect_uri":  {redirectURI},
		"scope":         {"openid profile"},
		"state":         {"xyz"},
	}.Encode()

	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("state") != "xyz" {
		t.Fatalf("state %s", u.Query().Get("state"))
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatal("missing code")
	}
	if got := u.Query().Get("iss"); got != "https://as.example.com" {
		t.Fatalf("iss %q", got)
	}

	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {redirectURI},
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test-client", secret)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("token status %d body %s", resp.StatusCode, body)
	}
	var tok map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		t.Fatal(err)
	}
	if tok["access_token"] == "" || tok["refresh_token"] == "" {
		t.Fatalf("tokens: %v", tok)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control %q", resp.Header.Get("Cache-Control"))
	}

	refresh := tok["refresh_token"].(string)
	form.Set("grant_type", "refresh_token")
	form.Del("code")
	form.Set("refresh_token", refresh)
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test-client", secret)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh status %d", resp.StatusCode)
	}
}

func TestAuthorizeErrorIncludesIssuer(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type": {"token"},
		"client_id":     {"test-client"},
		"redirect_uri":  {"https://client.example/cb"},
		"state":         {"mixup"},
	}.Encode()
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("error") != "unsupported_response_type" {
		t.Fatalf("error %q", u.Query().Get("error"))
	}
	if got := u.Query().Get("iss"); got != "https://as.example.com" {
		t.Fatalf("iss %q", got)
	}
	if u.Query().Get("state") != "mixup" {
		t.Fatalf("state %q", u.Query().Get("state"))
	}
}

func TestClientCredentials(t *testing.T) {
	t.Parallel()
	srv, secret := newTestServer(t)
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test-client", secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var tok map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	if tok["refresh_token"] != nil && tok["refresh_token"] != "" {
		t.Fatal("client credentials must not return refresh token")
	}
}

func newTestServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	clientStore := memory.NewClientStore()
	codeStore := memory.NewCodeStore()
	tokenStore := memory.NewTokenStore()
	secret := "s3cret"
	clientStore.Register(&oauth2.Client{
		ID:           "test-client",
		SecretHash:   oauth2.HashToken(secret),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"https://client.example/cb"},
		GrantTypes: []oauth2.GrantType{
			oauth2.GrantAuthorizationCode,
			oauth2.GrantClientCredentials,
			oauth2.GrantRefreshToken,
		},
		Scopes: oauth2.ParseScope("openid profile"),
	})
	cfg := oauth2.DefaultConfig()
	gen := oauth2.DefaultTokenGenerator{}
	authorizeSvc := &service.AuthorizeService{
		Clients: clientStore,
		Codes:   codeStore,
		Tokens:  gen,
		Auth:    memory.FixedAuthenticator{Owner: "user-1"},
		Clock:   oauth2.RealClock{},
		Config:  cfg,
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := jwa.NewKeySet()
	if err := ks.Add(jwa.Key{ID: "test-sig", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}
	tokenSvc := &service.TokenService{
		Clients:   clientStore,
		Codes:     codeStore,
		Tokens:    tokenStore,
		Generator: gen,
		Clock:     oauth2.RealClock{},
		Config:    cfg,
		Issuer:    "https://as.example.com",
		IDTokens:  oauth2.KeySetIDTokenSigner{Keys: ks},
	}
	httpSrv := &oauthhttp.Server{
		Authorize: authorizeSvc,
		Token:     tokenSvc,
		Keys:      ks,
		Issuer:    "https://as.example.com",
	}
	return httptest.NewServer(httpSrv.Handler()), secret
}
