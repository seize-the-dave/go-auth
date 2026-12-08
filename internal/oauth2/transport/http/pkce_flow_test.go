package http_test

import (
	"crypto/rand"
	"crypto/rsa"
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

const pkceVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func TestAuthorizationCodeFlowPKCEPublicClient(t *testing.T) {
	t.Parallel()
	srv := newPublicClientServer(t)
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	redirectURI := "https://client.example/cb"
	challenge := oauth2.ChallengeS256(pkceVerifier)

	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {"public-client"},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
		"code_challenge_method": {oauth2.CodeChallengeS256},
	}.Encode()

	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	code := mustCodeFromLocation(t, resp.Header.Get("Location"))

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {"public-client"},
		"code_verifier": {pkceVerifier},
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("token status %d body %s", resp.StatusCode, body)
	}
}

func TestAuthorizationCodeFlowPKCEConfidentialOptional(t *testing.T) {
	t.Parallel()
	srv, secret := newTestServer(t)
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	redirectURI := "https://client.example/cb"
	challenge := oauth2.ChallengeS256(pkceVerifier)

	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {"test-client"},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
		"code_challenge_method": {oauth2.CodeChallengeS256},
	}.Encode()

	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	code := mustCodeFromLocation(t, resp.Header.Get("Location"))

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {pkceVerifier},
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
}

func TestPublicClientRequiresPKCEOnAuthorize(t *testing.T) {
	t.Parallel()
	srv := newPublicClientServer(t)
	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {"public-client"},
		"redirect_uri":  {"https://client.example/cb"},
	}.Encode()
	resp, err := http.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func newPublicClientServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(newPublicHandler(t))
}

func newPublicHandler(t *testing.T) http.Handler {
	t.Helper()
	clientStore := memory.NewClientStore()
	codeStore := memory.NewCodeStore()
	tokenStore := memory.NewTokenStore()
	clientStore.Register(&oauth2.Client{
		ID:           "public-client",
		Type:         oauth2.ClientPublic,
		RedirectURIs: []string{"https://client.example/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode, oauth2.GrantRefreshToken},
		Scopes:       oauth2.ParseScope("openid"),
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
	if err := ks.Add(jwa.Key{ID: "pkce-sig", Algorithm: "RS256", Private: priv}); err != nil {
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
	return (&oauthhttp.Server{Authorize: authorizeSvc, Token: tokenSvc, Issuer: "https://as.example.com", Keys: ks}).Handler()
}

func mustCodeFromLocation(t *testing.T, loc string) string {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatal("missing code")
	}
	return code
}
