package http_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
)

func TestIntrospectAccessTokenHTTP(t *testing.T) {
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
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token status %d body %s", resp.StatusCode, body)
	}
	var tok map[string]any
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatal(err)
	}
	access, _ := tok["access_token"].(string)

	introspectForm := url.Values{
		"token":           {access},
		"token_type_hint": {"access_token"},
	}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/introspect", strings.NewReader(introspectForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test-client", secret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("introspect status %d body %s", resp.StatusCode, body)
	}
	var result map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result["active"] != true {
		t.Fatalf("result %v", result)
	}
	if result["client_id"] != "test-client" {
		t.Fatalf("client_id %v", result["client_id"])
	}
}

func TestIntrospectJWTResponseHTTP(t *testing.T) {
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
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var tok map[string]any
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatal(err)
	}
	access, _ := tok["access_token"].(string)

	introspectForm := url.Values{"token": {access}}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/introspect", strings.NewReader(introspectForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", oauth2.MediaTypeTokenIntrospectionJWT)
	req.SetBasicAuth("test-client", secret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d body %s", resp.StatusCode, b)
	}
	if ct := resp.Header.Get("Content-Type"); ct != oauth2.MediaTypeTokenIntrospectionJWT {
		t.Fatalf("content-type %q", ct)
	}
	compact, _ := io.ReadAll(resp.Body)
	parts := strings.Split(string(compact), ".")
	if len(parts) != 3 {
		t.Fatalf("compact %q", compact)
	}
	parsed, err := jwt.Parse(string(compact))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Header.Type != jwt.HeaderTypeTokenIntrospection {
		t.Fatalf("typ %q", parsed.Header.Type)
	}
	ti, ok := parsed.Claims.Private["token_introspection"].(map[string]any)
	if !ok || ti["active"] != true {
		t.Fatalf("token_introspection %#v", parsed.Claims.Private["token_introspection"])
	}
	if parsed.Claims.Issuer != "https://as.example.com" {
		t.Fatalf("iss %q", parsed.Claims.Issuer)
	}
	if !parsed.Claims.Audience.Contains("test-client") {
		t.Fatalf("aud %+v", parsed.Claims.Audience)
	}
}

func TestIntrospectUnknownTokenHTTP(t *testing.T) {
	t.Parallel()
	srv, secret := newTestServer(t)
	form := url.Values{"token": {"unknown-token"}}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/introspect", strings.NewReader(form.Encode()))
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
	var result map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&result)
	if result["active"] != false {
		t.Fatalf("result %v", result)
	}
}
