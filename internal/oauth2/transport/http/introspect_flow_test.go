package http_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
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
