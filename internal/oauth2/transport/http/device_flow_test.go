package http_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/store/memory"
)

func TestDeviceAuthorizationGrantFlow(t *testing.T) {
	t.Parallel()
	srv := newDeviceTestServer(t)

	devForm := url.Values{"client_id": {"tv-device"}, "scope": {"openid"}}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/device_authorization", strings.NewReader(devForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device_authorization %d %s", resp.StatusCode, body)
	}
	var dev map[string]any
	if err := json.Unmarshal(body, &dev); err != nil {
		t.Fatal(err)
	}
	userCode, _ := dev["user_code"].(string)
	deviceCode, _ := dev["device_code"].(string)

	verifyForm := url.Values{"user_code": {userCode}}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/device", strings.NewReader(verifyForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify status %d", resp.StatusCode)
	}

	tokForm := url.Values{
		"grant_type":  {string(oauth2.GrantDeviceCode)},
		"device_code": {deviceCode},
		"client_id":   {"tv-device"},
	}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(tokForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("token %d %s", resp.StatusCode, b)
	}
}

func newDeviceTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	clientStore := memory.NewClientStore()
	clientStore.Register(&oauth2.Client{
		ID:           "tv-device",
		Type:         oauth2.ClientPublic,
		GrantTypes:   []oauth2.GrantType{oauth2.GrantDeviceCode},
		Scopes:       oauth2.ParseScope("openid profile"),
		RedirectURIs: nil,
	})
	deviceStore := memory.NewDeviceStore()
	codeStore := memory.NewCodeStore()
	tokenStore := memory.NewTokenStore()
	cfg := oauth2.DefaultConfig()
	gen := oauth2.DefaultTokenGenerator{}
	deviceSvc := &service.DeviceService{
		Clients:   clientStore,
		Devices:   deviceStore,
		Generator: gen,
		Auth:      memory.FixedAuthenticator{Owner: "user-1"},
		Clock:     oauth2.RealClock{},
		Config:    cfg,
		Issuer:    "http://127.0.0.1",
	}
	tokenSvc := &service.TokenService{
		Clients:   clientStore,
		Codes:     codeStore,
		Devices:   deviceStore,
		Tokens:    tokenStore,
		Generator: gen,
		Clock:     oauth2.RealClock{},
		Config:    cfg,
	}
	return httptest.NewServer((&oauthhttp.Server{
		Token:  tokenSvc,
		Device: deviceSvc,
		Issuer: "http://127.0.0.1",
	}).Handler())
}
