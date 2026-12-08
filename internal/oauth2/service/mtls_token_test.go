package service_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestSelfSignedTLSClientAuthIssuesCertBoundToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cert, _ := selfSignedCert(t, "spa.example")
	thumb := oauth2.CertificateSHA256Thumbprint(cert)
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:                              "mtls-client",
		Type:                            oauth2.ClientConfidential,
		TokenEndpointAuthMethod:         oauth2.ClientAuthSelfSignedTLSClientAuth,
		TLSClientCertificateThumbprints: []string{thumb},
		TLSCertificateBoundAccessTokens: true,
		GrantTypes:                      []oauth2.GrantType{oauth2.GrantClientCredentials},
		Scopes:                          oauth2.ParseScope("api"),
	})
	tokens := memory.NewTokenStore()
	svc := &service.TokenService{
		Clients:   clients,
		Tokens:    tokens,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
	}
	resp, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:         oauth2.GrantClientCredentials,
		Scope:             oauth2.ParseScope("api"),
		ClientID:          "mtls-client",
		ClientCertificate: cert,
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := tokens.IntrospectToken(ctx, resp.AccessToken, oauth2.TokenTypeHintAccessToken, time.Now())
	if err != nil || !res.Active {
		t.Fatalf("%#v %v", res, err)
	}
	if res.Confirmation == nil || res.Confirmation.X5TSHA256 != thumb {
		t.Fatalf("cnf %#v", res.Confirmation)
	}
}

func selfSignedCert(t *testing.T, dns string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dns},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{dns},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}
