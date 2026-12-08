package oauth2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"go-auth/internal/oauth2"
)

func TestCertificateSHA256ThumbprintStable(t *testing.T) {
	t.Parallel()
	cert := mustSelfSigned(t, "client.example")
	a := oauth2.CertificateSHA256Thumbprint(cert)
	b := oauth2.CertificateSHA256Thumbprint(cert)
	if a == "" || a != b {
		t.Fatalf("%q vs %q", a, b)
	}
}

func TestMatchSelfSignedTLSClientAuth(t *testing.T) {
	t.Parallel()
	cert := mustSelfSigned(t, "client.example")
	thumb := oauth2.CertificateSHA256Thumbprint(cert)
	client := &oauth2.Client{
		ID:                              "c1",
		TokenEndpointAuthMethod:         oauth2.ClientAuthSelfSignedTLSClientAuth,
		TLSClientCertificateThumbprints: []string{thumb},
	}
	if err := oauth2.MatchSelfSignedTLSClientAuth(client, cert); err != nil {
		t.Fatal(err)
	}
	other := mustSelfSigned(t, "other.example")
	if err := oauth2.MatchSelfSignedTLSClientAuth(client, other); err == nil {
		t.Fatal("expected mismatch")
	}
}

func TestMatchTLSClientAuthSANDNS(t *testing.T) {
	t.Parallel()
	cert := mustSelfSigned(t, "mtls.client.example")
	client := &oauth2.Client{
		ID:                      "c1",
		TokenEndpointAuthMethod: oauth2.ClientAuthTLSClientAuth,
		TLSClientAuthSANDNS:     "mtls.client.example",
	}
	if err := oauth2.MatchTLSClientAuth(client, cert); err != nil {
		t.Fatal(err)
	}
	client.TLSClientAuthSANDNS = "wrong.example"
	if err := oauth2.MatchTLSClientAuth(client, cert); err == nil {
		t.Fatal("expected mismatch")
	}
}

func mustSelfSigned(t *testing.T, dns string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dns},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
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
	_ = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert
}
