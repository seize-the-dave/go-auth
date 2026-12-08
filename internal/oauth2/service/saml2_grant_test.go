package service_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/saml"
	"go-auth/internal/store/memory"
)

func TestTokenEndpointSAML2BearerGrant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cert, key := mustSAMLKey(t)
	idp := "https://idp.example"
	secret := "secret"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:         "c1",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
		GrantTypes: []oauth2.GrantType{oauth2.GrantTypeSAML2Bearer},
		Scopes:     oauth2.ParseScope("api"),
	})
	reg := oauth2.NewAssertionRegistry()
	reg.RegisterSAML2Profiles(map[string][]*x509.Certificate{idp: {cert}}, "https://as.example/token")
	svc := &service.TokenService{
		Clients:    clients,
		Tokens:     memory.NewTokenStore(),
		Generator:  oauth2.DefaultTokenGenerator{},
		Clock:      oauth2.RealClock{},
		Config:     oauth2.DefaultConfig(),
		Issuer:     "https://as.example",
		Assertions: reg,
	}
	now := time.Now().UTC().Truncate(time.Second)
	assertion := encodeSignedSAML(t, key, cert, "g1", idp, "alice", "https://as.example", "https://as.example/token", now)
	resp, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantTypeSAML2Bearer,
		Assertion:    assertion,
		ClientID:     "c1",
		ClientSecret: secret,
		Scope:        oauth2.ParseScope("api"),
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.AccessToken == "" {
		t.Fatal("expected token")
	}
}

func TestSAML2ClientAssertionAuth(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cert, key := mustSAMLKey(t)
	idp := "https://idp.example"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:         "client-1",
		Type:       oauth2.ClientConfidential,
		GrantTypes: []oauth2.GrantType{oauth2.GrantClientCredentials},
		Scopes:     oauth2.ParseScope("api"),
	})
	reg := oauth2.NewAssertionRegistry()
	reg.RegisterSAML2Profiles(map[string][]*x509.Certificate{idp: {cert}}, "https://as.example/token")
	svc := &service.TokenService{
		Clients:    clients,
		Tokens:     memory.NewTokenStore(),
		Generator:  oauth2.DefaultTokenGenerator{},
		Clock:      oauth2.RealClock{},
		Config:     oauth2.DefaultConfig(),
		Issuer:     "https://as.example",
		Assertions: reg,
	}
	now := time.Now().UTC().Truncate(time.Second)
	assertion := encodeSignedSAML(t, key, cert, "ca1", idp, "client-1", "https://as.example", "https://as.example/token", now)
	resp, err := svc.Token(ctx, oauth2.TokenRequest{
		GrantType:           oauth2.GrantClientCredentials,
		ClientAssertionType: oauth2.ClientAssertionTypeSAML2Bearer,
		ClientAssertion:     assertion,
		Scope:               oauth2.ParseScope("api"),
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.AccessToken == "" {
		t.Fatal("expected token")
	}
}

func encodeSignedSAML(t *testing.T, key *rsa.PrivateKey, cert *x509.Certificate, id, issuer, subject, audience, recipient string, now time.Time) string {
	t.Helper()
	el := etree.NewElement("Assertion")
	el.CreateAttr("xmlns", saml.NSAssertion)
	el.CreateAttr("ID", id)
	el.CreateAttr("Version", "2.0")
	el.CreateAttr("IssueInstant", now.Format(time.RFC3339))
	el.CreateElement("Issuer").SetText(issuer)
	subj := el.CreateElement("Subject")
	subj.CreateElement("NameID").SetText(subject)
	sc := subj.CreateElement("SubjectConfirmation")
	sc.CreateAttr("Method", saml.BearerConfirmationURN)
	scd := sc.CreateElement("SubjectConfirmationData")
	notAfter := now.Add(5 * time.Minute)
	scd.CreateAttr("NotOnOrAfter", notAfter.Format(time.RFC3339))
	scd.CreateAttr("Recipient", recipient)
	cond := el.CreateElement("Conditions")
	cond.CreateAttr("NotOnOrAfter", notAfter.Format(time.RFC3339))
	ar := cond.CreateElement("AudienceRestriction")
	ar.CreateElement("Audience").SetText(audience)
	ctx, err := dsig.NewSigningContext(key, [][]byte{cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := ctx.SignEnveloped(el)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	doc.SetRoot(signed)
	out, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return saml.EncodeBase64URL(out)
}

func mustSAMLKey(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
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
