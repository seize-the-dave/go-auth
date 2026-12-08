package oauth2_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"go-auth/internal/oauth2"
	"go-auth/internal/saml"
)

func TestSAML2BearerGrantProfile(t *testing.T) {
	t.Parallel()
	cert, key := mustSAMLCert(t)
	idp := "https://idp.example"
	now := time.Now().UTC().Truncate(time.Second)
	assertion := mustSignedSAMLAssertion(t, key, cert, "a1", idp, "alice", "https://as.example", "https://as.example/token", now)

	profile := &oauth2.SAML2BearerGrantProfile{
		TrustedIssuers:       map[string][]*x509.Certificate{idp: {cert}},
		AcceptableRecipients: []string{"https://as.example/token"},
	}
	claims, err := profile.Verify(assertion, oauth2.AssertionForGrant)
	if err != nil {
		t.Fatal(err)
	}
	if err := oauth2.ValidateAssertionClaims(claims, oauth2.AssertionValidateOptions{
		ExpectedAudiences: oauth2.AssertionAudiencesForAS("https://as.example", "https://as.example/token"),
		RequireSubject:    true,
		Now:               now,
	}); err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "alice" {
		t.Fatalf("subject=%q", claims.Subject)
	}
}

func TestClientAssertionSAML2Profile(t *testing.T) {
	t.Parallel()
	cert, key := mustSAMLCert(t)
	idp := "https://idp.example"
	now := time.Now().UTC().Truncate(time.Second)
	assertion := mustSignedSAMLAssertion(t, key, cert, "c-assert", idp, "client-1", "https://as.example", "https://as.example/token", now)

	profile := &oauth2.ClientAssertionSAML2Profile{
		TrustedIssuers:       map[string][]*x509.Certificate{idp: {cert}},
		AcceptableRecipients: []string{"https://as.example/token"},
	}
	claims, err := profile.Verify(assertion, oauth2.AssertionForClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "client-1" || claims.Issuer != idp {
		t.Fatalf("got issuer=%q subject=%q", claims.Issuer, claims.Subject)
	}
}

func mustSignedSAMLAssertion(t *testing.T, key *rsa.PrivateKey, cert *x509.Certificate, id, issuer, subject, audience, recipient string, now time.Time) string {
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

func mustSAMLCert(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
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
