package saml_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"go-auth/internal/saml"
)

func TestParseAndVerifySignedAssertion(t *testing.T) {
	t.Parallel()
	cert, key := mustSelfSigned(t)
	now := time.Now().UTC().Truncate(time.Second)
	el := buildAssertionElement(
		"assert-1",
		"https://idp.example",
		"alice@example.com",
		"https://as.example",
		"https://as.example/token",
		now,
		now.Add(5*time.Minute),
	)
	signedXML := mustSign(t, el, key, cert)
	encoded := saml.EncodeBase64URL(signedXML)

	raw, err := saml.DecodeBase64URL(encoded)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := saml.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Issuer != "https://idp.example" || parsed.Subject != "alice@example.com" {
		t.Fatalf("unexpected claims: %+v", parsed)
	}
	if err := saml.VerifySignature(raw, []*x509.Certificate{cert}); err != nil {
		t.Fatal(err)
	}
}

func buildAssertionElement(id, issuer, subject, audience, recipient string, issued, notAfter time.Time) *etree.Element {
	el := etree.NewElement("Assertion")
	el.CreateAttr("xmlns", saml.NSAssertion)
	el.CreateAttr("ID", id)
	el.CreateAttr("Version", "2.0")
	el.CreateAttr("IssueInstant", issued.Format(time.RFC3339))
	el.CreateElement("Issuer").SetText(issuer)

	subj := el.CreateElement("Subject")
	subj.CreateElement("NameID").SetText(subject)
	sc := subj.CreateElement("SubjectConfirmation")
	sc.CreateAttr("Method", saml.BearerConfirmationURN)
	scd := sc.CreateElement("SubjectConfirmationData")
	scd.CreateAttr("NotOnOrAfter", notAfter.Format(time.RFC3339))
	scd.CreateAttr("Recipient", recipient)

	cond := el.CreateElement("Conditions")
	cond.CreateAttr("NotOnOrAfter", notAfter.Format(time.RFC3339))
	ar := cond.CreateElement("AudienceRestriction")
	ar.CreateElement("Audience").SetText(audience)
	return el
}

func mustSign(t *testing.T, el *etree.Element, key *rsa.PrivateKey, cert *x509.Certificate) []byte {
	t.Helper()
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
	return out
}

func mustSelfSigned(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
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
	_ = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, key
}
