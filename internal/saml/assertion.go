// Package saml provides minimal SAML 2.0 Assertion parsing and XML-DSig verification
// for RFC 7522 OAuth bearer assertion profiles.
package saml

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

const (
	NSAssertion           = "urn:oasis:names:tc:SAML:2.0:assertion"
	BearerConfirmationURN = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
)

// Assertion holds the fields needed for RFC 7522 processing.
type Assertion struct {
	ID        string
	Issuer    string
	Subject   string
	Audience  []string
	NotBefore time.Time
	NotAfter  time.Time
	// ConfirmationNotAfter is NotOnOrAfter from bearer SubjectConfirmationData, if present.
	ConfirmationNotAfter time.Time
	// Recipient is SubjectConfirmationData@Recipient (token endpoint), if present.
	Recipient string
	IssuedAt  time.Time
}

// DecodeBase64URL decodes an RFC 7522 assertion parameter (base64url, no padding).
func DecodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("saml: empty assertion")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		// Accept standard base64url with padding for interoperability.
		raw, err = base64.URLEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("saml: invalid base64url assertion: %w", err)
		}
	}
	return raw, nil
}

// EncodeBase64URL encodes assertion XML for the RFC 7522 assertion parameter.
func EncodeBase64URL(xmlBytes []byte) string {
	return base64.RawURLEncoding.EncodeToString(xmlBytes)
}

type xmlAssertion struct {
	XMLName      xml.Name      `xml:"urn:oasis:names:tc:SAML:2.0:assertion Assertion"`
	ID           string        `xml:"ID,attr"`
	IssueInstant string        `xml:"IssueInstant,attr"`
	Issuer       string        `xml:"Issuer"`
	Subject      xmlSubject    `xml:"Subject"`
	Conditions   xmlConditions `xml:"Conditions"`
}

type xmlSubject struct {
	NameID               string                   `xml:"NameID"`
	SubjectConfirmations []xmlSubjectConfirmation `xml:"SubjectConfirmation"`
}

type xmlSubjectConfirmation struct {
	Method string                     `xml:"Method,attr"`
	Data   xmlSubjectConfirmationData `xml:"SubjectConfirmationData"`
}

type xmlSubjectConfirmationData struct {
	NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
	Recipient    string `xml:"Recipient,attr"`
}

type xmlConditions struct {
	NotBefore            string                   `xml:"NotBefore,attr"`
	NotOnOrAfter         string                   `xml:"NotOnOrAfter,attr"`
	AudienceRestrictions []xmlAudienceRestriction `xml:"AudienceRestriction"`
}

type xmlAudienceRestriction struct {
	Audience []string `xml:"Audience"`
}

// Parse parses a SAML 2.0 Assertion XML document (unsigned parse only).
func Parse(xmlBytes []byte) (*Assertion, error) {
	var raw xmlAssertion
	if err := xml.Unmarshal(xmlBytes, &raw); err != nil {
		return nil, fmt.Errorf("saml: parse assertion: %w", err)
	}
	if raw.Issuer == "" {
		return nil, fmt.Errorf("saml: missing Issuer")
	}
	out := &Assertion{
		ID:      raw.ID,
		Issuer:  strings.TrimSpace(raw.Issuer),
		Subject: strings.TrimSpace(raw.Subject.NameID),
	}
	if t, err := parseSAMLTime(raw.IssueInstant); err == nil {
		out.IssuedAt = t
	}
	if t, err := parseSAMLTime(raw.Conditions.NotBefore); err == nil {
		out.NotBefore = t
	}
	if t, err := parseSAMLTime(raw.Conditions.NotOnOrAfter); err == nil {
		out.NotAfter = t
	}
	for _, ar := range raw.Conditions.AudienceRestrictions {
		for _, a := range ar.Audience {
			a = strings.TrimSpace(a)
			if a != "" {
				out.Audience = append(out.Audience, a)
			}
		}
	}
	var foundBearer bool
	for _, sc := range raw.Subject.SubjectConfirmations {
		if sc.Method != BearerConfirmationURN {
			continue
		}
		foundBearer = true
		if t, err := parseSAMLTime(sc.Data.NotOnOrAfter); err == nil {
			out.ConfirmationNotAfter = t
		}
		out.Recipient = strings.TrimSpace(sc.Data.Recipient)
		break
	}
	if !foundBearer {
		return nil, fmt.Errorf("saml: missing bearer SubjectConfirmation")
	}
	if out.NotAfter.IsZero() && out.ConfirmationNotAfter.IsZero() {
		return nil, fmt.Errorf("saml: missing NotOnOrAfter expiry")
	}
	if out.NotAfter.IsZero() {
		out.NotAfter = out.ConfirmationNotAfter
	}
	return out, nil
}

func parseSAMLTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty")
	}
	// SAML typically uses UTC with optional fractional seconds.
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	return time.Parse(time.RFC3339, s)
}

// MemoryCertStore is a dsig.X509CertificateStore backed by a fixed cert list.
type MemoryCertStore struct {
	Certs []*x509.Certificate
}

// Certificates implements dsig.X509CertificateStore.
func (s MemoryCertStore) Certificates() ([]*x509.Certificate, error) {
	return s.Certs, nil
}

// VerifySignature verifies an enveloped XML-DSig on the Assertion using trustedCerts.
func VerifySignature(xmlBytes []byte, trustedCerts []*x509.Certificate) error {
	if len(trustedCerts) == 0 {
		return fmt.Errorf("saml: no trusted certificates")
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlBytes); err != nil {
		return fmt.Errorf("saml: read xml: %w", err)
	}
	el := doc.Root()
	if el == nil {
		return fmt.Errorf("saml: empty xml")
	}
	ctx := dsig.NewDefaultValidationContext(MemoryCertStore{Certs: trustedCerts})
	ctx.IdAttribute = "ID"
	if _, err := ctx.Validate(el); err != nil {
		return fmt.Errorf("saml: signature verification failed: %w", err)
	}
	return nil
}

// SignAssertion attaches an enveloped XML-DSig to assertionEl using signerCtx.
func SignAssertion(assertionEl *etree.Element, signer *dsig.SigningContext) (*etree.Element, error) {
	if signer == nil {
		return nil, fmt.Errorf("saml: nil signing context")
	}
	return signer.SignEnveloped(assertionEl)
}
