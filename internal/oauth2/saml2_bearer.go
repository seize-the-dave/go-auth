package oauth2

import (
	"crypto/x509"
	"strings"

	"go-auth/internal/saml"
)

// SAML2BearerGrantProfile verifies SAML 2.0 bearer assertions used as authorization grants (RFC 7522 §2.1 / §3.1).
// TrustedIssuers maps Assertion Issuer entity IDs to verifying certificates.
type SAML2BearerGrantProfile struct {
	TrustedIssuers map[string][]*x509.Certificate
	// AcceptableRecipients lists allowed SubjectConfirmationData@Recipient values (token endpoint URLs).
	AcceptableRecipients []string
}

// Type implements AssertionProfile.
func (p *SAML2BearerGrantProfile) Type() string { return string(GrantTypeSAML2Bearer) }

// Verify implements AssertionProfile for authorization grants.
func (p *SAML2BearerGrantProfile) Verify(assertion string, purpose AssertionPurpose) (AssertionClaims, error) {
	if purpose != AssertionForGrant {
		return AssertionClaims{}, NewError(ErrInvalidGrant, "saml2-bearer profile is for authorization grants")
	}
	return p.verify(assertion, ErrInvalidGrant)
}

func (p *SAML2BearerGrantProfile) verify(assertion string, failCode ErrorCode) (AssertionClaims, error) {
	if p == nil || len(p.TrustedIssuers) == 0 {
		return AssertionClaims{}, NewError(failCode, "no trusted SAML issuers configured")
	}
	return verifySAMLAssertion(assertion, p.TrustedIssuers, p.AcceptableRecipients, failCode)
}

// ClientAssertionSAML2Profile verifies SAML 2.0 bearer assertions for client authentication (RFC 7522 §2.2 / §3.2).
// TrustedIssuers maps IdP entity IDs to verifying certificates; Assertion Subject must be the client_id.
type ClientAssertionSAML2Profile struct {
	TrustedIssuers map[string][]*x509.Certificate
	// AcceptableRecipients lists allowed SubjectConfirmationData@Recipient values (token endpoint URLs).
	AcceptableRecipients []string
}

// Type implements AssertionProfile.
func (p *ClientAssertionSAML2Profile) Type() string { return ClientAssertionTypeSAML2Bearer }

// Verify implements AssertionProfile for client authentication.
func (p *ClientAssertionSAML2Profile) Verify(assertion string, purpose AssertionPurpose) (AssertionClaims, error) {
	if purpose != AssertionForClientAuth {
		return AssertionClaims{}, NewError(ErrInvalidClient, "saml2-bearer client assertion profile is for client authentication")
	}
	if p == nil || len(p.TrustedIssuers) == 0 {
		return AssertionClaims{}, NewError(ErrInvalidClient, "no trusted SAML issuers configured")
	}
	return verifySAMLAssertion(assertion, p.TrustedIssuers, p.AcceptableRecipients, ErrInvalidClient)
}

func verifySAMLAssertion(assertion string, trusted map[string][]*x509.Certificate, recipients []string, failCode ErrorCode) (AssertionClaims, error) {
	raw, err := saml.DecodeBase64URL(assertion)
	if err != nil {
		return AssertionClaims{}, NewError(failCode, "invalid saml assertion encoding")
	}
	parsed, err := saml.Parse(raw)
	if err != nil {
		return AssertionClaims{}, NewError(failCode, "invalid saml assertion")
	}
	certs, ok := trusted[parsed.Issuer]
	if !ok || len(certs) == 0 {
		return AssertionClaims{}, NewError(failCode, "untrusted saml assertion issuer")
	}
	if err := saml.VerifySignature(raw, certs); err != nil {
		return AssertionClaims{}, NewError(failCode, "invalid saml assertion signature")
	}
	if parsed.Subject == "" {
		return AssertionClaims{}, NewError(failCode, "saml assertion missing subject")
	}
	if len(recipients) > 0 {
		if parsed.Recipient == "" {
			return AssertionClaims{}, NewError(failCode, "saml assertion missing SubjectConfirmation Recipient")
		}
		if !recipientAllowed(parsed.Recipient, recipients) {
			return AssertionClaims{}, NewError(failCode, "saml assertion Recipient mismatch")
		}
	}

	claims := AssertionClaims{
		Issuer:    parsed.Issuer,
		Subject:   parsed.Subject,
		Audience:  append([]string(nil), parsed.Audience...),
		ExpiresAt: parsed.NotAfter,
		NotBefore: parsed.NotBefore,
		IssuedAt:  parsed.IssuedAt,
		ID:        parsed.ID,
		Extra: map[string]any{
			"saml_recipient": parsed.Recipient,
		},
	}
	if !parsed.ConfirmationNotAfter.IsZero() &&
		(claims.ExpiresAt.IsZero() || parsed.ConfirmationNotAfter.Before(claims.ExpiresAt)) {
		claims.ExpiresAt = parsed.ConfirmationNotAfter
	}
	return claims, nil
}

func recipientAllowed(got string, want []string) bool {
	norm := func(s string) string { return strings.TrimRight(s, "/") }
	g := norm(got)
	for _, w := range want {
		if norm(w) == g {
			return true
		}
	}
	return false
}

// RegisterSAML2Profiles adds RFC 7522 grant and client-assertion profiles when trusted issuers are configured.
func (r *AssertionRegistry) RegisterSAML2Profiles(trusted map[string][]*x509.Certificate, tokenEndpoint string) {
	if r == nil || len(trusted) == 0 {
		return
	}
	var recipients []string
	if tokenEndpoint != "" {
		recipients = []string{strings.TrimRight(tokenEndpoint, "/")}
	}
	_ = r.Register(&SAML2BearerGrantProfile{
		TrustedIssuers:       trusted,
		AcceptableRecipients: recipients,
	})
	_ = r.Register(&ClientAssertionSAML2Profile{
		TrustedIssuers:       trusted,
		AcceptableRecipients: recipients,
	})
}
