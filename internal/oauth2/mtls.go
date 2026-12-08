package oauth2

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
)

// Token endpoint auth methods for mutual TLS (RFC 8705).
const (
	ClientAuthTLSClientAuth           = "tls_client_auth"
	ClientAuthSelfSignedTLSClientAuth = "self_signed_tls_client_auth"
)

// CertificateSHA256Thumbprint returns the base64url-encoded SHA-256 of the
// DER-encoded certificate (RFC 8705 x5t#S256).
func CertificateSHA256Thumbprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// MatchTLSClientAuth validates a presented certificate for tls_client_auth (RFC 8705 §2.1).
// Exactly one of the registered subject indicators on client should be set.
func MatchTLSClientAuth(client *Client, cert *x509.Certificate) error {
	if client == nil || cert == nil {
		return NewError(ErrInvalidClient, "client authentication failed")
	}
	switch {
	case client.TLSClientAuthSubjectDN != "":
		if cert.Subject.String() != client.TLSClientAuthSubjectDN {
			return NewError(ErrInvalidClient, "client authentication failed")
		}
		return nil
	case client.TLSClientAuthSANDNS != "":
		for _, dns := range cert.DNSNames {
			if strings.EqualFold(dns, client.TLSClientAuthSANDNS) {
				return nil
			}
		}
		return NewError(ErrInvalidClient, "client authentication failed")
	case client.TLSClientAuthSANURI != "":
		for _, u := range cert.URIs {
			if u != nil && u.String() == client.TLSClientAuthSANURI {
				return nil
			}
		}
		return NewError(ErrInvalidClient, "client authentication failed")
	case client.TLSClientAuthSANIP != "":
		want := net.ParseIP(client.TLSClientAuthSANIP)
		if want == nil {
			return NewError(ErrInvalidClient, "client authentication failed")
		}
		for _, ip := range cert.IPAddresses {
			if ip.Equal(want) {
				return nil
			}
		}
		return NewError(ErrInvalidClient, "client authentication failed")
	case client.TLSClientAuthSANEmail != "":
		for _, email := range cert.EmailAddresses {
			if strings.EqualFold(email, client.TLSClientAuthSANEmail) {
				return nil
			}
		}
		return NewError(ErrInvalidClient, "client authentication failed")
	default:
		return NewError(ErrInvalidClient, "tls_client_auth subject not configured")
	}
}

// MatchSelfSignedTLSClientAuth validates a certificate against registered thumbprints (RFC 8705 §2.2).
func MatchSelfSignedTLSClientAuth(client *Client, cert *x509.Certificate) error {
	if client == nil || cert == nil {
		return NewError(ErrInvalidClient, "client authentication failed")
	}
	thumb := CertificateSHA256Thumbprint(cert)
	for _, want := range client.TLSClientCertificateThumbprints {
		if want == thumb {
			return nil
		}
	}
	return NewError(ErrInvalidClient, "client authentication failed")
}

// UsesMTLSClientAuth reports whether the client authenticates via mutual TLS.
func (c *Client) UsesMTLSClientAuth() bool {
	if c == nil {
		return false
	}
	switch c.TokenEndpointAuthMethod {
	case ClientAuthTLSClientAuth, ClientAuthSelfSignedTLSClientAuth:
		return true
	default:
		return false
	}
}

// ValidateClientCertificateAuth authenticates the client using the presented TLS certificate.
func ValidateClientCertificateAuth(client *Client, cert *x509.Certificate) error {
	if client == nil {
		return NewError(ErrInvalidClient, "client authentication failed")
	}
	if cert == nil {
		return NewError(ErrInvalidClient, "client certificate required")
	}
	switch client.TokenEndpointAuthMethod {
	case ClientAuthTLSClientAuth:
		return MatchTLSClientAuth(client, cert)
	case ClientAuthSelfSignedTLSClientAuth:
		return MatchSelfSignedTLSClientAuth(client, cert)
	default:
		return fmt.Errorf("%w: client is not configured for mTLS auth", NewError(ErrInvalidClient, "client authentication failed"))
	}
}
