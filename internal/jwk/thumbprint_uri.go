package jwk

import (
	"crypto/sha256"
	"fmt"
	"hash"
	"strings"
)

// ThumbprintURIPrefix is the RFC 9278 URN prefix for JWK Thumbprint URIs.
const ThumbprintURIPrefix = "urn:ietf:params:oauth:jwk-thumbprint"

// HashSHA256 is the mandatory-to-implement hash name string (IANA / RFC 9278).
const HashSHA256 = "sha-256"

// ThumbprintURI is a parsed JWK Thumbprint URI (RFC 9278).
type ThumbprintURI struct {
	HashAlg    string // e.g. "sha-256"
	Thumbprint string // base64url-encoded digest
}

// String returns the canonical URN form.
func (u ThumbprintURI) String() string {
	return ThumbprintURIPrefix + ":" + u.HashAlg + ":" + u.Thumbprint
}

// ThumbprintURI returns a SHA-256 JWK Thumbprint URI for the key (RFC 9278).
func (k Key) ThumbprintURI() (string, error) {
	return k.ThumbprintURIWith(HashSHA256, sha256.New)
}

// ThumbprintURIWith builds a thumbprint URI using the given IANA hash name and constructor.
func (k Key) ThumbprintURIWith(hashName string, newHash func() hash.Hash) (string, error) {
	if hashName == "" {
		return "", fmt.Errorf("jwk: hash algorithm name is required")
	}
	tp, err := k.Thumbprint(newHash)
	if err != nil {
		return "", err
	}
	return ThumbprintURI{HashAlg: hashName, Thumbprint: tp}.String(), nil
}

// ParseThumbprintURI parses a JWK Thumbprint URI.
func ParseThumbprintURI(uri string) (ThumbprintURI, error) {
	prefix := ThumbprintURIPrefix + ":"
	if !strings.HasPrefix(uri, prefix) {
		return ThumbprintURI{}, fmt.Errorf("jwk: not a jwk-thumbprint URI")
	}
	rest := uri[len(prefix):]
	hashAlg, tp, ok := strings.Cut(rest, ":")
	if !ok || hashAlg == "" || tp == "" || strings.Contains(tp, ":") {
		return ThumbprintURI{}, fmt.Errorf("jwk: invalid jwk-thumbprint URI form")
	}
	return ThumbprintURI{HashAlg: hashAlg, Thumbprint: tp}, nil
}
