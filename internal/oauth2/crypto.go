package oauth2

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

// HashToken returns a SHA-256 hash of a token or secret for storage.
func HashToken(plain string) []byte {
	h := sha256.Sum256([]byte(plain))
	return h[:]
}

// SecretEqual compares a plaintext secret to a stored hash in constant time.
func SecretEqual(plain string, hash []byte) bool {
	if len(hash) == 0 && plain == "" {
		return true
	}
	if plain == "" || len(hash) == 0 {
		return false
	}
	got := HashToken(plain)
	return subtle.ConstantTimeCompare(got, hash) == 1
}

// SecureRandomString returns a URL-safe base64 token with at least minBits entropy.
func SecureRandomString(minBits int) (string, error) {
	n := (minBits + 7) / 8
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// DefaultTokenGenerator generates opaque tokens per RFC 6749 recommendations.
type DefaultTokenGenerator struct{}

func (DefaultTokenGenerator) AuthorizationCode() (string, error) {
	return SecureRandomString(128)
}

func (DefaultTokenGenerator) AccessToken() (string, error) {
	return SecureRandomString(128)
}

func (DefaultTokenGenerator) RefreshToken() (string, error) {
	return SecureRandomString(128)
}

func (DefaultTokenGenerator) DeviceCode() (string, error) {
	return SecureRandomString(128)
}
