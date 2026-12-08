package jwa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

const minRSABits = 2048

// GenerateRSAKey creates a new RSA private key suitable for RS256/RS384/RS512.
// bits must be at least 2048.
func GenerateRSAKey(bits int) (*rsa.PrivateKey, error) {
	if bits < minRSABits {
		return nil, fmt.Errorf("jwa: RSA key size must be >= %d", minRSABits)
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("jwa: generate RSA key: %w", err)
	}
	return key, nil
}

// GenerateECDSAKey creates a new ECDSA private key for the given algorithm name
// (ES256, ES384, or ES512).
func GenerateECDSAKey(alg string) (*ecdsa.PrivateKey, error) {
	var curve elliptic.Curve
	switch alg {
	case "ES256":
		curve = elliptic.P256()
	case "ES384":
		curve = elliptic.P384()
	case "ES512":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("jwa: unsupported ECDSA alg %q", alg)
	}
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("jwa: generate ECDSA key: %w", err)
	}
	return key, nil
}
