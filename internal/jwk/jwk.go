// Package jwk implements JSON Web Key and JWK Set representation (RFC 7517).
package jwk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
)

// Key is a public JSON Web Key (RFC 7517). Private fields are never populated
// for JWKS publication.
type Key struct {
	KeyType   string `json:"kty"`
	Use       string `json:"use,omitempty"`
	KeyID     string `json:"kid,omitempty"`
	Algorithm string `json:"alg,omitempty"`

	// RSA parameters (RFC 7517 section 6.3).
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`

	// EC parameters (RFC 7517 section 6.2).
	Curve string `json:"crv,omitempty"`
	X     string `json:"x,omitempty"`
	Y     string `json:"y,omitempty"`

	// Symmetric key parameter (RFC 7517 section 6.4); used for thumbprints.
	OctKey string `json:"k,omitempty"`
}

// Set is a JWK Set (RFC 7517 section 5).
type Set struct {
	Keys []Key `json:"keys"`
}

// FromRSAPublic builds a public RSA JWK.
func FromRSAPublic(pub *rsa.PublicKey, kid, alg, use string) (Key, error) {
	if pub == nil || pub.N == nil {
		return Key{}, fmt.Errorf("jwk: nil RSA public key")
	}
	return Key{
		KeyType:   "RSA",
		Use:       use,
		KeyID:     kid,
		Algorithm: alg,
		N:         encodeBigInt(pub.N),
		E:         encodeBigInt(big.NewInt(int64(pub.E))),
	}, nil
}

// FromECDSAPublic builds a public EC JWK.
func FromECDSAPublic(pub *ecdsa.PublicKey, kid, alg, use string) (Key, error) {
	if pub == nil || pub.X == nil || pub.Y == nil {
		return Key{}, fmt.Errorf("jwk: nil ECDSA public key")
	}
	crv, size, err := curveName(pub.Curve)
	if err != nil {
		return Key{}, err
	}
	return Key{
		KeyType:   "EC",
		Use:       use,
		KeyID:     kid,
		Algorithm: alg,
		Curve:     crv,
		X:         encodeFixed(pub.X, size),
		Y:         encodeFixed(pub.Y, size),
	}, nil
}

// FromPublic builds a public JWK from an RSA or ECDSA public key.
func FromPublic(pub any, kid, alg, use string) (Key, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return FromRSAPublic(k, kid, alg, use)
	case *ecdsa.PublicKey:
		return FromECDSAPublic(k, kid, alg, use)
	case *rsa.PrivateKey:
		return FromRSAPublic(&k.PublicKey, kid, alg, use)
	case *ecdsa.PrivateKey:
		return FromECDSAPublic(&k.PublicKey, kid, alg, use)
	default:
		return Key{}, fmt.Errorf("jwk: unsupported public key type %T", pub)
	}
}

func curveName(c elliptic.Curve) (string, int, error) {
	switch c {
	case elliptic.P256():
		return "P-256", 32, nil
	case elliptic.P384():
		return "P-384", 48, nil
	case elliptic.P521():
		return "P-521", 66, nil
	default:
		return "", 0, fmt.Errorf("jwk: unsupported curve %s", c.Params().Name)
	}
}

func encodeBigInt(z *big.Int) string {
	if z == nil {
		return ""
	}
	b := z.Bytes()
	if len(b) == 0 {
		b = []byte{0}
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func encodeFixed(z *big.Int, size int) string {
	b := z.Bytes()
	if len(b) > size {
		b = b[len(b)-size:]
	}
	if len(b) < size {
		padded := make([]byte, size)
		copy(padded[size-len(b):], b)
		b = padded
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
