package jwk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
)

// PublicKey returns the Go crypto public key for this JWK (RSA or EC).
func (k Key) PublicKey() (any, error) {
	switch k.KeyType {
	case "RSA":
		return k.rsaPublic()
	case "EC":
		return k.ecdsaPublic()
	default:
		return nil, fmt.Errorf("jwk: unsupported kty %q for public key", k.KeyType)
	}
}

func (k Key) rsaPublic() (*rsa.PublicKey, error) {
	n, err := decodeBigInt(k.N)
	if err != nil {
		return nil, fmt.Errorf("jwk: n: %w", err)
	}
	e, err := decodeBigInt(k.E)
	if err != nil {
		return nil, fmt.Errorf("jwk: e: %w", err)
	}
	if !e.IsInt64() {
		return nil, fmt.Errorf("jwk: e too large")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

func (k Key) ecdsaPublic() (*ecdsa.PublicKey, error) {
	curve, err := curveByName(k.Curve)
	if err != nil {
		return nil, err
	}
	x, err := decodeBigInt(k.X)
	if err != nil {
		return nil, fmt.Errorf("jwk: x: %w", err)
	}
	y, err := decodeBigInt(k.Y)
	if err != nil {
		return nil, fmt.Errorf("jwk: y: %w", err)
	}
	if !curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("jwk: point not on curve")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

func curveByName(name string) (elliptic.Curve, error) {
	switch name {
	case "P-256":
		return elliptic.P256(), nil
	case "P-384":
		return elliptic.P384(), nil
	case "P-521":
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("jwk: unsupported curve %q", name)
	}
}

func decodeBigInt(s string) (*big.Int, error) {
	if s == "" {
		return nil, fmt.Errorf("empty")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.URLEncoding.DecodeString(s)
		if err != nil {
			return nil, err
		}
	}
	return new(big.Int).SetBytes(b), nil
}
