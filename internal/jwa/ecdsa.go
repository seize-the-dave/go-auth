package jwa

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"math/big"

	"go-auth/internal/jws"
)

// ECDSA algorithms (RFC 7518 section 3.4). Signatures are R||S (not ASN.1 DER).
var (
	ES256 jws.Algorithm = ecdsaAlg{name: "ES256", hash: crypto.SHA256, curve: elliptic.P256(), keyBytes: 32}
	ES384 jws.Algorithm = ecdsaAlg{name: "ES384", hash: crypto.SHA384, curve: elliptic.P384(), keyBytes: 48}
	ES512 jws.Algorithm = ecdsaAlg{name: "ES512", hash: crypto.SHA512, curve: elliptic.P521(), keyBytes: 66}
)

type ecdsaAlg struct {
	name     string
	hash     crypto.Hash
	curve    elliptic.Curve
	keyBytes int
}

func (a ecdsaAlg) Name() string { return a.name }

func (a ecdsaAlg) Sign(key any, signingInput []byte) ([]byte, error) {
	priv, err := ecdsaPrivate(key)
	if err != nil {
		return nil, err
	}
	if priv.Curve != a.curve {
		return nil, fmt.Errorf("%w: ECDSA key curve mismatch for %s", jws.ErrInvalidKey, a.name)
	}
	h := a.hash.New()
	_, _ = h.Write(signingInput)
	r, s, err := ecdsa.Sign(rand.Reader, priv, h.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("jwa: %s sign: %w", a.name, err)
	}
	return encodeECDSARS(r, s, a.keyBytes), nil
}

func (a ecdsaAlg) Verify(key any, signingInput, signature []byte) error {
	pub, err := ecdsaPublic(key)
	if err != nil {
		return err
	}
	if pub.Curve != a.curve {
		return fmt.Errorf("%w: ECDSA key curve mismatch for %s", jws.ErrInvalidKey, a.name)
	}
	if len(signature) != 2*a.keyBytes {
		return jws.ErrInvalidSignature
	}
	r := new(big.Int).SetBytes(signature[:a.keyBytes])
	s := new(big.Int).SetBytes(signature[a.keyBytes:])
	h := a.hash.New()
	_, _ = h.Write(signingInput)
	if !ecdsa.Verify(pub, h.Sum(nil), r, s) {
		return jws.ErrInvalidSignature
	}
	return nil
}

func encodeECDSARS(r, s *big.Int, size int) []byte {
	out := make([]byte, 2*size)
	rb := r.Bytes()
	sb := s.Bytes()
	copy(out[size-len(rb):size], rb)
	copy(out[2*size-len(sb):], sb)
	return out
}

func ecdsaPrivate(key any) (*ecdsa.PrivateKey, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil ECDSA private key", jws.ErrInvalidKey)
		}
		return k, nil
	default:
		return nil, fmt.Errorf("%w: ECDSA sign requires *ecdsa.PrivateKey", jws.ErrInvalidKey)
	}
}

func ecdsaPublic(key any) (*ecdsa.PublicKey, error) {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil ECDSA public key", jws.ErrInvalidKey)
		}
		return k, nil
	case *ecdsa.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil ECDSA private key", jws.ErrInvalidKey)
		}
		return &k.PublicKey, nil
	default:
		return nil, fmt.Errorf("%w: ECDSA verify requires *ecdsa.PublicKey or *ecdsa.PrivateKey", jws.ErrInvalidKey)
	}
}
