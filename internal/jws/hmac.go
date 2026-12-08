package jws

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
)

// HMAC algorithms (RFC 7518 section 3.2).
var (
	HS256 Algorithm = hmacAlg{name: "HS256", newHash: sha256.New}
	HS384 Algorithm = hmacAlg{name: "HS384", newHash: sha512.New384}
	HS512 Algorithm = hmacAlg{name: "HS512", newHash: sha512.New}
)

type hmacAlg struct {
	name    string
	newHash func() hash.Hash
}

func (a hmacAlg) Name() string { return a.name }

func (a hmacAlg) Sign(key any, signingInput []byte) ([]byte, error) {
	k, err := hmacKey(key)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(a.newHash, k)
	_, _ = mac.Write(signingInput)
	return mac.Sum(nil), nil
}

func (a hmacAlg) Verify(key any, signingInput, signature []byte) error {
	k, err := hmacKey(key)
	if err != nil {
		return err
	}
	mac := hmac.New(a.newHash, k)
	_, _ = mac.Write(signingInput)
	expected := mac.Sum(nil)
	if !hmac.Equal(expected, signature) {
		return ErrInvalidSignature
	}
	return nil
}

func hmacKey(key any) ([]byte, error) {
	switch k := key.(type) {
	case []byte:
		if len(k) == 0 {
			return nil, fmt.Errorf("%w: empty HMAC key", ErrInvalidKey)
		}
		return k, nil
	case string:
		if k == "" {
			return nil, fmt.Errorf("%w: empty HMAC key", ErrInvalidKey)
		}
		return []byte(k), nil
	default:
		return nil, fmt.Errorf("%w: HMAC requires []byte or string key", ErrInvalidKey)
	}
}
