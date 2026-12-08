package jwa

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"sync"

	"go-auth/internal/jws"
)

// Key is a named signing/verification key with its JOSE algorithm.
type Key struct {
	// ID is the JOSE "kid" value.
	ID string
	// Algorithm is the JOSE "alg" this key may be used with.
	Algorithm string
	// Private is required for signing (RSA or ECDSA private key).
	Private any
	// Public is used for verification; if nil, it is derived from Private.
	Public any
}

// KeySet holds signing and verification keys with rotation hooks.
// Map alg/kid from the JWS header to the correct verification material.
type KeySet struct {
	mu         sync.RWMutex
	keys       map[string]*Key
	signingKid string
}

// NewKeySet returns an empty key set.
func NewKeySet() *KeySet {
	return &KeySet{keys: make(map[string]*Key)}
}

// Add registers a key for verification (and signing if Private is set).
func (s *KeySet) Add(key Key) error {
	if key.ID == "" {
		return fmt.Errorf("jwa: key id is required")
	}
	if key.Algorithm == "" {
		return fmt.Errorf("jwa: key algorithm is required")
	}
	if _, ok := Algorithm(key.Algorithm); !ok {
		return fmt.Errorf("jwa: unknown algorithm %q", key.Algorithm)
	}
	if key.Private == nil && key.Public == nil {
		return fmt.Errorf("jwa: key material is required")
	}
	pub, err := publicMaterial(key)
	if err != nil {
		return err
	}
	cp := key
	cp.Public = pub

	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[key.ID] = &cp
	if s.signingKid == "" && key.Private != nil {
		s.signingKid = key.ID
	}
	return nil
}

// UseSigningKey selects the active signing key by kid (rotation hook).
func (s *KeySet) UseSigningKey(kid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.keys[kid]
	if !ok {
		return fmt.Errorf("jwa: unknown kid %q", kid)
	}
	if k.Private == nil {
		return fmt.Errorf("jwa: kid %q has no private key", kid)
	}
	s.signingKid = kid
	return nil
}

// Remove deletes a key (call after rotation grace once verifiers have the new key).
func (s *KeySet) Remove(kid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kid == s.signingKid {
		return fmt.Errorf("jwa: cannot remove active signing key %q", kid)
	}
	if _, ok := s.keys[kid]; !ok {
		return fmt.Errorf("jwa: unknown kid %q", kid)
	}
	delete(s.keys, kid)
	return nil
}

// Algorithms returns the distinct JOSE algorithms present in the set.
func (s *KeySet) Algorithms() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]struct{}, len(s.keys))
	out := make([]string, 0, len(s.keys))
	for _, k := range s.keys {
		if _, ok := seen[k.Algorithm]; ok {
			continue
		}
		seen[k.Algorithm] = struct{}{}
		out = append(out, k.Algorithm)
	}
	return out
}

// SigningKey returns the active signing key.
func (s *KeySet) SigningKey() (Key, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.signingKid == "" {
		return Key{}, fmt.Errorf("jwa: no signing key configured")
	}
	k, ok := s.keys[s.signingKid]
	if !ok || k.Private == nil {
		return Key{}, fmt.Errorf("jwa: signing key %q unavailable", s.signingKid)
	}
	return *k, nil
}

// Rotate adds next as a verification/signing key and switches signing to it.
// The previous signing key remains for verification until Remove is called.
func (s *KeySet) Rotate(next Key) error {
	if err := s.Add(next); err != nil {
		return err
	}
	return s.UseSigningKey(next.ID)
}

// KeyFunc returns a jws.KeyFunc that resolves verification keys by kid and alg.
func (s *KeySet) KeyFunc() jws.KeyFunc {
	return func(header jws.Header) (any, error) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if header.KeyID != "" {
			k, ok := s.keys[header.KeyID]
			if !ok {
				return nil, fmt.Errorf("unknown kid %q", header.KeyID)
			}
			if k.Algorithm != header.Algorithm {
				return nil, fmt.Errorf("kid %q alg %q does not match header alg %q", header.KeyID, k.Algorithm, header.Algorithm)
			}
			return k.Public, nil
		}
		// No kid: allow a single matching alg key for simple deployments.
		var match *Key
		for _, k := range s.keys {
			if k.Algorithm != header.Algorithm {
				continue
			}
			if match != nil {
				return nil, fmt.Errorf("multiple keys for alg %q; kid required", header.Algorithm)
			}
			match = k
		}
		if match == nil {
			return nil, fmt.Errorf("no key for alg %q", header.Algorithm)
		}
		return match.Public, nil
	}
}

// SignCompact signs payload with the active signing key and sets kid/alg on the header.
func (s *KeySet) SignCompact(header jws.Header, payload []byte) (string, error) {
	sk, err := s.SigningKey()
	if err != nil {
		return "", err
	}
	alg, ok := Algorithm(sk.Algorithm)
	if !ok {
		return "", fmt.Errorf("jwa: unknown algorithm %q", sk.Algorithm)
	}
	header.Algorithm = sk.Algorithm
	header.KeyID = sk.ID
	return jws.Sign(header, payload, alg, sk.Private)
}

// VerifyOptions returns jws options bound to this key set and asymmetric algorithms.
func (s *KeySet) VerifyOptions(allowed ...string) jws.VerifyOptions {
	if len(allowed) == 0 {
		allowed = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}
	}
	return jws.VerifyOptions{
		KeyFunc:    s.KeyFunc(),
		Algorithms: AsymmetricRegistry(),
		Allowed:    allowed,
	}
}

func publicMaterial(key Key) (any, error) {
	if key.Public != nil {
		return key.Public, nil
	}
	switch k := key.Private.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey, nil
	case *ecdsa.PrivateKey:
		return &k.PublicKey, nil
	default:
		return nil, fmt.Errorf("jwa: unsupported private key type %T", key.Private)
	}
}
