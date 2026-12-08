package jwa

import (
	"fmt"
	"sort"

	"go-auth/internal/jwk"
)

// PublicJWKS returns a RFC 7517 JWK Set containing only public key material
// for all keys currently in the set (suitable for /.well-known/jwks.json).
// Keys are ordered by kid for stable documents across requests.
func (s *KeySet) PublicJWKS() (jwk.Set, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.keys))
	for id := range s.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := jwk.Set{Keys: make([]jwk.Key, 0, len(ids))}
	for _, id := range ids {
		k := s.keys[id]
		jk, err := jwk.FromPublic(k.Public, k.ID, k.Algorithm, "sig")
		if err != nil {
			return jwk.Set{}, fmt.Errorf("jwa: jwks kid %q: %w", k.ID, err)
		}
		out.Keys = append(out.Keys, jk)
	}
	return out, nil
}
