package jwa

import "go-auth/internal/jws"

// DefaultRegistry returns HMAC plus asymmetric JWA algorithms.
// Prefer [AsymmetricRegistry] for authorization-server token signing.
func DefaultRegistry() jws.Registry {
	r := jws.DefaultRegistry()
	for name, alg := range AsymmetricRegistry() {
		r[name] = alg
	}
	return r
}

// AsymmetricRegistry returns RS* and ES* algorithms recommended for multi-party
// JWT validation (RFC 7518). HMAC algorithms are omitted on purpose.
func AsymmetricRegistry() jws.Registry {
	return jws.Registry{
		RS256.Name(): RS256,
		RS384.Name(): RS384,
		RS512.Name(): RS512,
		ES256.Name(): ES256,
		ES384.Name(): ES384,
		ES512.Name(): ES512,
	}
}

// Algorithm returns the registered algorithm for name from DefaultRegistry.
func Algorithm(name string) (jws.Algorithm, bool) {
	return DefaultRegistry().Lookup(name)
}
