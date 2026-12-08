package jws

// Algorithm is a JWS signing algorithm (names from RFC 7518).
// Additional algorithms (RSA/ECDSA) belong with RFC 7518 work; HS* is included
// here so RFC 7515 sign/verify is usable and testable.
type Algorithm interface {
	// Name returns the JOSE "alg" Identifier (e.g. "HS256").
	Name() string
	// Sign produces a signature over signingInput using key.
	Sign(key any, signingInput []byte) ([]byte, error)
	// Verify checks signature over signingInput using key.
	Verify(key any, signingInput, signature []byte) error
}

// Registry maps algorithm names to implementations.
type Registry map[string]Algorithm

// Lookup returns the algorithm for name, or false if unknown.
func (r Registry) Lookup(name string) (Algorithm, bool) {
	if r == nil {
		return nil, false
	}
	alg, ok := r[name]
	return alg, ok
}

// DefaultRegistry returns algorithms shipped with this package.
func DefaultRegistry() Registry {
	return Registry{
		HS256.Name(): HS256,
		HS384.Name(): HS384,
		HS512.Name(): HS512,
	}
}
