package jwt

import "go-auth/internal/jws"

// Verifier verifies compact JWTs with a fixed key and algorithm policy.
// AllowNone defaults to false so production paths reject alg=none.
type Verifier struct {
	Key               any
	Algorithms        jws.Registry
	AllowedAlgorithms []string
	AllowNone         bool
	Validate          ValidateOptions
}

// Verify checks the JWS signature and optional registered claims.
func (v *Verifier) Verify(tokenString string) (*Token, error) {
	if v == nil {
		return nil, ErrInvalidToken
	}
	tok, err := ParseAndVerify(tokenString, jws.VerifyOptions{
		KeyFunc:    jws.StaticKey(v.Key),
		Algorithms: v.Algorithms,
		Allowed:    v.AllowedAlgorithms,
		AllowNone:  v.AllowNone,
	})
	if err != nil {
		return nil, err
	}
	if err := tok.Validate(v.Validate); err != nil {
		return nil, err
	}
	return tok, nil
}
