package jws

import "errors"

// Sentinel errors for compact JWS parse, sign, and verify failures.
var (
	ErrMalformed       = errors.New("jws: malformed compact serialization")
	ErrInvalidHeader   = errors.New("jws: invalid header")
	ErrAlgorithm       = errors.New("jws: unsupported or disallowed algorithm")
	ErrUnsecured       = errors.New("jws: unsecured alg none rejected")
	ErrInvalidSignature = errors.New("jws: invalid signature")
	ErrInvalidKey      = errors.New("jws: invalid key")
)
